// Package intune makes the scripts that install the Numbat agent, for Intune or by hand.
package intune

import (
	"archive/zip"
	"bytes"
	"embed"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"text/template"
)

// The agents a server can host, by download name.
const (
	WindowsAgent    = "numbat-agent-windows-amd64.exe"
	MacAgentARM     = "numbat-agent-darwin-arm64"
	MacAgentIntel   = "numbat-agent-darwin-amd64"
	LinuxAgentARM   = "numbat-agent-linux-arm64"
	LinuxAgentIntel = "numbat-agent-linux-amd64"
)

// Package describes an agent deployment.
type Package struct {
	ServerURL      string
	EnrolmentToken string
	Ring           string
	AllowAutoHeal  bool
	AgentVersion   string
	// Checksums holds the SHA-256 of each agent this server hosts, by download name. The scripts refuse to install an
	// agent that is not in it.
	Checksums map[string]string
	// AllowInsecure lets the sample estate use plain HTTP and a local address.
	AllowInsecure bool
}

// File is one script in the package.
type File struct {
	Filename    string `json:"filename"`
	Platform    string `json:"platform"` // windows, macos, linux or all
	Description string `json:"description"`
	Content     string `json:"content"`
}

//go:embed scripts
var scripts embed.FS

var catalogue = []File{
	{Filename: "install-numbat-agent.ps1", Platform: "windows", Description: "Installs or upgrades the agent, and enrols the endpoint"},
	{Filename: "detect-numbat-agent.ps1", Platform: "windows", Description: "Tells Intune whether this version is installed"},
	{Filename: "uninstall-numbat-agent.ps1", Platform: "windows", Description: "Removes the agent"},
	{Filename: "build-intunewin.ps1", Platform: "windows", Description: "Makes the .intunewin file to upload to Intune"},
	{Filename: "install-macos.sh", Platform: "macos", Description: "Installs or upgrades the agent, and enrols the Mac"},
	{Filename: "uninstall-macos.sh", Platform: "macos", Description: "Removes the agent"},
	{Filename: "install-linux.sh", Platform: "linux", Description: "Installs or upgrades the agent, and enrols the endpoint"},
	{Filename: "uninstall-linux.sh", Platform: "linux", Description: "Removes the agent"},
	{Filename: "README.txt", Platform: "all", Description: "How to use this package"},
}

var (
	tokenShape    = regexp.MustCompile(`^nbt_[A-Za-z0-9_-]{8,}$`)
	checksumShape = regexp.MustCompile(`^[0-9a-f]{64}$`)
	hostShape     = regexp.MustCompile(`^[A-Za-z0-9.\-\[\]:]+$`)
	pathShape     = regexp.MustCompile(`^[A-Za-z0-9._~/-]*$`)
)

// check returns the problem with the package in words an administrator can act on.
func (p *Package) check() error {
	u, err := url.Parse(strings.TrimSpace(p.ServerURL))
	if err != nil || u.Host == "" || !hostShape.MatchString(u.Host) || !pathShape.MatchString(u.Path) || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("enter the address endpoints use to reach Numbat, such as https://numbat.example.gov.au")
	}
	if !p.AllowInsecure {
		if u.Scheme != "https" {
			return errors.New("the address must start with https, because the agent sends its credential to it")
		}
		if ip := net.ParseIP(u.Hostname()); u.Hostname() == "localhost" || (ip != nil && (ip.IsLoopback() || ip.IsUnspecified())) {
			return errors.New("other endpoints cannot reach that address. Enter the name they use for this server")
		}
	} else if u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("the address must start with https")
	}
	p.ServerURL = strings.TrimRight(u.String(), "/")

	if !tokenShape.MatchString(p.EnrolmentToken) {
		return errors.New("create an enrolment token first")
	}
	if !slices.Contains([]string{"canary", "pilot", "broad"}, p.Ring) {
		return errors.New("ring must be canary, pilot or broad")
	}
	if len(p.Checksums) == 0 {
		return errors.New("this server has no agent to install. Use the Numbat container image, or put the agents in the folder set by NUMBAT_DOWNLOADS_DIR")
	}
	for name, sum := range p.Checksums {
		if !checksumShape.MatchString(sum) {
			return fmt.Errorf("%s has no valid checksum", name)
		}
	}
	return nil
}

// HTTPSOnly makes curl refuse to follow a redirect to plain HTTP.
func (p *Package) HTTPSOnly() bool { return strings.HasPrefix(p.ServerURL, "https://") }

// Files writes the scripts for this package.
func (p Package) Files() ([]File, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	tmpl, err := template.New("").Funcs(template.FuncMap{
		"ps":  func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" },
		"sh":  func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" },
		"sha": func(name string) string { return p.Checksums[name] },
	}).ParseFS(scripts, "scripts/*")
	if err != nil {
		return nil, err
	}
	files := slices.Clone(catalogue)
	for i := range files {
		var out strings.Builder
		if err := tmpl.ExecuteTemplate(&out, files[i].Filename, &p); err != nil {
			return nil, err
		}
		files[i].Content = out.String()
	}
	return files, nil
}

// Zip puts the scripts, the Windows agent and the Intune remediations in one archive.
func (p Package) Zip(windowsAgent []byte) ([]byte, error) {
	files, err := p.Files()
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, content []byte) {
		if err != nil {
			return
		}
		w, createErr := zw.Create("numbat-agent/" + name)
		if createErr != nil {
			err = createErr
			return
		}
		_, err = w.Write(content)
	}
	for _, f := range files {
		add(f.Filename, []byte(f.Content))
	}
	if len(windowsAgent) > 0 {
		add("numbat-agent.exe", windowsAgent)
	}
	for _, r := range GenerateProactiveRemediations() {
		add("intune-remediations/"+r.DetectFilename, []byte(r.DetectScript))
		add("intune-remediations/"+r.RemediateFilename, []byte(r.RemediateScript))
	}
	if err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
