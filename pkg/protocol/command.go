package protocol

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

var (
	packageID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{1,127}$`)
	sha256Hex = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
)

// ValidPackageID reports whether something can be the ID or the version of a Winget package. Nothing in it means anything to
// a shell.
func ValidPackageID(s string) bool { return packageID.MatchString(s) }

// CheckDownloadURL refuses the address of an installer that is not what it looks like, or cannot work.
func CheckDownloadURL(address string) error {
	u, err := url.Parse(address)
	switch {
	case err != nil || u.Scheme != "https" || u.Hostname() == "":
		return errors.New("an MSI package needs a download address that starts with https://")
	case u.User != nil:
		// https://dl.google.com@evil.example/app.msi comes from evil.example.
		return errors.New("the download address must not have an @ before the name of the site, because it hides where the package comes from")
	case strings.HasSuffix(strings.ToLower(u.Path), ".exe"):
		return errors.New("only MSI packages can be installed this way, and this address is for an EXE")
	case strings.ContainsFunc(address, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune("\"'`<>|\\", r) }):
		// A letter from another alphabet can look just like the one in the real address.
		return errors.New("the download address has characters in it that do not belong in one")
	}
	return nil
}

// Command returns what an agent does for a task, in the words that the approver reads. The server shows it, and it is signed
// with the task. The agent works it out again from the rest of the task, and does nothing if it is not the same. So nobody
// can have one thing approved and another one run.
func (m *SignedTaskManifest) Command() (string, error) {
	switch m.ActionType {
	case ActionWingetUpgrade:
		if !ValidPackageID(m.PackageID) {
			return "", fmt.Errorf("%q is not the ID of a Winget package", m.PackageID)
		}
		cmd := "winget upgrade --id " + m.PackageID + " --exact --silent --accept-package-agreements --accept-source-agreements"
		if m.PinVersion {
			if !ValidPackageID(m.TargetVersion) {
				return "", fmt.Errorf("%q is not a version", m.TargetVersion)
			}
			cmd += " --version " + m.TargetVersion
		}
		return cmd, nil

	case ActionAppUninstall:
		const rest = " --exact --silent --accept-source-agreements"
		if m.PackageID != "" {
			if !ValidPackageID(m.PackageID) {
				return "", fmt.Errorf("%q is not the ID of a Winget package", m.PackageID)
			}
			return "winget uninstall --id " + m.PackageID + rest, nil
		}
		name := m.PackageName
		if name == "" || name != strings.TrimSpace(name) || strings.ContainsAny(name, "\";|&`$><\r\n\t") {
			return "", fmt.Errorf("%q is not the name of an app that can be removed", name)
		}
		return `winget uninstall --name "` + name + `"` + rest, nil

	case ActionMSIInstall:
		if err := CheckDownloadURL(m.DownloadURL); err != nil {
			return "", err
		}
		if !sha256Hex.MatchString(m.ExpectedSHA256) {
			return "", errors.New("an MSI package needs its SHA-256 checksum, which has 64 characters")
		}
		return "numbat-msi-verify --url " + m.DownloadURL + " --sha256 " + strings.ToLower(m.ExpectedSHA256) + " && msiexec /i <verified-package> /qn /norestart", nil

	case ActionBenchmarkFix:
		fix, ok := LookupHardeningScript(m.BenchmarkFixID)
		if !ok {
			return "", fmt.Errorf("%q is not one of the fixes that Numbat has", m.BenchmarkFixID)
		}
		return fix.PowerShell, nil
	}
	return "", fmt.Errorf("Auto-Heal cannot do %q", m.ActionType)
}
