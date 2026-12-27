package agent

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/osinfo"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

const AgentVersion = "1.0.0"

// CommandRunner abstracts OS command execution so host collectors and Auto-Heal executors
// can be tested deterministically across Windows, macOS, and Linux.
type CommandRunner interface {
	Run(ctx context.Context, name string, args ...string) (stdout string, exitCode int, err error)
}

// outputDelay is how long a command that is over may keep the agent waiting for its output.
var outputDelay = 10 * time.Second

// ExecRunner executes real system commands with context timeouts.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	// Something that it started, such as an app that opens after its installer, can keep the output open for as long as it
	// runs. Without a limit the agent would wait for that too, even after stopping the command.
	cmd.WaitDelay = outputDelay
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil // the command itself was done, and all was well
	}
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = 1
		}
	}
	return out.String(), code, err
}

// Collector gathers read-only endpoint inventory, OS patch status, antivirus, encryption,
// firewall/ASR, hardware, and local administrator telemetry.
type Collector struct {
	Runner CommandRunner
	OS     string
	Arch   string
}

// NewCollector returns a Collector for the current host platform.
func NewCollector() *Collector {
	return &Collector{
		Runner: ExecRunner{},
		OS:     runtime.GOOS,
		Arch:   runtime.GOARCH,
	}
}

// Collect builds a complete read-only protocol.TelemetrySnapshot for the endpoint.
func (c *Collector) Collect(ctx context.Context, deviceID string, autoHealOptIn bool) (*protocol.TelemetrySnapshot, error) {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown-host"
	}

	snap := &protocol.TelemetrySnapshot{
		ProtocolVersion:   protocol.ProtocolVersion,
		DeviceID:          deviceID,
		CollectedAt:       time.Now().UTC(),
		Hostname:          hostname,
		OS:                c.OS,
		Arch:              c.Arch,
		IPAddress:         detectPrimaryIP(),
		Criticality:       "standard",
		AutoHealOptIn:     autoHealOptIn,
		AgentVersion:      AgentVersion,
		LocalAdmins:       []string{},
		InstalledSoftware: []protocol.SoftwareItem{},
		BenchmarkResults:  []protocol.BenchmarkCheck{},
	}

	switch c.OS {
	case "windows":
		if err := c.collectWindows(ctx, snap); err != nil {
			return nil, err
		}
	case "darwin":
		c.collectDarwin(ctx, snap)
	default:
		c.collectLinux(ctx, snap)
	}

	support := osinfo.CheckSupport(osinfo.Host{OS: snap.OS, Name: snap.OSName, Version: snap.OSVersion, Build: snap.OSBuild}, snap.CollectedAt)
	snap.SecurityPosture.OSSupported = support.Status != osinfo.Ended
	return snap, nil
}

func (c *Collector) collectDarwin(ctx context.Context, snap *protocol.TelemetrySnapshot) {
	if out, _, err := c.Runner.Run(ctx, "sw_vers"); err == nil {
		ParseDarwinSwVers(out, snap)
	}
	if snap.OSName == "" {
		snap.OSName = "macOS"
	}
	snap.Hardware.Manufacturer = "Apple Inc."
	if out, _, err := c.Runner.Run(ctx, "sysctl", "-n", "hw.model"); err == nil {
		snap.Hardware.Model = strings.TrimSpace(out)
	}
	if out, _, err := c.Runner.Run(ctx, "sysctl", "-n", "hw.memsize"); err == nil {
		if b, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64); err == nil {
			snap.Hardware.RAMGB = int(b / (1024 * 1024 * 1024))
		}
	}
	if out, _, err := c.Runner.Run(ctx, "sysctl", "-n", "machdep.cpu.brand_string"); err == nil {
		snap.Hardware.CPU = strings.TrimSpace(out)
	}
	if out, _, err := c.Runner.Run(ctx, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice"); err == nil {
		snap.Hardware.SerialNumber = parseMacSerial(out)
	}
	if out, _, err := c.Runner.Run(ctx, "fdesetup", "status"); err == nil {
		if strings.Contains(strings.ToLower(out), "filevault is on") {
			snap.SecurityPosture.DiskEncrypted = true
			snap.SecurityPosture.EncryptionMethod = "FileVault"
		} else {
			snap.SecurityPosture.EncryptionMethod = "None"
		}
	} else {
		snap.SecurityPosture.FailedSections = append(snap.SecurityPosture.FailedSections, protocol.SectionEncryption)
	}
	if out, _, err := c.Runner.Run(ctx, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"); err == nil {
		if macFirewallOn(out) {
			snap.SecurityPosture.FirewallEnabled = true
			snap.SecurityPosture.FirewallProfilesEnabled = 1
		}
	} else {
		snap.SecurityPosture.FailedSections = append(snap.SecurityPosture.FailedSections, protocol.SectionFirewall)
	}
	if out, _, err := c.Runner.Run(ctx, "dscl", ".", "-read", "/Groups/admin", "GroupMembership"); err == nil {
		if idx := strings.Index(out, ":"); idx >= 0 {
			snap.LocalAdmins = strings.Fields(out[idx+1:])
		}
	}
	if len(snap.LocalAdmins) == 0 { // every Mac has one
		snap.SecurityPosture.FailedSections = append(snap.SecurityPosture.FailedSections, protocol.SectionAdmins)
	}
	if out, _, err := c.Runner.Run(ctx, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN"); err == nil && out != "" {
		snap.SecurityPosture.ListeningPorts = ParseDarwinListeningPorts(out)
	}

	// XProtect is part of macOS. If its files are missing, say so rather than assume protection.
	if _, err := os.Stat("/Library/Apple/System/Library/CoreServices/XProtect.app"); err == nil {
		snap.SecurityPosture.AVProduct = "macOS XProtect"
		snap.SecurityPosture.AVEnabled = true
		snap.SecurityPosture.AVRealtimeProtection = true
		snap.SecurityPosture.AVSignaturesUpToDate = true
	} else {
		snap.SecurityPosture.AVProduct = "None"
	}
	c.defender(ctx, &snap.SecurityPosture)
	if out, _, err := c.Runner.Run(ctx, "defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate"); err == nil {
		snap.SecurityPosture.OSPatchesPending = parseDarwinPendingUpdates(out)
	} else {
		snap.SecurityPosture.FailedSections = append(snap.SecurityPosture.FailedSections, protocol.SectionUpdates)
	}

	// Inspect /Applications bundles (read-only).
	if entries, err := os.ReadDir("/Applications"); err == nil {
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".app") {
				appName := strings.TrimSuffix(e.Name(), ".app")
				plist := filepath.Join("/Applications", e.Name(), "Contents", "Info.plist")
				ver := ""
				if vOut, _, err := c.Runner.Run(ctx, "defaults", "read", plist, "CFBundleShortVersionString"); err == nil {
					ver = strings.TrimSpace(vOut)
				}
				if ver == "" {
					ver = "installed"
				}
				snap.InstalledSoftware = append(snap.InstalledSoftware, protocol.SoftwareItem{
					Name:          appName,
					Version:       ver,
					InstallSource: "app_bundle",
				})
			}
		}
	}

	snap.BenchmarkResults = evaluateCommonBenchmarks(snap)
	if out, _, err := c.Runner.Run(ctx, "spctl", "--status"); err == nil && strings.TrimSpace(out) != "" {
		gkEnabled := ParseDarwinGatekeeper(out)
		obs := "Disabled"
		if gkEnabled {
			obs = "Assessments Enabled"
		}
		snap.BenchmarkResults = append(snap.BenchmarkResults, protocol.BenchmarkCheck{
			CheckID:     "CIS-MACOS-GATEKEEPER",
			Title:       "macOS Gatekeeper application code-signing enforcement enabled",
			Framework:   "CIS",
			Passed:      gkEnabled,
			Observed:    obs,
			Expected:    "Assessments Enabled",
			Remediation: "Enable macOS Gatekeeper via Intune MDM or `sudo spctl --master-enable`.",
		})
	}
	if c.Arch == "arm64" {
		snap.Hardware.TPMVersion = "Apple Secure Enclave"
	}
	if out, _, err := c.Runner.Run(ctx, "csrutil", "status"); err == nil && strings.TrimSpace(out) != "" {
		sipEnabled := ParseDarwinSIP(out)
		snap.Hardware.SecureBoot = sipEnabled
		obs := "Disabled"
		if sipEnabled {
			obs = "Enabled"
		}
		snap.BenchmarkResults = append(snap.BenchmarkResults, protocol.BenchmarkCheck{
			CheckID:     "CIS-MACOS-SIP",
			Title:       "macOS System Integrity Protection (SIP) enabled",
			Framework:   "CIS",
			Passed:      sipEnabled,
			Observed:    obs,
			Expected:    "Enabled",
			Remediation: "Re-enable System Integrity Protection (`csrutil enable`) from macOS Recovery.",
		})
	}
}

// parseDarwinPendingUpdates reads the count macOS keeps after its own update check. The key is absent when
// there is nothing to install.
func parseDarwinPendingUpdates(out string) int {
	_, rest, found := strings.Cut(out, "LastUpdatesAvailable = ")
	if !found {
		return 0
	}
	value, _, _ := strings.Cut(rest, ";")
	n, _ := strconv.Atoi(strings.Trim(strings.TrimSpace(value), `"`))
	return n
}

// ParseDarwinSwVers populates macOS name, version, and build from `sw_vers` output.
func ParseDarwinSwVers(out string, snap *protocol.TelemetrySnapshot) {
	for _, line := range strings.Split(out, "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		switch k {
		case "ProductName":
			snap.OSName = v
		case "ProductVersion":
			snap.OSVersion = v
		case "BuildVersion":
			snap.OSBuild = v
		}
	}
}

func (c *Collector) collectLinux(ctx context.Context, snap *protocol.TelemetrySnapshot) {
	if raw, err := os.ReadFile("/etc/os-release"); err == nil {
		ParseLinuxOSRelease(string(raw), snap)
	}
	if snap.OSName == "" {
		snap.OSName = "Linux"
	}
	if out, _, err := c.Runner.Run(ctx, "uname", "-r"); err == nil {
		snap.OSBuild = strings.TrimSpace(out)
	}
	switch on, known := c.linuxFirewall(ctx); {
	case on:
		snap.SecurityPosture.FirewallEnabled = true
		snap.SecurityPosture.FirewallProfilesEnabled = 1
	case !known:
		snap.SecurityPosture.FailedSections = append(snap.SecurityPosture.FailedSections, protocol.SectionFirewall)
	}
	switch encrypted, known := c.linuxDiskEncrypted(ctx); {
	case encrypted:
		snap.SecurityPosture.DiskEncrypted = true
		snap.SecurityPosture.EncryptionMethod = "LUKS"
	case known:
		snap.SecurityPosture.EncryptionMethod = "None"
	default:
		snap.SecurityPosture.FailedSections = append(snap.SecurityPosture.FailedSections, protocol.SectionEncryption)
	}
	c.linuxHardware(ctx, &snap.Hardware)
	c.defender(ctx, &snap.SecurityPosture)
	c.linuxPackages(ctx, snap)
	// apt-check prints "updates;security updates" without touching the network.
	if out, _, err := c.Runner.Run(ctx, "/usr/lib/update-notifier/apt-check"); err == nil {
		total, security, _ := strings.Cut(strings.TrimSpace(out), ";")
		snap.SecurityPosture.OSPatchesPending, _ = strconv.Atoi(total)
		snap.SecurityPosture.OSCriticalPending, _ = strconv.Atoi(security)
	} else {
		snap.SecurityPosture.FailedSections = append(snap.SecurityPosture.FailedSections, protocol.SectionUpdates)
	}
	snap.LocalAdmins = c.linuxAdmins(ctx)
	if out, _, err := c.Runner.Run(ctx, "ss", "-ltnp"); err == nil && out != "" {
		snap.SecurityPosture.ListeningPorts = ParseLinuxSSListeningPorts(out)
	} else {
		snap.SecurityPosture.FailedSections = append(snap.SecurityPosture.FailedSections, protocol.SectionPorts)
	}
	if _, err := os.Stat("/sys/class/tpm/tpm0"); err == nil {
		snap.Hardware.TPMVersion = "2.0"
	}
	if out, _, err := c.Runner.Run(ctx, "mokutil", "--sb-state"); err == nil && strings.TrimSpace(out) != "" {
		snap.Hardware.SecureBoot = ParseLinuxSecureBoot(out)
	}
	snap.SecurityPosture.SMBv1Disabled = true
	snap.SecurityPosture.OfficeMacrosRestricted = true
	snap.BenchmarkResults = evaluateCommonBenchmarks(snap)
	if raw, err := os.ReadFile("/etc/apt/apt.conf.d/20auto-upgrades"); err == nil {
		autoUp := ParseLinuxAutoUpgrades(string(raw))
		obs := "Disabled"
		if autoUp {
			obs = "Unattended-Upgrade Enabled"
		}
		snap.BenchmarkResults = append(snap.BenchmarkResults, protocol.BenchmarkCheck{
			CheckID:     "CIS-LINUX-AUTO-PATCH",
			Title:       "Linux unattended security updates enabled",
			Framework:   "CIS",
			Passed:      autoUp,
			Observed:    obs,
			Expected:    "Unattended-Upgrade Enabled",
			Remediation: "Install and enable `unattended-upgrades` (Debian/Ubuntu) or `dnf-automatic` (RHEL) for E8 OS patching.",
		})
	}
}

// ParseDarwinGatekeeper parses `spctl --status` output.
func ParseDarwinGatekeeper(out string) bool {
	return strings.Contains(strings.ToLower(out), "assessments enabled")
}

// ParseDarwinSIP parses `csrutil status` output.
func ParseDarwinSIP(out string) bool {
	return strings.Contains(strings.ToLower(out), "status: enabled")
}

// ParseLinuxAutoUpgrades parses Debian/Ubuntu `/etc/apt/apt.conf.d/20auto-upgrades` contents.
func ParseLinuxAutoUpgrades(content string) bool {
	lc := strings.ToLower(content)
	return strings.Contains(lc, `unattended-upgrade "1"`) || strings.Contains(lc, `unattended-upgrade" "1"`)
}

// ParseLinuxSecureBoot parses `mokutil --sb-state` output.
func ParseLinuxSecureBoot(out string) bool {
	return strings.Contains(strings.ToLower(out), "secureboot enabled")
}

// ParseLinuxOSRelease parses `/etc/os-release` key-value lines.
func ParseLinuxOSRelease(content string, snap *protocol.TelemetrySnapshot) {
	for _, line := range strings.Split(content, "\n") {
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		val := strings.Trim(strings.TrimSpace(parts[1]), `"`)
		switch parts[0] {
		case "PRETTY_NAME":
			snap.OSName = val
		case "VERSION_ID":
			snap.OSVersion = val
		}
	}
}

const (
	dpkgFormat = "${db:Status-Status}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n"
	rpmFormat  = "%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}"
)

// ParseDpkgInventory reads the packages that are installed. A package that was removed can still be listed, because its
// settings are kept.
func ParseDpkgInventory(out string, snap *protocol.TelemetrySnapshot) {
	for line := range strings.Lines(out) {
		f := strings.Split(strings.TrimRight(line, "\r\n"), "\t")
		if len(f) != 5 || f[0] != "installed" || f[1] == "" {
			continue
		}
		sw := protocol.SoftwareItem{Name: f[1], Version: f[2], InstallSource: "dpkg"}
		var build protocol.PackageBuild
		if f[3] != f[1] {
			build.SourceName = f[3]
		}
		if f[4] != f[2] {
			build.SourceVersion = f[4]
		}
		if build != (protocol.PackageBuild{}) {
			sw.PackageBuild = &build
		}
		snap.InstalledSoftware = append(snap.InstalledSoftware, sw)
	}
}

// ParseRPMInventory reads the packages of the Red Hat family. An epoch of zero is left out, as people write it.
func ParseRPMInventory(out string, snap *protocol.TelemetrySnapshot) {
	for line := range strings.Lines(out) {
		f := strings.Split(strings.TrimRight(line, "\r\n"), "\t")
		if len(f) < 3 || f[0] == "" || f[0] == "gpg-pubkey" {
			continue
		}
		sw := protocol.SoftwareItem{Name: f[0], Version: strings.TrimPrefix(f[1], "0:"), InstallSource: "rpm"}
		var build protocol.PackageBuild
		// cups-2.3.3op2-38.el9.src.rpm was built from cups.
		if parts := strings.Split(f[2], "-"); len(parts) > 2 {
			if source := strings.Join(parts[:len(parts)-2], "-"); source != sw.Name {
				build.SourceName = source
			}
			// Some packages have a version of their own, such as the modules that come with Perl.
			built := strings.TrimSuffix(strings.Join(parts[len(parts)-2:], "-"), ".src.rpm")
			if _, own, _ := strings.Cut(f[1], ":"); built != own {
				build.SourceVersion = built
			}
		}
		if len(f) > 3 && f[3] != "(none)" {
			build.Module = f[3]
		}
		if build != (protocol.PackageBuild{}) {
			sw.PackageBuild = &build
		}
		snap.InstalledSoftware = append(snap.InstalledSoftware, sw)
	}
}

// macFirewallOn reads "Firewall is enabled. (State = 1)". When it blocks everything, the text says neither enabled nor
// disabled, and the state is 2.
func macFirewallOn(out string) bool {
	out = strings.ToLower(out)
	return strings.Contains(out, "enabled") || strings.Contains(out, "state = 2")
}

func parseMacSerial(ioreg string) string {
	for line := range strings.Lines(ioreg) {
		if key, value, ok := strings.Cut(line, "="); ok && strings.Contains(key, `"IOPlatformSerialNumber"`) {
			return usefulSerial(strings.Trim(strings.TrimSpace(value), `"`))
		}
	}
	return ""
}

// linuxPackages lists what is installed. An answer without a single package in it is no answer: an older rpm, such as the
// one in SUSE Linux Enterprise 15, does not know about modules, prints an error for each package, and says that it worked.
func (c *Collector) linuxPackages(ctx context.Context, snap *protocol.TelemetrySnapshot) {
	for _, ask := range []struct {
		tool  string
		args  []string
		parse func(string, *protocol.TelemetrySnapshot)
	}{
		{"dpkg-query", []string{"-W", "-f=" + dpkgFormat}, ParseDpkgInventory},
		{"rpm", []string{"-qa", "--qf", rpmFormat + "\t%{MODULARITYLABEL}\n"}, ParseRPMInventory},
		{"rpm", []string{"-qa", "--qf", rpmFormat + "\n"}, ParseRPMInventory},
	} {
		if out, _, err := c.Runner.Run(ctx, ask.tool, ask.args...); err == nil {
			ask.parse(out, snap)
		}
		if len(snap.InstalledSoftware) > 0 {
			return
		}
	}
	snap.SecurityPosture.FailedSections = append(snap.SecurityPosture.FailedSections, protocol.SectionSoftware)
}

// linuxDiskEncrypted reports whether the disk that the system runs from is encrypted. Another one, such as a USB stick,
// says nothing about it. known is false in a container, which has no disk of its own.
func (c *Collector) linuxDiskEncrypted(ctx context.Context) (encrypted, known bool) {
	source, _, err := c.Runner.Run(ctx, "findmnt", "-n", "-o", "SOURCE", "/")
	// Btrfs adds the part of the disk in brackets, such as /dev/sda2[/root].
	source, _, _ = strings.Cut(strings.TrimSpace(source), "[")
	if err != nil || !strings.HasPrefix(source, "/dev/") {
		return false, false
	}
	// This lists the disk, and everything it is built on.
	layers, _, err := c.Runner.Run(ctx, "lsblk", "-n", "-s", "-o", "TYPE", source)
	if err != nil {
		return false, false
	}
	return slices.Contains(strings.Fields(layers), "crypt"), true
}

// linuxHardware reads what the firmware says about the machine. The serial number is how Numbat knows a computer that
// enrols again, and only root can read it.
func (c *Collector) linuxHardware(ctx context.Context, hw *protocol.HardwareInfo) {
	dmi := func(name string) string {
		raw, _ := os.ReadFile("/sys/class/dmi/id/" + name)
		return strings.TrimSpace(string(raw))
	}
	hw.Manufacturer, hw.Model, hw.SerialNumber = dmi("sys_vendor"), dmi("product_name"), usefulSerial(dmi("product_serial"))
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		hw.RAMGB = parseMemTotal(string(raw))
	}
	if raw, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		hw.CPU = parseCPUModel(string(raw), "model name")
	}
	if hw.CPU == "" { // an Arm processor only has numbers there, which lscpu can name
		if out, _, err := c.Runner.Run(ctx, "lscpu"); err == nil {
			hw.CPU = parseCPUModel(out, "Model name")
		}
	}
}

// usefulSerial drops the placeholders that many machines have instead of a serial number. Two computers with the same
// one are not the same computer.
func usefulSerial(s string) string {
	switch strings.ToLower(s) {
	case "", "none", "n/a", "not specified", "not applicable", "default string", "to be filled by o.e.m.", "system serial number", "unknown", "0", "123456789", "0123456789":
		return ""
	}
	return s
}

func parseMemTotal(meminfo string) int {
	for line := range strings.Lines(meminfo) {
		if rest, ok := strings.CutPrefix(line, "MemTotal:"); ok {
			kib, _ := strconv.Atoi(strings.Fields(rest + " 0")[0])
			return (kib + 512*1024) / (1024 * 1024) // a little is always held back, so round
		}
	}
	return 0
}

func parseCPUModel(cpuinfo, label string) string {
	for line := range strings.Lines(cpuinfo) {
		if key, value, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(key) == label {
			return strings.Trim(strings.TrimSpace(value), "-")
		}
	}
	return ""
}

// defender reads the state of Microsoft Defender for Endpoint on Linux and macOS. Without it, the caller's answer stands.
// In passive mode another product does the protecting, and Defender's answer says nothing about that one.
func (c *Collector) defender(ctx context.Context, p *protocol.SecurityPosture) {
	field := func(name string) string {
		out, _, err := c.Runner.Run(ctx, "mdatp", "health", "--field", name)
		if err != nil {
			return ""
		}
		value, _, _ := strings.Cut(strings.TrimSpace(out), "\n")
		return strings.Trim(value, `"`)
	}
	realtime := field("real_time_protection_enabled")
	if !strings.HasPrefix(realtime, "true") && !strings.HasPrefix(realtime, "false") || strings.HasPrefix(field("passive_mode_enabled"), "true") {
		return
	}
	p.AVProduct = "Microsoft Defender for Endpoint"
	p.AVEnabled = true
	// It can be turned on and still not work, for example when the kernel does not support it.
	p.AVRealtimeProtection = strings.HasPrefix(realtime, "true") && !strings.HasPrefix(field("real_time_protection_available"), "false")
	p.AVSignaturesUpToDate = strings.HasPrefix(field("definitions_status"), "up_to_date")
	p.AVSignatureVersion = field("definitions_version")
}

// linuxFirewall asks each firewall that Linux may have. known is false when none of them could answer, which is not the
// same as there being none.
func (c *Collector) linuxFirewall(ctx context.Context) (on, known bool) {
	if out, _, err := c.Runner.Run(ctx, "ufw", "status"); err == nil && strings.Contains(strings.ToLower(out), "status:") {
		known = true
		if strings.Contains(strings.ToLower(out), "status: active") {
			return true, true
		}
	}
	// firewall-cmd says "not running" with an exit code, so the text decides.
	if out, _, _ := c.Runner.Run(ctx, "firewall-cmd", "--state"); strings.Contains(out, "running") {
		known = true
		if strings.TrimSpace(out) == "running" {
			return true, true
		}
	}
	if out, _, err := c.Runner.Run(ctx, "nft", "list", "ruleset"); err == nil {
		known = true
		if refusesIncoming(out) {
			return true, true
		}
	}
	// nft does not list what the older iptables set up.
	for _, tool := range []string{"iptables", "iptables-legacy"} {
		if out, _, err := c.Runner.Run(ctx, tool, "-S", "INPUT"); err == nil {
			known = true
			if iptablesRefusesIncoming(out) {
				return true, true
			}
		}
	}
	// A small server can have no firewall program at all, and then it has no firewall.
	return false, known || c.noneInstalled(ctx, "ufw", "firewall-cmd", "nft", "iptables")
}

// noneInstalled reports whether a computer has none of some programs. An error from one of them means that it is there.
func (c *Collector) noneInstalled(ctx context.Context, tools ...string) bool {
	return !slices.ContainsFunc(tools, func(tool string) bool {
		_, _, err := c.Runner.Run(ctx, tool, "--version")
		return !errors.Is(err, exec.ErrNotFound)
	})
}

// refusesIncoming reports whether an nftables ruleset turns away incoming connections: its input chain drops what no
// rule allows, or has a rule that does.
func refusesIncoming(ruleset string) bool {
	table, input := "", false
	for line := range strings.Lines(ruleset) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "table "):
			table, input = strings.Fields(line)[1], false
		case strings.HasPrefix(line, "chain "):
			input = false
		case table != "ip" && table != "inet":
			// The others are for IPv6, bridges and address lookups. Many servers only refuse IPv6, because they do not use it.
		case strings.Contains(line, "hook input"):
			if strings.Contains(line, "policy drop") {
				return true
			}
			input = true
		case input && nftAcceptsAll.MatchString(line):
			input = false // nothing gets as far as the rules after this
		case input && nftRefusesAll.MatchString(line):
			return true
		}
	}
	return false
}

// iptablesRefusesIncoming does the same for "iptables -S INPUT".
func iptablesRefusesIncoming(rules string) bool {
	for line := range strings.Lines(rules) {
		line = strings.TrimSpace(line)
		switch {
		case line == "-P INPUT DROP":
			return true
		case iptablesAcceptsAll.MatchString(line):
			return false
		case iptablesRefusesAll.MatchString(line):
			return true
		}
	}
	return false
}

// These match a rule that applies to everything that got as far as it, or to everything except the computer itself. A rule
// with any other condition is not a firewall. Fail2ban refuses a few addresses, for example, and lets everyone else in, and
// a rule for one network says nothing about the others.
const (
	nftAnything      = `^(iif(name)? != "?lo"? )?(counter( packets \d+ bytes \d+)? )?(log( prefix "[^"]*")?( level \w+)?( flags \w+)? )?`
	iptablesAnything = `^-A INPUT( ! -i lo)?( -m comment --comment ("[^"]*"|\S+))? -j `
)

var (
	nftRefusesAll      = regexp.MustCompile(nftAnything + `(drop|reject)\b`)
	nftAcceptsAll      = regexp.MustCompile(nftAnything + `accept\b`)
	iptablesRefusesAll = regexp.MustCompile(iptablesAnything + `(DROP|REJECT)\b`)
	iptablesAcceptsAll = regexp.MustCompile(iptablesAnything + `ACCEPT\b`)
)

// evaluateCommonBenchmarks checks the settings that every platform has. One that could not be read is left out, because
// saying that it failed would be a guess.
func evaluateCommonBenchmarks(snap *protocol.TelemetrySnapshot) []protocol.BenchmarkCheck {
	p := &snap.SecurityPosture
	var checks []protocol.BenchmarkCheck
	if !slices.Contains(p.FailedSections, protocol.SectionEncryption) {
		check := protocol.BenchmarkCheck{
			CheckID: "CIS-DISK-ENC", Title: "Full-disk encryption enabled on system volume", Framework: "CIS",
			Passed: p.DiskEncrypted, Observed: "Unencrypted", Expected: "Encrypted (BitLocker, FileVault, or LUKS)",
			Remediation: "Enable system disk encryption and escrow recovery keys to Microsoft Entra ID.",
		}
		if p.DiskEncrypted {
			check.Observed = p.EncryptionMethod + " Active"
		}
		if snap.OS == "linux" {
			check.Remediation = "LUKS is set up when the system is installed. For a virtual machine, encrypt the disk in your cloud or hypervisor."
		}
		checks = append(checks, check)
	}
	if !slices.Contains(p.FailedSections, protocol.SectionFirewall) {
		check := protocol.BenchmarkCheck{
			CheckID: "CIS-HOST-FW", Title: "Host firewall enabled", Framework: "CIS",
			Passed: p.FirewallEnabled, Observed: "Disabled", Expected: "Enabled",
			Remediation: "Enable host firewall profiles via Intune Endpoint Security or Auto-Heal.",
		}
		if p.FirewallEnabled {
			check.Observed = "Enabled"
		}
		switch snap.OS {
		case "linux":
			check.Remediation = "Use ufw, firewalld or nftables to refuse incoming connections, except the ones the server needs."
		case "darwin":
			check.Remediation = "Turn the firewall on with an Intune endpoint security profile."
		}
		checks = append(checks, check)
	}
	// Few Linux servers have antivirus that the agent can ask.
	unknown := snap.OS == "linux" && (p.AVProduct == "" || p.AVProduct == "None")
	if !unknown && !slices.Contains(p.FailedSections, protocol.SectionAntivirus) {
		check := protocol.BenchmarkCheck{
			CheckID: "E8-AV-REALTIME", Title: "Endpoint antivirus real-time protection active", Framework: "EssentialEight",
			Passed: p.AVEnabled && p.AVRealtimeProtection, Observed: "Inactive or out of date", Expected: "Active",
			Remediation: "Ensure Microsoft Defender real-time protection and tamper protection are enabled.",
		}
		if check.Passed {
			check.Observed = p.AVProduct + " Active"
		}
		checks = append(checks, check)
	}
	return checks
}

func detectPrimaryIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	for _, addr := range addrs {
		if ipnet, ok := addr.(*net.IPNet); ok && !ipnet.IP.IsLoopback() && ipnet.IP.To4() != nil {
			return ipnet.IP.String()
		}
	}
	return "127.0.0.1"
}

// ParseDarwinListeningPorts parses `lsof -nP -iTCP -sTCP:LISTEN` lines into structured ListeningService records.
func ParseDarwinListeningPorts(output string) []protocol.ListeningService {
	var raw []protocol.ListeningService
	for idx, line := range strings.Split(output, "\n") {
		if idx == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		proc := fields[0]
		nameField := fields[len(fields)-2]
		if !strings.Contains(nameField, ":") {
			nameField = fields[len(fields)-1]
		}
		addr, port := splitHostPortToken(nameField)
		if port <= 0 {
			continue
		}
		raw = append(raw, protocol.ListeningService{
			Port:        port,
			Protocol:    "tcp",
			BindAddress: addr,
			ProcessName: proc,
		})
	}
	return normalizeListeningServices(raw)
}

// ParseLinuxSSListeningPorts parses `ss -ltnp` output into structured ListeningService records.
func ParseLinuxSSListeningPorts(output string) []protocol.ListeningService {
	var raw []protocol.ListeningService
	for idx, line := range strings.Split(output, "\n") {
		if idx == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		addr, port := splitHostPortToken(fields[3])
		if port <= 0 {
			continue
		}
		proc := ""
		if len(fields) >= 6 {
			if start := strings.Index(fields[5], `("`); start >= 0 {
				rest := fields[5][start+2:]
				if end := strings.Index(rest, `"`); end > 0 {
					proc = rest[:end]
				}
			}
		}
		raw = append(raw, protocol.ListeningService{
			Port:        port,
			Protocol:    "tcp",
			BindAddress: addr,
			ProcessName: proc,
		})
	}
	return normalizeListeningServices(raw)
}

func splitHostPortToken(tok string) (string, int) {
	tok = strings.TrimSpace(strings.TrimSuffix(tok, "(LISTEN)"))
	lastColon := strings.LastIndex(tok, ":")
	if lastColon < 0 || lastColon == len(tok)-1 {
		return "", 0
	}
	port, err := strconv.Atoi(tok[lastColon+1:])
	if err != nil || port <= 0 || port > 65535 {
		return "", 0
	}
	addr := strings.Trim(tok[:lastColon], "[]")
	if addr == "*" || addr == "" {
		addr = "0.0.0.0"
	}
	return addr, port
}

func classifyBindExposure(addr string) string {
	// A socket that takes both kinds of address shows an IPv4 one as ::ffff:127.0.0.1.
	lc := strings.TrimPrefix(strings.ToLower(strings.Trim(strings.TrimSpace(addr), "[]")), "::ffff:")
	if lc == "127.0.0.1" || lc == "::1" || lc == "localhost" || strings.HasPrefix(lc, "127.") {
		return "loopback"
	}
	return "all_interfaces"
}

// maxListeningServices bounds an inventory. A busy server has a few dozen, in port order, so the ones that go missing are
// the high ports that Windows hands out as it goes.
const maxListeningServices = 200

func normalizeListeningServices(in []protocol.ListeningService) []protocol.ListeningService {
	seen := map[string]protocol.ListeningService{}
	for _, s := range in {
		if s.Port <= 0 || s.Port > 65535 {
			continue
		}
		if s.Protocol == "" {
			s.Protocol = "tcp"
		}
		if s.BindAddress == "" || s.BindAddress == "*" {
			s.BindAddress = "0.0.0.0"
		}
		s.Exposure = classifyBindExposure(s.BindAddress)
		key := s.Protocol + ":" + strconv.Itoa(s.Port) + ":" + s.Exposure
		if existing, ok := seen[key]; !ok || (existing.ProcessName == "" && s.ProcessName != "") {
			seen[key] = s
		}
	}
	out := make([]protocol.ListeningService, 0, len(seen))
	for _, s := range seen {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		return out[i].BindAddress < out[j].BindAddress
	})
	if len(out) > maxListeningServices {
		out = out[:maxListeningServices]
	}
	return out
}
