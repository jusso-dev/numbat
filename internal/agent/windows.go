package agent

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// windowsInventoryScript is the whole Windows collection step. It is one readable file so a reviewer can
// see everything the agent looks at, and it changes nothing on the endpoint.
//
//go:embed collect_windows.ps1
var windowsInventoryScript string

const (
	windowsInventoryTimeout = 4 * time.Minute
	wingetListTimeout       = time.Minute
)

func (c *Collector) collectWindows(ctx context.Context, snap *protocol.TelemetrySnapshot) error {
	psCtx, cancel := context.WithTimeout(ctx, windowsInventoryTimeout)
	defer cancel()
	out, _, runErr := c.Runner.Run(psCtx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-Command", windowsInventoryScript)
	if err := ParseWindowsInventory(out, snap); err != nil {
		return errors.Join(err, runErr)
	}

	wgCtx, cancelWinget := context.WithTimeout(ctx, wingetListTimeout)
	defer cancelWinget()
	wgOut, code, err := c.Runner.Run(wgCtx, LocateWinget(), "list", "--accept-source-agreements", "--disable-interactivity")
	if err == nil {
		EnrichWingetOutput(wgOut, snap)
	}
	snap.SecurityPosture.WingetProblem = wingetProblem(code, err)
	snap.BenchmarkResults = evaluateCommonBenchmarks(snap)
	return nil
}

// list accepts the shapes ConvertTo-Json gives a PowerShell collection: an array, a single bare value,
// null, or the {"value": [...], "Count": n} wrapper that Windows PowerShell 5.1 sometimes adds.
type list[T any] []T

func (l *list[T]) UnmarshalJSON(raw []byte) error {
	var many []T
	if json.Unmarshal(raw, &many) == nil {
		*l = many
		return nil
	}
	var wrapped struct {
		Value []T  `json:"value"`
		Count *int `json:"Count"`
	}
	if json.Unmarshal(raw, &wrapped) == nil && wrapped.Count != nil {
		*l = wrapped.Value
		return nil
	}
	var one T
	if err := json.Unmarshal(raw, &one); err != nil {
		return err
	}
	*l = []T{one}
	return nil
}

type windowsInventory struct {
	Failed list[string] `json:"failed"`

	OSName    string `json:"os_name"`
	OSVersion string `json:"os_version"`
	OSBuild   string `json:"os_build"`
	OSRelease string `json:"os_release"`

	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	Serial       string `json:"serial"`
	CPU          string `json:"cpu"`
	RAMGB        int    `json:"ram_gb"`
	DiskTotalGB  int    `json:"disk_total_gb"`
	TPMVersion   string `json:"tpm_version"`
	SecureBoot   bool   `json:"secure_boot"`

	AVProduct              string       `json:"av_product"`
	AVEnabled              bool         `json:"av_enabled"`
	AVRealtime             bool         `json:"av_realtime"`
	AVCurrent              bool         `json:"av_current"`
	AVSignatureVersion     string       `json:"av_sig_ver"`
	ASRBlockRules          list[string] `json:"asr_block_rules"`
	ControlledFolderAccess bool         `json:"controlled_folder_access"`

	BitLockerOn    bool `json:"bitlocker_on"`
	FirewallsOn    int  `json:"fw_enabled_count"`
	SMBv1Disabled  bool `json:"smbv1_disabled"`
	LSAProtection  bool `json:"lsa_protection"`
	WindowsLAPS    bool `json:"windows_laps"`
	NetFramework35 bool `json:"net35_installed"`
	PowerShell2    bool `json:"powershell2_installed"`

	CredentialGuard bool   `json:"credential_guard"`
	MemoryIntegrity bool   `json:"memory_integrity"`
	AppControl      string `json:"app_control"`

	OfficeInstalled        bool `json:"office_installed"`
	OfficeMacrosRestricted bool `json:"office_macros_restricted"`

	LocalAdmins     list[string]                    `json:"local_admins"`
	LastPatchedAt   string                          `json:"last_patched_at"`
	PatchesPending  int                             `json:"patches_pending"`
	CriticalPending int                             `json:"critical_pending"`
	Ports           list[protocol.ListeningService] `json:"listening_ports"`
	EntraDeviceID   string                          `json:"entra_device_id"`
	IntuneDeviceID  string                          `json:"intune_device_id"`
	Apps            list[protocol.SoftwareItem]     `json:"apps"`
}

// ParseWindowsInventory fills a snapshot from the inventory script's output. It returns an error when
// there is no usable output, because an empty inventory would look like a clean endpoint.
func ParseWindowsInventory(out string, snap *protocol.TelemetrySnapshot) error {
	_, rest, found := strings.Cut(out, "<<<NUMBAT")
	body, _, closed := strings.Cut(rest, "NUMBAT>>>")
	if !found || !closed {
		return fmt.Errorf("the Windows inventory script returned no result: %s", clipOutput(out))
	}
	var w windowsInventory
	if err := json.Unmarshal([]byte(body), &w); err != nil {
		return fmt.Errorf("read the Windows inventory result: %w", err)
	}

	snap.OSName, snap.OSVersion, snap.OSBuild = w.OSName, w.OSVersion, w.OSBuild
	if w.OSRelease != "" {
		snap.OSVersion = w.OSRelease
	}
	snap.Hardware = protocol.HardwareInfo{
		Manufacturer: w.Manufacturer, Model: w.Model, SerialNumber: w.Serial, CPU: strings.TrimSpace(w.CPU),
		RAMGB: w.RAMGB, DiskTotalGB: w.DiskTotalGB, TPMVersion: w.TPMVersion, SecureBoot: w.SecureBoot,
	}
	method := "None"
	if w.BitLockerOn {
		method = "BitLocker"
	}
	snap.SecurityPosture = protocol.SecurityPosture{
		AVProduct: w.AVProduct, AVEnabled: w.AVEnabled, AVRealtimeProtection: w.AVRealtime, AVSignaturesUpToDate: w.AVCurrent, AVSignatureVersion: w.AVSignatureVersion,
		OSPatchesPending: w.PatchesPending, OSCriticalPending: w.CriticalPending, OSLastPatchedAt: w.LastPatchedAt,
		DiskEncrypted: w.BitLockerOn, EncryptionMethod: method,
		FirewallEnabled: w.FirewallsOn >= 3, FirewallProfilesEnabled: w.FirewallsOn,
		ASREnabled: len(w.ASRBlockRules) > 0, ASRRulesCount: len(w.ASRBlockRules), ASRBlockRules: w.ASRBlockRules,
		ControlledFolderAccess: w.ControlledFolderAccess, SMBv1Disabled: w.SMBv1Disabled,
		// With no Office there are no macros to restrict.
		OfficeMacrosRestricted: w.OfficeMacrosRestricted || !w.OfficeInstalled,
		WindowsLAPSEnabled:     w.WindowsLAPS,
		AppControl:             w.AppControl, LSAProtection: w.LSAProtection, CredentialGuard: w.CredentialGuard, MemoryIntegrity: w.MemoryIntegrity,
		NetFramework35: w.NetFramework35, PowerShell2: w.PowerShell2,
		ListeningPorts: normalizeListeningServices(w.Ports),
		FailedSections: w.Failed,
	}
	snap.SecurityPosture.HardeningReported = !failedSection(w.Failed, protocol.SectionHardening)
	snap.LocalAdmins = append([]string{}, w.LocalAdmins...)
	snap.InstalledSoftware = append([]protocol.SoftwareItem{}, w.Apps...)
	snap.EntraDeviceID, snap.IntuneDeviceID = w.EntraDeviceID, w.IntuneDeviceID
	return nil
}

func failedSection(failed []string, name string) bool {
	for _, f := range failed {
		if f == name {
			return true
		}
	}
	return false
}

// EnrichWingetOutput reads the table printed by "winget list". Columns are found from the header, because
// names contain spaces and often version numbers, so splitting on spaces picks the wrong field.
func EnrichWingetOutput(output string, snap *protocol.TelemetrySnapshot) {
	var lines []string
	for _, line := range strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n") {
		// The progress spinner redraws itself with carriage returns ahead of the header.
		if i := strings.LastIndex(line, "\r"); i >= 0 {
			line = line[i+1:]
		}
		lines = append(lines, line)
	}
	header := -1
	for i, line := range lines {
		if i > 0 && len(line) > 10 && strings.Trim(line, "-") == "" {
			header = i - 1
			break
		}
	}
	if header < 0 {
		return
	}
	var starts []int
	prev := ' '
	for i, r := range []rune(lines[header]) {
		if r != ' ' && prev == ' ' {
			starts = append(starts, i)
		}
		prev = r
	}
	if len(starts) < 3 {
		return
	}
	column := func(row []rune, n int) string {
		if n >= len(starts) || starts[n] >= len(row) {
			return ""
		}
		end := len(row)
		if n+1 < len(starts) && starts[n+1] < end {
			end = starts[n+1]
		}
		return strings.TrimSpace(string(row[starts[n]:end]))
	}

	byName := make(map[string]int, len(snap.InstalledSoftware))
	for i, sw := range snap.InstalledSoftware {
		// Winget runs as the system here, so what it lists is never somebody's own copy of the same app.
		if name := strings.ToLower(sw.Name); sw.InstallSource != protocol.SourceOneUser {
			byName[name] = i
		}
	}
	for _, line := range lines[header+2:] {
		row := []rune(line)
		name, id, version := column(row, 0), column(row, 1), column(row, 2)
		// Entries winget cannot match to a source have IDs such as ARP\Machine\X64\7-Zip.
		if name == "" || strings.Contains(id, "\\") || !protocol.ValidPackageID(id) || !strings.Contains(id, ".") {
			continue
		}
		available := ""
		if len(starts) >= 5 { // Name, Id, Version, Available, Source
			available = column(row, 3)
		}
		pos, ok := byName[strings.ToLower(name)]
		if !ok {
			snap.InstalledSoftware = append(snap.InstalledSoftware, protocol.SoftwareItem{Name: name, Version: version, InstallSource: "winget"})
			pos = len(snap.InstalledSoftware) - 1
			byName[strings.ToLower(name)] = pos
		}
		snap.InstalledSoftware[pos].WingetID = id
		snap.InstalledSoftware[pos].AvailableVersion = available
	}
}
