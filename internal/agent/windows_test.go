package agent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// windowsStubs stands in for the Windows cmdlets, so the real inventory script can run on any machine
// with PowerShell. The device has one local administrator, one firewall profile off, one ASR rule in audit
// mode, a browser installed for a single user, and a BitLocker module that is broken.
const windowsStubs = `
function Get-CimInstance { param($ClassName, $Namespace, $Filter, $ErrorAction)
  switch ($ClassName) {
    'Win32_OperatingSystem' { [pscustomobject]@{ Caption = 'Microsoft Windows 11 Enterprise'; Version = '10.0.26100'; ProductType = 1 } }
    'Win32_ComputerSystem'  { [pscustomobject]@{ Manufacturer = 'Lenovo'; Model = 'X1'; TotalPhysicalMemory = 34359738368 } }
    'Win32_BIOS'            { [pscustomobject]@{ SerialNumber = 'PF1' } }
    'Win32_Processor'       { [pscustomobject]@{ Name = 'CPU ' } }
    'Win32_LogicalDisk'     { [pscustomobject]@{ Size = 549755813888 } }
    'Win32_Tpm'             { [pscustomobject]@{ SpecVersion = '2.0, 0, 1.59' } }
    'Win32_DeviceGuard'     { [pscustomobject]@{ SecurityServicesRunning = @(1, 2); UsermodeCodeIntegrityPolicyEnforcementStatus = 2 } }
  } }
function Confirm-SecureBootUEFI { $true }
function Get-MpComputerStatus { [pscustomobject]@{ AntivirusEnabled = $true; RealTimeProtectionEnabled = $true; AntivirusSignatureAge = 1; AntivirusSignatureVersion = '1.4' } }
function Get-MpPreference { [pscustomobject]@{ AttackSurfaceReductionRules_Ids = @('D4F940AB-401B-4EFC-AADC-AD5F3C50688A', 'x'); AttackSurfaceReductionRules_Actions = @(1, 2); EnableControlledFolderAccess = 0 } }
function Get-BitLockerVolume { throw 'module is not available' }
function Get-NetFirewallProfile { param($PolicyStore, $ErrorAction) if ($PolicyStore -ne 'ActiveStore') { throw 'this is not what applies' }; 'True', 'False', 'True' | ForEach-Object { [pscustomobject]@{ Enabled = $_ } } }
function Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $false } }
function Get-NetTCPConnection { [pscustomobject]@{ LocalPort = 445; LocalAddress = '0.0.0.0'; OwningProcess = 4 } }
function Get-Process { [pscustomobject]@{ Id = 4; ProcessName = 'System' } }
function Get-AppxPackage { [pscustomobject]@{ Name = 'MSTeams'; Version = '26.1'; PublisherId = 'p'; SignatureKind = 'Store'; IsFramework = $false; IsResourcePackage = $false } }
function New-Object { param($TypeName, $ArgumentList, $ComObject)
  if ($ComObject -eq 'Microsoft.Update.AutoUpdate') { return [pscustomobject]@{ Results = [pscustomobject]@{ LastInstallationSuccessDate = [datetime]'2026-12-20' } } }
  if ($ComObject) {
    $searcher = [pscustomobject]@{ Online = $true }
    $searcher | Add-Member ScriptMethod Search { [pscustomobject]@{ Updates = @([pscustomobject]@{ MsrcSeverity = 'Critical' }, [pscustomobject]@{ MsrcSeverity = $null }) } }
    $session = [pscustomobject]@{}
    $session | Add-Member NoteProperty s $searcher
    $session | Add-Member ScriptMethod CreateUpdateSearcher { $this.s }
    return $session
  }
  Microsoft.PowerShell.Utility\New-Object $TypeName -ArgumentList $ArgumentList
}
function Get-Item { param($Path, $ErrorAction) if ($Path -like '*CurrentVersion\Policies\LAPS') { [pscustomobject]@{ ValueCount = 1 } } }
function Get-WinEvent { param($FilterHashtable, $MaxEvents, $ErrorAction) [pscustomobject]@{ Id = 10004; TimeCreated = Get-Date } }
function Test-Path { param($Path) $Path -like '*ClickToRun*' }
function Get-ChildItem { param($Path, $ErrorAction)
  if ($Path -eq 'Registry::HKEY_USERS') { 'S-1-5-18', 'S-1-12-1-111-222', 'S-1-12-1-111-222_Classes' | ForEach-Object { [pscustomobject]@{ PSChildName = $_ } } } }
function Get-ItemProperty { param($Path, $Name, $ErrorAction)
  if ($Path -like '*Windows NT*') { return [pscustomobject]@{ CurrentBuildNumber = '26100'; UBR = 2894; DisplayVersion = '24H2' } }
  if ($Name -eq 'blockcontentexecutionfrominternet') { return [pscustomobject]@{ blockcontentexecutionfrominternet = 1 } }
  if ($Name -eq 'BackupDirectory' -and $Path -like '*CurrentVersion\Policies*') { return [pscustomobject]@{ BackupDirectory = 1 } }
  if ($Path -like 'HKLM:\SOFTWARE\Microsoft\Windows\*Uninstall*') {
    return @([pscustomobject]@{ DisplayName = '7-Zip'; DisplayVersion = '24.07' }, [pscustomobject]@{ DisplayName = 'Hidden part'; SystemComponent = 1 }) }
  if ($Path -like 'Registry::HKEY_USERS*Uninstall*') { return [pscustomobject]@{ DisplayName = 'Google Chrome'; DisplayVersion = '129.0.1' } }
}
`

// runScript runs PowerShell from a file, because Linux does not take a command this long.
func runScript(t *testing.T, pwsh, script string) ([]byte, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "test.ps1")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	return exec.CommandContext(t.Context(), pwsh, "-NoProfile", "-NonInteractive", "-File", file).CombinedOutput()
}

func TestWindowsInventoryScriptRunsUnderPowerShell(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("PowerShell is not installed")
	}
	// The administrators section uses ADSI, which only exists on Windows, so it has to fail cleanly here.
	raw, err := runScript(t, pwsh, windowsStubs+windowsInventoryScript)
	if err != nil {
		t.Fatalf("script failed: %v\n%s", err, raw)
	}
	snap := &protocol.TelemetrySnapshot{OS: "windows"}
	if err := ParseWindowsInventory("WARNING: noise on another stream\n"+string(raw), snap); err != nil {
		t.Fatal(err)
	}
	p := snap.SecurityPosture
	if snap.OSBuild != "26100.2894" || snap.OSVersion != "24H2" {
		t.Errorf("patch level is missing: build=%q version=%q", snap.OSBuild, snap.OSVersion)
	}
	if !slices.Equal(p.FailedSections, []string{"encryption", "admins"}) {
		t.Errorf("expected only the broken sections to be reported, got %v", p.FailedSections)
	}
	if p.FirewallEnabled || p.FirewallProfilesEnabled != 2 {
		t.Errorf("one firewall profile is off: %+v", p.FirewallProfilesEnabled)
	}
	if !slices.Equal(p.ASRBlockRules, []string{"d4f940ab-401b-4efc-aadc-ad5f3c50688a"}) {
		t.Errorf("audit-mode rules were counted as blocking: %v", p.ASRBlockRules)
	}
	if !p.HardeningReported || p.AppControl != "enforced" || !p.CredentialGuard || !p.MemoryIntegrity || !p.WindowsLAPSEnabled || !p.SMBv1Disabled || p.LSAProtection {
		t.Errorf("hardening settings are wrong: %+v", p)
	}
	if !p.OfficeMacrosRestricted || p.OSPatchesPending != 2 || p.OSCriticalPending != 1 || !strings.HasPrefix(p.OSLastPatchedAt, "2026-12-") {
		t.Errorf("office or update state is wrong: macros=%v pending=%d critical=%d last=%s", p.OfficeMacrosRestricted, p.OSPatchesPending, p.OSCriticalPending, p.OSLastPatchedAt)
	}
	if len(p.ListeningPorts) != 1 || p.ListeningPorts[0].ProcessName != "System" || snap.Hardware.TPMVersion != "2.0" || snap.Hardware.RAMGB != 32 {
		t.Errorf("ports or hardware are wrong: %+v %+v", p.ListeningPorts, snap.Hardware)
	}
	var names []string
	for _, sw := range snap.InstalledSoftware {
		names = append(names, sw.Name+"/"+sw.InstallSource)
	}
	if want := []string{"7-Zip/registry", "Google Chrome/registry_user", "MSTeams/msix"}; !slices.Equal(names, want) {
		t.Errorf("software: got %v, want %v", names, want)
	}
}

// Defender can be there and leave the protecting to something else. Then it is not off, and it is not in charge either.
func TestTheInventoryKnowsWhoProtectsTheDevice(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("PowerShell is not installed")
	}
	const separator = "=====NEXT====="
	const client, server = "1", "3"
	cases := []struct {
		windows, mode, others, force, product string
		realtime, known                       bool
		rules                                 int
	}{
		{client, "Normal", "", "", "Microsoft Defender Antivirus", true, true, 1},
		{client, "", "", "", "Microsoft Defender Antivirus", true, true, 1}, // older versions do not say
		{client, "Passive Mode", "Contoso AV", "", "Contoso AV", true, true, 0},
		{client, "SxS Passive Mode", "Contoso AV", "", "Contoso AV", true, true, 0},
		{client, "off", "Contoso AV", "", "Contoso AV", true, true, 0},
		{client, "off", "", "", "None", false, true, 0},
		{client, "EDR Block Mode", "", "0", "Microsoft Defender Antivirus", true, true, 1},
		{client, "EDR Block Mode", "Contoso AV", "1", "Contoso AV", true, true, 0},
		{server, "Normal", "", "", "Microsoft Defender Antivirus", true, true, 1},
		// Windows Server does not say who protects it, when Defender does not.
		{server, "Passive Mode", "", "", "", false, false, 0},
		{server, "off", "", "", "", false, false, 0},
	}
	script := windowsStubs + `
$realCim = ${function:Get-CimInstance}; $realItem = ${function:Get-ItemProperty}
function Get-MpComputerStatus { [pscustomobject]@{ AMRunningMode = $testMode; AntivirusEnabled = $testMode -ne 'off'; RealTimeProtectionEnabled = $true; AntivirusSignatureAge = 1; AntivirusSignatureVersion = '1.4' } }
function Get-CimInstance { param($ClassName, $Namespace, $Filter, $ErrorAction)
  if ($ClassName -eq 'Win32_OperatingSystem') { return [pscustomobject]@{ Caption = 'Windows'; ProductType = [int]$testWindows } }
  if ($ClassName -ne 'AntiVirusProduct') { return & $realCim $ClassName }
  [pscustomobject]@{ displayName = 'Windows Defender'; productState = 0x61100 }
  if ($testOthers) { [pscustomobject]@{ displayName = $testOthers; productState = 0x41000 } } }
function Get-ItemProperty { param($Path, $Name, $ErrorAction)
  if ($Name -eq 'ForceDefenderPassiveMode') { if ($testForce) { return [pscustomobject]@{ ForceDefenderPassiveMode = [int]$testForce } }; return }
  & $realItem $Path $Name }
`
	for _, c := range cases {
		script += "$testWindows = '" + c.windows + "'; $testMode = '" + c.mode + "'; $testOthers = '" + c.others + "'; $testForce = '" + c.force + "'\n& {\n" + windowsInventoryScript + "\n}\n'" + separator + "'\n"
	}
	raw, err := runScript(t, pwsh, script)
	results := strings.Split(string(raw), separator)
	if err != nil || len(results) != len(cases)+1 {
		t.Fatalf("%v, %d results\n%s", err, len(results), raw)
	}
	for i, c := range cases {
		snap := &protocol.TelemetrySnapshot{OS: "windows"}
		if err := ParseWindowsInventory(results[i], snap); err != nil {
			t.Fatal(err)
		}
		p := snap.SecurityPosture
		if known := !slices.Contains(p.FailedSections, protocol.SectionAntivirus); known != c.known || known && (p.AVProduct != c.product || p.AVRealtimeProtection != c.realtime || p.ASRRulesCount != c.rules) {
			t.Errorf("%+v: known %v, %q, real-time %v, %d rules", c, known, p.AVProduct, p.AVRealtimeProtection, p.ASRRulesCount)
		}
	}
}

// A setting counts when it applies, wherever it comes from, and not only because somebody wrote it down.
func TestTheInventoryReadsSettingsTheWayWindowsDoes(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("PowerShell is not installed")
	}
	const (
		separator = "=====NEXT====="
		csp, gpo  = `HKLM:\SOFTWARE\Microsoft\Policies\LAPS`, `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS`
		policies  = `Registry::HKEY_USERS\S-1-12-1-111-222\Software\Policies\Microsoft\`
	)
	// Each place holds its settings. Events are newest first: the ID, and how many days ago.
	const yes, no, unknown = "yes", "no", "unknown"
	cases := []struct {
		name, settings, events string
		laps                   string
		macros                 bool
	}{
		{"nothing is set", ``, ``, no, false},
		{"LAPS from Group Policy", `'` + gpo + `' = @{ BackupDirectory = 1 }`, `10004:0`, yes, false},
		{"LAPS has not run yet", `'` + gpo + `' = @{ BackupDirectory = 1 }`, ``, unknown, false},
		{"LAPS worked long ago", `'` + gpo + `' = @{ BackupDirectory = 1 }`, `10004:8`, unknown, false},
		{"LAPS failed long ago", `'` + gpo + `' = @{ BackupDirectory = 1 }`, `10005:8`, unknown, false},
		{"LAPS from Intune comes first", `'` + csp + `' = @{ BackupDirectory = 0 }; '` + gpo + `' = @{ BackupDirectory = 1 }`, `10004:0`, no, false},
		{"and none of the others count", `'` + csp + `' = @{ PasswordLength = 20 }; '` + gpo + `' = @{ BackupDirectory = 1 }`, `10004:0`, no, false},
		{"LAPS works", `'` + gpo + `' = @{ BackupDirectory = 1 }`, `10004:0 10005:1`, yes, false},
		{"LAPS fails", `'` + gpo + `' = @{ BackupDirectory = 1 }`, `10005:0 10004:1`, no, false},
		{"LAPS away from the office", `'` + gpo + `' = @{ BackupDirectory = 2 }`, `10005:0 10004:3`, yes, false},
		{"LAPS a long time away", `'` + gpo + `' = @{ BackupDirectory = 2 }`, `10005:0 10004:20`, unknown, false},
		{"LAPS never worked", `'` + gpo + `' = @{ BackupDirectory = 2 }`, `10005:0 10005:1`, no, false},
		{"macros from Cloud Policy", office(policies+`Cloud\Office`, 1), ``, no, true},
		{"macros from Group Policy", office(policies+`office`, 1), ``, no, true},
		{"Cloud Policy comes first", office(policies+`Cloud\Office`, 0) + "; " + office(policies+`office`, 1), ``, no, false},
	}
	script := windowsStubs + `
$realItem = ${function:Get-ItemProperty}
function Get-Item { param($Path, $ErrorAction) if ($set[$Path]) { [pscustomobject]@{ ValueCount = $set[$Path].Count } } }
function Get-ItemProperty { param($Path, $Name, $ErrorAction)
  if ($Name -in 'BackupDirectory', 'blockcontentexecutionfrominternet', 'vbawarnings') { if ($set[$Path] -and $set[$Path].ContainsKey($Name)) { return [pscustomobject]$set[$Path] }; return }
  & $realItem $Path $Name }
function Get-WinEvent { param($FilterHashtable, $MaxEvents, $ErrorAction)
  foreach ($event in $events) { $id, $days = $event -split ':'; if ($FilterHashtable.Id -contains $id) { return [pscustomobject]@{ Id = [int]$id; TimeCreated = (Get-Date).AddDays(-$days) } } } }
`
	for _, c := range cases {
		script += "$set = @{ " + c.settings + " }; $events = '" + c.events + "' -split ' '\n& {\n" + windowsInventoryScript + "\n}\n'" + separator + "'\n"
	}
	raw, err := runScript(t, pwsh, script)
	results := strings.Split(string(raw), separator)
	if err != nil || len(results) != len(cases)+1 {
		t.Fatalf("%v, %d results\n%s", err, len(results), raw)
	}
	for i, c := range cases {
		snap := &protocol.TelemetrySnapshot{OS: "windows"}
		if err := ParseWindowsInventory(results[i], snap); err != nil {
			t.Fatal(err)
		}
		p := snap.SecurityPosture
		laps := no
		if slices.Contains(p.FailedSections, protocol.SectionLAPS) {
			laps = unknown
		} else if p.WindowsLAPSEnabled {
			laps = yes
		}
		if slices.Contains(p.FailedSections, protocol.SectionHardening) || slices.Contains(p.FailedSections, protocol.SectionOffice) || laps != c.laps || p.OfficeMacrosRestricted != c.macros {
			t.Errorf("%s: LAPS %v, macros %v, failed %v", c.name, laps, p.OfficeMacrosRestricted, p.FailedSections)
		}
	}
}

// office sets the macro policy of all three apps in one place.
func office(at string, value int) string {
	var out []string
	for _, app := range []string{"word", "excel", "powerpoint"} {
		out = append(out, fmt.Sprintf(`'%s\16.0\%s\security' = @{ blockcontentexecutionfrominternet = %d }`, at, app, value))
	}
	return strings.Join(out, "; ")
}

func TestWindowsInventoryAcceptsEveryPowerShellListShape(t *testing.T) {
	for name, admins := range map[string]string{
		"array":        `["PC\\admin"]`,
		"single value": `"PC\\admin"`,
		"5.1 wrapper":  `{"value":["PC\\admin"],"Count":1}`,
	} {
		snap := &protocol.TelemetrySnapshot{}
		out := `<<<NUMBAT{"os_name":"Windows 11","local_admins":` + admins + `,"apps":{"name":"7-Zip","version":"1"},"failed":null}NUMBAT>>>`
		if err := ParseWindowsInventory(out, snap); err != nil || len(snap.LocalAdmins) != 1 || len(snap.InstalledSoftware) != 1 {
			t.Errorf("%s: admins=%v apps=%v err=%v", name, snap.LocalAdmins, snap.InstalledSoftware, err)
		}
	}
	for name, out := range map[string]string{"empty": "", "an error message": "Access is denied.", "cut short": `<<<NUMBAT{"os_name":"Win`} {
		if err := ParseWindowsInventory(out, &protocol.TelemetrySnapshot{}); err == nil {
			t.Errorf("%s output was accepted as an inventory", name)
		}
	}
}

func TestWingetTableIsReadByColumn(t *testing.T) {
	snap := &protocol.TelemetrySnapshot{InstalledSoftware: []protocol.SoftwareItem{
		{Name: "Google Chrome", Version: "129.0.6668.70"},
		{Name: "Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33130", Version: "14.38.33130.0"},
	}}
	EnrichWingetOutput("\r   - \r   \\ \rName                                                               Id                            Version       Available    Source\r\n"+
		"-----------------------------------------------------------------------------------------------------------------------------------\r\n"+
		"Google Chrome                                                      Google.Chrome                 129.0.6668.70 131.0.6778.1 winget\r\n"+
		"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33130 Microsoft.VCRedist.2015+.x64  14.38.33130.0              winget\r\n"+
		"Contoso VPN 3.2                                                    ARP\\Machine\\X64\\Contoso VPN   3.2                              \r\n"+
		"Git                                                                Git.Git                       2.45.0        2.47.1       winget\r\n", snap)
	got := map[string]protocol.SoftwareItem{}
	for _, sw := range snap.InstalledSoftware {
		got[sw.WingetID] = sw
	}
	if len(snap.InstalledSoftware) != 3 || got["Google.Chrome"].AvailableVersion != "131.0.6778.1" || got["Microsoft.VCRedist.2015+.x64"].Version != "14.38.33130.0" || got["Git.Git"].Version != "2.45.0" {
		t.Fatalf("winget table was misread: %+v", snap.InstalledSoftware)
	}
}

// Windows lists the version that these came with, whatever has been installed since.
func TestServersHaveTheVersionOfTheirLastUpdate(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("PowerShell is not installed")
	}
	script := windowsStubs + `
$env:CommonProgramFiles = 'C:\Common'
$realItem = ${function:Get-ItemProperty}
function File($version) { [pscustomobject]@{ VersionInfo = [pscustomobject]@{ FileVersion = $version } } }
function Get-Item { param($Path, $ErrorAction)
  switch -Wildcard ($Path) {
    'C:\Exchange\Bin\ExSetup.exe' { if ($broken) { throw 'access denied' }; File '15.02.2562.058' }
    'C:\Common\*\ISAPI\Microsoft.*.dll' { File '16.0.14326.20450'; File '16.0.20326.20440'; File '4.8.1.0'; File 'unknown' }
    '*Instance Names\SQL' {
      $names = [pscustomobject]@{ Property = @('MSSQLSERVER', 'OLD', 'OTHER') }
      $names | Add-Member ScriptMethod GetValue { param($n) @{ MSSQLSERVER = 'MSSQL16.MSSQLSERVER'; OLD = 'MSSQL16.OLD'; OTHER = 'MSSQL15.OTHER' }[$n] } -PassThru }
  } }
function Get-ItemProperty { param($Path, $Name, $ErrorAction)
  if ($Name -eq 'MsiInstallPath') { return [pscustomobject]@{ MsiInstallPath = 'C:\Exchange' } }
  if ($Name -eq 'PatchLevel') { return [pscustomobject]@{ PatchLevel = @{ 'MSSQL16.MSSQLSERVER' = '16.0.4335.5'; 'MSSQL16.OLD' = '16.0.1230.4'; 'MSSQL15.OTHER' = '15.0.2220.5' }[($Path -split '\\')[-2]] } }
  if ($Path -like 'HKLM:\SOFTWARE\Microsoft\Windows\*Uninstall*') {
    foreach ($n in 'Microsoft Exchange Server Subscription Edition', 'Microsoft SharePoint Server Subscription Edition', 'Microsoft SQL Server 2022 (64-bit)', 'Microsoft SQL Server 2019 (64-bit)', 'Microsoft SQL Server 2017 (64-bit)', 'Microsoft SQL Server 2022 Setup (English)', '7-Zip') {
      [pscustomobject]@{ DisplayName = $n; DisplayVersion = '1.2.3' } }
    return }
  & $realItem $Path $Name }
`
	run := func(before string) map[string]string {
		t.Helper()
		raw, err := runScript(t, pwsh, script+before+windowsInventoryScript)
		snap := &protocol.TelemetrySnapshot{OS: "windows"}
		if err != nil || ParseWindowsInventory(string(raw), snap) != nil {
			t.Fatalf("%v\n%s", err, raw)
		}
		versions := map[string]string{}
		for _, sw := range snap.InstalledSoftware {
			versions[sw.Name] = sw.Version
		}
		return versions
	}
	got := run("")
	for name, want := range map[string]string{
		"Microsoft Exchange Server Subscription Edition": "15.02.2562.058", "Microsoft SharePoint Server Subscription Edition": "16.0.20326.20440",
		"Microsoft SQL Server 2022 (64-bit)": "16.0.1230.4", "Microsoft SQL Server 2019 (64-bit)": "15.0.2220.5",
		"Microsoft SQL Server 2017 (64-bit)":        "", // no instance of it, only a part that somebody left behind
		"Microsoft SQL Server 2022 Setup (English)": "1.2.3", "7-Zip": "1.2.3",
	} {
		if version, listed := got[name]; !listed || version != want {
			t.Errorf("%s: %q, not %q", name, version, want)
		}
	}
	if version, listed := run("$broken = $true\n")["Microsoft Exchange Server Subscription Edition"]; !listed || version != "" {
		t.Errorf("a version that cannot be read is not %q", version)
	}
}
