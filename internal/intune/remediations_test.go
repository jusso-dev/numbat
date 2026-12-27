package intune

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/heal"
)

// remediationStubs is a pretend Windows with a registry, Defender, a firewall and file sharing. Each case changes it before the
// scripts run.
const remediationStubs = `
$global:reg = @{}
function global:Test-Path { param($Path) $global:reg.ContainsKey($Path.ToLower()) }
function global:New-Item { param($Path, [switch]$Force) $global:reg[$Path.ToLower()] = @{} } # like the real one, this empties a key
function global:New-ItemProperty { param($Path, $Name, $PropertyType, $Value, [switch]$Force) $global:reg[$Path.ToLower()][$Name.ToLower()] = $Value }
function global:Get-ItemProperty { param($Path, $ErrorAction) if (Test-Path $Path) { [pscustomobject]$global:reg[$Path.ToLower()] } }
function global:Get-Item { param($Path) if (Test-Path $Path) { [pscustomobject]@{ ValueCount = $global:reg[$Path.ToLower()].Count } } }
function global:Get-WinEvent { param($FilterHashtable, $MaxEvents) if ($global:event) { [pscustomobject]@{ Id = $global:event; TimeCreated = (Get-Date).AddDays(-$global:age) } } }
function global:Get-ChildItem { param($Path) $global:people | ForEach-Object { [pscustomobject]@{ PSChildName = $_ } } }
# Like the real one, this is in a module and only writes an error, which does not stop a script by itself.
New-Module { function Get-SmbServerConfiguration { [CmdletBinding()] param() if ($global:broken) { Write-Error 'access denied'; return }; [pscustomobject]@{ EnableSMB1Protocol = $global:smb1 } } } | Import-Module -Global
function global:Set-SmbServerConfiguration { param($EnableSMB1Protocol, [switch]$Force) $global:smb1 = $EnableSMB1Protocol }
function global:Disable-WindowsOptionalFeature { param([switch]$Online, $FeatureName, [switch]$NoRestart) }
function global:Get-NetFirewallProfile { param($PolicyStore) if ($PolicyStore -ne 'ActiveStore') { throw 'this is not what applies' }
  'Domain', 'Private', 'Public' | ForEach-Object { [pscustomobject]@{ Name = $_; Enabled = $(if ($global:fwoff -contains $_) { 'False' } else { 'True' }) } } }
function global:Set-NetFirewallProfile { param($Profile, $Enabled) $global:fwoff = @($global:fwoff | Where-Object { $Profile -notcontains $_ }) }
function global:Get-MpComputerStatus { [pscustomobject]$global:defender }
function global:Get-CimInstance { param($Namespace, $ClassName, $ErrorAction) [pscustomobject]@{ displayName = 'Windows Defender'; productState = 0x61100 }; if ($global:av) { [pscustomobject]@{ displayName = $global:av; productState = 0x41000 } } }
function global:Get-MpPreference { if ($global:av) { throw 'the service is stopped' }; [pscustomobject]@{ AttackSurfaceReductionRules_Ids = @($global:rules.Keys); AttackSurfaceReductionRules_Actions = @($global:rules.Values); EnableControlledFolderAccess = $global:cfa } }
function global:Add-MpPreference { param($AttackSurfaceReductionRules_Ids, $AttackSurfaceReductionRules_Actions) for ($i = 0; $i -lt $AttackSurfaceReductionRules_Ids.Count; $i++) { $global:rules[$AttackSurfaceReductionRules_Ids[$i]] = @{ Enabled = 1; AuditMode = 2 }[$AttackSurfaceReductionRules_Actions[$i]] } }
function global:Set-MpPreference { param($DisableRealtimeMonitoring, $EnableControlledFolderAccess) if ($PSBoundParameters.ContainsKey('DisableRealtimeMonitoring')) { $global:defender.RealTimeProtectionEnabled = -not $DisableRealtimeMonitoring } else { $global:cfa = 1 } }
function global:Update-MpSignature { }
function global:Invoke-LapsPolicyProcessing { $global:event = 10004; $global:age = 0 }
function reset { $global:reg = @{}; $global:people = 'S-1-5-18', 'S-1-12-1-1-2', 'S-1-12-1-1-2_Classes'; $global:smb1 = $false; $global:broken = $false; $global:event = 0; $global:age = 0; $global:fwoff = @(); $global:av = ''; $global:rules = [ordered]@{}; $global:cfa = 0
  $global:defender = @{ AMRunningMode = 'Normal'; AntivirusEnabled = $true; RealTimeProtectionEnabled = $true } }
$office = 'hklm:\software\microsoft\office\clicktorun\configuration'
function macros($app) { "registry::hkey_users\s-1-12-1-1-2\software\policies\microsoft\office\16.0\$app\security" }
$laps = 'hklm:\software\microsoft\windows\currentversion\policies\laps'
`

// Every pair runs on a pretend endpoint. The script that finds a problem has to find it, the one that fixes it has to work,
// and then the first one has to agree.
func TestIntunePairsFindAndFixEachSetting(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("needs PowerShell")
	}
	dir := t.TempDir()
	for _, p := range GenerateProactiveRemediations() {
		for name, script := range map[string]string{p.DetectFilename: p.DetectScript, p.RemediateFilename: p.RemediateScript} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	cases := []struct {
		file, name, before string
		exit, says         string
		fix                bool
		after              string // has to be true after the fix
	}{
		{"smbv1-disabled", "on", "$global:smb1 = $true", "1", "SMBv1 is on.", true, "-not $global:smb1"},
		{"smbv1-disabled", "off", "", "0", "SMBv1 is off.", false, ""},
		{"smbv1-disabled", "cannot be read", "$global:broken = $true", "1", "This could not be checked: access denied", false, ""},
		{"office-macros", "not set", "$global:reg[$office] = @{}", "1", "Macros from the internet can run in: excel, powerpoint, word.", true, "$global:reg[(macros 'word')].blockcontentexecutionfrominternet -eq 1"},
		{"office-macros", "another policy is set", "$global:reg[$office] = @{}; $global:reg[(macros 'word')] = @{ vbawarnings = 3 }", "1", "can run in", true, "$global:reg[(macros 'word')].vbawarnings -eq 3"},
		{"office-macros", "all macros are off", "$global:reg[$office] = @{}; 'word', 'excel', 'powerpoint' | ForEach-Object { $global:reg[(macros $_)] = @{ vbawarnings = 4 } }", "0", "are blocked", false, ""},
		{"office-macros", "Cloud Policy", "$global:reg[$office] = @{}; 'word', 'excel', 'powerpoint' | ForEach-Object { $global:reg[(macros $_).Replace('microsoft\\office', 'microsoft\\cloud\\office')] = @{ blockcontentexecutionfrominternet = 1 } }", "0", "are blocked in Word", false, ""},
		{"office-macros", "Cloud Policy allows them", "$global:reg[$office] = @{}; $global:reg[(macros 'word').Replace('microsoft\\office', 'microsoft\\cloud\\office')] = @{ blockcontentexecutionfrominternet = 0 }; 'word', 'excel', 'powerpoint' | ForEach-Object { $global:reg[(macros $_)] = @{ blockcontentexecutionfrominternet = 1 } }", "1", "can run in: word.", false, ""},
		{"office-macros", "no Office", "", "0", "Office is not installed.", false, ""},
		{"office-macros", "nobody is signed in", "$global:reg[$office] = @{}; $global:people = @('S-1-5-18')", "0", "Nobody is signed in", false, ""},
		{"firewall-all", "off for one", "$global:fwoff = @('Public')", "1", "The firewall is off for: Public.", true, "$global:fwoff.Count -eq 0"},
		{"firewall-all", "on", "", "0", "is on for every", false, ""},
		{"defender-realtime", "off", "$global:defender.RealTimeProtectionEnabled = $false", "1", "Real-time protection is off.", true, "$global:defender.RealTimeProtectionEnabled"},
		{"defender-realtime", "another product, and Defender is off", "$global:av = 'Contoso AV'; $global:defender.AntivirusEnabled = $false", "0", "Contoso AV protects this endpoint", false, ""},
		{"defender-realtime", "passive", "$global:defender.AMRunningMode = 'Passive Mode'; $global:defender.RealTimeProtectionEnabled = $false", "0", "leaves this endpoint to another", false, ""},
		{"defender-realtime", "EDR in block mode, beside another product", "$global:defender.AMRunningMode = 'EDR Block Mode'; $global:defender.RealTimeProtectionEnabled = $false", "0", "leaves this endpoint to another", false, ""},
		{"defender-realtime", "EDR in block mode, and Defender is in charge", "$global:defender.AMRunningMode = 'EDR Block Mode'; $global:defender.RealTimeProtectionEnabled = $false; $global:reg['hklm:\\software\\policies\\microsoft\\windows advanced threat protection'] = @{ forcedefenderpassivemode = 0 }", "1", "Real-time protection is off.", false, ""},
		{"defender-realtime", "nothing protects it", "$global:defender.AntivirusEnabled = $false", "1", "Real-time protection is off.", false, ""},
		{"windows-laps", "not set", "", "1", "Windows LAPS is not set up.", true, "$global:reg[$laps].backupdirectory -eq 1"},
		{"windows-laps", "another setting is there", "$global:reg[$laps] = @{ passwordagedays = 7 }", "1", "not set up", true, "$global:reg[$laps].passwordagedays -eq 7"},
		{"windows-laps", "set by Intune", `$global:reg['hklm:\software\microsoft\policies\laps'] = @{ backupdirectory = 1 }; $global:event = 10004`, "0", "LAPS works.", false, ""},
		{"windows-laps", "only its length is set by Intune", `$global:reg['hklm:\software\microsoft\policies\laps'] = @{ passwordlength = 20 }; $global:reg[$laps] = @{ backupdirectory = 1 }`, "1", "not set up", false, ""},
		{"windows-laps", "it fails", "$global:reg[$laps] = @{ backupdirectory = 1 }; $global:event = 10005", "1", "is set up, and it fails", false, ""},
		{"windows-laps", "it works", "$global:reg[$laps] = @{ backupdirectory = 1 }; $global:event = 10004", "0", "LAPS works.", false, ""},
		{"windows-laps", "it has not run yet", "$global:reg[$laps] = @{ backupdirectory = 1 }", "1", "nobody knows whether it works", true, "$global:event -eq 10004"},
		{"windows-laps", "it worked long ago", "$global:reg[$laps] = @{ backupdirectory = 1 }; $global:event = 10004; $global:age = 8", "1", "nobody knows whether it works", true, "$global:age -eq 0"},
		{"windows-laps", "with Active Directory", "$global:reg[$laps] = @{ backupdirectory = 2 }", "0", "does not check whether that works", false, ""},
		{"windows-laps", "turned off by Intune", `$global:reg['hklm:\software\microsoft\policies\laps'] = @{ backupdirectory = 0 }; $global:reg[$laps] = @{ backupdirectory = 1 }`, "1", "not set up", false, ""},
		{"defender-asr", "no rules", "", "1", "These rules do not block: 56a863a9", true, "@($global:rules.Values | Where-Object { $_ -eq 1 }).Count -eq 13"},
		{"defender-asr", "a rule only records", "Add-MpPreference -AttackSurfaceReductionRules_Ids " + strings.ReplaceAll(blockRules(), " ", "") + " -AttackSurfaceReductionRules_Actions (@('AuditMode') + @('Enabled') * 12)", "1", "These rules do not block: 56a863a9-875e-4185-98a7-b882c64b5ce5.", true, "$global:rules['56a863a9-875e-4185-98a7-b882c64b5ce5'] -eq 1"},
		{"defender-asr", "another product", "$global:av = 'Contoso AV'; $global:defender.AntivirusEnabled = $false", "0", "Contoso AV protects this endpoint", false, ""},
		{"controlled-folder-access", "another product", "$global:av = 'Contoso AV'; $global:defender.AntivirusEnabled = $false", "0", "Contoso AV protects this endpoint", false, ""},
		{"controlled-folder-access", "off", "", "1", "Controlled folder access is off.", true, "$global:cfa -eq 1"},
		{"controlled-folder-access", "only records", "$global:cfa = 2", "1", "is off", true, "$global:cfa -eq 1"},
	}
	script := remediationStubs
	run := func(file string) string {
		return "$out = & '" + filepath.Join(dir, file) + "'; \"$LASTEXITCODE $out\"\n"
	}
	for _, c := range cases {
		script += "reset; " + c.before + "\n" + run("detect-"+c.file+".ps1")
		if c.fix {
			script += run("remediate-"+c.file+".ps1") + "if (" + c.after + ") { 'yes' } else { 'no' }\n" + run("detect-"+c.file+".ps1")
		}
	}
	raw, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	next := func() string {
		if len(lines) == 0 {
			return ""
		}
		line := strings.TrimSpace(lines[0])
		lines = lines[1:]
		return line
	}
	for _, c := range cases {
		if got := next(); !strings.HasPrefix(got, c.exit+" ") || !strings.Contains(got, c.says) {
			t.Errorf("%s, %s: %q", c.file, c.name, got)
		}
		if !c.fix {
			continue
		}
		if done, kept, again := next(), next(), next(); done != "0 Done." || kept != "yes" || !strings.HasPrefix(again, "0 ") {
			t.Errorf("%s, %s, after the fix: %q, %q, %q", c.file, c.name, done, kept, again)
		}
	}
	if len(lines) != 0 || t.Failed() {
		t.Logf("%v\n%s", err, raw)
	}
}

// Every fix that Auto-Heal can make has a pair, except the one that Intune does better itself.
func TestEveryFixHasAPairForIntune(t *testing.T) {
	pairs := map[string]ProactiveRemediationPack{}
	for _, p := range GenerateProactiveRemediations() {
		pairs[strings.TrimPrefix(p.ChokePointID, "bench-")] = p
	}
	for _, fix := range heal.BenchmarkFixCatalogue() {
		p, ok := pairs[fix.ID]
		if ok == (fix.ID == "enable_bitlocker") {
			t.Errorf("%s: %v", fix.ID, ok)
		}
		if ok && (p.Name != fix.Title || !strings.Contains(p.RemediateScript, strings.ReplaceAll(fix.CommandPreview, "; ", "\n"))) {
			t.Errorf("%s does something else than Auto-Heal", p.RemediateFilename)
		}
		for name, script := range map[string]string{p.DetectFilename: p.DetectScript, p.RemediateFilename: p.RemediateScript} {
			if ok && !strings.Contains(script, "Is64BitProcess") {
				t.Errorf("%s would read the wrong registry in 32-bit PowerShell", name)
			}
		}
	}
	if len(pairs) != len(heal.BenchmarkFixCatalogue())-1 {
		t.Errorf("%d pairs", len(pairs))
	}
}
