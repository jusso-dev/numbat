package intune

import (
	"strings"

	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// ProactiveRemediationPack is a pair of scripts for Intune Remediations: one finds endpoints that need a fix, and one
// makes it. It is for organisations that keep Auto-Heal off.
type ProactiveRemediationPack struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	ControlID         string `json:"control_id"`
	ChokePointID      string `json:"choke_point_id"`
	RunAsAccount      string `json:"run_as_account"`
	Summary           string `json:"summary"`
	DetectFilename    string `json:"detect_filename"`
	DetectScript      string `json:"detect_script"`
	RemediateFilename string `json:"remediate_filename"`
	RemediateScript   string `json:"remediate_script"`
}

// checks find what each Auto-Heal fix changes, the same way as the agent does. Each one sets $ok and $says.
// BitLocker is not here, because Intune has its own policy for it.
var checks = []struct{ fixID, file, script string }{
	{"disable_smbv1", "smbv1-disabled", `$ok = -not (Get-SmbServerConfiguration).EnableSMB1Protocol
$says = if ($ok) { 'SMBv1 is off.' } else { 'SMBv1 is on.' }`},

	{"restrict_office_macros", "office-macros", `# Office only reads this from the settings of each person, so everybody who is signed in is checked.
$office = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration') -or
  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Office\16.0\Word\InstallRoot') -or (Test-Path 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\Word\InstallRoot')
$people = @(Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } | ForEach-Object { $_.PSChildName })
$open = @(foreach ($sid in $people) { foreach ($app in 'word', 'excel', 'powerpoint') {
  # What Cloud Policy says comes before Group Policy and Intune.
  $blocked, $level = foreach ($name in 'blockcontentexecutionfrominternet', 'vbawarnings') {
    $value = $null
    foreach ($from in 'Cloud\Office', 'office') {
      $set = Get-ItemProperty "Registry::HKEY_USERS\$sid\Software\Policies\Microsoft\$from\16.0\$app\security" -ErrorAction SilentlyContinue
      if ($null -eq $value -and $set) { $value = $set.$name }
    }
    [int]$value
  }
  if ($blocked -ne 1 -and $level -ne 4) { $app }
} } ) | Sort-Object -Unique
$ok = -not $office -or @($open).Count -eq 0
$says = if (-not $office) { 'Office is not installed.' }
  elseif ($people.Count -eq 0) { 'Nobody is signed in, so there was nothing to check.' }
  elseif ($ok) { 'Macros from the internet are blocked in Word, Excel and PowerPoint, for everybody who is signed in.' }
  else { "Macros from the internet can run in: $(@($open) -join ', ')." }`},

	{"enable_firewall_all", "firewall-all", `# The active store is what applies, after Group Policy.
$off = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { [string]$_.Enabled -ne 'True' } | ForEach-Object { $_.Name })
$ok = $off.Count -eq 0
$says = if ($ok) { 'The firewall is on for every kind of network.' } else { "The firewall is off for: $($off -join ', ')." }`},

	{"enable_defender_realtime", "defender-realtime", `$ok = [bool]$other -or ($status.AntivirusEnabled -and $status.RealTimeProtectionEnabled)
$says = if ($other) { $other } elseif ($ok) { 'Real-time protection is on.' } else { 'Real-time protection is off.' }`},

	{"enable_windows_laps", "windows-laps", `# Intune keeps its LAPS policy in the first place, and Group Policy in the second. Windows uses the first one that has any
# setting in it, and none from the others.
$keeps = $null
foreach ($key in 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config') {
  if ((Get-Item $key -ErrorAction SilentlyContinue).ValueCount -gt 0) { $keeps = (Get-ItemProperty $key).BackupDirectory; break }
}
$set = $keeps -eq 1 -or $keeps -eq 2
# It tries every hour, and logs how that ended: 10004 is a success and 10005 a failure.
$last = if ($keeps -eq 1) { Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-LAPS/Operational'; Id = 10004, 10005 } -MaxEvents 1 -ErrorAction SilentlyContinue }
$recent = $last -and $last.TimeCreated -gt (Get-Date).AddDays(-7)
# The fix keeps the password in Entra ID, so it must not run where it goes to Active Directory. Away from the office that
# fails, which is normal.
$ok = $keeps -eq 2 -or ($recent -and $last.Id -eq 10004)
$says = if ($keeps -eq 2) { 'Windows LAPS is set up with Active Directory. This does not check whether that works.' }
  elseif ($ok) { 'Windows LAPS works.' }
  elseif (-not $set) { 'Windows LAPS is not set up.' }
  elseif ($recent) { 'Windows LAPS is set up, and it fails. Look in its event log for the reason. Your tenant may not allow it.' }
  else { 'Windows LAPS is set up, but it has logged nothing for a week, so nobody knows whether it works.' }`},

	{"enable_defender_asr", "defender-asr", `$set = if (-not $other) { Get-MpPreference }
$ids = @($set.AttackSurfaceReductionRules_Ids); $modes = @($set.AttackSurfaceReductionRules_Actions)
# 1 means that a rule blocks. One that only records, or warns, does not count.
$blocks = @(for ($i = 0; $i -lt $ids.Count; $i++) { if ($modes[$i] -eq 1) { [string]$ids[$i] } })
$missing = @(` + blockRules() + ` | Where-Object { $blocks -notcontains $_ })
$ok = [bool]$other -or $missing.Count -eq 0
$says = if ($other) { $other } elseif ($ok) { 'Every rule blocks.' } else { "These rules do not block: $($missing -join ', ')." }`},

	{"enable_controlled_folder_access", "controlled-folder-access", `$ok = [bool]$other -or (Get-MpPreference).EnableControlledFolderAccess -eq 1
$says = if ($other) { $other } elseif ($ok) { 'Controlled folder access is on.' } else { 'Controlled folder access is off.' }`},
}

// blockRules lists the rules that the fix sets to block, for PowerShell.
func blockRules() string {
	var ids []string
	for _, r := range protocol.ASRBaseline() {
		if r.Mode == "Enabled" {
			ids = append(ids, "'"+r.GUID+"'")
		}
	}
	return strings.Join(ids, ", ")
}

// whoProtects finds out whether Defender is in charge. If another product is, nothing that Defender does can be turned on.
// https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows
const whoProtects = `$status = Get-MpComputerStatus -ErrorAction SilentlyContinue
$passive = [string]$status.AMRunningMode -like '*Passive*'
if ([string]$status.AMRunningMode -like 'EDR*') {
  $force = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection' -ErrorAction SilentlyContinue
  $passive = -not $force -or $force.ForceDefenderPassiveMode -ne 0
}
$other = $null
if ($passive) { $other = 'Defender leaves this endpoint to another antivirus product, so this does not apply.' }
elseif (-not $status.AntivirusEnabled) {
  $names = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction SilentlyContinue |
    Where-Object { ($_.productState -band 0x1000) -ne 0 -and $_.displayName -notmatch '^(Windows|Microsoft) Defender' } | ForEach-Object { $_.displayName })
  if ($names.Count -gt 0) { $other = "$($names[0]) protects this endpoint and not Defender, so this does not apply." }
}
`

// stopOnErrors makes every command stop the script when it goes wrong. The first line alone does not reach the commands of
// other modules, such as those for the firewall, when somebody starts the script in a console.
const stopOnErrors = `$ErrorActionPreference = 'Stop'
$PSDefaultParameterValues = @{ '*:ErrorAction' = 'Stop' }
`

// wrongPowerShell stops a script that Intune started in 32-bit PowerShell, which is what it does unless you change it. The
// registry looks different from there, so the script would read and change the wrong settings.
const wrongPowerShell = `if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
  Write-Output 'Nothing was checked or changed. In Intune, set "Run script in 64-bit PowerShell" to Yes for this package.'
  exit 1
}
`

// GenerateProactiveRemediations returns a pair of scripts for each setting. The one that fixes it runs exactly what
// Auto-Heal would, so there is only one version of each fix to review.
func GenerateProactiveRemediations() []ProactiveRemediationPack {
	packs := make([]ProactiveRemediationPack, 0, len(checks))
	for _, c := range checks {
		fix, _ := heal.LookupBenchmarkFix(c.fixID)
		before := ""
		if strings.Contains(c.script, "$other") {
			before = whoProtects
		}
		packs = append(packs, ProactiveRemediationPack{
			ID:             "intune-" + strings.ReplaceAll(c.fixID, "_", "-"),
			Name:           fix.Title,
			ControlID:      fix.ControlRef,
			ChokePointID:   "bench-" + c.fixID,
			RunAsAccount:   "The system account, in 64-bit PowerShell",
			Summary:        fix.Description,
			DetectFilename: "detect-" + c.file + ".ps1",
			DetectScript: `# ` + fix.Title + ` (` + fix.ControlRef + `)
# Finds endpoints that need this fix. It changes nothing.
# In Intune: run it as the system and not with the logged-on credentials, in 64-bit PowerShell.
# Intune takes exit code 1 as "needs the fix", and everything else as "all is well".
` + stopOnErrors + wrongPowerShell + `try {
` + before + c.script + `
} catch {
  # Not knowing is not the same as all being well.
  $ok = $false
  $says = "This could not be checked: $($_.Exception.Message)"
}
Write-Output $says
if ($ok) { exit 0 }
exit 1
`,
			RemediateFilename: "remediate-" + c.file + ".ps1",
			RemediateScript: `#Requires -RunAsAdministrator
# ` + fix.Title + ` (` + fix.ControlRef + `)
# This is what Numbat's Auto-Heal runs. Afterwards, Intune runs the other script again to see whether it worked.
# In Intune: run it as the system and not with the logged-on credentials, in 64-bit PowerShell.
` + stopOnErrors + wrongPowerShell + strings.ReplaceAll(fix.CommandPreview, "; ", "\n") + `
Write-Output 'Done.'
exit 0
`,
		})
	}
	return packs
}
