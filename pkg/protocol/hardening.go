package protocol

import (
	"sort"
	"strings"
)

// HardeningScript is one entry in the fixed hardening allowlist compiled into both numbat-server and
// numbat-agent. The server can only name a script by ID. Script text never travels over the network, so
// a compromised server cannot make an endpoint run anything that is not listed in this file.
type HardeningScript struct {
	ID string
	// PowerShell is the exact text the agent runs and the exact text the server shows for approval.
	PowerShell string
	// MayNeedRestart marks fixes whose effect can stay invisible to telemetry until the next restart.
	MayNeedRestart bool
}

// ASRRule is a Microsoft Defender attack surface reduction rule and the mode Numbat applies.
type ASRRule struct {
	GUID string
	Name string
	Mode string // Enabled (block) or AuditMode
}

// ASRBaseline returns the Defender ASR rules applied by enable_defender_asr. GUIDs are taken from
// Microsoft's ASR rules reference. Rules that Microsoft documents as conflicting with Configuration
// Manager, or that commonly block line-of-business software, start in audit mode so a rollout cannot
// break device management. The Exchange web shell rule is left out because Microsoft advises against
// setting it locally.
func ASRBaseline() []ASRRule {
	return []ASRRule{
		{"56a863a9-875e-4185-98a7-b882c64b5ce5", "Block abuse of exploited vulnerable signed drivers", "Enabled"},
		{"9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Block credential stealing from LSASS", "Enabled"},
		{"d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Block Office applications from creating child processes", "Enabled"},
		{"3b576869-a4ec-4529-8536-b80a7769e899", "Block Office applications from creating executable content", "Enabled"},
		{"75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "Block Office applications from injecting code into other processes", "Enabled"},
		{"26190899-1602-49e8-8b27-eb1d0a1ce869", "Block Office communication applications from creating child processes", "Enabled"},
		{"92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "Block Win32 API calls from Office macros", "Enabled"},
		{"be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Block executable content from email client and webmail", "Enabled"},
		{"d3e037e1-3eb8-44c8-a917-57927947596d", "Block JavaScript or VBScript from launching downloaded executable content", "Enabled"},
		{"5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Block execution of potentially obfuscated scripts", "Enabled"},
		{"b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "Block untrusted and unsigned processes that run from USB", "Enabled"},
		{"7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "Block Adobe Reader from creating child processes", "Enabled"},
		{"c1db55ab-c21a-4637-bb3f-a12568109d35", "Use advanced protection against ransomware", "Enabled"},
		{"e6db77e5-3df2-4cf1-b95a-636979351e5b", "Block persistence through WMI event subscription", "AuditMode"},
		{"d1e49aac-8f56-4280-b9ba-993a6d77406c", "Block process creations from PSExec and WMI commands", "AuditMode"},
		{"01443614-cd74-433a-b99e-2ecdc07bfc25", "Block executables that miss prevalence, age or trusted list criteria", "AuditMode"},
	}
}

// ASRBaselineBlockCount is how many rules the baseline puts in block mode.
func ASRBaselineBlockCount() int {
	n := 0
	for _, r := range ASRBaseline() {
		if r.Mode == "Enabled" {
			n++
		}
	}
	return n
}

func asrScript() string {
	ids := make([]string, 0, 16)
	modes := make([]string, 0, 16)
	for _, r := range ASRBaseline() {
		ids = append(ids, r.GUID)
		modes = append(modes, r.Mode)
	}
	return "Add-MpPreference -AttackSurfaceReductionRules_Ids " + strings.Join(ids, ",") +
		" -AttackSurfaceReductionRules_Actions " + strings.Join(modes, ",")
}

// OfficeMacroApps are the Office policy key names that carry blockcontentexecutionfrominternet.
var OfficeMacroApps = []string{"access", "excel", "ms project", "powerpoint", "publisher", "visio", "word"}

func officeMacroScript() string {
	quoted := make([]string, 0, len(OfficeMacroApps))
	for _, a := range OfficeMacroApps {
		quoted = append(quoted, "'"+a+"'")
	}
	// Office reads these policies from the user hive only, so the fix covers every user profile loaded now.
	// New-Item -Force would clear an existing key, so it only runs when the key is missing.
	return `$sids = @(Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } | ForEach-Object { $_.PSChildName }); ` +
		`if ($sids.Count -eq 0) { throw 'No signed-in user profile is loaded, so there is no Office policy hive to configure' }; ` +
		`foreach ($sid in $sids) { foreach ($app in ` + strings.Join(quoted, ",") + `) { ` +
		`$key = "Registry::HKEY_USERS\$sid\Software\Policies\Microsoft\office\16.0\$app\security"; ` +
		`if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }; ` +
		`New-ItemProperty -Path $key -Name blockcontentexecutionfrominternet -PropertyType DWord -Value 1 -Force | Out-Null } }`
}

var hardeningScripts = map[string]HardeningScript{
	"disable_smbv1": {
		PowerShell: "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; " +
			"Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart | Out-Null",
		MayNeedRestart: true,
	},
	"enable_firewall_all": {
		PowerShell: "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True",
	},
	"enable_defender_realtime": {
		PowerShell: "Set-MpPreference -DisableRealtimeMonitoring $false; Update-MpSignature",
	},
	"enable_defender_asr": {
		PowerShell: asrScript(),
	},
	"enable_bitlocker": {
		// The recovery password must be escrowed before encryption starts. If escrow fails the script
		// stops there and the volume is left exactly as it was found.
		PowerShell: "$mp = $env:SystemDrive; " +
			"$rp = @((Get-BitLockerVolume -MountPoint $mp).KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' }); " +
			"if ($rp.Count -eq 0) { Add-BitLockerKeyProtector -MountPoint $mp -RecoveryPasswordProtector | Out-Null; " +
			"$rp = @((Get-BitLockerVolume -MountPoint $mp).KeyProtector | Where-Object { $_.KeyProtectorType -eq 'RecoveryPassword' }) }; " +
			"BackupToAAD-BitLockerKeyProtector -MountPoint $mp -KeyProtectorId $rp[0].KeyProtectorId | Out-Null; " +
			"if ((Get-BitLockerVolume -MountPoint $mp).VolumeStatus -eq 'FullyDecrypted') { " +
			"Enable-BitLocker -MountPoint $mp -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector | Out-Null } " +
			"else { Resume-BitLocker -MountPoint $mp | Out-Null }",
		MayNeedRestart: true,
	},
	"restrict_office_macros": {
		PowerShell: officeMacroScript(),
	},
	"enable_windows_laps": {
		PowerShell: `$key = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'; ` +
			"if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }; " +
			"New-ItemProperty -Path $key -Name BackupDirectory -PropertyType DWord -Value 1 -Force | Out-Null; " +
			"Invoke-LapsPolicyProcessing",
	},
	"enable_controlled_folder_access": {
		PowerShell: "Set-MpPreference -EnableControlledFolderAccess Enabled",
	},
}

// LookupHardeningScript returns the compiled script for an allowlisted fix ID.
func LookupHardeningScript(id string) (HardeningScript, bool) {
	s, ok := hardeningScripts[id]
	s.ID = id
	return s, ok
}

// HardeningScriptIDs returns every allowlisted fix ID in a stable order.
func HardeningScriptIDs() []string {
	ids := make([]string, 0, len(hardeningScripts))
	for id := range hardeningScripts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
