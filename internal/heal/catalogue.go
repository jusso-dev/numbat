package heal

import (
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// WingetPackage represents a curated enterprise application from the Microsoft Winget community repository (7,000+ apps).
type WingetPackage struct {
	WingetID  string `json:"winget_id"`
	Name      string `json:"name"`
	Publisher string `json:"publisher"`
	// SampleVersion is what a simulated upgrade installs in the sample estate. It is not the real newest version.
	SampleVersion string `json:"-"`
	Category      string `json:"category"`
	SilentArgs    string `json:"silent_args"`
}

// BenchmarkFix describes an allowlisted, auditable host hardening remediation action.
type BenchmarkFix struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Framework      string `json:"framework"`
	ControlRef     string `json:"control_ref"`
	Description    string `json:"description"`
	OS             string `json:"os"`
	CommandPreview string `json:"command_preview"`
	RiskLevel      string `json:"risk_level"` // low, medium, high
}

// WingetCatalogue returns curated enterprise Winget packages frequently patched in Microsoft environments.
// Any valid Winget ID from the 7,000+ Microsoft Winget repository is also accepted once validated.
func WingetCatalogue() []WingetPackage {
	return []WingetPackage{
		{WingetID: "Google.Chrome", Name: "Google Chrome", Publisher: "Google LLC", SampleVersion: "131.0.6778.205", Category: "Browser", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Microsoft.Edge", Name: "Microsoft Edge", Publisher: "Microsoft Corporation", SampleVersion: "131.0.2903.112", Category: "Browser", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Mozilla.Firefox", Name: "Mozilla Firefox", Publisher: "Mozilla", SampleVersion: "133.0.3", Category: "Browser", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "7zip.7zip", Name: "7-Zip", Publisher: "Igor Pavlov", SampleVersion: "24.09", Category: "Utilities", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Adobe.Acrobat.Reader.64-bit", Name: "Adobe Acrobat Reader DC", Publisher: "Adobe Inc.", SampleVersion: "24.005.20320", Category: "Productivity", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Zoom.Zoom", Name: "Zoom Workplace", Publisher: "Zoom Video Communications", SampleVersion: "6.2.11", Category: "Collaboration", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Notepad++.Notepad++", Name: "Notepad++", Publisher: "Don Ho", SampleVersion: "8.7.5", Category: "Developer", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "VideoLAN.VLC", Name: "VLC media player", Publisher: "VideoLAN", SampleVersion: "3.0.21", Category: "Media", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "PuTTY.PuTTY", Name: "PuTTY", Publisher: "Simon Tatham", SampleVersion: "0.82", Category: "Networking", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "WinSCP.WinSCP", Name: "WinSCP", Publisher: "Martin Prikryl", SampleVersion: "6.3.6", Category: "Networking", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Git.Git", Name: "Git", Publisher: "The Git Development Community", SampleVersion: "2.47.1", Category: "Developer", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Microsoft.VisualStudioCode", Name: "Visual Studio Code", Publisher: "Microsoft Corporation", SampleVersion: "1.96.2", Category: "Developer", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "ShiningLight.OpenSSL.Light", Name: "OpenSSL", Publisher: "Shining Light Productions", SampleVersion: "3.0.15", Category: "Security", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "cURL.cURL", Name: "curl", Publisher: "cURL Project", SampleVersion: "8.11.1", Category: "Networking", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "EclipseAdoptium.Temurin.21.JDK", Name: "Eclipse Temurin JDK 21", Publisher: "Eclipse Adoptium", SampleVersion: "21.0.5", Category: "Runtime", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Microsoft.PowerShell", Name: "PowerShell 7", Publisher: "Microsoft Corporation", SampleVersion: "7.4.6", Category: "Administration", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Microsoft.DotNet.Runtime.8", Name: ".NET 8 Runtime", Publisher: "Microsoft Corporation", SampleVersion: "8.0.11", Category: "Runtime", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Microsoft.Teams", Name: "Microsoft Teams", Publisher: "Microsoft Corporation", SampleVersion: "24295.605.3225.8804", Category: "Collaboration", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "Microsoft.PowerToys", Name: "Microsoft PowerToys", Publisher: "Microsoft Corporation", SampleVersion: "0.86.0", Category: "Productivity", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
		{WingetID: "KeePassXCTeam.KeePassXC", Name: "KeePassXC", Publisher: "KeePassXC Team", SampleVersion: "2.7.9", Category: "Security", SilentArgs: "--silent --accept-package-agreements --accept-source-agreements"},
	}
}

// BenchmarkFixCatalogue returns the strictly allowlisted benchmark hardening actions supported by numbat-agent.
// The command shown for approval is the exact script the agent has compiled in.
func BenchmarkFixCatalogue() []BenchmarkFix {
	fixes := []BenchmarkFix{
		{
			ID:          "disable_smbv1",
			Title:       "Turn off SMBv1",
			Framework:   "Australian ISM / CIS",
			ControlRef:  "ISM-1962",
			Description: "SMBv1 is an old way of sharing files that ransomware uses to spread. It is fully gone after the next restart.",
			OS:          "windows",
			RiskLevel:   "medium",
		},
		{
			ID:          "enable_firewall_all",
			Title:       "Turn on Windows Firewall",
			Framework:   "CIS Windows 11 / Server",
			ControlRef:  "CIS-WIN11-9.1",
			Description: "Turns the firewall on for domain, private and public networks.",
			OS:          "windows",
			RiskLevel:   "low",
		},
		{
			ID:          "enable_defender_realtime",
			Title:       "Turn on Microsoft Defender real-time protection",
			Framework:   "CIS / Essential Eight",
			ControlRef:  "CIS-WIN11-18.9.47",
			Description: "Turns scanning back on and fetches the latest malware definitions.",
			OS:          "windows",
			RiskLevel:   "low",
		},
		{
			ID:          "enable_defender_asr",
			Title:       "Turn on attack surface reduction rules",
			Framework:   "ASD Essential Eight",
			ControlRef:  "E8-P4-ASR",
			Description: "Blocks 13 common ways in through Office, scripts, email and USB drives. Three more rules only record at first, because they can get in the way of Configuration Manager or in-house software.",
			OS:          "windows",
			RiskLevel:   "medium",
		},
		{
			ID:          "enable_bitlocker",
			Title:       "Encrypt the system drive with BitLocker",
			Framework:   "CIS / ISM",
			ControlRef:  "CIS-WIN11-2.3.1",
			Description: "Saves the recovery key in Microsoft Entra ID, then encrypts the drive. If the key cannot be saved, it does not encrypt. It may need a restart.",
			OS:          "windows",
			RiskLevel:   "high",
		},
		{
			ID:          "restrict_office_macros",
			Title:       "Block Office macros from the internet",
			Framework:   "ASD Essential Eight",
			ControlRef:  "E8-P3-MACRO",
			Description: "Stops macros in files from email and websites, for everyone signed in to the endpoint at the time. Set it in Intune or Cloud Policy as well, so new people are covered.",
			OS:          "windows",
			RiskLevel:   "medium",
		},
		{
			ID:          "enable_windows_laps",
			Title:       "Turn on Windows LAPS",
			Framework:   "ASD Essential Eight / ISM",
			ControlRef:  "E8-P5-LAPS",
			Description: "Gives each endpoint its own changing administrator password, kept in Microsoft Entra ID, so one stolen password does not open every machine. It does not remove existing local administrators.",
			OS:          "windows",
			RiskLevel:   "medium",
		},
		{
			ID:          "enable_controlled_folder_access",
			Title:       "Turn on Controlled folder access",
			Framework:   "ASD Essential Eight / CIS",
			ControlRef:  "E8-P4-CFA",
			Description: "Stops apps that Microsoft Defender does not trust from changing files in documents, pictures and desktop folders.",
			OS:          "windows",
			RiskLevel:   "medium",
		},
	}
	for i := range fixes {
		script, _ := protocol.LookupHardeningScript(fixes[i].ID)
		fixes[i].CommandPreview = script.PowerShell
	}
	return fixes
}

// LookupBenchmarkFix returns a benchmark fix by ID if it exists in the allowlist.
func LookupBenchmarkFix(id string) (BenchmarkFix, bool) {
	for _, f := range BenchmarkFixCatalogue() {
		if f.ID == id {
			return f, true
		}
	}
	return BenchmarkFix{}, false
}

// BuildCommandPreview refuses a request that cannot run, and returns the command that the agents will run for it.
// Leave exactVersion empty to install the newest version.
func BuildCommandPreview(action protocol.HealActionType, packageID, packageName, exactVersion, downloadURL, expectedSHA256, benchmarkFixID string) (string, error) {
	task := protocol.SignedTaskManifest{
		ActionType: action, PackageID: packageID, PackageName: packageName, TargetVersion: exactVersion, PinVersion: exactVersion != "",
		DownloadURL: downloadURL, ExpectedSHA256: expectedSHA256, BenchmarkFixID: benchmarkFixID,
	}
	return task.Command()
}
