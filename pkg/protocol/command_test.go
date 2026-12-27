package protocol

import (
	"strings"
	"testing"
)

// The command is what an approver reads, so a request that could make it say something else has none.
func TestTheCommandIsWhatRuns(t *testing.T) {
	const sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	msi := func(url string) SignedTaskManifest {
		return SignedTaskManifest{ActionType: ActionMSIInstall, PackageName: "Google Chrome", DownloadURL: url, ExpectedSHA256: sha}
	}
	for name, tt := range map[string]struct {
		task    SignedTaskManifest
		command string // empty if it is refused
	}{
		"an update":               {SignedTaskManifest{ActionType: ActionWingetUpgrade, PackageID: "Google.Chrome", TargetVersion: "143.0"}, "winget upgrade --id Google.Chrome --exact --silent --accept-package-agreements --accept-source-agreements"},
		"an exact version":        {SignedTaskManifest{ActionType: ActionWingetUpgrade, PackageID: "Google.Chrome", TargetVersion: "143.0", PinVersion: true}, "winget upgrade --id Google.Chrome --exact --silent --accept-package-agreements --accept-source-agreements --version 143.0"},
		"an ID that is a flag":    {SignedTaskManifest{ActionType: ActionWingetUpgrade, PackageID: "--all"}, ""},
		"a version with more":     {SignedTaskManifest{ActionType: ActionWingetUpgrade, PackageID: "a.b", TargetVersion: "1 --force", PinVersion: true}, ""},
		"remove by ID":            {SignedTaskManifest{ActionType: ActionAppUninstall, PackageID: "Adobe.Flash", PackageName: "Flash"}, "winget uninstall --id Adobe.Flash --exact --silent --accept-source-agreements"},
		"remove by name":          {SignedTaskManifest{ActionType: ActionAppUninstall, PackageName: "Old Toolbar"}, `winget uninstall --name "Old Toolbar" --exact --silent --accept-source-agreements`},
		"an ID that hides a name": {SignedTaskManifest{ActionType: ActionAppUninstall, PackageID: "Old Toolbar", PackageName: "Security Sensor"}, ""},
		"a name with a quote":     {SignedTaskManifest{ActionType: ActionAppUninstall, PackageName: `a" --all "`}, ""},
		"nothing to remove":       {SignedTaskManifest{ActionType: ActionAppUninstall}, ""},
		"a package":               {msi("https://dl.example/a.msi?x=1&y=2"), "numbat-msi-verify --url https://dl.example/a.msi?x=1&y=2 --sha256 " + sha + " && msiexec /i <verified-package> /qn /norestart"},
		"a site that is not":      {msi("https://dl.google.com@evil.example/x.msi"), ""},
		"letters that look alike": {msi("https://dl.g\u043e\u043egle.com/x.msi"), ""},
		"without TLS":             {msi("http://dl.example/x.msi"), ""},
		"an EXE":                  {msi("https://dl.example/x.EXE"), ""},
		"an address with a space": {msi("https://dl.example/x.msi --url https://evil.example"), ""},
		"without a checksum":      {SignedTaskManifest{ActionType: ActionMSIInstall, DownloadURL: "https://dl.example/x.msi"}, ""},
		"a script of its own":     {SignedTaskManifest{ActionType: ActionBenchmarkFix, BenchmarkFixID: "whoami"}, ""},
		"something else":          {SignedTaskManifest{ActionType: "shell"}, ""},
	} {
		got, err := tt.task.Command()
		if got != tt.command || (err == nil) != (tt.command != "") {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
	for _, id := range HardeningScriptIDs() {
		fix, _ := LookupHardeningScript(id)
		if got, err := (&SignedTaskManifest{ActionType: ActionBenchmarkFix, BenchmarkFixID: id}).Command(); err != nil || got != fix.PowerShell || strings.TrimSpace(got) == "" {
			t.Errorf("%s: %q, %v", id, got, err)
		}
	}
}
