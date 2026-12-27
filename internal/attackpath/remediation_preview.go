package attackpath

import (
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// commandFor is the exact command that Auto-Heal would run for a fix, or nothing when somebody has to make the change
// themselves. Numbat does not know enough about a firewall, a DNS zone or a tenant to write a command for it, and a
// command that is nearly right can block real email or lock administrators out.
func commandFor(act RemediationAction) string {
	if !act.AutoHealReady {
		return ""
	}
	var command string
	var err error
	switch act.Kind {
	case "auto_heal_winget":
		// No version means the newest one, which is what Auto-Heal installs.
		command, err = heal.BuildCommandPreview(protocol.ActionWingetUpgrade, act.WingetID, act.PackageName, "", "", "", "")
	case "auto_heal_uninstall":
		command, err = heal.BuildCommandPreview(protocol.ActionAppUninstall, act.WingetID, act.PackageName, "", "", "", "")
	case "auto_heal_benchmark":
		if fix, ok := heal.LookupBenchmarkFix(act.BenchmarkFixID); ok {
			command = fix.CommandPreview
		}
	}
	if err != nil {
		return ""
	}
	return command
}
