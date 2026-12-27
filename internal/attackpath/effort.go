package attackpath

import "github.com/jusso-dev/numbat/internal/heal"

// ClassifyChokePointEffort annotates a ChokePoint with deterministic engineering effort
// ("low", "medium", "high") and marks high-ROI low-friction actions as Quick Wins.
func ClassifyChokePointEffort(cp *ChokePoint) {
	if cp == nil {
		return
	}
	effort := "medium"
	switch cp.Remediation.Kind {
	case "auto_heal_winget", "auto_heal_uninstall":
		if cp.Remediation.AutoHealReady {
			effort = "low"
		} else {
			effort = "high"
		}
	case "auto_heal_benchmark":
		if fix, ok := heal.LookupBenchmarkFix(cp.Remediation.BenchmarkFixID); ok {
			switch fix.RiskLevel {
			case "low":
				effort = "low"
			case "high":
				effort = "high"
			default:
				effort = "medium"
			}
		} else if cp.Remediation.AutoHealReady {
			effort = "medium"
		} else {
			effort = "high"
		}
	case "dns_email", "web_hardening":
		effort = "low"
	case "m365_ca", "os_patch":
		effort = "medium"
	case "perimeter_firewall":
		effort = "high"
	default:
		effort = "medium"
	}

	cp.EffortLevel = effort
	cp.QuickWin = (effort == "low" && cp.PathsBroken+cp.NeededBy >= 1) ||
		(effort == "medium" && cp.Remediation.AutoHealReady && (cp.PathsBroken >= 2 || cp.RiskReductionPct >= 5))
}
