package attackpath

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// RenderRunbook writes one attack path up for the person who has to close it.
func RenderRunbook(orgName string, path *DiscoveredPath, assignment *store.AttackPathAssignment) string {
	if path == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", path.Title)
	if orgName != "" {
		fmt.Fprintf(&b, "- **Organisation:** %s\n", orgName)
	}
	fmt.Fprintf(&b, "- **Made on:** %s\n", when.Time(time.Now()))
	fmt.Fprintf(&b, "- **How serious:** %s. %s\n", capitalise(path.Severity), path.Likelihood)
	fmt.Fprintf(&b, "- **What they reach:** %s\n", path.CrownJewel)
	if len(path.AffectedHosts) > 0 {
		fmt.Fprintf(&b, "- **What it goes through:** %s\n", strings.Join(path.AffectedHosts, ", "))
	}
	if assignment != nil {
		late := ""
		if assignment.Overdue {
			late = ", which has passed"
		}
		fmt.Fprintf(&b, "- **Responsible:** %s, by %s%s\n", assignment.OwnerEmail, when.Date(assignment.DueAt), late)
		if note := strings.TrimSpace(assignment.Notes); note != "" {
			fmt.Fprintf(&b, "- **Notes:** %s\n", note)
		}
	}

	if path.BusinessRisk != "" {
		fmt.Fprintf(&b, "\n## What could happen\n\n%s\n", path.BusinessRisk)
	}
	if len(path.Steps) > 0 {
		b.WriteString("\n## How it could happen\n\n")
		for i, step := range path.Steps {
			fmt.Fprintf(&b, "%d. %s\n", i+1, step)
		}
	}

	var breaks, together, helps []RemediationAction
	for _, act := range path.BreakTheChain {
		switch {
		case act.Breaks:
			breaks = append(breaks, act)
		case slices.Contains(path.NeedsAll, act.ID):
			together = append(together, act)
		default:
			helps = append(helps, act)
		}
	}
	section := func(title string, acts []RemediationAction) {
		if len(acts) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n## %s\n", title)
		for _, act := range acts {
			writeFix(&b, "###", act)
		}
	}
	one := "This breaks it"
	if len(breaks) > 1 {
		one = "Any one of these breaks it"
	}
	section(one, breaks)
	section("These break it together, but not on their own", together)
	section("These make it harder, but do not break it", helps)

	if q := strings.TrimSpace(path.DefenderKQL); q != "" {
		fmt.Fprintf(&b, "\n## Has it happened already?\n\nRun this in Defender XDR or Microsoft Sentinel. Look into anything it finds.\n\n```kql\n%s\n```\n", q)
	}
	b.WriteString("\n## When it is done\n\nIn Numbat, open **Attack paths** and choose **Check again**. This path should be gone.\n")
	fmt.Fprintf(&b, "\nATT&CK techniques: %s. Path: %s\n", strings.Join(path.MITRETechniques, ", "), path.ID)
	return b.String()
}

// writeFix says what to do, who does it, and the exact command when Auto-Heal is the one doing it.
func writeFix(b *strings.Builder, heading string, act RemediationAction) {
	fmt.Fprintf(b, "\n%s %s\n\n%s\n", heading, act.Title, act.Summary)
	if act.CommandPreview != "" {
		fmt.Fprintf(b, "\nAuto-Heal can do this, once somebody approves it. Each endpoint runs this command and nothing else:\n\n```powershell\n%s\n```\n", strings.TrimSpace(act.CommandPreview))
	}
}

// howToUndo is only known for what Auto-Heal does.
func howToUndo(act RemediationAction) string {
	switch act.Kind {
	case "auto_heal_winget":
		return heal.HowToUndo(protocol.ActionWingetUpgrade, act.WingetID, "")
	case "auto_heal_uninstall":
		return heal.HowToUndo(protocol.ActionAppUninstall, act.WingetID, "")
	case "auto_heal_benchmark":
		return heal.HowToUndo(protocol.ActionBenchmarkFix, "", act.BenchmarkFixID)
	}
	return ""
}
