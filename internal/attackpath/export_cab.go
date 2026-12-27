package attackpath

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/when"
)

// RenderChangeRequest writes the chosen fixes up for a change advisory board.
func RenderChangeRequest(orgName, requestedBy string, res *AnalysisResult, sim *SimulationResult) string {
	if res == nil || sim == nil {
		return ""
	}
	var fixes []ChokePoint
	hosts := map[string]bool{}
	automatic := false
	for _, cp := range res.ChokePoints {
		if !slices.Contains(sim.SelectedChokePointIDs, cp.ID) {
			continue
		}
		fixes = append(fixes, cp)
		automatic = automatic || cp.Remediation.CommandPreview != ""
		for _, h := range cp.AffectedHosts {
			hosts[h] = true
		}
	}
	closed := map[string]string{}
	for _, p := range res.Paths {
		if slices.Contains(sim.BrokenPathIDs, p.ID) {
			closed[p.ID] = p.Title
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "# Change request: close %s\n\n", countOf(sim.PathsBrokenCount, "attack path", "attack paths"))
	if orgName != "" {
		fmt.Fprintf(&b, "- **Organisation:** %s\n", orgName)
	}
	if requestedBy != "" {
		fmt.Fprintf(&b, "- **Asked for by:** %s\n", requestedBy)
	}
	fmt.Fprintf(&b, "- **Made on:** %s\n", when.Time(time.Now()))
	fmt.Fprintf(&b, "- **Why:** an attacker could reach something important in %s. This closes %d of them, and takes the critical ones from %d to %d.\n",
		countOf(sim.Before.TotalPaths, "way", "ways"), sim.PathsBrokenCount, sim.Before.CriticalPaths, sim.After.CriticalPaths)
	if len(hosts) > 0 {
		fmt.Fprintf(&b, "- **What it touches:** %s\n", strings.Join(sortedMapKeys(hosts), ", "))
	}

	b.WriteString("\n## The changes\n")
	if len(fixes) == 0 {
		b.WriteString("\nNone were chosen.\n")
	}
	for i, cp := range fixes {
		act := cp.Remediation
		act.Title = fmt.Sprintf("%d. %s", i+1, cp.Title)
		writeFix(&b, "###", act)
		b.WriteString("\n")
		if act.CommandPreview == "" {
			b.WriteString("- **Who does it:** Somebody has to make this change by hand.\n")
		}
		if len(cp.AffectedHosts) > 0 {
			fmt.Fprintf(&b, "- **Where:** %s\n", strings.Join(cp.AffectedHosts, ", "))
		}
		if titles := titlesOf(cp.AffectedPathIDs, closed); len(titles) > 0 {
			fmt.Fprintf(&b, "- **Closes:** %s\n", strings.Join(titles, "; "))
		}
		if act.E8Control != "" {
			fmt.Fprintf(&b, "- **Control:** %s\n", act.E8Control)
		}
		if undo := howToUndo(act); undo != "" && act.CommandPreview != "" {
			fmt.Fprintf(&b, "- **To undo it:** %s\n", undo)
		} else {
			b.WriteString("- **To undo it:** Write down the current setting before you change it, so you can put it back.\n")
		}
	}

	if automatic {
		b.WriteString("\n## How Auto-Heal keeps this safe\n\n")
		b.WriteString("- Somebody other than the person who asks has to approve each fix.\n")
		b.WriteString("- Fixes wait for their maintenance window, unless the approver says otherwise and gives a reason.\n")
		b.WriteString("- Canary endpoints go first, then pilot, then everyone else. Somebody has to start each group.\n")
		b.WriteString("- If too many endpoints in a group fail, nothing else runs.\n")
		b.WriteString("- A fix counts as done when the endpoint's next inventory shows it.\n")
	}

	b.WriteString("\n## Checking that it worked\n\nIn Numbat, open **Attack paths** and choose **Check again**. These should be gone:\n\n")
	for _, id := range sim.BrokenPathIDs {
		if title := closed[id]; title != "" {
			fmt.Fprintf(&b, "- %s\n", title)
		}
	}
	return b.String()
}

func titlesOf(ids []string, titles map[string]string) []string {
	var out []string
	for _, id := range ids {
		if t := titles[id]; t != "" {
			out = append(out, t)
		}
	}
	return out
}
