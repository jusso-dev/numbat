package attackpath

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"slices"
	"strings"
)

// RenderWorkItemsCSV writes the chosen fixes as a file that Azure DevOps ("ado") or Jira ("jira") can import. It only
// uses columns that every project has: an import fails as a whole when one names a state or an area that is not there.
func RenderWorkItemsCSV(target string, res *AnalysisResult, sim *SimulationResult) ([]byte, error) {
	if res == nil || sim == nil {
		return nil, fmt.Errorf("choose some fixes first")
	}
	jira := strings.EqualFold(strings.TrimSpace(target), "jira")
	titles := map[string]string{}
	for _, p := range res.Paths {
		titles[p.ID] = p.Title
	}

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if jira {
		_ = w.Write([]string{"Summary", "Issue Type", "Priority", "Labels", "Description"})
	} else {
		_ = w.Write([]string{"Work Item Type", "Title", "Priority", "Tags", "Description"})
	}
	for _, cp := range res.ChokePoints {
		if !slices.Contains(sim.SelectedChokePointIDs, cp.ID) {
			continue
		}
		said := []string{cp.Remediation.Summary}
		if cp.Remediation.CommandPreview != "" {
			said = append(said, "Numbat's Auto-Heal can do this, once somebody approves it.")
		}
		if len(cp.AffectedHosts) > 0 {
			said = append(said, "Where: "+strings.Join(cp.AffectedHosts, ", "))
		}
		if cp.Remediation.E8Control != "" {
			said = append(said, "Control: "+cp.Remediation.E8Control)
		}
		if closes := titlesOf(cp.AffectedPathIDs, titles); len(closes) > 0 {
			said = append(said, "Closes: "+strings.Join(closes, "; "))
		}
		said = append(said, "Done when: Attack paths in Numbat no longer lists it after Check again.")
		title, description := sanitizeCSVCell(cp.Title), sanitizeCSVCell(strings.Join(said, "\n\n"))

		severity := strings.ToLower(cp.Severity)
		if jira {
			priority := map[string]string{"critical": "Highest", "high": "High"}[severity]
			_ = w.Write([]string{title, "Task", firstNonEmpty(priority, "Medium"), "numbat attack-path", description})
			continue
		}
		priority := map[string]string{"critical": "1", "high": "2"}[severity]
		_ = w.Write([]string{"Task", title, firstNonEmpty(priority, "3"), "Numbat; Attack path", description})
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func sanitizeCSVCell(v string) string {
	if len(v) > 0 && (v[0] == '\t' || v[0] == '\r') {
		return "'" + v
	}
	trimmed := strings.TrimLeft(v, " \t\r")
	if len(trimmed) > 0 {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + v
		}
	}
	return v
}
