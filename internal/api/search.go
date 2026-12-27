package api

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
)

// SearchHit is one thing that matches a search, and where to open it.
type SearchHit struct {
	Type        string `json:"type"` // attack_path, choke_point, device, vulnerability, heal_job
	ID          string `json:"id"`
	Title       string `json:"title"`
	Subtitle    string `json:"subtitle"`
	Severity    string `json:"severity,omitempty"`
	TargetPage  string `json:"target_page"`
	FilterQuery string `json:"filter_query,omitempty"`
}

// hitsPerKind keeps one kind of result from crowding out the others.
const hitsPerKind = 5

var healJobState = map[string]string{
	"pending_approval": "Waiting for approval",
	"dry_run_planned":  "Planned",
	"in_progress":      "Under way",
	"ring_completed":   "Ready for the next group",
	"paused":           "Paused",
	"halted":           "Stopped after failures",
	"completed":        "Finished",
	"nothing_changed":  "Ended without changing anything",
	"rejected":         "Rejected",
	"cancelled":        "Stopped by a person",
}

func (s *Server) handleGlobalSearch(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	hits := []SearchHit{}
	if len(q) < 2 {
		writeJSON(w, http.StatusOK, map[string]any{"query": q, "total": 0, "results": hits})
		return
	}
	matches := func(parts ...string) bool { return strings.Contains(strings.ToLower(strings.Join(parts, "\n")), q) }
	add := func(found *int, h SearchHit) {
		if *found++; *found <= hitsPerKind {
			hits = append(hits, h)
		}
	}

	if devices, err := s.deps.Store.ListDevices(ctx, false); err == nil {
		n := 0
		for _, d := range devices {
			if matches(d.Hostname, d.FQDN, d.IPAddress, d.OSName, strings.Join(d.LocalAdmins, "\n"), strings.Join(d.Tags, "\n")) {
				add(&n, SearchHit{Type: "device", ID: d.ID, Title: d.Hostname, Subtitle: joinWords(d.OSName, d.IPAddress), TargetPage: "devices", FilterQuery: d.Hostname})
			}
		}
	}

	if findings, err := s.deps.Store.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false); err == nil {
		// One line for each CVE, however many endpoints have it.
		at := map[string]int{}
		hosts := map[string]int{}
		n := 0
		for _, f := range findings {
			if !matches(f.CVEID, f.Title, f.SoftwareName, f.Hostname, f.WingetID) {
				continue
			}
			hosts[f.CVEID]++
			if i, seen := at[f.CVEID]; seen {
				hits[i].Subtitle = fmt.Sprintf("%s, on %d endpoints", f.Title, hosts[f.CVEID])
				continue
			}
			if hosts[f.CVEID] > 1 {
				continue // left out of the list already
			}
			add(&n, SearchHit{Type: "vulnerability", ID: f.CVEID, Title: joinWords(f.CVEID, f.SoftwareName), Subtitle: f.Title + ", on " + f.Hostname, Severity: f.RiskTier, TargetPage: "vulnerabilities", FilterQuery: f.CVEID})
			if n <= hitsPerKind {
				at[f.CVEID] = len(hits) - 1
			}
		}
	}

	if analysis, err := s.analysis(ctx); err == nil && analysis != nil {
		n := 0
		for _, ap := range analysis.Paths {
			if matches(ap.ID, ap.Title, ap.CrownJewel, ap.BusinessRisk, strings.Join(ap.AffectedHosts, "\n"), strings.Join(ap.MITRETechniques, "\n"), strings.Join(ap.MITRETactics, "\n")) {
				add(&n, SearchHit{Type: "attack_path", ID: ap.ID, Title: ap.Title, Severity: ap.Severity, TargetPage: "attack-paths", FilterQuery: ap.ID})
			}
		}
		n = 0
		for _, cp := range analysis.ChokePoints {
			if len(cp.AffectedPathIDs) > 0 && matches(cp.ID, cp.Title, cp.Remediation.Summary, cp.Remediation.E8Control, strings.Join(cp.AffectedHosts, "\n")) {
				breaks := "Breaks 1 attack path"
				if cp.PathsBroken != 1 {
					breaks = fmt.Sprintf("Breaks %d attack paths", cp.PathsBroken)
				}
				add(&n, SearchHit{Type: "choke_point", ID: cp.ID, Title: cp.Title, Subtitle: breaks, TargetPage: "attack-paths", FilterQuery: cp.AffectedPathIDs[0]})
			}
		}
	}

	if jobs, err := s.deps.Store.ListHealJobs(ctx); err == nil {
		n := 0
		for _, j := range jobs {
			if matches(j.Title, j.PackageName, j.PackageID, j.BenchmarkFixID, j.CVEID) {
				add(&n, SearchHit{Type: "heal_job", ID: j.ID, Title: j.Title, Subtitle: joinWords(healJobState[j.Status], "asked for by "+j.RequestedBy), TargetPage: "auto-heal"})
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"query": q, "total": len(hits), "results": hits})
}

// joinWords puts a comma between the parts that are not empty.
func joinWords(parts ...string) string {
	kept := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, ", ")
}
