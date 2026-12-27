package api

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

// attentionItem is one thing somebody should deal with, and where in Numbat to do it.
type attentionItem struct {
	Level  string `json:"level"` // critical, warning
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Action string `json:"action"`
	Page   string `json:"page"`
	// Query is what to look for on the attack paths page, and the rest of the address on any other, such as "tab=data".
	Query string `json:"query,omitempty"`
}

// silentAfter is how long an endpoint can go without reporting before its results cannot be relied on.
const silentAfter = 7 * 24 * time.Hour

// overviewUpdates is how many updates the Overview page lists.
const overviewUpdates = 5

type updateSummary struct {
	Key       string    `json:"key"`
	Software  string    `json:"software"`
	Kind      string    `json:"kind"`
	UpdateTo  string    `json:"update_to,omitempty"`
	NewerThan string    `json:"newer_than,omitempty"`
	RiskTier  string    `json:"risk_tier"`
	Endpoints int       `json:"endpoints"`
	Overdue   int       `json:"overdue"`
	Exploited int       `json:"exploited"`
	DueAt     time.Time `json:"due_at"`
}

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	health, err := s.health(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "endpoint health could not be read")
		return
	}
	posture, err := s.posture(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "compliance could not be assessed")
		return
	}
	updates, err := s.updates(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "updates could not be listed")
		return
	}
	devices, err := s.deps.Store.ListDevices(ctx, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "endpoints could not be read")
		return
	}
	attention, err := s.attention(ctx, posture, updates, devices)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the overview could not be prepared")
		return
	}
	org, _, _ := s.deps.Store.GetSetting(ctx, "organisation_name")
	region, _, _ := s.deps.Store.GetSetting(ctx, "deployment_region")
	trends, err := s.deps.Store.ListPostureSnapshots(ctx, 30)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "history could not be read")
		return
	}
	trends = append(trends, store.PostureSnapshot{
		ID: "snap-live", Label: "Now", RecordedAt: time.Now().UTC(), ZeroTrustScorePct: health.OverallScorePct,
		OpenFindings: health.OpenFindings, KEVFindings: health.KEVFindings, Overdue48hSLA: health.Overdue48hSLA, EssentialEightML: posture.EssentialEightOverallML,
	})

	first := make([]updateSummary, 0, overviewUpdates)
	overdue := 0
	for _, u := range updates {
		if u.Overdue > 0 {
			overdue++
		}
		if len(first) < overviewUpdates {
			first = append(first, updateSummary{u.Key, u.Software, u.Kind, u.UpdateTo, u.NewerThan, u.RiskTier, len(u.Endpoints), u.Overdue, len(u.Exploited), u.DueAt})
		}
	}
	chokePoints := posture.TopChokePoints
	if len(chokePoints) > 3 {
		chokePoints = chokePoints[:3]
	}
	best, err := s.bestFixes(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "attack paths could not be read")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"best_fixes":                 best,
		"organisation_name":          org,
		"deployment_region":          region,
		"attention":                  attention,
		"estate_health":              health,
		"endpoints_silent":           len(silent(devices, time.Now())),
		"updates":                    first,
		"updates_total":              len(updates),
		"updates_overdue":            overdue,
		"essential_eight_overall_ml": posture.EssentialEightOverallML,
		"essential_eight_result":     essentialEightResult(posture),
		"attack_path_summary":        posture.AttackPathSummary,
		"top_choke_points":           chokePoints,
		"posture_trends":             trends,
	})
}

// bestFixes says how much the few best fixes would achieve together.
type bestFixes struct {
	Fixes          int `json:"fixes"`
	CriticalBefore int `json:"critical_before"`
	CriticalAfter  int `json:"critical_after"`
}

func (s *Server) bestFixes(ctx context.Context) (bestFixes, error) {
	analysis, err := s.analysis(ctx)
	if err != nil {
		return bestFixes{}, err
	}
	critical := map[string]bool{}
	for _, p := range analysis.Paths {
		if p.Severity == "critical" {
			critical[p.ID] = true
		}
	}
	plan := attackpath.ComputeOptimalRemediationPlan(analysis, 5, false)
	out := bestFixes{Fixes: len(plan.Steps), CriticalBefore: len(critical), CriticalAfter: len(critical)}
	for _, step := range plan.Steps {
		for _, id := range step.NewlyBrokenPathIDs {
			if critical[id] {
				out.CriticalAfter--
			}
		}
	}
	return out, nil
}

// essentialEightResult is the one-line result, such as "2 of 8 strategies meet Level 1".
func essentialEightResult(p *compliance.PostureSummary) string {
	for _, fw := range p.Frameworks {
		if fw.FrameworkID == "essential-eight" {
			return fw.Result
		}
	}
	return ""
}

// silent returns endpoints that have not reported for a while, longest first.
func silent(devices []store.Device, now time.Time) []store.Device {
	var out []store.Device
	for _, d := range devices {
		if now.Sub(d.LastSeenAt) > silentAfter {
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b store.Device) int { return a.LastSeenAt.Compare(b.LastSeenAt) })
	return out
}

// some joins the first few names, such as "Chrome, Firefox and 4 more".
func some(names []string) string {
	const shown = 2
	if len(names) <= shown+1 {
		if len(names) < 2 {
			return strings.Join(names, "")
		}
		return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:shown], ", "), len(names)-shown)
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// attention works out what needs somebody's attention, most serious first.
func (s *Server) attention(ctx context.Context, posture *compliance.PostureSummary, updates []vuln.Update, devices []store.Device) ([]attentionItem, error) {
	now := time.Now()
	out := []attentionItem{}
	add := func(level, title, detail, action, page, query string) {
		out = append(out, attentionItem{level, title, detail, action, page, query})
	}

	audit, err := s.deps.Audit.Status(ctx)
	if err != nil {
		return nil, err
	}
	if !audit.Valid {
		add("critical", "The audit log was altered", strings.ToUpper(audit.FailureReason[:1])+audit.FailureReason[1:]+". Treat this as a security incident.", "Open the audit log", "audit", "")
	}

	var late []string
	underAttack := 0
	for _, u := range updates {
		if u.Overdue > 0 {
			late = append(late, u.Software)
			if len(u.Exploited) > 0 {
				underAttack++
			}
		}
	}
	if len(late) > 0 {
		detail := "" // the list below names them
		switch {
		case underAttack == len(late):
			detail = "Attackers are known to use these flaws."
		case underAttack > 0:
			detail = fmt.Sprintf("Attackers are known to use flaws in %d of them.", underAttack)
		}
		add("critical", count(len(late), "update is overdue", "updates are overdue"), detail, "See updates", "vulnerabilities", "")
	}

	jobs, err := s.deps.Store.ListHealJobs(ctx)
	if err != nil {
		return nil, err
	}
	var halted, waiting []string
	for _, j := range jobs {
		switch j.Status {
		case "halted":
			// An old halt has been seen. Only recent ones are news.
			if now.Sub(j.UpdatedAt) < silentAfter {
				halted = append(halted, j.Title)
			}
		case "pending_approval":
			waiting = append(waiting, j.Title)
		}
	}
	if len(halted) > 0 {
		add("critical", count(len(halted), "rollout stopped after failures", "rollouts stopped after failures"), some(halted)+".", "See what failed", "auto-heal", "")
	}
	if sum := posture.AttackPathSummary; sum != nil && sum.CriticalPaths > 0 {
		add("critical", count(sum.CriticalPaths, "critical attack path", "critical attack paths"), "Someone outside could use them today.", "See attack paths", "attack-paths", "")
	}
	services, err := s.deps.Cloud.Connected(ctx)
	if err != nil {
		return nil, err
	}
	var problems []string
	level := "warning"
	for _, c := range services {
		for _, f := range c.Snapshot.With(cloud.Fail) {
			if f.Severity == "critical" {
				level = "critical"
			}
			if f.Severity == "critical" || f.Severity == "high" {
				problems = append(problems, f.Problem)
			}
		}
		if c.Problem != "" {
			add("warning", c.Name+" could not be read", "Numbat still shows what it found before. The reason was: "+c.Problem+".", "See cloud settings", "cloud", "")
		}
	}
	if len(problems) > 0 {
		add(level, count(len(problems), "cloud setting lets in more people than it should", "cloud settings let in more people than they should"), strings.Join(problems[:min(2, len(problems))], ". ")+".", "See cloud settings", "cloud", "")
	}
	if len(waiting) > 0 {
		add("warning", count(len(waiting), "fix is waiting for approval", "fixes are waiting for approval"), some(waiting)+".", "Review", "auto-heal", "")
	}

	if quiet := silent(devices, now); len(quiet) > 0 {
		names := make([]string, 0, len(quiet))
		for _, d := range quiet {
			names = append(names, d.Hostname)
		}
		add("warning", count(len(quiet), "endpoint has stopped reporting", "endpoints have stopped reporting"),
			some(names)+". What Numbat shows for them is at least a week old.", "See endpoints", "devices", "show=quiet")
	}
	if len(devices) == 0 {
		add("warning", "No endpoints are enrolled", "Numbat cannot find anything until agents report to it.", "Deploy agents", "intune", "")
	}
	var noData, notCovered []string
	for i := range devices {
		switch devices[i].Unchecked {
		case store.UncheckedNoData, store.UncheckedOldData:
			noData = append(noData, devices[i].Hostname)
		case store.UncheckedNotCovered:
			notCovered = append(notCovered, devices[i].Hostname)
		}
	}
	if len(noData) > 0 {
		add("warning", count(len(noData), "endpoint is not fully checked for vulnerabilities", "endpoints are not fully checked for vulnerabilities"),
			some(noData)+". This server has no current data for their Linux release.", "Get the data", "vulnerabilities", "tab=data")
	}
	if len(notCovered) > 0 {
		add("warning", count(len(notCovered), "endpoint runs a system that Numbat cannot check", "endpoints run a system that Numbat cannot check"),
			some(notCovered)+". Check them for vulnerabilities another way.", "See endpoints", "devices", "show=unchecked")
	}
	if age, known := s.deps.Vuln.FeedAge(ctx, now); known && age > vuln.StaleAfter {
		add("warning", fmt.Sprintf("Vulnerability data is %d days old", int(age.Hours()/24)), "Newer vulnerabilities will not be found.", "Update it", "vulnerabilities", "tab=data")
	}

	if s.deps.BackupDir != "" {
		backups, err := store.ListBackups(s.deps.BackupDir)
		if err != nil {
			return nil, err
		}
		// The first one is made within a day, so a new server does not have any yet.
		last, err := s.deps.Audit.FirstEntryAt(ctx)
		if err != nil {
			return nil, err
		}
		if len(backups) > 0 {
			last = backups[0].MadeAt
		}
		if !last.IsZero() && now.Sub(last) > 3*24*time.Hour {
			add("warning", "The database is not being backed up", "There has been no backup for at least 3 days. The server's log says why.", "Back up now", "settings", "")
		}
	}

	channels, err := s.deps.Store.ListAlertChannels(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(channels, func(c store.AlertChannel) bool { return c.Enabled }) {
		add("warning", "Nobody is told when something goes wrong", "Add a Microsoft Teams channel or a webhook for alerts.", "Add one", "settings", "")
	} else if recent, err := s.deps.Store.ListAlertEvents(ctx, 1); err == nil && len(recent) == 1 && recent[0].Status == "failed" {
		add("warning", "The last alert did not arrive", fmt.Sprintf("%s: %s.", recent[0].ChannelName, cmp.Or(recent[0].Error, "it was refused")), "Check it", "settings", "")
	}
	slices.SortStableFunc(out, func(a, b attentionItem) int { return cmp.Compare(a.Level, b.Level) }) // critical, then warning
	return out, nil
}
