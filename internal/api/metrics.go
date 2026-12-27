package api

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// handleMetrics exposes sovereign estate health, SLA breaches, audit chain integrity,
// and Auto-Heal rollout counters in Prometheus text exposition format (version 0.0.4).
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	health, err := s.health(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	posture, err := s.posture(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	vr, _ := s.deps.Audit.Status(ctx)
	jobs, _ := s.deps.Store.ListHealJobs(ctx)
	channels, _ := s.deps.Store.ListAlertChannels(ctx)
	suppressions, _ := s.deps.Store.ListAttackPathSuppressions(ctx)
	assignments, _ := s.deps.Store.ListAttackPathAssignments(ctx)

	activeSuppressions := 0
	for _, sup := range suppressions {
		if !sup.Expired {
			activeSuppressions++
		}
	}
	overdueAssignments := 0
	for _, asgn := range assignments {
		if asgn.Overdue {
			overdueAssignments++
		}
	}

	jobCounts := map[string]int{}
	for _, j := range jobs {
		jobCounts[j.Status]++
	}
	enabledChannels := 0
	for _, ch := range channels {
		if ch.Enabled {
			enabledChannels++
		}
	}

	auditValid := 0
	auditEntries := 0
	if vr != nil {
		if vr.Valid {
			auditValid = 1
		}
		auditEntries = vr.CheckedEntries
	}

	var b strings.Builder
	writeGauge := func(name, help string, val int) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %d\n", name, help, name, name, val)
	}

	writeGauge("numbat_devices_total", "Total endpoints managed by Numbat.", health.TotalDevices)
	writeGauge("numbat_devices_auto_heal_ready", "Endpoints with both local opt-in and tenant Auto-Heal permission.", health.AutoHealOptInDevices)
	if health.ScoreKnown {
		writeGauge("numbat_zero_trust_score_pct", "Aggregate Zero-Trust Estate Health percentage (0-100).", health.OverallScorePct)
	}
	b.WriteString("# HELP numbat_compliance_checks Compliance checks by framework and result.\n# TYPE numbat_compliance_checks gauge\n")
	for _, fw := range posture.Frameworks {
		for _, r := range []struct {
			result string
			n      int
		}{{"pass", fw.Passing}, {"partial", fw.Partial}, {"fail", fw.Failing}, {"not_assessed", fw.NotAssessed}} {
			fmt.Fprintf(&b, "numbat_compliance_checks{framework=%q,result=%q} %d\n", fw.FrameworkID, r.result, r.n)
		}
	}
	writeGauge("numbat_vulns_open_total", "Total open vulnerability findings across the estate.", health.OpenFindings)
	writeGauge("numbat_vulns_extreme_total", "Open findings with the highest risk.", health.ExtremeFindings)
	writeGauge("numbat_vulns_high_total", "Open High Real-Risk vulnerability findings.", health.HighFindings)
	writeGauge("numbat_vulns_kev_total", "Open findings that attackers are known to use.", health.KEVFindings)
	writeGauge("numbat_vulns_artex_total", "Open vulnerabilities used in automated attacks.", health.ArtexFindings)
	writeGauge("numbat_vulns_overdue_48h", "Open findings past Numbat's 48-hour deadline.", health.Overdue48hSLA)
	writeGauge("numbat_vulns_overdue_14d", "Open findings past Numbat's 14-day deadline.", health.Overdue14dSLA)
	writeGauge("numbat_audit_chain_valid", "Cryptographic SHA-256 audit hash-chain integrity (1=valid, 0=corrupted).", auditValid)
	writeGauge("numbat_audit_entries_total", "Total verified entries in the tamper-evident audit ledger.", auditEntries)
	writeGauge("numbat_alert_channels_enabled", "Configured and enabled Microsoft Teams or webhook alert channels.", enabledChannels)
	if posture.AttackPathSummary != nil {
		writeGauge("numbat_attack_paths_total", "Total active multi-hop attack paths discovered across endpoints, scans, and Entra ID.", posture.AttackPathSummary.TotalPaths)
		writeGauge("numbat_attack_paths_critical", "Active critical-severity attack paths.", posture.AttackPathSummary.CriticalPaths)
		writeGauge("numbat_attack_paths_high", "Active high-severity attack paths.", posture.AttackPathSummary.HighPaths)
		writeGauge("numbat_attack_path_exposure_score", "Aggregate sovereign attack-path exposure index (0-99).", posture.AttackPathSummary.AggregateExposureScore)
		writeGauge("numbat_attack_path_choke_points_total", "Ranked high-leverage choke points available to sever active paths.", posture.AttackPathSummary.TopChokePointsCount)
	}
	quickWinsCount := 0
	for _, cp := range posture.TopChokePoints {
		if cp.QuickWin {
			quickWinsCount++
		}
	}
	writeGauge("numbat_attack_path_quick_wins_total", "Immediate low-friction Quick-Win choke points ready to sever active attack paths.", quickWinsCount)
	pol := s.loadAttackPathPolicy(ctx)
	enabledVectors := 11 // these cannot be turned off
	for _, flag := range []bool{
		pol.IncludeLAPSReusePaths,
		pol.IncludeEOLPaths,
		pol.IncludeSPNPaths,
		pol.IncludeOSPatchSLAPaths,
		pol.IncludeTLSWebPaths,
		pol.IncludeHardwareStalePaths,
		pol.IncludeLANDBPaths,
		pol.IncludeAdminSprawlPaths,
		pol.IncludeShadowLANPaths,
		pol.IncludeIntuneDriftPaths,
		pol.IncludeAitMMFAPaths,
		pol.IncludeRansomwareBlindSpotPaths,
	} {
		if flag {
			enabledVectors++
		}
	}
	writeGauge("numbat_attack_path_vectors_enabled_total", "Active attack-path discovery vectors enabled in tenant policy (out of 23).", enabledVectors)
	writeGauge("numbat_attack_path_suppressions_active", "Active time-boxed attack-path risk acceptances currently in force.", activeSuppressions)
	writeGauge("numbat_attack_path_assignments_total", "Total attack paths with an assigned remediation owner and SLA target.", len(assignments))
	writeGauge("numbat_attack_path_assignments_overdue", "Assigned attack-path remediations that have passed their due SLA date.", overdueAssignments)

	fmt.Fprintf(&b, "# HELP numbat_heal_jobs_total Auto-Heal remediation jobs grouped by status.\n# TYPE numbat_heal_jobs_total gauge\n")
	statuses := make([]string, 0, len(jobCounts))
	for st := range jobCounts {
		statuses = append(statuses, st)
	}
	sort.Strings(statuses)
	for _, st := range statuses {
		fmt.Fprintf(&b, "numbat_heal_jobs_total{status=%q} %d\n", st, jobCounts[st])
	}

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}
