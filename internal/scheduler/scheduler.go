package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/scanner"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/internal/when"
)

// Runner executes periodic sovereign housekeeping inside numbat-server:
// posture snapshot capture, recurring attack surface scans with drift alerting,
// tamper-evident audit integrity verification, and SLA breach alerting.
type Runner struct {
	Store      *store.Store
	Vuln       *vuln.Engine
	M365       *m365.Connector
	Cloud      *cloud.Connector
	Compliance *compliance.Engine
	Audit      *audit.Logger
	Notify     *notify.Dispatcher
	Heal       *heal.Engine
	// OnlineFeeds lets the server download public vulnerability feeds once a day.
	BackupDir   string // empty turns off backups
	BackupKeep  int
	HistoryDays int // how long scans and alerts are kept
	OnlineFeeds bool
}

// Tick executes one deterministic maintenance cycle (called by background goroutine or unit tests).
func (r *Runner) Tick(ctx context.Context, now time.Time) error {
	// 0. Close off Auto-Heal tasks that will never report back, before posture is measured.
	if r.Heal != nil {
		if _, err := r.Heal.ReapStaleTasks(ctx); err != nil {
			log.Printf("auto-heal: closing stale tasks: %v", err)
		}
	}

	r.refreshM365(ctx, now)
	r.refreshCloud(ctx, now)
	r.refreshFeeds(ctx, now)

	// 1. Capture today's posture snapshot for executive trend graphs and check for fixes past their 48-hour deadline.
	if r.Vuln != nil && r.Compliance != nil && r.Store != nil {
		health, err := r.Vuln.ComputeEstateHealth(ctx)
		if err != nil {
			return err
		}
		posture, err := r.Compliance.Evaluate(ctx)
		if err != nil {
			return err
		}
		// A day on which no endpoint had reported yet is not a day without vulnerabilities.
		if health.ScoreKnown {
			_ = r.Store.SavePostureSnapshot(ctx, store.PostureSnapshot{
				ID:                "snap-day-" + now.UTC().Format("2006-01-02"),
				Label:             now.UTC().Format("02 Jan"),
				RecordedAt:        now.UTC(),
				ZeroTrustScorePct: health.OverallScorePct,
				OpenFindings:      health.OpenFindings,
				KEVFindings:       health.KEVFindings,
				Overdue48hSLA:     health.Overdue48hSLA,
				EssentialEightML:  posture.EssentialEightOverallML,
			})
		}

		if health.Overdue48hSLA > 0 && r.Notify != nil && !r.alreadyAlertedToday(ctx, "sla.48h_breach", now) {
			_, _ = r.Notify.Dispatch(ctx, notify.Event{
				EventType: "sla.48h_breach",
				Severity:  "high",
				Title:     urgentOverdue(health.Overdue48hSLA),
				Summary:   "Numbat allows 48 hours to fix a vulnerability when attackers are using it or its risk is critical. Open Vulnerabilities to see which are overdue.",
				Facts: map[string]string{
					"Overdue":         fmt.Sprintf("%d", health.Overdue48hSLA),
					"Used in attacks": fmt.Sprintf("%d", health.KEVFindings),
				},
				Timestamp: now,
			})
		}
	}

	// 2. Execute any enabled recurring attack-surface scan schedules and Attack Path discovery profiles that are now due.
	if r.Store != nil {
		if err := r.Store.ApplyVulnExceptions(ctx, now); err != nil {
			log.Printf("accepted risks: %v", err)
		}
		_, _ = r.RunDueScanSchedules(ctx, now)
		_, _ = r.RunDueAttackPathProfiles(ctx, now)
		r.captureAttackPathBaseline(ctx, now)
		r.checkAttackPathGovernanceSLAs(ctx, now)
	}

	// 3. Cryptographically verify the tamper-evident audit hash chain (never suppressed).
	if r.Audit != nil {
		vr, err := r.Audit.VerifyChain(ctx)
		if err == nil {
			err = r.Audit.Seal(ctx, vr)
		}
		if err != nil {
			log.Printf("audit log check: %v", err)
		}
		if vr != nil && !vr.Valid && r.Notify != nil {
			ev := notify.AuditAltered(vr.FirstCorruptedSeq, vr.FailureReason)
			ev.Timestamp = now
			_, _ = r.Notify.Dispatch(ctx, ev)
		}
	}

	r.backUp(ctx, now)

	// Remove old scans and alerts once a day.
	if r.Store != nil && r.HistoryDays > 0 {
		today := now.UTC().Format("2006-01-02")
		if lastDay, _, _ := r.Store.GetSetting(ctx, "last_history_prune_day"); lastDay != today {
			if _, err := r.Store.PruneOldHistory(ctx, r.HistoryDays, now); err != nil {
				log.Printf("remove old history: %v", err)
			} else {
				_ = r.Store.SetSetting(ctx, "last_history_prune_day", today)
			}
		}
	}
	return nil
}

// backUp copies the database once a day.
func (r *Runner) backUp(ctx context.Context, now time.Time) {
	if r.Store == nil || r.BackupDir == "" {
		return
	}
	list, err := store.ListBackups(r.BackupDir)
	if err == nil && len(list) > 0 && now.Sub(list[0].MadeAt) < 24*time.Hour {
		return
	}
	if err == nil {
		_, err = r.Store.Backup(ctx, r.BackupDir, max(r.BackupKeep, 1), now)
	}
	if err == nil {
		return
	}
	log.Printf("database backup: %v", err)
	if r.Notify != nil && !r.alreadyAlertedToday(ctx, "backup.failed", now) {
		_, _ = r.Notify.Dispatch(ctx, notify.Event{
			EventType: "backup.failed", Severity: "high", Title: "The database could not be backed up", Summary: err.Error(), Timestamp: now,
		})
	}
}

const feedRefreshInterval = 24 * time.Hour

// refreshFeeds keeps vulnerability data current. An isolated server cannot do that for itself, so it
// reminds someone to carry a new dataset across.
func (r *Runner) refreshFeeds(ctx context.Context, now time.Time) {
	if r.Vuln == nil {
		return
	}
	age, known := r.Vuln.FeedAge(ctx, now)
	if r.OnlineFeeds && (!known || age > feedRefreshInterval) {
		// The download outlives this tick.
		err := r.Vuln.StartOnlineSync(context.WithoutCancel(ctx), func(_ *feeds.Dataset, err error) {
			if err != nil {
				log.Printf("vulnerability feeds: %v", err)
			}
		})
		if err != nil && !errors.Is(err, vuln.ErrSyncRunning) && !errors.Is(err, vuln.ErrSampleEstate) {
			log.Printf("vulnerability feeds: %v", err)
		}
	}
	if known && age > vuln.StaleAfter && r.Notify != nil && !r.alreadyAlertedToday(ctx, "vuln.feeds_stale", now) {
		_, _ = r.Notify.Dispatch(ctx, notify.Event{
			EventType: "vuln.feeds_stale",
			Severity:  "medium",
			Title:     "Vulnerability data is out of date",
			Summary:   fmt.Sprintf("Numbat's vulnerability data is %d days old, so newer vulnerabilities will not be found. Turn on NUMBAT_ONLINE_FEEDS, or import a new dataset made with numbat-feeds.", int(age.Hours()/24)),
			Timestamp: now,
		})
	}
}

const m365RefreshInterval = 6 * time.Hour

// refreshM365 keeps the Microsoft 365 snapshot current. One that an earlier version of Numbat judged is not. A failure keeps the last good snapshot and raises
// one alert a day, so an expired client secret is noticed before the data goes stale.
func (r *Runner) refreshM365(ctx context.Context, now time.Time) {
	if r.M365 == nil || !r.M365.Live() {
		return
	}
	if snap, err := r.M365.Latest(ctx); err == nil && snap.Mode == m365.ModeLive && snap.Rules == m365.JudgingRules && now.Sub(snap.SyncedAt) < m365RefreshInterval {
		return
	}
	_, err := r.M365.Sync(ctx)
	if err == nil {
		return
	}
	log.Printf("microsoft 365 sync: %v", err)
	if r.Notify != nil && !r.alreadyAlertedToday(ctx, "m365.sync_failed", now) {
		_, _ = r.Notify.Dispatch(ctx, notify.Event{
			EventType: "m365.sync_failed",
			Severity:  "high",
			Title:     "Microsoft 365 sync failed",
			Summary:   "Numbat could not read Microsoft 365, so it is still showing the last good snapshot. Error: " + err.Error(),
			Timestamp: now,
		})
	}
}

// refreshCloud reads the cloud services every few hours. A failure keeps what was found before, and raises one alert a day.
func (r *Runner) refreshCloud(ctx context.Context, now time.Time) {
	if r.Cloud == nil || !r.Cloud.Live() {
		return
	}
	err := r.Cloud.Refresh(ctx, now, m365RefreshInterval)
	if err == nil {
		return
	}
	log.Printf("cloud services: %v", err)
	if r.Notify != nil && !r.alreadyAlertedToday(ctx, "cloud.read_failed", now) {
		_, _ = r.Notify.Dispatch(ctx, notify.Event{
			EventType: "cloud.read_failed", Severity: "high", Title: "Numbat could not read all of your cloud services",
			Summary: "For what it could not read, it shows what it found before, or that it is not known. The reason was: " + err.Error() + ".", Timestamp: now,
		})
	}
}

// RunDueScanSchedules inspects all enabled recurring scan schedules and runs those whose next_run_at <= now.
func (r *Runner) RunDueScanSchedules(ctx context.Context, now time.Time) (int, error) {
	schedules, err := r.Store.ListScanSchedules(ctx)
	if err != nil {
		return 0, err
	}
	executed := 0
	for _, sc := range schedules {
		if !sc.Enabled {
			continue
		}
		if sc.NextRunAt != "" {
			nextAt, err := time.Parse(time.RFC3339, sc.NextRunAt)
			if err == nil && nextAt.After(now.UTC()) {
				continue
			}
		}
		if _, _, err := r.ExecuteScanSchedule(ctx, sc, now); err == nil {
			executed++
		}
	}
	return executed, nil
}

// ExecuteScanSchedule executes a single recurring scan schedule, persists results, updates schedule timestamps,
// records a tamper-evident audit entry, and dispatches drift alerts for new critical or high exposures.
func (r *Runner) ExecuteScanSchedule(ctx context.Context, sc store.ScanSchedule, now time.Time) (*store.ScanRun, *scanner.ScanDiff, error) {
	if r.Store == nil {
		return nil, nil, fmt.Errorf("store required to execute scan schedule")
	}
	scanCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	run, diff, err := scanner.Perform(scanCtx, r.Store, scanner.Request{Kind: sc.ScanType, Target: sc.Target, Collector: "numbat-scheduler"})
	if err := r.finishSchedule(ctx, sc, err, now); err != nil {
		return nil, nil, err
	}

	if r.Audit != nil {
		_, _ = r.Audit.Record(ctx, audit.RecordInput{
			ActorID:      "scheduler",
			ActorEmail:   "scheduler@numbat.local",
			ActorRole:    "system",
			Action:       "scan.schedule.executed",
			ResourceType: "scan_schedule",
			ResourceID:   sc.ID,
			Outcome:      "success",
			Details: map[string]any{
				"schedule_name": sc.Name,
				"scan_type":     sc.ScanType,
				"target":        sc.Target,
				"scan_run_id":   run.ID,
				"findings":      len(run.Findings),
			},
		})
	}

	if diff != nil && r.Notify != nil {
		var worst []string
		for _, f := range diff.NewFindings {
			if f.Severity == "critical" || f.Severity == "high" {
				worst = append(worst, f.Title)
			}
		}
		if len(worst) > 0 {
			_, _ = r.Notify.Dispatch(ctx, notify.Event{
				EventType: "scan.new_critical_exposure",
				Severity:  "critical",
				Title:     fmt.Sprintf("A scan found something new on %s", sc.Target),
				Summary:   strings.Join(worst, ". ") + ".",
				Facts:     map[string]string{"Target": sc.Target, "Schedule": sc.Name, "New high or critical": fmt.Sprint(len(worst))},
				Timestamp: now,
			})
		}
	}

	return run, diff, nil
}

// finishSchedule sets when a schedule runs next, whether or not it worked. Without that, a target that has gone
// away would be tried every minute. The first failure is worth an alert, because results on show are now old.
func (r *Runner) finishSchedule(ctx context.Context, sc store.ScanSchedule, failure error, now time.Time) error {
	if sc.IntervalHours <= 0 {
		sc.IntervalHours = 24
	}
	failedBefore := sc.LastError != ""
	sc.LastError = ""
	if failure != nil {
		sc.LastError = failure.Error()
	}
	sc.LastRunAt = now.UTC().Format(time.RFC3339)
	sc.NextRunAt = now.UTC().Add(time.Duration(sc.IntervalHours) * time.Hour).Format(time.RFC3339)
	if err := r.Store.UpsertScanSchedule(ctx, sc); err != nil {
		return errors.Join(failure, err)
	}
	if failure == nil {
		return nil
	}
	if r.Audit != nil {
		_, _ = r.Audit.Record(ctx, audit.RecordInput{
			ActorID: "scheduler", ActorEmail: "scheduler@numbat.local", ActorRole: "system",
			Action: "scan.schedule.executed", ResourceType: "scan_schedule", ResourceID: sc.ID, Outcome: "failed",
			Details: map[string]any{"schedule_name": sc.Name, "scan_type": sc.ScanType, "target": sc.Target, "error": sc.LastError},
		})
	}
	if r.Notify != nil && !failedBefore {
		_, _ = r.Notify.Dispatch(ctx, notify.Event{
			EventType: "scan.schedule_failed",
			Severity:  "high",
			Title:     "A scheduled scan could not run: " + sc.Name,
			Summary:   fmt.Sprintf("Numbat could not scan %s, so its results are from an earlier scan. The reason was: %s.", sc.Target, sc.LastError),
			Facts:     map[string]string{"Target": sc.Target, "Next try": when.Time(now.Add(time.Duration(sc.IntervalHours) * time.Hour))},
			Timestamp: now,
		})
	}
	return failure
}

// RunDueAttackPathProfiles executes any saved Attack Path discovery profiles enabled for autonomous scheduling whose next_run_at <= now.
func (r *Runner) RunDueAttackPathProfiles(ctx context.Context, now time.Time) (int, error) {
	profiles, err := r.Store.ListAttackPathProfiles(ctx)
	if err != nil {
		return 0, err
	}
	executed := 0
	for _, prof := range profiles {
		if !prof.AutoRun {
			continue
		}
		if prof.NextRunAt != "" {
			nextAt, err := time.Parse(time.RFC3339, prof.NextRunAt)
			if err == nil && nextAt.After(now.UTC()) {
				continue
			}
		}
		if err := r.executeAttackPathProfile(ctx, prof, now); err == nil {
			executed++
		}
	}
	return executed, nil
}

func (r *Runner) executeAttackPathProfile(ctx context.Context, prof store.AttackPathProfile, now time.Time) error {
	scanCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	targets := []string{"profile:" + prof.Name}
	for _, scan := range []scanner.Request{
		{Kind: "external", Target: prof.ExternalTarget, SkipDNS: prof.SkipDNS},
		{Kind: "lan", Target: prof.LANCIDR},
		{Kind: "owasp", Target: prof.OWASPURL},
	} {
		if scan.Target == "" {
			continue
		}
		scan.Collector = "numbat-scheduler"
		note := scan.Kind + ":" + scan.Target
		if _, _, err := scanner.Perform(scanCtx, r.Store, scan); err != nil {
			note += " (failed)"
		}
		targets = append(targets, note)
	}
	if prof.SyncM365 && r.M365 != nil {
		if _, err := r.M365.Sync(ctx); err != nil {
			targets = append(targets, "m365:sync-failed")
		} else {
			targets = append(targets, "m365:sync")
		}
	}
	if r.Vuln != nil {
		_, _ = r.Vuln.EvaluateEstate(ctx)
	}

	devices, _ := r.Store.ListDevices(ctx, true)
	findings, _ := r.Store.ListVulnFindings(ctx, "", "", "", false)
	scans, _ := r.Store.LatestScanRuns(ctx)
	var snap *m365.Snapshot
	if r.M365 != nil {
		snap, _ = r.M365.Latest(ctx)
	}
	orgName, _, _ := r.Store.GetSetting(ctx, "organisation_name")
	supIDs := r.activeSuppressedPathIDs(ctx)

	prevHistory, _ := r.Store.ListAttackPathScans(ctx, 1)
	prevIDs := map[string]bool{}
	if len(prevHistory) > 0 {
		for _, id := range prevHistory[0].PathIDs {
			prevIDs[id] = true
		}
	}

	pol := r.loadAttackPathPolicy(ctx)
	res := attackpath.Analyze(attackpath.Input{
		OrganisationName:  orgName,
		Devices:           devices,
		Findings:          findings,
		Scans:             scans,
		M365:              snap,
		SuppressedPathIDs: supIDs,
		Policy:            &pol,
	})
	curIDs := make([]string, 0, len(res.Paths))
	newCritical := 0
	for _, p := range res.Paths {
		curIDs = append(curIDs, p.ID)
		if len(prevHistory) > 0 && !prevIDs[p.ID] && (p.Severity == "critical" || p.RiskScore >= pol.MinRiskAlertThreshold) {
			newCritical++
		}
	}

	_ = r.Store.SaveAttackPathScan(ctx, &store.AttackPathScanRecord{
		TriggeredBy:      "scheduler:profile:" + prof.Name,
		Targets:          targets,
		TotalPaths:       res.Summary.TotalPaths,
		CriticalPaths:    res.Summary.CriticalPaths,
		HighPaths:        res.Summary.HighPaths,
		ChokePointsCount: res.Summary.TopChokePointsCount,
		ExposureScore:    res.Summary.AggregateExposureScore,
		PathIDs:          curIDs,
		CreatedAt:        now.UTC(),
	})

	if prof.IntervalHours <= 0 {
		prof.IntervalHours = 24
	}
	prof.LastRunAt = now.UTC().Format(time.RFC3339)
	prof.NextRunAt = now.UTC().Add(time.Duration(prof.IntervalHours) * time.Hour).Format(time.RFC3339)
	_ = r.Store.UpsertAttackPathProfile(ctx, &prof)

	gateBreached := (prof.MaxExposureScore > 0 && res.Summary.AggregateExposureScore > prof.MaxExposureScore) ||
		(prof.MaxCriticalPaths > 0 && res.Summary.CriticalPaths > prof.MaxCriticalPaths)

	if r.Audit != nil {
		_, _ = r.Audit.Record(ctx, audit.RecordInput{
			ActorID:      "scheduler",
			ActorEmail:   "scheduler@numbat.local",
			ActorRole:    "system",
			Action:       "attack_paths.profile.scheduled_run",
			ResourceType: "attack_path_profile",
			ResourceID:   prof.ID,
			Outcome:      "success",
			Details: map[string]any{
				"profile_name":       prof.Name,
				"targets":            targets,
				"total_paths":        res.Summary.TotalPaths,
				"critical_paths":     res.Summary.CriticalPaths,
				"exposure_score":     res.Summary.AggregateExposureScore,
				"max_exposure_score": prof.MaxExposureScore,
				"max_critical_paths": prof.MaxCriticalPaths,
				"gate_breached":      gateBreached,
			},
		})
	}

	// These are two kinds of alert, because people choose which of them each channel gets.
	if r.Notify != nil {
		var alerts []notify.Event
		if gateBreached {
			alerts = append(alerts, notify.OverTheLimit(prof.Name, res.Summary.CriticalPaths, prof.MaxCriticalPaths, res.Summary.AggregateExposureScore, prof.MaxExposureScore))
		}
		if newCritical > 0 {
			alerts = append(alerts, notify.NewCriticalPaths(newCritical, res.Summary.CriticalPaths, res.Summary.TotalPaths, fmt.Sprintf("the scheduled check %q", prof.Name)))
		}
		for _, ev := range alerts {
			ev.Timestamp = now
			_, _ = r.Notify.Dispatch(ctx, ev)
		}
	}
	return nil
}

func (r *Runner) activeSuppressedPathIDs(ctx context.Context) []string {
	sups, err := r.Store.ListAttackPathSuppressions(ctx)
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(sups))
	for _, s := range sups {
		if !s.Expired {
			ids = append(ids, s.PathID)
		}
	}
	return ids
}

func (r *Runner) loadAttackPathPolicy(ctx context.Context) attackpath.Policy {
	raw, ok, err := r.Store.GetSetting(ctx, "attack_path_policy_json")
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return attackpath.DefaultPolicy()
	}
	pol := attackpath.DefaultPolicy()
	if err := json.Unmarshal([]byte(raw), &pol); err != nil {
		return attackpath.DefaultPolicy()
	}
	return attackpath.NormalizePolicy(&pol)
}

func (r *Runner) captureAttackPathBaseline(ctx context.Context, now time.Time) {
	devices, err := r.Store.ListDevices(ctx, true)
	if err != nil || len(devices) == 0 {
		return
	}
	findings, _ := r.Store.ListVulnFindings(ctx, "", "", "", false)
	scans, _ := r.Store.LatestScanRuns(ctx)
	var snap *m365.Snapshot
	if r.M365 != nil {
		snap, _ = r.M365.Latest(ctx)
	}
	orgName, _, _ := r.Store.GetSetting(ctx, "organisation_name")
	pol := r.loadAttackPathPolicy(ctx)
	res := attackpath.Analyze(attackpath.Input{
		OrganisationName:  orgName,
		Devices:           devices,
		Findings:          findings,
		Scans:             scans,
		M365:              snap,
		SuppressedPathIDs: r.activeSuppressedPathIDs(ctx),
		Policy:            &pol,
	})

	prevHistory, _ := r.Store.ListAttackPathScans(ctx, 1)
	prevIDs := map[string]bool{}
	sameDay := false
	if len(prevHistory) > 0 {
		for _, id := range prevHistory[0].PathIDs {
			prevIDs[id] = true
		}
		sameDay = prevHistory[0].CreatedAt.UTC().Format("2006-01-02") == now.UTC().Format("2006-01-02")
	}

	curIDs := make([]string, 0, len(res.Paths))
	newCritical := 0
	changed := len(prevHistory) == 0 || len(prevHistory[0].PathIDs) != len(res.Paths)
	for _, p := range res.Paths {
		curIDs = append(curIDs, p.ID)
		if len(prevHistory) > 0 && !prevIDs[p.ID] {
			changed = true
			if p.Severity == "critical" || p.RiskScore >= pol.MinRiskAlertThreshold {
				newCritical++
			}
		}
	}

	if !sameDay || changed {
		_ = r.Store.SaveAttackPathScan(ctx, &store.AttackPathScanRecord{
			TriggeredBy:      "scheduler@numbat.local",
			Targets:          []string{"scheduled_estate_graph"},
			TotalPaths:       res.Summary.TotalPaths,
			CriticalPaths:    res.Summary.CriticalPaths,
			HighPaths:        res.Summary.HighPaths,
			ChokePointsCount: res.Summary.TopChokePointsCount,
			ExposureScore:    res.Summary.AggregateExposureScore,
			PathIDs:          curIDs,
			CreatedAt:        now.UTC(),
		})
	}

	if newCritical > 0 && r.Notify != nil {
		ev := notify.NewCriticalPaths(newCritical, res.Summary.CriticalPaths, res.Summary.TotalPaths, "the daily check")
		ev.Timestamp = now
		_, _ = r.Notify.Dispatch(ctx, ev)
	}
}

func (r *Runner) checkAttackPathGovernanceSLAs(ctx context.Context, now time.Time) {
	if r.Store == nil || r.Notify == nil {
		return
	}
	assignments, _ := r.Store.ListAttackPathAssignments(ctx)
	overdueCount := 0
	ownerSet := map[string]bool{}
	for _, a := range assignments {
		if strings.EqualFold(a.Status, "verified") {
			continue
		}
		if a.DueAt.Before(now.UTC()) {
			overdueCount++
			if strings.TrimSpace(a.OwnerEmail) != "" {
				ownerSet[a.OwnerEmail] = true
			}
		}
	}

	suppressions, _ := r.Store.ListAttackPathSuppressions(ctx)
	expiringSoon := 0
	cutoff := now.UTC().Add(72 * time.Hour)
	for _, s := range suppressions {
		if s.ExpiresAt.After(now.UTC()) && !s.ExpiresAt.After(cutoff) {
			expiringSoon++
		}
	}

	if overdueCount == 0 && expiringSoon == 0 {
		return
	}
	if r.alreadyAlertedToday(ctx, "attack_path.sla_overdue", now) {
		return
	}

	owners := make([]string, 0, len(ownerSet))
	for o := range ownerSet {
		owners = append(owners, o)
	}
	slices.Sort(owners)
	ev := notify.PathsNeedAttention(overdueCount, expiringSoon, owners)
	ev.Timestamp = now
	_, _ = r.Notify.Dispatch(ctx, ev)
}

func (r *Runner) alreadyAlertedToday(ctx context.Context, eventType string, now time.Time) bool {
	if r.Store == nil {
		return false
	}
	day := now.UTC().Format("2006-01-02")
	recent, err := r.Store.ListAlertEvents(ctx, 25)
	if err != nil {
		return false
	}
	for _, ev := range recent {
		if ev.EventType == eventType && ev.CreatedAt.UTC().Format("2006-01-02") == day {
			return true
		}
	}
	return false
}

// Start runs Tick on a background ticker until ctx is cancelled.
func (r *Runner) Start(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	go func() {
		// The first run is soon after starting, so a new server has a backup and current data early on.
		select {
		case <-ctx.Done():
			return
		case t := <-time.After(min(time.Minute, interval)):
			_ = r.Tick(ctx, t)
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case t := <-ticker.C:
				_ = r.Tick(ctx, t)
			}
		}
	}()
}

// urgentOverdue is the title of the daily alert about late fixes.
func urgentOverdue(n int) string {
	if n == 1 {
		return "1 urgent fix past the 48-hour deadline"
	}
	return fmt.Sprintf("%d urgent fixes past the 48-hour deadline", n)
}
