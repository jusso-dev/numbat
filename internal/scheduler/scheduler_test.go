package scheduler

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func TestSchedulerTickRecordsPostureAndDetectsAuditTampering(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatalf("seed demo: %v", err)
	}

	auditLog := audit.NewLogger(st.DB())
	_, _ = auditLog.Record(ctx, audit.RecordInput{
		ActorID:      "sys",
		ActorEmail:   "sys@southerncross.gov.au",
		ActorRole:    "system",
		Action:       "tenant.init",
		ResourceType: "tenant",
		ResourceID:   "t1",
		Outcome:      "success",
	})
	ve := vuln.NewEngine(st)
	_, _ = ve.EvaluateEstate(ctx)
	mc := m365.NewDemoConnector(st)
	_, _ = mc.Sync(ctx)
	ce := compliance.NewEngine(st, ve, mc, auditLog)
	disp := notify.NewDispatcher(st, "secret", deliver.New(nil, false))

	r := &Runner{Store: st, Vuln: ve, M365: mc, Compliance: ce, Audit: auditLog, Notify: disp}
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	if err := r.Tick(ctx, now); err != nil {
		t.Fatalf("Tick failed: %v", err)
	}

	snaps, err := st.ListPostureSnapshots(ctx, 20)
	if err != nil || len(snaps) < 6 {
		t.Fatalf("expected >= 6 snapshots after Tick, got %d (err=%v)", len(snaps), err)
	}
	apScans, err := st.ListAttackPathScans(ctx, 5)
	if err != nil || len(apScans) < 1 || apScans[0].TotalPaths < 4 {
		t.Fatalf("expected scheduler Tick to persist AttackPathScanRecord baseline, got %+v err=%v", apScans, err)
	}

	// Tamper audit row directly -> next Tick must emit audit.chain_corrupted alert!
	_, _ = st.DB().Exec(`UPDATE audit_log SET outcome = 'tampered' WHERE seq = 1`)
	if err := r.Tick(ctx, now.Add(time.Minute)); err != nil {
		t.Fatalf("Tick after tamper: %v", err)
	}
	alerts, err := st.ListAlertEvents(ctx, 10)
	if err != nil || len(alerts) == 0 || alerts[0].EventType != "audit.chain_corrupted" {
		t.Fatalf("expected audit.chain_corrupted alert, got %+v err=%v", alerts, err)
	}
}

func TestSchedulerExecutesDueScanScheduleAndAlertsOnNewCriticalDrift(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	// Configure wildcard alert channel so drift notifications are captured.
	_ = st.UpsertAlertChannel(ctx, store.AlertChannel{
		ID:         "ch-drift",
		Provider:   "teams",
		Name:       "Attack Surface Drift Teams",
		URL:        "https://drift.webhook.office.internal/hook",
		EventTypes: []string{"*"},
		Enabled:    true,
	})

	// Local test target exposing /.env (critical finding) over HTTP.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/.env" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("DB_PASS=demo\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// Seed a prior clean baseline scan run for srv.URL.
	now := time.Now().UTC()
	_ = st.SaveScanRun(ctx, &store.ScanRun{
		ID:            "baseline-clean",
		ScanType:      "owasp",
		Target:        srv.URL,
		CollectorName: "baseline",
		StartedAt:     now.Add(-2 * time.Hour),
		CompletedAt:   now.Add(-2 * time.Hour),
		Findings:      []store.ScanFinding{},
	})

	// Create a schedule already due in the past.
	_ = st.UpsertScanSchedule(ctx, store.ScanSchedule{
		ID:            "sched-due-owasp",
		Name:          "Local OWASP Drift Watch",
		ScanType:      "owasp",
		Target:        srv.URL,
		IntervalHours: 12,
		Enabled:       true,
		NextRunAt:     now.Add(-5 * time.Minute).Format(time.RFC3339),
		CreatedBy:     "admin@southerncross.gov.au",
	})

	auditLog := audit.NewLogger(st.DB())
	disp := notify.NewDispatcher(st, "secret", deliver.New(nil, false))
	r := &Runner{Store: st, Audit: auditLog, Notify: disp}

	executed, err := r.RunDueScanSchedules(ctx, now)
	if err != nil || executed != 1 {
		t.Fatalf("expected 1 due scan schedule executed, got %d err=%v", executed, err)
	}

	sc, err := st.GetScanSchedule(ctx, "sched-due-owasp")
	if err != nil || sc.LastRunAt == "" {
		t.Fatalf("expected schedule last_run_at updated, got %+v err=%v", sc, err)
	}

	alerts, err := st.ListAlertEvents(ctx, 10)
	if err != nil || len(alerts) == 0 || alerts[0].EventType != "scan.new_critical_exposure" {
		t.Fatalf("expected scan.new_critical_exposure drift alert, got %+v err=%v", alerts, err)
	}
}

func TestSchedulerExecutesDueAttackPathProfile(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	_, _ = st.SeedDemoEstate(ctx)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/.env" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("SECRET_KEY=demo\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	now := time.Now().UTC()
	prof := &store.AttackPathProfile{
		ID:               "prof-nightly-dmz",
		Name:             "Nightly DMZ Attack Path Sweep",
		Description:      "Autonomous multi-vector sweep",
		OWASPURL:         srv.URL,
		AutoRun:          true,
		IntervalHours:    12,
		MaxExposureScore: 25,
		MaxCriticalPaths: 1,
		NextRunAt:        now.Add(-5 * time.Minute).Format(time.RFC3339),
		CreatedBy:        "admin@southerncross.gov.au",
	}
	if err := st.UpsertAttackPathProfile(ctx, prof); err != nil {
		t.Fatalf("upsert profile: %v", err)
	}

	auditLog := audit.NewLogger(st.DB())
	ve := vuln.NewEngine(st)
	_, _ = ve.EvaluateEstate(ctx)
	mc := m365.NewDemoConnector(st)
	_, _ = mc.Sync(ctx)
	disp := notify.NewDispatcher(st, "secret", deliver.New(nil, false))

	// Somebody who asks only for this alert in Settings has to get it.
	if err := st.UpsertAlertChannel(ctx, store.AlertChannel{ID: "limit-only", Name: "Limits", Provider: "webhook", URL: "https://alerts.example.gov.au/hook", Enabled: true, EventTypes: []string{"attack_path.risk_gate_breached"}}); err != nil {
		t.Fatal(err)
	}
	r := &Runner{Store: st, Vuln: ve, M365: mc, Audit: auditLog, Notify: disp}
	executed, err := r.RunDueAttackPathProfiles(ctx, now)
	if err != nil || executed != 1 {
		t.Fatalf("expected 1 due attack path profile executed, got %d err=%v", executed, err)
	}

	profs, err := st.ListAttackPathProfiles(ctx)
	if err != nil {
		t.Fatalf("list profiles: %v", err)
	}
	var updated *store.AttackPathProfile
	for i := range profs {
		if profs[i].ID == "prof-nightly-dmz" {
			updated = &profs[i]
		}
	}
	if updated == nil || updated.LastRunAt == "" || updated.NextRunAt == prof.NextRunAt || updated.MaxExposureScore != 25 || updated.MaxCriticalPaths != 1 {
		t.Fatalf("expected profile last_run_at, next_run_at, and risk-appetite gates persisted, got %+v", updated)
	}
	alertEvents, _ := st.ListAlertEvents(ctx, 10)
	foundGateAlert := false
	for _, ev := range alertEvents {
		// It has to arrive under the name that Settings offers, or nobody who asked for it gets it.
		if ev.EventType == "attack_path.risk_gate_breached" && strings.Contains(ev.Title, "critical attack paths, which is over the limit") {
			foundGateAlert = true
			break
		}
	}
	if !foundGateAlert {
		t.Fatalf("expected an alert about too many critical paths, got %+v", alertEvents)
	}

	scans, err := st.ListAttackPathScans(ctx, 5)
	if err != nil || len(scans) == 0 || scans[0].TriggeredBy != "scheduler:profile:Nightly DMZ Attack Path Sweep" {
		t.Fatalf("expected scheduled AttackPathScanRecord persisted, got %+v err=%v", scans, err)
	}

	// Verify stored Attack Path tuning policy is respected by both Compliance and Scheduler.
	_ = st.SetSetting(ctx, "attack_path_policy_json", `{"include_laps_reuse_paths":false,"include_eol_paths":false,"include_spn_paths":false,"include_os_patch_sla_paths":false,"crown_jewel_tag_bonus":4,"min_risk_alert_threshold":85}`)
	ce := compliance.NewEngine(st, ve, mc, auditLog)
	tunedPosture, err := ce.Evaluate(ctx)
	if err != nil {
		t.Fatalf("compliance evaluate with tuned policy: %v", err)
	}
	if tunedPosture.AttackPathSummary == nil || tunedPosture.AttackPathSummary.TotalPaths >= scans[0].TotalPaths {
		t.Fatalf("expected tuned policy to reduce discovered attack paths from %d, got %+v", scans[0].TotalPaths, tunedPosture.AttackPathSummary)
	}
}

func TestSchedulerDispatchesAttackPathSLAAndExpiringSuppressionDigest(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	_, _ = st.SeedDemoEstate(ctx)

	now := time.Date(2026, 12, 26, 6, 30, 0, 0, time.UTC)
	_ = st.UpsertAttackPathAssignment(ctx, &store.AttackPathAssignment{
		PathID:     "AP-ENTRA-AITM-SESSION-HIJACK",
		OwnerEmail: "david.patel@southerncross.gov.au",
		Status:     "investigating",
		DueAt:      now.Add(-12 * time.Hour),
		UpdatedBy:  "claire.henderson@southerncross.gov.au",
	})
	_ = st.CreateAttackPathSuppression(ctx, &store.AttackPathSuppression{
		ID:                  "sup-expiring-soon",
		PathID:              "AP-RANSOMWARE-CFA-SYD-EXEC-LT04",
		Reason:              "Temporary legacy ERP compatibility window",
		CompensatingControl: "EDR network containment monitoring",
		ApprovedBy:          "david.patel@southerncross.gov.au",
		CreatedAt:           now.Add(-20 * 24 * time.Hour),
		ExpiresAt:           now.Add(24 * time.Hour),
	})

	disp := notify.NewDispatcher(st, "secret", deliver.New(nil, false))
	r := &Runner{Store: st, Notify: disp}

	// First check dispatches one attack_path.sla_overdue governance alert.
	r.checkAttackPathGovernanceSLAs(ctx, now)
	// Second check same UTC day must deduplicate and not emit a duplicate.
	r.checkAttackPathGovernanceSLAs(ctx, now.Add(30*time.Minute))

	events, err := st.ListAlertEvents(ctx, 20)
	if err != nil {
		t.Fatalf("ListAlertEvents: %v", err)
	}
	matches := 0
	for _, ev := range events {
		if ev.EventType == "attack_path.sla_overdue" {
			matches++
			if !strings.Contains(ev.Title, "1 attack path is overdue, and 1 accepted risk ends within 3 days") {
				t.Fatalf("unexpected governance SLA alert title: %q", ev.Title)
			}
		}
	}
	if matches != 1 {
		t.Fatalf("expected exactly 1 deduplicated attack_path.sla_overdue alert, got %d (%+v)", matches, events)
	}
}

// Microsoft 365 is read every six hours, and at once when an earlier version of Numbat judged what is there.
func TestMicrosoft365IsReadAgainWhenItIsDue(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	signIns := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/token") {
			signIns++
			w.WriteHeader(http.StatusUnauthorized) // enough to see that it was tried
		}
	}))
	defer srv.Close()
	c := m365.NewConnector(st, m365.GraphConfig{TenantID: "t", ClientID: "c", ClientSecret: "s", AuthorityURL: srv.URL, GraphBaseURL: srv.URL, DefenderBaseURL: srv.URL})
	r := &Runner{Store: st, M365: c}
	now := time.Now().UTC()
	for i, tt := range []struct {
		age   time.Duration
		rules int
		read  bool
	}{{time.Hour, m365.JudgingRules, false}, {7 * time.Hour, m365.JudgingRules, true}, {time.Hour, m365.JudgingRules - 1, true}} {
		raw, err := json.Marshal(m365.Snapshot{TenantID: "t", Mode: m365.ModeLive, Rules: tt.rules, SyncedAt: now.Add(-tt.age)})
		if err != nil {
			t.Fatal(err)
		}
		// The newest one that was saved is the one that counts.
		if err := st.SaveM365Snapshot(t.Context(), &store.M365SnapshotRecord{TenantID: "t", Mode: m365.ModeLive, SyncedAt: now.Add(time.Duration(i) * time.Minute), SnapshotJSON: string(raw)}); err != nil {
			t.Fatal(err)
		}
		signIns = 0
		r.refreshM365(t.Context(), now)
		if (signIns > 0) != tt.read {
			t.Errorf("%s old, rules %d: read again %v", tt.age, tt.rules, signIns > 0)
		}
	}
}
