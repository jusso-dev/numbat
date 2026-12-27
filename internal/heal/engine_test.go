package heal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestMaintenanceWindowOvernightSydney(t *testing.T) {
	mw := &store.MaintenanceWindow{
		Name:      "Sydney Night Window",
		Timezone:  "Australia/Sydney",
		Days:      []string{"Tue", "Thu"},
		StartHour: 22,
		EndHour:   5,
		Enabled:   true,
	}
	loc, err := time.LoadLocation("Australia/Sydney")
	if err != nil {
		t.Fatalf("load Australia/Sydney: %v", err)
	}

	// Tuesday 23:15 local -> inside window.
	tueNight := time.Date(2026, 12, 29, 23, 15, 0, 0, loc)
	if !IsWithinMaintenanceWindow(mw, tueNight) {
		t.Fatal("expected Tue 23:15 Sydney to be inside maintenance window")
	}

	// Wednesday 02:30 local (continuation of Tuesday night window) -> inside window.
	wedEarly := time.Date(2026, 12, 30, 2, 30, 0, 0, loc)
	if !IsWithinMaintenanceWindow(mw, wedEarly) {
		t.Fatal("expected Wed 02:30 Sydney (overnight from Tue) to be inside window")
	}

	// Tuesday 14:00 local -> outside window, next open should be Tuesday 22:00 Sydney.
	tueAfternoon := time.Date(2026, 12, 29, 14, 0, 0, 0, loc)
	if IsWithinMaintenanceWindow(mw, tueAfternoon) {
		t.Fatal("expected Tue 14:00 Sydney to be outside maintenance window")
	}
	nextOpen, ok := NextWindowOpensAt(mw, tueAfternoon)
	if !ok || nextOpen.In(loc).Hour() != 22 || nextOpen.In(loc).Day() != 29 {
		t.Fatalf("expected next open Tue 29 Dec 22:00 Sydney, got %v (ok=%v)", nextOpen.In(loc), ok)
	}
}

func TestAutoHealLifecycleDryRunApprovalRingsAndPSAFailure(t *testing.T) {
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
	kp, err := st.EnsureSigningKeyPair(ctx)
	if err != nil {
		t.Fatalf("ensure keys: %v", err)
	}

	// Spin up a mock Jira webhook server to verify real failure ticket delivery.
	webhookHits := 0
	mockPSA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookHits++
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"key":"SECOPS-991"}`))
	}))
	defer mockPSA.Close()

	_ = st.UpsertPSAConfig(ctx, store.PSAConfig{
		ID:                  "psa-jira-test",
		Provider:            "jira",
		Name:                "Live Test Jira",
		URL:                 mockPSA.URL,
		ProjectKey:          "SECOPS",
		Enabled:             true,
		AutoCreateOnFailure: true,
	})

	psaClient := NewPSAClient(st, deliver.New(&http.Transport{}, true))
	eng := NewEngine(st, auditLog, psaClient, kp)

	operator := &auth.Principal{ID: "u-op", Email: "liam@southerncross.gov.au", Role: auth.RoleOperator}
	approver := &auth.Principal{ID: "u-ap", Email: "david@southerncross.gov.au", Role: auth.RoleApprover}

	install(t, st, "dev-mel-ws-03", protocol.SoftwareItem{Name: "Google Chrome", Version: "128.0.1", WingetID: "Google.Chrome"})
	install(t, st, "dev-syd-ws-02", protocol.SoftwareItem{Name: "7-Zip", Version: "24.01", WingetID: "7zip.7zip"})

	// 1. Dry-Run plan creates signed preview manifests without touching endpoints.
	dryJob, err := eng.CreateJob(ctx, operator, CreateJobInput{
		ActionType:  protocol.ActionWingetUpgrade,
		PackageID:   "Google.Chrome",
		PackageName: "Google Chrome",
		DryRun:      true,
	})
	if err != nil {
		t.Fatalf("CreateJob dry-run failed: %v", err)
	}
	if dryJob.Status != "dry_run_planned" {
		t.Fatalf("expected dry_run_planned, got %s", dryJob.Status)
	}
	foundReadOnlySkip := false
	for _, task := range dryJob.Tasks {
		if task.Status == "skipped_readonly" {
			foundReadOnlySkip = true
		}
		if task.Status == "dry_run_ready" {
			var m protocol.SignedTaskManifest
			if err := json.Unmarshal([]byte(task.ManifestJSON), &m); err != nil {
				t.Fatalf("unmarshal signed dry-run manifest: %v", err)
			}
			if err := protocol.VerifyTask(&m, kp.PublicKey, time.Now().UTC()); err != nil {
				t.Fatalf("dry-run manifest signature invalid: %v", err)
			}
		}
	}
	if !foundReadOnlySkip {
		t.Fatal("expected read-only Windows endpoint (MEL-OPS-WS09) to be marked skipped_readonly")
	}

	// 2. Real job requires approval, starts in Canary ring only.
	liveJob, err := eng.CreateJob(ctx, operator, CreateJobInput{
		ActionType:               protocol.ActionWingetUpgrade,
		PackageID:                "7zip.7zip",
		PackageName:              "7-Zip",
		TargetVersion:            "24.09",
		CVEID:                    "CVE-2025-0411",
		DryRun:                   false,
		RespectMaintenanceWindow: false,
		FailureThresholdPct:      25,
	})
	if err != nil {
		t.Fatalf("CreateJob live failed: %v", err)
	}
	if liveJob.Status != "pending_approval" || liveJob.CurrentRing != protocol.RingCanary {
		t.Fatalf("expected pending_approval starting in canary ring, got status=%s ring=%s", liveJob.Status, liveJob.CurrentRing)
	}

	// Operator cannot approve.
	if _, err := eng.ApproveJob(ctx, operator, liveJob.ID, ApprovalInput{Reason: "self approve", OutsideWindow: false}); err == nil {
		t.Fatal("operator role must not be permitted to approve")
	}

	// Approver approves -> only Canary tasks become queued and signed.
	approved, err := eng.ApproveJob(ctx, approver, liveJob.ID, ApprovalInput{Reason: "Approved for 48h Essential Eight KEV SLA", OutsideWindow: true})
	if err != nil {
		t.Fatalf("ApproveJob failed: %v", err)
	}
	if approved.ApprovalStatus != "approved" {
		t.Fatalf("expected approved status, got %s", approved.ApprovalStatus)
	}

	canaryTasks := 0
	for _, task := range approved.Tasks {
		if task.Ring == protocol.RingCanary && task.Status == "queued" {
			canaryTasks++
			// Poll as that agent and verify Ed25519 signature.
			manifests, err := eng.PollSignedTasksForDevice(ctx, task.DeviceID)
			if err != nil || len(manifests) != 1 {
				t.Fatalf("agent poll failed for %s: len=%d err=%v", task.DeviceID, len(manifests), err)
			}
			if err := protocol.VerifyTask(&manifests[0], kp.PublicKey, time.Now().UTC()); err != nil {
				t.Fatalf("agent Ed25519 verification failed: %v", err)
			}
			// Report success on Canary endpoints.
			if _, _, err := eng.RecordTaskResult(ctx, protocol.TaskResultRequest{
				TaskID:      task.ID,
				JobID:       approved.ID,
				DeviceID:    task.DeviceID,
				Status:      "succeeded",
				ExitCode:    0,
				Output:      "Successfully upgraded 7zip.7zip to 24.09",
				CompletedAt: time.Now().UTC(),
			}); err != nil {
				t.Fatalf("RecordTaskResult canary success failed: %v", err)
			}
			if _, err := eng.PromoteRing(ctx, operator, approved.ID); err == nil {
				t.Fatal("the next group was started before this endpoint's inventory showed the change")
			}
			if err := eng.SimulateEndpointChange(ctx, approved, task.DeviceID); err != nil {
				t.Fatal(err)
			}
			if err := eng.VerifyRemediations(ctx, task.DeviceID); err != nil {
				t.Fatal(err)
			}
		}
	}
	if canaryTasks == 0 {
		t.Fatal("expected at least 1 queued Canary task")
	}

	// 3. Promote to Pilot ring -> simulate failure on a Pilot device -> verify auto-halt + PSA ticket creation!
	promoted, err := eng.PromoteRing(ctx, operator, approved.ID)
	if err != nil {
		t.Fatalf("PromoteRing to pilot failed: %v", err)
	}
	if promoted.CurrentRing != protocol.RingPilot {
		t.Fatalf("expected pilot ring after promotion, got %s", promoted.CurrentRing)
	}

	var failedPilotTask store.HealTask
	for _, task := range promoted.Tasks {
		if task.Ring == protocol.RingPilot && task.Status == "queued" {
			failedPilotTask = task
			break
		}
	}
	if failedPilotTask.ID == "" {
		t.Fatal("expected queued Pilot task")
	}

	collect(t, eng, failedPilotTask.DeviceID)
	updatedJob, tickets, err := eng.RecordTaskResult(ctx, protocol.TaskResultRequest{
		TaskID:       failedPilotTask.ID,
		JobID:        promoted.ID,
		DeviceID:     failedPilotTask.DeviceID,
		Status:       "failed",
		ExitCode:     1603,
		ErrorMessage: "MSI installer locked by running application",
		CompletedAt:  time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("RecordTaskResult failure: %v", err)
	}
	if updatedJob.Status != "halted" {
		t.Fatalf("expected job to auto-halt when failure rate exceeds threshold, got %s", updatedJob.Status)
	}
	if len(tickets) == 0 || webhookHits != 0 {
		t.Fatalf("a ticket should be queued, without holding up the agent's report: tickets=%d hits=%d", len(tickets), webhookHits)
	}
	if err := psaClient.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	raised, _ := st.ListPSATickets(ctx)
	numbered := 0
	for _, ticket := range raised {
		if ticket.ConfigID == "psa-jira-test" && ticket.Delivery.Status == deliver.Delivered && ticket.ExternalRef == "SECOPS-991" {
			numbered++
		}
		if ticket.ConfigID == "psa-jira-secops" && ticket.ExternalRef != "" {
			t.Fatalf("a ticket nobody created has a number: %+v", ticket)
		}
	}
	if webhookHits == 0 || numbered != webhookHits {
		t.Fatalf("%d tickets created, and %d have the number Jira gave them", webhookHits, numbered)
	}
	if !strings.Contains(tickets[0].Title, "Auto-Heal failed: ") {
		t.Fatalf("unexpected PSA ticket title: %s", tickets[0].Title)
	}

	// Verify audit chain remained intact across all Auto-Heal events.
	vr, err := auditLog.VerifyChain(ctx)
	if err != nil || !vr.Valid || vr.CheckedEntries < 4 {
		t.Fatalf("audit chain verification failed: %+v err=%v", vr, err)
	}
}

func TestClosedLoopRemediationUpdatesDevicePostureAndSoftware(t *testing.T) {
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
	kp, _ := st.EnsureSigningKeyPair(ctx)
	eng := NewEngine(st, auditLog, NewPSAClient(st, deliver.New(nil, false)), kp)

	op := &auth.Principal{ID: "op", Email: "op@southerncross.gov.au", Role: auth.RoleOperator}
	ap := &auth.Principal{ID: "ap", Email: "ap@southerncross.gov.au", Role: auth.RoleApprover}

	// Execute disable_smbv1 benchmark hardening on CBR-EDGE-IIS01.
	job, err := eng.CreateJob(ctx, op, CreateJobInput{
		ActionType:     protocol.ActionBenchmarkFix,
		BenchmarkFixID: "disable_smbv1",
		DeviceIDs:      []string{"dev-cbr-srv-01"},
		DryRun:         false,
	})
	if err != nil {
		t.Fatalf("create benchmark job: %v", err)
	}
	approved, err := eng.ApproveJob(ctx, ap, job.ID, ApprovalInput{Reason: "Approved SMBv1 fix", OutsideWindow: true})
	if err != nil {
		t.Fatalf("approve benchmark job: %v", err)
	}
	collect(t, eng, "dev-cbr-srv-01")
	_, _, err = eng.RecordTaskResult(ctx, protocol.TaskResultRequest{
		TaskID:      approved.Tasks[0].ID,
		JobID:       approved.ID,
		DeviceID:    "dev-cbr-srv-01",
		Status:      "succeeded",
		ExitCode:    0,
		Output:      "SMBv1 disabled",
		CompletedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("record task result: %v", err)
	}

	// An agent saying "succeeded" is a claim. Posture must not move until inventory shows the change.
	dev, err := st.GetDevice(ctx, "dev-cbr-srv-01")
	if err != nil {
		t.Fatalf("get device: %v", err)
	}
	if dev.SecurityPosture.SMBv1Disabled {
		t.Fatal("a success report alone must not change recorded posture")
	}
	if got, _ := st.GetHealTask(ctx, approved.Tasks[0].ID); got.VerificationStatus != VerificationPending {
		t.Fatalf("expected verification to be pending, got %q", got.VerificationStatus)
	}
	confirm(t, st, eng, approved, "dev-cbr-srv-01")
	if got, _ := st.GetHealTask(ctx, approved.Tasks[0].ID); got.VerificationStatus != VerificationVerified {
		t.Fatalf("expected fresh inventory to verify the fix, got %q (%s)", got.VerificationStatus, got.VerificationDetail)
	}

	// Execute enable_controlled_folder_access on SYD-EXEC-LT04 (dev-syd-ws-02) and verify closed-loop posture update.
	cfaJob, err := eng.CreateJob(ctx, op, CreateJobInput{
		ActionType:     protocol.ActionBenchmarkFix,
		BenchmarkFixID: "enable_controlled_folder_access",
		DeviceIDs:      []string{"dev-syd-ws-02"},
		DryRun:         false,
	})
	if err != nil {
		t.Fatalf("create CFA benchmark job: %v", err)
	}
	approvedCFA, err := eng.ApproveJob(ctx, ap, cfaJob.ID, ApprovalInput{Reason: "Approved Controlled Folder Access hardening", OutsideWindow: true})
	if err != nil {
		t.Fatalf("approve CFA benchmark job: %v", err)
	}
	collect(t, eng, "dev-syd-ws-02")
	if _, _, err := eng.RecordTaskResult(ctx, protocol.TaskResultRequest{
		TaskID:      approvedCFA.Tasks[0].ID,
		JobID:       approvedCFA.ID,
		DeviceID:    "dev-syd-ws-02",
		Status:      "succeeded",
		ExitCode:    0,
		Output:      "Controlled Folder Access enabled",
		CompletedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("record CFA task result: %v", err)
	}
	confirm(t, st, eng, approvedCFA, "dev-syd-ws-02")
	devSyd, err := st.GetDevice(ctx, "dev-syd-ws-02")
	if err != nil {
		t.Fatalf("get dev-syd-ws-02: %v", err)
	}
	if !devSyd.SecurityPosture.ControlledFolderAccess {
		t.Fatal("expected closed-loop benchmark remediation to mark ControlledFolderAccess=true on dev-syd-ws-02")
	}

	// Verify curated catalogues remain complete and valid.
	if pkgs := WingetCatalogue(); len(pkgs) < 20 {
		t.Fatalf("expected at least 20 curated Winget packages, got %d", len(pkgs))
	}
	if fixes := BenchmarkFixCatalogue(); len(fixes) < 8 {
		t.Fatalf("expected at least 8 allowlisted benchmark fixes, got %d", len(fixes))
	} else {
		for _, fix := range fixes {
			if _, ok := LookupBenchmarkFix(fix.ID); !ok || strings.TrimSpace(fix.CommandPreview) == "" {
				t.Fatalf("benchmark fix %+v missing lookup or command preview", fix)
			}
		}
	}
}

func TestPreflightEvaluatesEligibilityAndReadOnlyWithoutPersistingJobs(t *testing.T) {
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
	kp, _ := st.EnsureSigningKeyPair(ctx)
	eng := NewEngine(st, auditLog, NewPSAClient(st, deliver.New(nil, false)), kp)

	install(t, st, "dev-mel-ws-03", protocol.SoftwareItem{Name: "Google Chrome", Version: "128.0.1", WingetID: "Google.Chrome"})
	beforeJobs, _ := st.ListHealJobs(ctx)
	rep, err := eng.Preflight(ctx, CreateJobInput{
		ActionType:    protocol.ActionWingetUpgrade,
		PackageID:     "Google.Chrome",
		PackageName:   "Google Chrome",
		TargetVersion: "131.0.6778.205",
		DryRun:        false,
	})
	if err != nil {
		t.Fatalf("Preflight failed: %v", err)
	}
	// Six Windows endpoints: two need the upgrade, one needs it but is read-only, two already have it and
	// one does not have Chrome at all.
	if rep.MatchedEndpoints != 6 || rep.EligibleCount != 2 || rep.ReadOnlySkippedCount != 1 || rep.NotApplicableCount != 3 {
		t.Fatalf("expected mixed eligible and read-only skipped endpoints in preflight, got %+v", rep)
	}
	if !strings.Contains(rep.CommandPreview, "winget upgrade --id Google.Chrome") {
		t.Fatalf("unexpected preflight command preview: %q", rep.CommandPreview)
	}
	afterJobs, _ := st.ListHealJobs(ctx)
	if len(afterJobs) != len(beforeJobs) {
		t.Fatalf("Preflight must be strictly read-only; jobs changed from %d to %d", len(beforeJobs), len(afterJobs))
	}
}

func TestPauseResumeAndRetryFailedTasksReSignsEd25519Manifests(t *testing.T) {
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
	kp, _ := st.EnsureSigningKeyPair(ctx)
	eng := NewEngine(st, auditLog, NewPSAClient(st, deliver.New(nil, false)), kp)

	op := &auth.Principal{ID: "op", Email: "op@southerncross.gov.au", Role: auth.RoleOperator}
	ap := &auth.Principal{ID: "ap", Email: "ap@southerncross.gov.au", Role: auth.RoleApprover}

	job, err := eng.CreateJob(ctx, op, CreateJobInput{
		ActionType:     protocol.ActionBenchmarkFix,
		BenchmarkFixID: "disable_smbv1",
		DeviceIDs:      []string{"dev-cbr-srv-01"},
		DryRun:         false,
	})
	if err != nil {
		t.Fatalf("CreateJob: %v", err)
	}
	approved, err := eng.ApproveJob(ctx, ap, job.ID, ApprovalInput{Reason: "Approved for pause/retry test", OutsideWindow: true})
	if err != nil {
		t.Fatalf("ApproveJob: %v", err)
	}

	// 1. Pause stops agent task polling immediately.
	paused, err := eng.PauseJob(ctx, op, approved.ID, "Change freeze")
	if err != nil || paused.Status != "paused" {
		t.Fatalf("PauseJob failed: status=%v err=%v", paused, err)
	}
	polledWhilePaused, _ := eng.PollSignedTasksForDevice(ctx, "dev-cbr-srv-01")
	if len(polledWhilePaused) != 0 {
		t.Fatalf("expected 0 polled tasks while paused, got %d", len(polledWhilePaused))
	}

	// 2. Resume re-queues and verifies Ed25519 signature cleanly.
	resumed, err := eng.ResumeJob(ctx, op, approved.ID)
	if err != nil || resumed.Status != "in_progress" {
		t.Fatalf("ResumeJob failed: status=%v err=%v", resumed, err)
	}

	collect(t, eng, "dev-cbr-srv-01")
	// 3. Inject failure -> auto-halts -> RetryFailedTasks re-signs fresh verifiable Ed25519 manifest.
	_, _, err = eng.RecordTaskResult(ctx, protocol.TaskResultRequest{
		TaskID:       resumed.Tasks[0].ID,
		JobID:        resumed.ID,
		DeviceID:     "dev-cbr-srv-01",
		Status:       "failed",
		ExitCode:     1603,
		ErrorMessage: "transient lock",
		CompletedAt:  time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("RecordTaskResult fail: %v", err)
	}
	retriedJob, retriedCount, err := eng.RetryFailedTasks(ctx, op, approved.ID)
	if err != nil || retriedCount != 1 || retriedJob.Status != "in_progress" || retriedJob.Tasks[0].Status != "queued" {
		t.Fatalf("RetryFailedTasks unexpected result: count=%d job=%+v err=%v", retriedCount, retriedJob, err)
	}
	manifests, err := eng.PollSignedTasksForDevice(ctx, "dev-cbr-srv-01")
	if err != nil || len(manifests) != 1 {
		t.Fatalf("expected 1 freshly signed retried manifest, got %d err=%v", len(manifests), err)
	}
	if err := protocol.VerifyTask(&manifests[0], kp.PublicKey, time.Now().UTC()); err != nil {
		t.Fatalf("retried manifest Ed25519 signature invalid: %v", err)
	}
}

// collect plays an agent picking up its queued work.
func collect(t *testing.T, eng *Engine, deviceID string) []protocol.SignedTaskManifest {
	t.Helper()
	m, err := eng.PollSignedTasksForDevice(context.Background(), deviceID)
	if err != nil || len(m) == 0 {
		t.Fatalf("expected %s to collect a task, got %d (err=%v)", deviceID, len(m), err)
	}
	return m
}

// confirm plays the endpoint's change taking effect and showing up in its next inventory.
func confirm(t *testing.T, st *store.Store, eng *Engine, job *store.HealJob, deviceID string) {
	t.Helper()
	if err := eng.SimulateEndpointChange(context.Background(), job, deviceID); err != nil {
		t.Fatalf("simulate change on %s: %v", deviceID, err)
	}
	if err := eng.VerifyRemediations(context.Background(), deviceID); err != nil {
		t.Fatalf("verify remediations on %s: %v", deviceID, err)
	}
}

func install(t *testing.T, st *store.Store, deviceID string, sw protocol.SoftwareItem) {
	t.Helper()
	dev, err := st.GetDevice(context.Background(), deviceID)
	if err != nil {
		t.Fatal(err)
	}
	dev.Software = append(dev.Software, sw)
	if err := st.UpsertDevice(context.Background(), dev, ""); err != nil {
		t.Fatal(err)
	}
}
