package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// TestEndToEndAttackPathBreakageAfterAutoHeal proves the closed-loop sovereign remediation pipeline:
// live Attack-Path discovery -> zero-mutation Pre-Flight impact projection -> Operator job staging ->
// four-eyes Approver CAB approval -> Ed25519 manifest verification -> closed-loop endpoint posture update ->
// verified Attack-Path elimination, CAB completion certificate export, and intact SHA-256 audit chain.
func TestEndToEndAttackPathBreakageAfterAutoHeal(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	ctx := context.Background()

	operatorTok := loginAs(t, ts.URL, "operator")
	approverTok := loginAs(t, ts.URL, "approver")
	viewerTok := loginAs(t, ts.URL, "viewer")

	type attackPathsEnvelope struct {
		Analysis struct {
			Summary struct {
				TotalPaths             int `json:"total_paths"`
				CriticalPaths          int `json:"critical_paths"`
				AggregateExposureScore int `json:"aggregate_exposure_score"`
			} `json:"summary"`
			Paths []struct {
				ID string `json:"id"`
			} `json:"paths"`
		} `json:"analysis"`
	}

	fetchAttackPaths := func() (int, int, map[string]bool) {
		t.Helper()
		r := doAPI(t, http.MethodGet, ts.URL+"/api/v1/attack-paths", viewerTok, nil)
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/attack-paths failed: HTTP %d", r.StatusCode)
		}
		var env attackPathsEnvelope
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			t.Fatalf("decode attack paths: %v", err)
		}
		ids := make(map[string]bool, len(env.Analysis.Paths))
		for _, p := range env.Analysis.Paths {
			ids[p.ID] = true
		}
		return env.Analysis.Summary.TotalPaths, env.Analysis.Summary.AggregateExposureScore, ids
	}

	// 1. Capture live baseline before any Auto-Heal remediation.
	beforeTotal, beforeExposure, beforeIDs := fetchAttackPaths()
	if !beforeIDs["AP-RANSOMWARE-CFA-SYD-EXEC-LT04"] {
		t.Fatalf("expected baseline AP-RANSOMWARE-CFA-SYD-EXEC-LT04 to be active (total=%d)", beforeTotal)
	}
	if !beforeIDs["AP-ADMIN-SPRAWL-SYD-EXEC-LT04"] {
		t.Fatalf("expected baseline AP-ADMIN-SPRAWL-SYD-EXEC-LT04 to be active (total=%d)", beforeTotal)
	}

	// 2. Run zero-mutation Pre-Flight Safety Readiness check for Controlled Folder Access on SYD-EXEC-LT04.
	r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/preflight", operatorTok, map[string]any{
		"action_type":      "benchmark_fix",
		"benchmark_fix_id": "enable_controlled_folder_access",
		"device_ids":       []string{"dev-syd-ws-02"},
		"dry_run":          false,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/heal/jobs/preflight failed: HTTP %d", r.StatusCode)
	}
	var preflightResp struct {
		Preflight struct {
			EligibleCount          int    `json:"eligible_count"`
			AttackPathsBrokenCount int    `json:"attack_paths_broken_count"`
			RollbackGuidance       string `json:"rollback_guidance"`
		} `json:"preflight"`
	}
	_ = json.NewDecoder(r.Body).Decode(&preflightResp)
	r.Body.Close()
	if preflightResp.Preflight.EligibleCount != 1 ||
		preflightResp.Preflight.AttackPathsBrokenCount < 1 ||
		!strings.Contains(preflightResp.Preflight.RollbackGuidance, "AuditMode") {
		t.Fatalf("unexpected CFA preflight report: %+v", preflightResp.Preflight)
	}

	pubKey, err := protocol.DecodePublicKeyBase64(deps.Heal.SigningPublicKeyBase64())
	if err != nil {
		t.Fatalf("decode tenant pubkey: %v", err)
	}

	runSignedBenchmarkFix := func(fixID, deviceID, cabTicket string) string {
		t.Helper()
		// Stage as Operator
		cr := doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs", operatorTok, map[string]any{
			"action_type":      "benchmark_fix",
			"benchmark_fix_id": fixID,
			"device_ids":       []string{deviceID},
			"dry_run":          false,
		})
		if cr.StatusCode != http.StatusCreated {
			t.Fatalf("create job %s failed: HTTP %d", fixID, cr.StatusCode)
		}
		var created struct {
			Job store.HealJob `json:"job"`
		}
		_ = json.NewDecoder(cr.Body).Decode(&created)
		cr.Body.Close()

		// Enforce four-eyes: Operator cannot self-approve.
		deny := doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/"+created.Job.ID+"/approve", operatorTok, map[string]any{
			"reason": "Self-approval must fail",
		})
		if deny.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 when operator tries to self-approve %s, got %d", fixID, deny.StatusCode)
		}
		deny.Body.Close()

		// Approve as separate Approver with CAB change ticket.
		ap := doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/"+created.Job.ID+"/approve", approverTok, map[string]any{
			"reason":               "Approved for Essential Eight attack-path closure",
			"change_ticket_id":     cabTicket,
			"force_outside_window": true,
		})
		if ap.StatusCode != http.StatusOK {
			t.Fatalf("approve job %s failed: HTTP %d", fixID, ap.StatusCode)
		}
		ap.Body.Close()

		// Poll Ed25519-signed manifest, verify signature, and report successful execution.
		manifests, err := deps.Heal.PollSignedTasksForDevice(ctx, deviceID)
		if err != nil || len(manifests) != 1 {
			t.Fatalf("poll signed tasks for %s (%s): len=%d err=%v", deviceID, fixID, len(manifests), err)
		}
		if err := protocol.VerifyTask(&manifests[0], pubKey, time.Now().UTC()); err != nil {
			t.Fatalf("Ed25519 signature verification failed for %s: %v", fixID, err)
		}
		if _, _, err := deps.Heal.RecordTaskResult(ctx, protocol.TaskResultRequest{
			ProtocolVersion: protocol.ProtocolVersion,
			TaskID:          manifests[0].TaskID,
			JobID:           manifests[0].JobID,
			DeviceID:        deviceID,
			Status:          "succeeded",
			ExitCode:        0,
			Output:          "Applied allowlisted hardening fix: " + fixID,
			CompletedAt:     time.Now().UTC(),
		}); err != nil {
			t.Fatalf("RecordTaskResult for %s failed: %v", fixID, err)
		}
		// The endpoint applies the change, then its next inventory proves it.
		job, err := deps.Store.GetHealJob(ctx, created.Job.ID)
		if err != nil {
			t.Fatalf("load job for %s: %v", fixID, err)
		}
		if err := deps.Heal.SimulateEndpointChange(ctx, job, deviceID); err != nil {
			t.Fatalf("simulate %s: %v", fixID, err)
		}
		if _, err := deps.Vuln.EvaluateDevice(ctx, deviceID); err != nil {
			t.Fatalf("evaluate after %s: %v", fixID, err)
		}
		if err := deps.Heal.VerifyRemediations(ctx, deviceID); err != nil {
			t.Fatalf("verify %s: %v", fixID, err)
		}
		task, err := deps.Store.GetHealTask(ctx, manifests[0].TaskID)
		if err != nil || task.VerificationStatus != "verified" {
			t.Fatalf("expected %s to be verified by inventory, got %+v err=%v", fixID, task, err)
		}
		return created.Job.ID
	}

	// 3. Execute signed closed-loop Auto-Heal fixes on SYD-EXEC-LT04 (dev-syd-ws-02).
	cfaJobID := runSignedBenchmarkFix("enable_controlled_folder_access", "dev-syd-ws-02", "CHG0099112")
	_ = runSignedBenchmarkFix("enable_windows_laps", "dev-syd-ws-02", "CHG0099113")
	_ = runSignedBenchmarkFix("enable_bitlocker", "dev-syd-ws-02", "CHG0099114")
	_ = runSignedBenchmarkFix("enable_defender_asr", "dev-syd-ws-02", "CHG0099115")

	// 4. Re-run live Attack-Path analysis and prove the targeted paths are genuinely broken!
	afterTotal, afterExposure, afterIDs := fetchAttackPaths()
	if afterIDs["AP-RANSOMWARE-CFA-SYD-EXEC-LT04"] {
		t.Fatal("expected AP-RANSOMWARE-CFA-SYD-EXEC-LT04 to be broken after enable_controlled_folder_access")
	}
	// Windows LAPS rotates a password. It removes nobody from Administrators, so this path must stay open.
	if !afterIDs["AP-ADMIN-SPRAWL-SYD-EXEC-LT04"] {
		t.Fatal("LAPS must not be credited with fixing standing local administrators")
	}
	if afterTotal >= beforeTotal {
		t.Fatalf("expected live attack path count to drop after Auto-Heal (before=%d, after=%d, exposure %d->%d)",
			beforeTotal, afterTotal, beforeExposure, afterExposure)
	}

	// 5. Verify downloadable CAB Post-Implementation Evidence Certificate contains CAB ticket & SHA-256 checksum.
	ev := doAPI(t, http.MethodGet, ts.URL+"/api/v1/heal/jobs/"+cfaJobID+"/evidence", viewerTok, nil)
	if ev.StatusCode != http.StatusOK {
		t.Fatalf("GET change record failed: HTTP %d", ev.StatusCode)
	}
	evRaw, _ := io.ReadAll(ev.Body)
	ev.Body.Close()
	evText := string(evRaw)
	for _, want := range []string{"CHG0099112", "EnableControlledFolderAccess", "Changed and confirmed: 1"} {
		if !strings.Contains(evText, want) {
			t.Fatalf("expected the change record to include %q, got:\n%s", want, evText)
		}
	}

	// 6. Verify tamper-evident SHA-256 audit ledger remained 100% intact across all lifecycle transitions.
	ar := doAPI(t, http.MethodPost, ts.URL+"/api/v1/audit/verify", approverTok, nil)
	defer ar.Body.Close()
	if ar.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/audit/verify failed: HTTP %d", ar.StatusCode)
	}
	var vr audit.VerificationResult
	_ = json.NewDecoder(ar.Body).Decode(&vr)
	if !vr.Valid || vr.CheckedEntries < 10 {
		t.Fatalf("expected valid hash-chained audit ledger after closed-loop Auto-Heal, got %+v", vr)
	}
	t.Logf("Closed-loop Auto-Heal verified: active attack paths reduced %d -> %d (exposure %d -> %d), audit chain valid (%d entries)",
		beforeTotal, afterTotal, beforeExposure, afterExposure, vr.CheckedEntries)
}
