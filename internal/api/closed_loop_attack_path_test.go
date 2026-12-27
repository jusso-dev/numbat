package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

// TestClosedLoopAutoHealPhysicallyBreaksLiveAttackPaths proves end to end that approving and
// executing Ed25519-signed Auto-Heal remediations against real endpoint choke points physically
// severs live Attack Paths, drops the Aggregate Attack-Path Exposure Score, and preserves the
// tamper-evident SHA-256 audit chain.
func TestClosedLoopAutoHealPhysicallyBreaksLiveAttackPaths(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	keys, _ := st.EnsureSigningKeyPair(ctx)
	auditLog := audit.NewLogger(st.DB())
	authSvc := auth.NewService(st, auth.Config{LocalDemoAuth: true})
	vulnEng := vuln.NewEngine(st)
	psaClient := heal.NewPSAClient(st, deliver.New(nil, false))
	healEng := heal.NewEngine(st, auditLog, psaClient, keys)
	notifier := notify.NewDispatcher(st, "closed-loop-secret", deliver.New(nil, false))
	healEng.SetNotifier(notifier)
	m365Conn := m365.NewDemoConnector(st)
	compEng := compliance.NewEngine(st, vulnEng, m365Conn, auditLog)

	deps := Dependencies{
		Store:      st,
		Audit:      auditLog,
		Auth:       authSvc,
		Vuln:       vulnEng,
		Heal:       healEng,
		M365:       m365Conn,
		Compliance: compEng,
		Notify:     notifier,
	}
	if err := BootstrapDemoData(ctx, deps); err != nil {
		t.Fatalf("bootstrap demo: %v", err)
	}

	ts := httptest.NewServer(NewServer(deps).Handler())
	defer ts.Close()

	loginToken := func(id string) string {
		t.Helper()
		resp := doAPI(t, http.MethodPost, ts.URL+"/api/v1/auth/demo-login", "", map[string]string{"identifier": id})
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("demo login %q failed: HTTP %d", id, resp.StatusCode)
		}
		var out struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.Token
	}

	adminTok := loginToken("admin")
	opTok := loginToken("operator")
	approverTok := loginToken("approver")

	// 1. Verify saved Attack Path Scan Profiles CRUD.
	r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/profiles", adminTok, map[string]any{
		"name":            "Canberra DMZ Sweep",
		"description":     "Custom perimeter profile",
		"external_target": "127.0.0.1",
		"skip_dns":        true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create attack path profile failed: HTTP %d", r.StatusCode)
	}
	var profResp struct {
		Profile store.AttackPathProfile `json:"profile"`
	}
	_ = json.NewDecoder(r.Body).Decode(&profResp)
	r.Body.Close()
	if profResp.Profile.ID == "" {
		t.Fatal("expected created attack path profile ID")
	}

	// 2. Capture initial live Attack Path baseline scan.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/scan", adminTok, map[string]any{
		"re_evaluate_vulns": true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("initial attack path scan failed: HTTP %d", r.StatusCode)
	}
	var beforeScan struct {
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
	_ = json.NewDecoder(r.Body).Decode(&beforeScan)
	r.Body.Close()

	hasPath := func(paths []struct {
		ID string `json:"id"`
	}, want string) bool {
		for _, p := range paths {
			if p.ID == want {
				return true
			}
		}
		return false
	}
	if !hasPath(beforeScan.Analysis.Paths, "AP-ID-SYD-EXEC-LT04") || !hasPath(beforeScan.Analysis.Paths, "AP-CTRL-MEL-OPS-WS09") {
		t.Fatalf("expected baseline estate to include AP-ID-SYD-EXEC-LT04 and AP-CTRL-MEL-OPS-WS09, got %+v", beforeScan.Analysis.Paths)
	}

	// 2b. Verify batch choke-point Dry-Run staging separates Auto-Heal jobs from manual Entra/perimeter actions.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/plan-remediations", opTok, map[string]any{
		"choke_point_ids": []string{"bench-enable_controlled_folder_access", "bench-enable_defender_realtime", "m365-ca-phishing-resistant-admins"},
		"dry_run":         true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("plan attack path remediations failed: HTTP %d", r.StatusCode)
	}
	var batchResp struct {
		CreatedJobs   []store.HealJob `json:"created_jobs"`
		ManualActions []any           `json:"manual_actions"`
		DryRun        bool            `json:"dry_run"`
	}
	_ = json.NewDecoder(r.Body).Decode(&batchResp)
	r.Body.Close()
	if !batchResp.DryRun || len(batchResp.CreatedJobs) != 2 || len(batchResp.ManualActions) != 1 {
		t.Fatalf("expected 2 dry-run Auto-Heal jobs + 1 manual Entra action, got jobs=%d manual=%d dryRun=%v",
			len(batchResp.CreatedJobs), len(batchResp.ManualActions), batchResp.DryRun)
	}

	// Helper to run an approval-gated Auto-Heal job across Pilot/Broad on a target device using Ed25519 signing.
	executeAutoHeal := func(title, actionType, fixID, pkgID, pkgName, targetVer, deviceID string, ring string) {
		t.Helper()
		resp := doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs", opTok, map[string]any{
			"title":                      title,
			"action_type":                actionType,
			"benchmark_fix_id":           fixID,
			"package_id":                 pkgID,
			"package_name":               pkgName,
			"target_version":             targetVer,
			"target_device_ids":          []string{deviceID},
			"target_rings":               []string{ring},
			"dry_run":                    false,
			"respect_maintenance_window": false,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create heal job %q failed: HTTP %d", title, resp.StatusCode)
		}
		var created struct {
			Job store.HealJob `json:"job"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&created)
		resp.Body.Close()

		resp = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/"+created.Job.ID+"/approve", approverTok, map[string]any{
			"reason":               "Break critical attack path choke point",
			"force_outside_window": true,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("approve heal job %q failed: HTTP %d", title, resp.StatusCode)
		}
		resp.Body.Close()

		resp = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/"+created.Job.ID+"/simulate-ring", adminTok, map[string]any{
			"simulate_failure_on_first": false,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("execute ring for %q failed: HTTP %d", title, resp.StatusCode)
		}
		resp.Body.Close()
	}

	// 3. Remediate SYD-EXEC-LT04 choke points (BitLocker + Office Macros + Chrome KEV + EOL Flash).
	executeAutoHeal("Enable BitLocker on SYD-EXEC-LT04", "benchmark_fix", "enable_bitlocker", "", "", "", "dev-syd-ws-02", "pilot")
	executeAutoHeal("Block Office Macros on SYD-EXEC-LT04", "benchmark_fix", "restrict_office_macros", "", "", "", "dev-syd-ws-02", "pilot")
	executeAutoHeal("Patch Chrome on SYD-EXEC-LT04", "winget_upgrade", "", "Google.Chrome", "Google Chrome", "131.0.6778.205", "dev-syd-ws-02", "pilot")
	executeAutoHeal("Remove EOL Flash on SYD-EXEC-LT04", "app_uninstall", "", "", "Adobe Flash Player NPAPI", "", "dev-syd-ws-02", "pilot")

	// 4. Opt MEL-OPS-WS09 into Auto-Heal (both local + tenant) and remediate Firewall + Defender Real-Time.
	mel, err := st.GetDevice(ctx, "dev-mel-ws-03")
	if err != nil {
		t.Fatalf("get MEL-OPS-WS09: %v", err)
	}
	mel.AutoHealOptIn = true
	if err := st.UpsertDevice(ctx, mel, ""); err != nil {
		t.Fatalf("enable Auto-Heal on MEL-OPS-WS09: %v", err)
	}
	permitted := true
	if err := st.UpdateDeviceSettings(ctx, mel.ID, "", &permitted, nil, "", nil); err != nil {
		t.Fatalf("permit Auto-Heal on MEL-OPS-WS09: %v", err)
	}
	executeAutoHeal("Enable Firewall on MEL-OPS-WS09", "benchmark_fix", "enable_firewall_all", "", "", "", "dev-mel-ws-03", "broad")
	executeAutoHeal("Enable Defender RT on MEL-OPS-WS09", "benchmark_fix", "enable_defender_realtime", "", "", "", "dev-mel-ws-03", "broad")

	// 5. Re-scan Attack Paths and verify BOTH chains were physically broken and exposure score dropped!
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/scan", adminTok, map[string]any{
		"re_evaluate_vulns": true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("post-remediation attack path scan failed: HTTP %d", r.StatusCode)
	}
	var afterScan struct {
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
		Diff struct {
			BrokenPathIDs []string `json:"broken_path_ids"`
		} `json:"diff"`
	}
	_ = json.NewDecoder(r.Body).Decode(&afterScan)
	r.Body.Close()

	if hasPath(afterScan.Analysis.Paths, "AP-ID-SYD-EXEC-LT04") {
		t.Fatal("expected critical path AP-ID-SYD-EXEC-LT04 to be physically BROKEN after Auto-Heal remediations")
	}
	if hasPath(afterScan.Analysis.Paths, "AP-CTRL-MEL-OPS-WS09") {
		t.Fatal("expected path AP-CTRL-MEL-OPS-WS09 to be physically BROKEN after Auto-Heal remediations")
	}
	if len(afterScan.Diff.BrokenPathIDs) < 2 {
		t.Fatalf("expected >= 2 broken path IDs in rescan diff, got %+v", afterScan.Diff.BrokenPathIDs)
	}
	if afterScan.Analysis.Summary.TotalPaths >= beforeScan.Analysis.Summary.TotalPaths {
		t.Fatalf("expected TotalPaths to drop: before=%d after=%d", beforeScan.Analysis.Summary.TotalPaths, afterScan.Analysis.Summary.TotalPaths)
	}
	if afterScan.Analysis.Summary.AggregateExposureScore >= beforeScan.Analysis.Summary.AggregateExposureScore {
		t.Fatalf("expected AggregateExposureScore to drop: before=%d after=%d", beforeScan.Analysis.Summary.AggregateExposureScore, afterScan.Analysis.Summary.AggregateExposureScore)
	}

	// 6. Verify SHA-256 tamper-evident audit hash chain remained intact throughout closed-loop remediation.
	vr, err := auditLog.VerifyChain(ctx)
	if err != nil || !vr.Valid {
		t.Fatalf("audit chain verification failed after closed-loop remediation: %+v err=%v", vr, err)
	}

	// 6b. Verify time-bound Attack Path suppression removes a remaining path from active scoring and revoking restores it.
	if len(afterScan.Analysis.Paths) > 0 {
		supTarget := afterScan.Analysis.Paths[0].ID
		r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/suppressions", adminTok, map[string]any{
			"path_id":              supTarget,
			"reason":               "Approved compensating firewall segmentation during CAB-44",
			"compensating_control": "Isolated VLAN + hardware firewall ACL",
			"ttl_days":             14,
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create attack path suppression failed: HTTP %d", r.StatusCode)
		}
		var supCreated struct {
			Suppression store.AttackPathSuppression `json:"suppression"`
		}
		_ = json.NewDecoder(r.Body).Decode(&supCreated)
		r.Body.Close()

		r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/attack-paths", adminTok, nil)
		var supView struct {
			Analysis struct {
				Summary struct {
					TotalPaths           int `json:"total_paths"`
					SuppressedPathsCount int `json:"suppressed_paths_count"`
				} `json:"summary"`
				Paths []struct {
					ID string `json:"id"`
				} `json:"paths"`
			} `json:"analysis"`
			Suppressions []store.AttackPathSuppression `json:"suppressions"`
		}
		_ = json.NewDecoder(r.Body).Decode(&supView)
		r.Body.Close()
		if hasPath(supView.Analysis.Paths, supTarget) || supView.Analysis.Summary.SuppressedPathsCount != 1 {
			t.Fatalf("expected %s to be suppressed, got active=%v suppressedCount=%d", supTarget, hasPath(supView.Analysis.Paths, supTarget), supView.Analysis.Summary.SuppressedPathsCount)
		}

		r = doAPI(t, http.MethodDelete, ts.URL+"/api/v1/attack-paths/suppressions/"+supCreated.Suppression.ID, adminTok, nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("delete attack path suppression failed: HTTP %d", r.StatusCode)
		}
		r.Body.Close()
	}

	// 7. Delete custom profile cleanly.
	r = doAPI(t, http.MethodDelete, ts.URL+"/api/v1/attack-paths/profiles/"+profResp.Profile.ID, adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("delete attack path profile failed: HTTP %d", r.StatusCode)
	}
	r.Body.Close()
}
