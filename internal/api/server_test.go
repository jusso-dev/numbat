package api

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/agent"
	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func setupTestAPIServer(t *testing.T) (*httptest.Server, Dependencies) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	kp, err := st.EnsureSigningKeyPair(ctx)
	if err != nil {
		t.Fatalf("ensure keys: %v", err)
	}
	auditLog := audit.NewLogger(st.DB())
	authSvc := auth.NewService(st, auth.Config{
		SessionSecret: "integration-test-secret-key-32-bytes",
		LocalDemoAuth: true,
	})
	vulnEng := vuln.NewEngine(st)
	psaClient := heal.NewPSAClient(st, deliver.New(nil, false))
	healEng := heal.NewEngine(st, auditLog, psaClient, kp)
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
	}
	if err := BootstrapDemoData(ctx, deps); err != nil {
		t.Fatalf("BootstrapDemoData: %v", err)
	}

	srv := NewServer(deps)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, deps
}

func doAPI(t *testing.T, method, url, token string, body any) *http.Response {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	} else {
		reader = bytes.NewReader(nil)
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do %s %s: %v", method, url, err)
	}
	return resp
}

func loginAs(t *testing.T, baseURL, persona string) string {
	t.Helper()
	resp := doAPI(t, http.MethodPost, baseURL+"/api/v1/auth/demo-login", "", map[string]string{"identifier": persona})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("demo login %s failed: HTTP %d", persona, resp.StatusCode)
	}
	var out struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out.Token
}

func TestEndToEndAgentEnrolTelemetryAutoHealApproveVerifyAndReport(t *testing.T) {
	ts, _ := setupTestAPIServer(t)

	adminTok := loginAs(t, ts.URL, "admin")
	operatorTok := loginAs(t, ts.URL, "operator")
	approverTok := loginAs(t, ts.URL, "approver")
	viewerTok := loginAs(t, ts.URL, "viewer")

	// 1. RBAC verification: viewer cannot create enrolment tokens or approve jobs.
	r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/intune/tokens", viewerTok, map[string]any{"name": "Denied"})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer creating token, got %d", r.StatusCode)
	}
	r.Body.Close()

	// 2. Admin mints an Intune enrolment token with Canary ring + Auto-Heal permitted.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/intune/tokens", adminTok, map[string]any{
		"name":            "E2E Intune Canary Token",
		"default_ring":    "canary",
		"allow_auto_heal": true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create enrolment token failed: HTTP %d", r.StatusCode)
	}
	var tokResp struct {
		PlaintextToken string `json:"plaintext_token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&tokResp)
	r.Body.Close()

	// 3. Real Go endpoint agent enrols and submits vulnerable Windows telemetry.
	agentClient := agent.NewClient(ts.URL, "")
	enrolResp, err := agentClient.Enrol(context.Background(), protocol.EnrolRequest{
		ProtocolVersion: protocol.ProtocolVersion,
		EnrolmentToken:  tokResp.PlaintextToken,
		Hostname:        "CBR-E2E-WIN11",
		OS:              "windows",
		OSVersion:       "23H2",
		Arch:            "amd64",
		AgentVersion:    "1.0.0",
		AutoHealOptIn:   true,
	})
	if err != nil {
		t.Fatalf("agent enrol failed: %v", err)
	}
	if enrolResp.AssignedRing != protocol.RingCanary {
		t.Fatalf("the agent did not get the ring set on its token: %q", enrolResp.AssignedRing)
	}
	for _, asks := range []protocol.RolloutRing{"typo", protocol.RingBroad} {
		got, err := agent.NewClient(ts.URL, "").Enrol(context.Background(), protocol.EnrolRequest{
			ProtocolVersion: protocol.ProtocolVersion, EnrolmentToken: tokResp.PlaintextToken, Hostname: "X", OS: "windows", RequestedRing: asks,
		})
		if err != nil || got.AssignedRing != protocol.RingCanary {
			t.Fatalf("an endpoint that asked for %q is in %q: %v", asks, got.AssignedRing, err)
		}
	}

	err = agentClient.SubmitTelemetry(context.Background(), &protocol.TelemetrySnapshot{
		ProtocolVersion: protocol.ProtocolVersion,
		DeviceID:        enrolResp.DeviceID,
		CollectedAt:     time.Now().UTC(),
		Hostname:        "CBR-E2E-WIN11",
		OS:              "windows",
		OSName:          "Windows 11 Enterprise",
		OSVersion:       "23H2",
		OSBuild:         "22631.4460",
		Arch:            "amd64",
		AutoHealOptIn:   true,
		AgentVersion:    "1.0.0",
		SecurityPosture: protocol.SecurityPosture{
			AVProduct:            "Microsoft Defender Antivirus",
			AVEnabled:            true,
			AVRealtimeProtection: true,
			AVSignaturesUpToDate: true,
			DiskEncrypted:        true,
			EncryptionMethod:     "BitLocker",
			FirewallEnabled:      true,
			OSSupported:          true,
		},
		InstalledSoftware: []protocol.SoftwareItem{
			{Name: "7-Zip", Version: "24.07", WingetID: "7zip.7zip", InstallSource: "msi"},
		},
	})
	if err != nil {
		t.Fatalf("agent submit telemetry failed: %v", err)
	}

	// 4. Operator creates a live Auto-Heal Winget upgrade targeting CBR-E2E-WIN11.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs", operatorTok, map[string]any{
		"title":          "E2E Patch 7-Zip KEV CVE-2025-0411",
		"action_type":    "winget_upgrade",
		"package_id":     "7zip.7zip",
		"package_name":   "7-Zip",
		"target_version": "24.09",
		"cve_id":         "CVE-2025-0411",
		"device_ids":     []string{enrolResp.DeviceID},
		"dry_run":        false,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create heal job failed: HTTP %d", r.StatusCode)
	}
	var jobResp struct {
		Job store.HealJob `json:"job"`
	}
	_ = json.NewDecoder(r.Body).Decode(&jobResp)
	r.Body.Close()

	// 5. Approver (separate person: four-eyes) approves the job.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/"+jobResp.Job.ID+"/approve", approverTok, map[string]any{
		"reason": "Approved for 48h Essential Eight KEV patch", "force_outside_window": true,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("approve heal job failed: HTTP %d", r.StatusCode)
	}
	r.Body.Close()

	// 6. Agent polls signed task, verifies Ed25519 signature, executes with stub runner, and reports completion.
	tasks, err := agentClient.PollTasks(context.Background())
	if err != nil || len(tasks) != 1 {
		t.Fatalf("agent poll tasks failed: len=%d err=%v", len(tasks), err)
	}
	pubKey, err := protocol.DecodePublicKeyBase64(enrolResp.SigningPublicKeyB64)
	if err != nil {
		t.Fatalf("decode pubkey: %v", err)
	}
	if err := protocol.VerifyTask(&tasks[0], pubKey, time.Now().UTC()); err != nil {
		t.Fatalf("agent Ed25519 task verify failed: %v", err)
	}
	if err := agentClient.ReportTaskResult(context.Background(), protocol.TaskResultRequest{
		ProtocolVersion: protocol.ProtocolVersion,
		TaskID:          tasks[0].TaskID,
		JobID:           tasks[0].JobID,
		DeviceID:        enrolResp.DeviceID,
		Status:          "succeeded",
		ExitCode:        0,
		Output:          "Upgraded 7-Zip to 24.09",
		CompletedAt:     time.Now().UTC(),
	}); err != nil {
		t.Fatalf("agent report task result failed: %v", err)
	}

	// 7. Export Ultimate Cyber Report (HTML) and verify Intune ZIP + Audit Chain integrity!
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/reports?format=html", viewerTok, map[string]any{
		"audience": "board",
	})
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("HTML report failed: status=%d ct=%s", r.StatusCode, r.Header.Get("Content-Type"))
	}
	report, _ := io.ReadAll(r.Body)
	r.Body.Close()
	digest := sha256.Sum256(report)
	sum := hex.EncodeToString(digest[:])
	if got := r.Header.Get(checksumHeader); got != sum {
		t.Fatalf("the report's checksum is %s, but the header says %s", sum, got)
	}
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/audit?limit=5", adminTok, nil)
	log, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(log), sum) {
		t.Fatalf("the audit log does not hold the report's checksum %s: %s", sum, log)
	}
	for _, bad := range []struct{ query, body string }{{"pdf", "{}"}, {"html", "{"}, {"html", `{"audience":"press"}`}} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/reports?format="+bad.query, strings.NewReader(bad.body))
		req.Header.Set("Authorization", "Bearer "+viewerTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("format %q with %q: want 400, got %d", bad.query, bad.body, resp.StatusCode)
		}
	}

	// This server hosts no agent, so there is nothing to install.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/intune/bundle?format=zip", adminTok, map[string]any{"server_url": ts.URL, "ring": "canary", "enrolment_token": "nbt_enrol_0123456789"})
	refusal, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest || !strings.Contains(string(refusal), "no agent to install") {
		t.Fatalf("made a package with no agent: %d %s", r.StatusCode, refusal)
	}

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/audit/verify", adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("audit verify failed: HTTP %d", r.StatusCode)
	}
	var vr audit.VerificationResult
	_ = json.NewDecoder(r.Body).Decode(&vr)
	r.Body.Close()
	if !vr.Valid || vr.CheckedEntries < 6 {
		t.Fatalf("expected valid hash chain with >= 6 entries, got %+v", vr)
	}

	// 8. Alerting channel CRUD and test Teams alert dispatch + RBAC enforcement.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/alerts/channels", viewerTok, map[string]any{
		"provider":     "teams",
		"name":         "Unauthorised",
		"endpoint_url": "https://example.internal/hook",
	})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected viewer to receive 403 on alert channel creation, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/alerts/channels", adminTok, map[string]any{
		"provider":     "teams",
		"name":         "Canberra SOC Teams",
		"endpoint_url": "https://soc.webhook.office.internal/workflows/numbat",
		"event_types":  []string{"sla.48h_breach", "heal.ring_halted"},
		"enabled":      true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create alert channel failed: HTTP %d", r.StatusCode)
	}
	var chResp struct {
		Channel store.AlertChannel `json:"channel"`
	}
	_ = json.NewDecoder(r.Body).Decode(&chResp)
	r.Body.Close()

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/alerts/test", adminTok, nil)
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("test alert failed: HTTP %d", r.StatusCode)
	}
	r.Body.Close()

	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/alerts", adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("list alerts failed: HTTP %d", r.StatusCode)
	}
	var alertResp struct {
		Channels []store.AlertChannel `json:"channels"`
		Events   []store.AlertEvent   `json:"events"`
	}
	_ = json.NewDecoder(r.Body).Decode(&alertResp)
	r.Body.Close()
	if len(alertResp.Channels) < 2 || len(alertResp.Events) < 2 {
		t.Fatalf("expected >= 2 alert channels and >= 2 test events, got ch=%d ev=%d", len(alertResp.Channels), len(alertResp.Events))
	}

	r = doAPI(t, http.MethodDelete, ts.URL+"/api/v1/alerts/channels/"+chResp.Channel.ID, adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("delete alert channel failed: HTTP %d", r.StatusCode)
	}
	r.Body.Close()

	// 9. Fleet software catalogue and CycloneDX 1.5 SBOM exports (fleet + per-device).
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/software", viewerTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("fleet software catalogue failed: HTTP %d", r.StatusCode)
	}
	var swResp struct {
		TotalPackages int `json:"total_packages"`
		EOLPackages   int `json:"eol_packages"`
	}
	_ = json.NewDecoder(r.Body).Decode(&swResp)
	r.Body.Close()
	if swResp.TotalPackages < 8 || swResp.EOLPackages < 1 {
		t.Fatalf("unexpected fleet software summary: %+v", swResp)
	}

	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/software/sbom", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Type"), "cyclonedx") {
		t.Fatalf("fleet CycloneDX SBOM export failed: status=%d ct=%s", r.StatusCode, r.Header.Get("Content-Type"))
	}
	var sbom map[string]any
	_ = json.NewDecoder(r.Body).Decode(&sbom)
	r.Body.Close()
	if sbom["bomFormat"] != "CycloneDX" || sbom["specVersion"] != "1.5" {
		t.Fatalf("unexpected CycloneDX SBOM payload: %+v", sbom)
	}

	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/devices/"+enrolResp.DeviceID+"/sbom", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Disposition"), ".cdx.json") {
		t.Fatalf("device CycloneDX SBOM export failed: status=%d cd=%s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	r.Body.Close()

	// 10. Governance controls: enrolment token revocation, Ed25519 key rotation, and device decommissioning.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/intune/tokens", adminTok, map[string]any{
		"name":            "Temp Revoke Test Token",
		"default_ring":    "pilot",
		"allow_auto_heal": false,
		"ttl_days":        7,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create temp token failed: HTTP %d", r.StatusCode)
	}
	var tempTok struct {
		Token          store.EnrolmentToken `json:"token"`
		PlaintextToken string               `json:"plaintext_token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&tempTok)
	r.Body.Close()

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/intune/tokens/"+tempTok.Token.ID+"/revoke", adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("revoke enrolment token failed: HTTP %d", r.StatusCode)
	}
	r.Body.Close()

	// Attempting to enrol with the revoked token must fail with 401.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/agent/enrol", "", protocol.EnrolRequest{
		ProtocolVersion: protocol.ProtocolVersion,
		EnrolmentToken:  tempTok.PlaintextToken,
		Hostname:        "REVOKED-HOST",
		OS:              "windows",
		OSVersion:       "11",
		Arch:            "amd64",
	})
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked enrolment token to fail with 401, got HTTP %d", r.StatusCode)
	}
	r.Body.Close()

	// Viewer cannot rotate Ed25519 key or delete devices.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/settings/rotate-signing-key", viewerTok, nil)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected viewer to get 403 on key rotation, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/settings/rotate-signing-key", adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("rotate Ed25519 key failed: HTTP %d", r.StatusCode)
	}
	var rotResp struct {
		NewPub  string `json:"signing_public_key_b64"`
		PrevPub string `json:"previous_signing_public_key_b64"`
	}
	_ = json.NewDecoder(r.Body).Decode(&rotResp)
	r.Body.Close()
	if rotResp.NewPub == "" || rotResp.PrevPub != enrolResp.SigningPublicKeyB64 || rotResp.NewPub == rotResp.PrevPub {
		t.Fatalf("unexpected key rotation output: %+v", rotResp)
	}

	r = doAPI(t, http.MethodDelete, ts.URL+"/api/v1/devices/"+enrolResp.DeviceID, viewerTok, nil)
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected viewer to get 403 on device delete, got %d", r.StatusCode)
	}
	r.Body.Close()

	r = doAPI(t, http.MethodDelete, ts.URL+"/api/v1/devices/"+enrolResp.DeviceID, adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("decommission device failed: HTTP %d", r.StatusCode)
	}
	r.Body.Close()

	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/devices/"+enrolResp.DeviceID, adminTok, nil)
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expected decommissioned device to return 404, got %d", r.StatusCode)
	}
	r.Body.Close()

	// 11. Scheduled scan immediate execution via POST /api/v1/scans/schedules/{id}/run-now.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/scans/schedules", adminTok, map[string]any{
		"name":           "Local Server OWASP Self-Audit",
		"scan_type":      "owasp",
		"target":         ts.URL,
		"interval_hours": 24,
		"enabled":        true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create scan schedule failed: HTTP %d", r.StatusCode)
	}
	var scResp struct {
		Schedule store.ScanSchedule `json:"schedule"`
	}
	_ = json.NewDecoder(r.Body).Decode(&scResp)
	r.Body.Close()

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/scans/schedules/"+scResp.Schedule.ID+"/run-now", adminTok, nil)
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("run scan schedule now failed: HTTP %d", r.StatusCode)
	}
	var runNowResp struct {
		Scan store.ScanRun `json:"scan"`
	}
	_ = json.NewDecoder(r.Body).Decode(&runNowResp)
	r.Body.Close()
	if runNowResp.Scan.CollectorName != "numbat-scheduler" {
		t.Fatalf("expected collector numbat-scheduler, got %+v", runNowResp.Scan)
	}

	// 12. Expiring vulnerability risk exceptions + SARIF 2.1.0 & CSV vulnerability exports.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/vulns/export?format=sarif", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Type"), "sarif") {
		t.Fatalf("SARIF export failed: status=%d ct=%s", r.StatusCode, r.Header.Get("Content-Type"))
	}
	r.Body.Close()

	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/vulns/export?format=csv", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Type"), "text/csv") {
		t.Fatalf("Vuln CSV export failed: status=%d ct=%s", r.StatusCode, r.Header.Get("Content-Type"))
	}
	r.Body.Close()

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/vulns/exceptions", adminTok, map[string]any{
		"cve_id":               "CVE-2025-0411",
		"reason":               "Change freeze during quarterly financial close",
		"compensating_control": "Defender ASR + Intune WDAC block",
		"ttl_days":             30,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create vuln exception failed: HTTP %d", r.StatusCode)
	}
	var exResp struct {
		Exception store.VulnException `json:"exception"`
	}
	_ = json.NewDecoder(r.Body).Decode(&exResp)
	r.Body.Close()

	r = doAPI(t, http.MethodDelete, ts.URL+"/api/v1/vulns/exceptions/"+exResp.Exception.ID, adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("delete vuln exception failed: HTTP %d", r.StatusCode)
	}
	r.Body.Close()

	// 13. Auto-Heal emergency cancellation halts queued/pending tasks immediately.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs", operatorTok, map[string]any{
		"title":          "Cancel Test Rollout",
		"action_type":    "winget_upgrade",
		"package_id":     "Google.Chrome",
		"package_name":   "Google Chrome",
		"target_version": "131.0.6778.205",
		"dry_run":        false,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create cancel-test job failed: HTTP %d", r.StatusCode)
	}
	var cancelJobResp struct {
		Job store.HealJob `json:"job"`
	}
	_ = json.NewDecoder(r.Body).Decode(&cancelJobResp)
	r.Body.Close()

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/"+cancelJobResp.Job.ID+"/cancel", operatorTok, map[string]any{
		"reason": "Change advisory board hold",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("cancel heal job failed: HTTP %d", r.StatusCode)
	}
	var cancelledResp struct {
		Job store.HealJob `json:"job"`
	}
	_ = json.NewDecoder(r.Body).Decode(&cancelledResp)
	r.Body.Close()
	if cancelledResp.Job.Status != "cancelled" {
		t.Fatalf("expected job status cancelled, got %s", cancelledResp.Job.Status)
	}

	// 14. Microsoft 365 safe Report-Only Conditional Access Graph JSON templates.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/m365/ca-templates", viewerTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("get M365 CA templates failed: HTTP %d", r.StatusCode)
	}
	var caResp struct {
		Templates []m365.ConditionalAccessTemplate `json:"templates"`
	}
	_ = json.NewDecoder(r.Body).Decode(&caResp)
	r.Body.Close()
	if len(caResp.Templates) < 5 || caResp.Templates[0].GraphPayload["state"] != "enabledForReportingButNotEnforced" {
		t.Fatalf("unexpected CA templates payload: %+v", caResp.Templates)
	}
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/m365/ca-templates?format=ps1", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Disposition"), "Deploy-NumbatCABaseline.ps1") {
		t.Fatalf("get M365 CA PowerShell deployer failed: HTTP %d cd=%s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	ps1Body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(ps1Body), "$BreakGlassGroupId") || !strings.Contains(string(ps1Body), "enabledForReportingButNotEnforced") {
		t.Fatalf("unexpected CA PowerShell deployer script output")
	}

	// 15. Prometheus /api/v1/metrics and Admin-only redacted sovereign configuration backup.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/metrics", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("metrics scrape failed: status=%d ct=%s", r.StatusCode, r.Header.Get("Content-Type"))
	}
	metricsRaw, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(metricsRaw), "numbat_zero_trust_score_pct") ||
		!strings.Contains(string(metricsRaw), "numbat_audit_chain_valid 1") ||
		!strings.Contains(string(metricsRaw), "numbat_attack_paths_total") ||
		!strings.Contains(string(metricsRaw), "numbat_attack_path_exposure_score") ||
		!strings.Contains(string(metricsRaw), "numbat_attack_path_suppressions_active") ||
		!strings.Contains(string(metricsRaw), "numbat_attack_path_assignments_total") ||
		!strings.Contains(string(metricsRaw), "numbat_attack_path_assignments_overdue") {
		t.Fatalf("expected Prometheus metrics payload including attack path governance gauges, got:\n%s", string(metricsRaw))
	}

	// 16. Attack Path Discovery Graph, Live Multi-Vector Scan, and Markdown/JSON Exports.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/attack-paths", viewerTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("get attack paths failed: HTTP %d", r.StatusCode)
	}
	var apGet struct {
		Analysis struct {
			Summary struct {
				TotalPaths int `json:"total_paths"`
			} `json:"summary"`
			ChokePoints []struct {
				ID string `json:"id"`
			} `json:"choke_points"`
		} `json:"analysis"`
	}
	_ = json.NewDecoder(r.Body).Decode(&apGet)
	r.Body.Close()
	if apGet.Analysis.Summary.TotalPaths < 4 || len(apGet.Analysis.ChokePoints) < 2 {
		t.Fatalf("expected >= 4 discovered attack paths and >= 2 choke points, got %+v", apGet.Analysis)
	}

	// Verify What-If Choke-Point Remediation Simulator endpoint.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/simulate", viewerTok, map[string]any{
		"choke_point_ids": []string{apGet.Analysis.ChokePoints[0].ID, apGet.Analysis.ChokePoints[1].ID},
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("simulate attack paths failed: HTTP %d", r.StatusCode)
	}
	var simResp struct {
		Simulation struct {
			PathsBrokenCount int `json:"paths_broken_count"`
			Before           struct {
				TotalPaths int `json:"total_paths"`
			} `json:"before"`
			After struct {
				TotalPaths int `json:"total_paths"`
			} `json:"after"`
		} `json:"simulation"`
	}
	_ = json.NewDecoder(r.Body).Decode(&simResp)
	r.Body.Close()
	if simResp.Simulation.PathsBrokenCount < 2 || simResp.Simulation.After.TotalPaths >= simResp.Simulation.Before.TotalPaths {
		t.Fatalf("unexpected simulation response: %+v", simResp.Simulation)
	}

	// Run live Attack Path scan targeting the test server via OWASP + estate correlation.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/scan", adminTok, map[string]any{
		"owasp_url": ts.URL,
		"skip_dns":  true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("scan attack paths failed: HTTP %d", r.StatusCode)
	}
	var apScan struct {
		ScansExecuted int `json:"scans_executed"`
		Analysis      struct {
			Summary struct {
				TotalPaths int `json:"total_paths"`
			} `json:"summary"`
		} `json:"analysis"`
	}
	_ = json.NewDecoder(r.Body).Decode(&apScan)
	r.Body.Close()
	if apScan.ScansExecuted < 1 || apScan.Analysis.Summary.TotalPaths < 4 {
		t.Fatalf("unexpected live attack path scan result: %+v", apScan)
	}

	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/attack-paths/export?format=markdown", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Type"), "text/markdown") {
		t.Fatalf("export attack paths markdown failed: status=%d ct=%s", r.StatusCode, r.Header.Get("Content-Type"))
	}
	r.Body.Close()

	// 17. Intune Proactive Remediations Detect + Remediate PowerShell pairs.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/intune/proactive-remediations", adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("list proactive remediations failed: HTTP %d", r.StatusCode)
	}
	var prResp struct {
		Packs []struct {
			ID string `json:"id"`
		} `json:"packs"`
	}
	_ = json.NewDecoder(r.Body).Decode(&prResp)
	r.Body.Close()
	if len(prResp.Packs) != 7 {
		t.Fatalf("expected 7 Intune proactive remediation packs, got %d", len(prResp.Packs))
	}

	// 18. Register a custom sovereign / ACSC zero-day advisory offline and confirm instant fleet matching.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/vulns/advisories", viewerTok, map[string]any{
		"cve_id":           "ACSC-2026-004",
		"title":            "Viewer cannot register advisory",
		"affected_product": "Visual Studio Code",
	})
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected viewer to be forbidden from registering advisory, got HTTP %d", r.StatusCode)
	}
	r.Body.Close()

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/vulns/advisories", adminTok, map[string]any{
		"cve_id":           "ACSC-2026-004",
		"title":            "ACSC Critical Visual Studio Code Extension Sandbox Escape",
		"description":      "Sovereign zero-day advisory registered ahead of upstream NVD indexing.",
		"affected_product": "Visual Studio Code",
		"version_lt":       "1.99.0",
		"fixed_version":    "1.99.0",
		"winget_id":        "Microsoft.VisualStudioCode",
		"cvss_score":       9.1,
		"in_kev":           true,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("custom ACSC advisory registration failed: HTTP %d", r.StatusCode)
	}
	r.Body.Close()

	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/vulns?status=open", adminTok, nil)
	var vResp struct {
		Findings []struct {
			CVEID    string `json:"cve_id"`
			Hostname string `json:"hostname"`
		} `json:"findings"`
	}
	_ = json.NewDecoder(r.Body).Decode(&vResp)
	r.Body.Close()
	acscMatches := 0
	for _, f := range vResp.Findings {
		if f.CVEID == "ACSC-2026-004" {
			acscMatches++
		}
	}
	if acscMatches < 2 {
		t.Fatalf("expected ACSC-2026-004 to immediately match >= 2 endpoints running VS Code, got %d", acscMatches)
	}
}

func TestRateLimiterEnforcesBurstAndRefills(t *testing.T) {
	rl := NewRateLimiter(60, 2)
	now := time.Now().UTC()
	if !rl.Allow("10.0.0.5", now) || !rl.Allow("10.0.0.5", now) {
		t.Fatal("expected initial burst of 2 requests to pass")
	}
	if rl.Allow("10.0.0.5", now) {
		t.Fatal("expected 3rd immediate request from same IP to be rate limited")
	}
	if !rl.Allow("10.0.0.6", now) {
		t.Fatal("different client IP should have independent bucket")
	}
	if !rl.Allow("10.0.0.5", now.Add(2*time.Second)) {
		t.Fatal("expected bucket to refill after 2 seconds")
	}
}

func TestSovereignAgentBinaryDownloadsAndAllowlist(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	keys, _ := st.EnsureSigningKeyPair(ctx)
	auditLog := audit.NewLogger(st.DB())
	authSvc := auth.NewService(st, auth.Config{SessionSecret: "test-downloads-secret", LocalDemoAuth: true})
	ve := vuln.NewEngine(st)
	he := heal.NewEngine(st, auditLog, heal.NewPSAClient(st, deliver.New(nil, false)), keys)
	mc := m365.NewDemoConnector(st)
	ce := compliance.NewEngine(st, ve, mc, auditLog)

	dlDir := t.TempDir()
	sampleBin := []byte("MZ-numbat-test-agent-binary-bytes")
	sum := sha256.Sum256(sampleBin)
	expectedHex := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(dlDir, "numbat-agent-windows-amd64.exe"), sampleBin, 0o600); err != nil {
		t.Fatalf("write sample binary: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dlDir, "secret-notes.txt"), []byte("do not expose"), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	deps := Dependencies{
		Store: st, Audit: auditLog, Auth: authSvc, Vuln: ve, Heal: he, M365: mc, Compliance: ce,
		DownloadsDir: dlDir,
	}
	srv := NewServer(deps)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Allowlisted binary downloads with exact bytes and X-Numbat-SHA256 header.
	resp, err := http.Get(ts.URL + "/downloads/numbat-agent-windows-amd64.exe")
	if err != nil {
		t.Fatalf("GET allowlisted agent binary: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != string(sampleBin) || resp.Header.Get("X-Numbat-SHA256") != expectedHex {
		t.Fatalf("unexpected binary download response: status=%d sha=%s body=%q", resp.StatusCode, resp.Header.Get("X-Numbat-SHA256"), string(body))
	}

	// 2. Non-allowlisted files and traversal attempts must return 404.
	for _, bad := range []string{"/downloads/secret-notes.txt", "/downloads/..%2Fnumbat.db", "/downloads/numbat-agent-linux-amd64"} {
		r2, err := http.Get(ts.URL + bad)
		if err != nil {
			t.Fatalf("GET %s: %v", bad, err)
		}
		r2.Body.Close()
		if r2.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for %s, got %d", bad, r2.StatusCode)
		}
	}

	// 3. Authenticated /api/v1/intune/binaries lists hosted binaries with computed SHA-256 digests.
	tok := loginAs(t, ts.URL, "viewer")
	r3 := doAPI(t, http.MethodGet, ts.URL+"/api/v1/intune/binaries", tok, nil)
	if r3.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/intune/binaries failed: HTTP %d", r3.StatusCode)
	}
	var binResp struct {
		DownloadsDirConfigured bool `json:"downloads_dir_configured"`
		Binaries               []struct {
			Filename string `json:"filename"`
			SHA256   string `json:"sha256"`
		} `json:"binaries"`
	}
	_ = json.NewDecoder(r3.Body).Decode(&binResp)
	r3.Body.Close()
	if !binResp.DownloadsDirConfigured || len(binResp.Binaries) != 1 || binResp.Binaries[0].SHA256 != expectedHex {
		t.Fatalf("unexpected intune binaries inventory: %+v", binResp)
	}

	// 4. The package pins that checksum, holds the agent, and is recorded with its own checksum.
	admin := loginAs(t, ts.URL, "admin")
	want := map[string]any{"server_url": "https://numbat.example.gov.au", "ring": "pilot", "enrolment_token": "nbt_enrol_0123456789"}
	r4 := doAPI(t, http.MethodPost, ts.URL+"/api/v1/intune/bundle", admin, want)
	scripts, _ := io.ReadAll(r4.Body)
	r4.Body.Close()
	if r4.StatusCode != http.StatusOK || !strings.Contains(string(scripts), expectedHex) {
		t.Fatalf("the install script does not pin the hosted agent: %d %s", r4.StatusCode, scripts)
	}
	r5 := doAPI(t, http.MethodPost, ts.URL+"/api/v1/intune/bundle?format=zip", admin, want)
	pkg, _ := io.ReadAll(r5.Body)
	r5.Body.Close()
	zr, err := zip.NewReader(bytes.NewReader(pkg), int64(len(pkg)))
	if err != nil {
		t.Fatalf("package is not a ZIP: %d %s", r5.StatusCode, pkg)
	}
	f, err := zr.Open("numbat-agent/numbat-agent.exe")
	if err != nil {
		t.Fatal("the package has no Windows agent")
	}
	if got, _ := io.ReadAll(f); !bytes.Equal(got, sampleBin) {
		t.Fatal("the package holds a different agent")
	}
	entries, _, err := auditLog.List(ctx, audit.Filter{Action: "agent.package.downloaded", Limit: 5})
	if err != nil || len(entries) != 1 {
		t.Fatalf("want 1 audit entry for the package, got %d (%v)", len(entries), err)
	}
}

func TestBulkDeviceGovernanceEndpoint(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatalf("seed demo: %v", err)
	}
	keys, _ := st.EnsureSigningKeyPair(ctx)
	auditLog := audit.NewLogger(st.DB())
	authSvc := auth.NewService(st, auth.Config{SessionSecret: "test-bulk-secret", LocalDemoAuth: true})
	ve := vuln.NewEngine(st)
	_, _ = ve.LoadBundledFeeds(ctx)
	_, _ = ve.EvaluateEstate(ctx)
	he := heal.NewEngine(st, auditLog, heal.NewPSAClient(st, deliver.New(nil, false)), keys)
	mc := m365.NewDemoConnector(st)
	ce := compliance.NewEngine(st, ve, mc, auditLog)

	srv := NewServer(Dependencies{Store: st, Audit: auditLog, Auth: authSvc, Vuln: ve, Heal: he, M365: mc, Compliance: ce})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	viewerTok := loginAs(t, ts.URL, "viewer")
	adminTok := loginAs(t, ts.URL, "admin")

	devices, err := st.ListDevices(ctx, false)
	if err != nil || len(devices) < 2 {
		t.Fatalf("expected >= 2 seeded devices, got %d (err=%v)", len(devices), err)
	}
	targetIDs := []string{devices[0].ID, devices[1].ID}

	// Viewer must be rejected with 403.
	r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/devices/bulk-update", viewerTok, map[string]any{
		"device_ids":   targetIDs,
		"rollout_ring": "pilot",
	})
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected viewer 403 on bulk device update, got %d", r.StatusCode)
	}

	// Admin bulk promotes rollout ring, enables Auto-Heal permission, and appends a tag without dropping existing tags.
	permit := true
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/devices/bulk-update", adminTok, map[string]any{
		"device_ids":          targetIDs,
		"rollout_ring":        "pilot",
		"auto_heal_permitted": permit,
		"add_tag":             "official-sensitive",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("bulk device update failed: HTTP %d", r.StatusCode)
	}
	var res struct {
		Updated    int      `json:"updated"`
		UpdatedIDs []string `json:"updated_ids"`
	}
	_ = json.NewDecoder(r.Body).Decode(&res)
	r.Body.Close()
	if res.Updated != 2 || len(res.UpdatedIDs) != 2 {
		t.Fatalf("unexpected bulk device update result: %+v", res)
	}

	updatedDev, err := st.GetDevice(ctx, targetIDs[0])
	if err != nil {
		t.Fatalf("get updated device: %v", err)
	}
	if updatedDev.RolloutRing != protocol.RingPilot || !updatedDev.AutoHealPermitted {
		t.Fatalf("expected ring=pilot and auto_heal_permitted=true, got ring=%s permitted=%v", updatedDev.RolloutRing, updatedDev.AutoHealPermitted)
	}
	hasTag := false
	for _, tag := range updatedDev.Tags {
		if tag == "official-sensitive" {
			hasTag = true
			break
		}
	}
	if !hasTag {
		t.Fatalf("expected appended tag official-sensitive on device tags %v", updatedDev.Tags)
	}

	// Verify per-host Sovereign Incident Containment & Attack-Path Dossier exports (HTML & Markdown).
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/devices/"+targetIDs[0]+"/report", viewerTok, nil)
	report, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || r.Header.Get(checksumHeader) == "" || !strings.Contains(string(report), "What is wrong") {
		t.Fatalf("the endpoint report should be sent with its checksum: HTTP %d, %.300s", r.StatusCode, report)
	}

	// Verify filtered audit ledger JSONL export honours outcome and resource_type parameters.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/audit/export?format=jsonl&outcome=success&resource_type=device", adminTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("filtered audit JSONL export failed: status=%d ct=%s", r.StatusCode, r.Header.Get("Content-Type"))
	}
	auditJSONL, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(auditJSONL), `"action":"devices.bulk_updated"`) || !strings.Contains(string(auditJSONL), `"outcome":"success"`) {
		t.Fatalf("expected filtered audit JSONL to contain devices.bulk_updated entry, got: %s", string(auditJSONL))
	}

	// Verify Auto-Heal approval persists CAB change_ticket_id reference in approval_reason.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs", adminTok, map[string]any{
		"title":          "Patch 7-Zip for CAB Ticket Proof",
		"action_type":    "winget_upgrade",
		"package_id":     "7zip.7zip",
		"package_name":   "7-Zip",
		"target_version": "24.09",
		"dry_run":        false,
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create heal job failed: HTTP %d", r.StatusCode)
	}
	var createdJob struct {
		Job struct {
			ID string `json:"id"`
		} `json:"job"`
	}
	_ = json.NewDecoder(r.Body).Decode(&createdJob)
	r.Body.Close()

	// The admin who asked for the change cannot also approve it, even when they claim an override.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/"+createdJob.Job.ID+"/approve", adminTok, map[string]any{
		"reason":        "Emergency 48h E8 SLA rollout",
		"self_approval": true,
	})
	if r.StatusCode == http.StatusOK {
		t.Fatal("an admin approved their own Auto-Heal request")
	}
	r.Body.Close()

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/"+createdJob.Job.ID+"/approve", loginAs(t, ts.URL, "approver"), map[string]any{
		"reason":               "Emergency 48h E8 SLA rollout",
		"change_ticket_id":     "CHG0048291",
		"force_outside_window": true,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("approve heal job with CAB ticket failed: HTTP %d", r.StatusCode)
	}
	var approvedJob struct {
		Job struct {
			ApprovalReason string `json:"approval_reason"`
		} `json:"job"`
	}
	_ = json.NewDecoder(r.Body).Decode(&approvedJob)
	r.Body.Close()
	if !strings.Contains(approvedJob.Job.ApprovalReason, "Change ticket CHG0048291") {
		t.Fatalf("expected CAB ticket tag in approval_reason, got %q", approvedJob.Job.ApprovalReason)
	}

	// Verify Bulk Attack-Path Owner & SLA Assignment endpoint enforces RBAC and persists assignments.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/assignments/bulk", viewerTok, map[string]any{
		"path_ids":    []string{"AP-BULK-1", "AP-BULK-2"},
		"owner_email": "secops@southerncross.gov.au",
		"sla_days":    2,
	})
	r.Body.Close()
	if r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected viewer 403 on bulk attack path assignments, got %d", r.StatusCode)
	}

	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/assignments/bulk", adminTok, map[string]any{
		"path_ids":    []string{"AP-BULK-1", "AP-BULK-2", "AP-BULK-1"},
		"owner_email": "secops@southerncross.gov.au",
		"status":      "remediating",
		"sla_days":    2,
		"notes":       "Assigned during SecOps morning triage",
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("bulk attack path assignments failed: HTTP %d", r.StatusCode)
	}
	var bulkAsgnResp struct {
		UpdatedCount int `json:"updated_count"`
	}
	_ = json.NewDecoder(r.Body).Decode(&bulkAsgnResp)
	r.Body.Close()
	if bulkAsgnResp.UpdatedCount != 2 {
		t.Fatalf("expected 2 deduplicated assignments, got %d", bulkAsgnResp.UpdatedCount)
	}

	// Verify downloadable 25-query Defender XDR & Sentinel .kql hunting pack export.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/compliance/kql?format=kql", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Disposition"), "numbat-hunting-queries.kql") {
		t.Fatalf("GET /api/v1/compliance/kql?format=kql failed: status=%d cd=%s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	kqlBytes, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(kqlBytes), "Queries: 44") || !strings.Contains(string(kqlBytes), "AADServicePrincipalSignInLogs") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-AITM-SESSION") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-CREDS-ROLES") || !strings.Contains(string(kqlBytes), "KQL-DEFENDER-SENSOR-HEALTH") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-CROSS-TENANT-ACCESS") || !strings.Contains(string(kqlBytes), "KQL-SPO-ANONYMOUS-LINKS") || !strings.Contains(string(kqlBytes), "KQL-AZURE-BACKUP-VAULT-TAMPER") || !strings.Contains(string(kqlBytes), "KQL-AZURE-KEYVAULT-ACCESS") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-DEVICE-JOIN") || !strings.Contains(string(kqlBytes), "KQL-AZURE-SQL-PUBLIC-AUDIT") || !strings.Contains(string(kqlBytes), "KQL-INTUNE-UNMANAGED-MOBILE") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-RISKY-SIGNINS") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-CA-POLICY-CHANGES") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-PIM-ACTIVATIONS") || !strings.Contains(string(kqlBytes), "KQL-EXO-MAILBOX-FORWARDING") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-SECINFO-REG") || !strings.Contains(string(kqlBytes), "KQL-LINUX-SSH-BRUTEFORCE") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-DEVICE-CODE-SIGNINS") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-NO-CA-SIGNINS") || !strings.Contains(string(kqlBytes), "KQL-INTUNE-NONCOMPLIANT-DESKTOP") || !strings.Contains(string(kqlBytes), "KQL-AZURE-ACTIVITY-TAMPER") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-OAUTH-CONSENT") || !strings.Contains(string(kqlBytes), "KQL-AZURE-STORAGE-SAS-KEYS") || !strings.Contains(string(kqlBytes), "KQL-AZURE-SNAPSHOT-EXPORT") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-GROUP-SETTINGS-CHANGE") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-RISKY-WORKLOAD-SIGNINS") || !strings.Contains(string(kqlBytes), "KQL-AZURE-BACKUP-IMMUTABILITY-CHANGE") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-TOKEN-LIFETIME-CHANGE") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-CROSS-TENANT-PARTNER-CHANGE") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-TAP-ISSUED") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-ADMIN-PORTALS-NO-MFA") || !strings.Contains(string(kqlBytes), "KQL-AZURE-BASTION-SHAREABLE-LINK") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-IDLE-TIMEOUT-CHANGE") || !strings.Contains(string(kqlBytes), "KQL-AZURE-WEB-BASIC-AUTH") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-CROSS-TENANT-DEFAULT-CHANGE") || !strings.Contains(string(kqlBytes), "KQL-ENTRA-UNKNOWN-PLATFORM-SIGNINS") || !strings.Contains(string(kqlBytes), "KQL-AZURE-STORAGE-COPY-SCOPE-CHANGE") {
		t.Fatalf("unexpected KQL pack download content: %s", string(kqlBytes))
	}

	// Verify Auto-Heal Pre-Flight Check includes projected Attack-Path impact, compliance controls, and rollback guidance.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/preflight", adminTok, map[string]any{
		"action_type":      "benchmark_fix",
		"benchmark_fix_id": "enable_controlled_folder_access",
		"dry_run":          true,
	})
	if r.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/heal/jobs/preflight failed: HTTP %d", r.StatusCode)
	}
	var preflightResp struct {
		Preflight struct {
			AttackPathsBrokenCount int    `json:"attack_paths_broken_count"`
			ExposureReductionPct   int    `json:"exposure_reduction_pct"`
			RollbackGuidance       string `json:"rollback_guidance"`
		} `json:"preflight"`
	}
	_ = json.NewDecoder(r.Body).Decode(&preflightResp)
	r.Body.Close()
	if preflightResp.Preflight.AttackPathsBrokenCount < 1 ||
		preflightResp.Preflight.RollbackGuidance == "" {
		t.Fatalf("expected attack-path impact and rollback guidance in preflight response, got %+v", preflightResp.Preflight)
	}

	// Verify Teams Adaptive Card & Webhook JSON schema preview endpoint (zero secret leakage).
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/alerts/preview?provider=teams&event_type=sla.48h_breach", adminTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/alerts/preview failed: HTTP %d", r.StatusCode)
	}
	var previewResp struct {
		Provider        string         `json:"provider"`
		EventType       string         `json:"event_type"`
		SignatureHeader string         `json:"signature_header"`
		SampleSignature string         `json:"sample_signature_demo_only"`
		Payload         map[string]any `json:"payload"`
	}
	_ = json.NewDecoder(r.Body).Decode(&previewResp)
	r.Body.Close()
	if previewResp.Provider != "teams" ||
		previewResp.EventType != "sla.48h_breach" ||
		previewResp.SignatureHeader != "X-Numbat-Signature-256" ||
		!strings.HasPrefix(previewResp.SampleSignature, "sha256=") ||
		previewResp.Payload["type"] != "message" {
		t.Fatalf("unexpected alert preview response: %+v", previewResp)
	}

	// Verify per-attack-path Incident Containment Runbook Markdown download endpoint.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/attack-paths", viewerTok, nil)
	var apListForRunbook struct {
		Analysis struct {
			Paths []struct {
				ID string `json:"id"`
			} `json:"paths"`
		} `json:"analysis"`
	}
	_ = json.NewDecoder(r.Body).Decode(&apListForRunbook)
	r.Body.Close()
	if len(apListForRunbook.Analysis.Paths) == 0 {
		t.Fatal("expected at least 1 active attack path for runbook test")
	}
	firstPathID := apListForRunbook.Analysis.Paths[0].ID
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/attack-paths/"+firstPathID+"/runbook", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Disposition"), "numbat-runbook-") {
		t.Fatalf("GET /api/v1/attack-paths/{pathId}/runbook failed: status=%d cd=%s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	runbookBytes, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(runbookBytes), "Path: "+firstPathID) || !strings.Contains(string(runbookBytes), "## When it is done") {
		t.Fatalf("unexpected runbook content: %s", string(runbookBytes))
	}

	// Verify Auto-Heal CAB Post-Implementation Completion Evidence Certificate export.
	r = doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs", adminTok, map[string]any{
		"action_type":      "benchmark_fix",
		"benchmark_fix_id": "disable_smbv1",
		"dry_run":          true,
		"target_rings":     []string{"canary"},
	})
	if r.StatusCode != http.StatusCreated {
		t.Fatalf("create dry-run heal job for evidence test failed: HTTP %d", r.StatusCode)
	}
	var createdJobResp struct {
		Job struct {
			ID string `json:"id"`
		} `json:"job"`
	}
	_ = json.NewDecoder(r.Body).Decode(&createdJobResp)
	r.Body.Close()

	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/heal/jobs/"+createdJobResp.Job.ID+"/evidence", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Disposition"), "numbat-change-record-") {
		t.Fatalf("GET /api/v1/heal/jobs/{id}/evidence failed: status=%d cd=%s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	evBytes, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(evBytes), "# Change record: ") ||
		r.Header.Get(checksumHeader) == "" ||
		strings.Contains(string(evBytes), "\u2014") {
		t.Fatalf("unexpected change record:\n%s", string(evBytes))
	}

	// Verify Tamper-Evident Audit Ledger Integrity Certificate export.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/audit/export?format=certificate", adminTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Disposition"), "numbat-audit-integrity.md") {
		t.Fatalf("GET /api/v1/audit/export?format=certificate failed: status=%d cd=%s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	certBytes, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(certBytes), "VALID. All ") ||
		!strings.Contains(string(certBytes), "SHA-256 of the text above this line:") ||
		strings.Contains(string(certBytes), "\u2014") {
		t.Fatalf("unexpected audit integrity certificate:\n%s", string(certBytes))
	}

	// Verify Defender TVM vs Numbat Sovereign CVE Correlation CSV export.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/m365?format=defender-csv", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Disposition"), "numbat-defender-comparison.csv") {
		t.Fatalf("GET /api/v1/m365?format=defender-csv failed: status=%d cd=%s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	defCSVBytes, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(defCSVBytes), "Endpoints In Defender,Endpoints In Numbat") || strings.Contains(string(defCSVBytes), "\u2014") {
		t.Fatalf("unexpected Defender correlation CSV:\n%s", string(defCSVBytes))
	}

	// Verify direct Cloud settings and Microsoft 365 checks CSV exports.
	cc := cloud.NewConnector(st, cloud.Config{})
	cc.UseSample()
	srv.deps.Cloud = cc
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/cloud?format=csv", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Disposition"), "numbat-cloud-settings.csv") || r.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("GET /api/v1/cloud?format=csv failed: status=%d cd=%s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	cloudCSVBytes, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(cloudCSVBytes), "service,read_at,check,area,severity,result,") || !strings.Contains(string(cloudCSVBytes), "Azure") || !strings.Contains(string(cloudCSVBytes), "Azure DevOps") || !strings.Contains(string(cloudCSVBytes), "Jira and Confluence") || strings.Contains(string(cloudCSVBytes), "\u2014") {
		t.Fatalf("unexpected Cloud settings CSV:\n%s", string(cloudCSVBytes))
	}
	srv.deps.Cloud = nil

	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/m365?format=checks-csv", viewerTok, nil)
	if r.StatusCode != http.StatusOK || !strings.Contains(r.Header.Get("Content-Disposition"), "numbat-m365-checks.csv") || r.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("GET /api/v1/m365?format=checks-csv failed: status=%d cd=%s", r.StatusCode, r.Header.Get("Content-Disposition"))
	}
	m365CSVBytes, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if !strings.Contains(string(m365CSVBytes), "check_id,category,severity,status,title,found,remediation") || !strings.Contains(string(m365CSVBytes), "M365-EXO-DMARC") || !strings.Contains(string(m365CSVBytes), "M365-INTUNE-JAILBROKEN") || strings.Contains(string(m365CSVBytes), "\u2014") {
		t.Fatalf("unexpected Microsoft 365 checks CSV:\n%s", string(m365CSVBytes))
	}

	// Verify new Attack-Path Quick-Wins & 22-vector Prometheus gauges on /api/v1/metrics.
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/metrics", viewerTok, nil)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/metrics failed: HTTP %d", r.StatusCode)
	}
	metBytes, _ := io.ReadAll(r.Body)
	r.Body.Close()
	metText := string(metBytes)
	for _, want := range []string{"numbat_attack_path_quick_wins_total ", "numbat_attack_path_vectors_enabled_total 23"} {
		if !strings.Contains(metText, want) {
			t.Fatalf("expected /api/v1/metrics to include %q, got:\n%s", want, metText)
		}
	}
}
