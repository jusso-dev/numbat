package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

type stubRunner struct {
	calls   []string
	outputs map[string]string
	codes   map[string]int
}

func (s *stubRunner) Run(_ context.Context, name string, args ...string) (string, int, error) {
	s.calls = append(s.calls, name)
	return s.outputs[name], s.codes[name], nil
}

// approvedScript is what the server shows an approver for a hardening fix.
func approvedScript(fixID string) string {
	fix, _ := protocol.LookupHardeningScript(fixID)
	return fix.PowerShell
}

func TestParseCrossPlatformTelemetryCollectors(t *testing.T) {
	macSnap := &protocol.TelemetrySnapshot{}
	ParseDarwinSwVers("ProductName:\t\tmacOS\nProductVersion:\t\t15.1\nBuildVersion:\t\t24B83\n", macSnap)
	if macSnap.OSName != "macOS" || macSnap.OSVersion != "15.1" || macSnap.OSBuild != "24B83" {
		t.Fatalf("unexpected macOS sw_vers parse: %+v", macSnap)
	}

	linuxSnap := &protocol.TelemetrySnapshot{}
	ParseLinuxOSRelease("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nVERSION_ID=\"24.04\"\n", linuxSnap)
	ParseDpkgInventory("installed\topenssl\t3.0.13-0ubuntu3\topenssl\t3.0.13-0ubuntu3\ninstalled\tcurl\t8.5.0-2ubuntu10\tcurl\t8.5.0-2ubuntu10\n", linuxSnap)
	if linuxSnap.OSName != "Ubuntu 24.04.1 LTS" || len(linuxSnap.InstalledSoftware) != 2 {
		t.Fatalf("unexpected Linux parse: %+v", linuxSnap)
	}
}

func TestExecutorEnforcesReadOnlyAndEd25519Signatures(t *testing.T) {
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := time.Now().UTC()
	manifest := &protocol.SignedTaskManifest{
		ProtocolVersion: protocol.ProtocolVersion,
		TaskID:          "t-1",
		JobID:           "j-1",
		DeviceID:        "dev-1",
		ActionType:      protocol.ActionWingetUpgrade,
		PackageID:       "Google.Chrome",
		PackageName:     "Google Chrome",
		TargetVersion:   "131.0.6778.205",
		CommandPreview:  "winget upgrade --id Google.Chrome --exact --silent",
		IssuedAt:        now,
		ExpiresAt:       now.Add(15 * time.Minute),
		ApprovedBy:      "david@southerncross.gov.au",
	}
	if err := signTask(manifest, kp.PrivateKey); err != nil {
		t.Fatalf("sign: %v", err)
	}

	// 1. Default read-only executor MUST reject without invoking runner.
	runner := &stubRunner{outputs: map[string]string{"winget": "Successfully installed"}}
	roExec := &Executor{AllowAutoHeal: false, DeviceID: "dev-1", PublicKey: kp.PublicKey, Runner: runner, NowFunc: func() time.Time { return now.Add(time.Minute) }}
	res := roExec.Execute(context.Background(), manifest)
	if res.Status != "rejected_readonly" || len(runner.calls) != 0 {
		t.Fatalf("expected rejected_readonly with zero command executions, got %+v calls=%v", res, runner.calls)
	}

	// 2. Opt-in executor MUST reject tampered manifest.
	tampered := *manifest
	tampered.PackageID = "Evil.Trojan"
	optInExec := &Executor{AllowAutoHeal: true, DeviceID: "dev-1", PublicKey: kp.PublicKey, Runner: runner, NowFunc: func() time.Time { return now.Add(time.Minute) }}
	res = optInExec.Execute(context.Background(), &tampered)
	if res.Status != "rejected_signature" || len(runner.calls) != 0 {
		t.Fatalf("expected rejected_signature on tampered task, got %+v calls=%v", res, runner.calls)
	}

	// 3. Valid signed Winget upgrade executes via runner and succeeds.
	res = optInExec.Execute(context.Background(), manifest)
	if res.Status != "succeeded" || len(runner.calls) != 1 || runner.calls[0] != "winget" {
		t.Fatalf("expected succeeded winget execution, got %+v calls=%v", res, runner.calls)
	}

	// 4. Dry-run signed manifest validates signature without executing commands.
	dry := *manifest
	dry.DryRun = true
	_ = signTask(&dry, kp.PrivateKey)
	res = optInExec.Execute(context.Background(), &dry)
	if res.Status != "skipped_dry_run" || len(runner.calls) != 1 {
		t.Fatalf("expected skipped_dry_run with no new command execution, got %+v calls=%v", res, runner.calls)
	}

	// 5. All 8 allowlisted benchmark fixes (including enable_controlled_folder_access) execute with valid Ed25519 signature.
	benchRunner := &stubRunner{outputs: map[string]string{"powershell.exe": "Hardening applied"}}
	benchExec := &Executor{AllowAutoHeal: true, DeviceID: "dev-1", PublicKey: kp.PublicKey, Runner: benchRunner, NowFunc: func() time.Time { return now.Add(time.Minute) }}
	allowlistedIDs := []string{
		"disable_smbv1",
		"enable_firewall_all",
		"enable_defender_realtime",
		"enable_defender_asr",
		"enable_bitlocker",
		"restrict_office_macros",
		"enable_windows_laps",
		"enable_controlled_folder_access",
	}
	for _, fixID := range allowlistedIDs {
		bm := &protocol.SignedTaskManifest{
			ProtocolVersion: protocol.ProtocolVersion,
			TaskID:          "t-bench-" + fixID,
			JobID:           "j-bench",
			DeviceID:        "dev-1",
			ActionType:      protocol.ActionBenchmarkFix,
			BenchmarkFixID:  fixID,
			CommandPreview:  approvedScript(fixID),
			IssuedAt:        now,
			ExpiresAt:       now.Add(15 * time.Minute),
			ApprovedBy:      "david@southerncross.gov.au",
		}
		if err := signTask(bm, kp.PrivateKey); err != nil {
			t.Fatalf("sign %s: %v", fixID, err)
		}
		bres := benchExec.Execute(context.Background(), bm)
		if bres.Status != "succeeded" {
			t.Fatalf("expected allowlisted fix %s to succeed, got %+v", fixID, bres)
		}
	}
	if len(benchRunner.calls) != len(allowlistedIDs) {
		t.Fatalf("expected %d powershell.exe calls, got %d", len(allowlistedIDs), len(benchRunner.calls))
	}
}

func TestReplayProtectionLocalAuditSinkAndVerifiedMSI(t *testing.T) {
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	now := time.Now().UTC()
	tmpDir := t.TempDir()
	replayPath := filepath.Join(tmpDir, "executed.json")
	auditPath := filepath.Join(tmpDir, "audit.jsonl")

	// Serve a verified MSI payload over local HTTPS.
	msiPayload := []byte(msiStart + "synthetic-msi-binary-content-v1")
	sum := sha256.Sum256(msiPayload)
	validHash := hex.EncodeToString(sum[:])

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/good.msi" {
			_, _ = w.Write(msiPayload)
			return
		}
		_, _ = w.Write([]byte("tampered-binary-bytes"))
	}))
	defer tlsSrv.Close()

	runner := &stubRunner{outputs: map[string]string{"msiexec.exe": "MSI installed"}}
	exec := &Executor{
		AllowAutoHeal: true,
		DeviceID:      "dev-1",
		PublicKey:     kp.PublicKey,
		Runner:        runner,
		HTTPClient:    tlsSrv.Client(),
		ReplayGuard:   NewReplayGuard(replayPath),
		AuditSink:     NewLocalAuditSink(auditPath),
		NowFunc:       func() time.Time { return now.Add(time.Minute) },
	}

	// 1. Tampered download hash must fail without invoking msiexec.exe.
	badMSI := &protocol.SignedTaskManifest{
		ProtocolVersion: protocol.ProtocolVersion,
		TaskID:          "task-msi-bad",
		JobID:           "job-msi",
		DeviceID:        "dev-1",
		ActionType:      protocol.ActionMSIInstall,
		DownloadURL:     tlsSrv.URL + "/bad.msi",
		ExpectedSHA256:  validHash,
		CommandPreview:  "msiexec /i bad.msi",
		IssuedAt:        now,
		ExpiresAt:       now.Add(time.Hour),
		ApprovedBy:      "approver@southerncross.gov.au",
	}
	_ = signTask(badMSI, kp.PrivateKey)
	res := exec.Execute(context.Background(), badMSI)
	if res.Status != "failed" || !strings.Contains(res.ErrorMessage, "SHA-256 mismatch") || len(runner.calls) != 0 {
		t.Fatalf("expected SHA-256 mismatch rejection with 0 msiexec calls, got %+v calls=%v", res, runner.calls)
	}

	// 2. Valid MSI download hash succeeds.
	goodMSI := *badMSI
	goodMSI.TaskID = "task-msi-good"
	goodMSI.DownloadURL = tlsSrv.URL + "/good.msi"
	_ = signTask(&goodMSI, kp.PrivateKey)
	res = exec.Execute(context.Background(), &goodMSI)
	if res.Status != "succeeded" || len(runner.calls) != 1 || runner.calls[0] != "msiexec.exe" {
		t.Fatalf("expected succeeded verified MSI install, got %+v calls=%v", res, runner.calls)
	}

	// 3. Replaying task-msi-good even after reload from disk MUST be rejected.
	execReloaded := &Executor{
		AllowAutoHeal: true,
		DeviceID:      "dev-1",
		PublicKey:     kp.PublicKey,
		Runner:        runner,
		HTTPClient:    tlsSrv.Client(),
		ReplayGuard:   NewReplayGuard(replayPath),
		AuditSink:     NewLocalAuditSink(auditPath),
		NowFunc:       func() time.Time { return now.Add(2 * time.Minute) },
	}
	replayRes := execReloaded.Execute(context.Background(), &goodMSI)
	if replayRes.Status != "rejected_replay" || len(runner.calls) != 1 {
		t.Fatalf("expected rejected_replay on duplicate task ID, got %+v calls=%v", replayRes, runner.calls)
	}

	// 4. Local JSONL audit sink recorded all 3 decisions.
	rawAudit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read local audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawAudit)), "\n")
	if len(lines) != 3 || !strings.Contains(string(rawAudit), "rejected_replay") {
		t.Fatalf("expected 3 JSONL audit lines including rejected_replay, got %d:\n%s", len(lines), string(rawAudit))
	}
}

func TestClientRetriesTransient503(t *testing.T) {
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()

	client := NewClient(srv.URL, "")
	client.RetryBaseWait = 5 * time.Millisecond
	health, err := client.CheckHealth(context.Background())
	if err != nil || health["status"] != "ok" || attempts != 3 {
		t.Fatalf("expected retry recovery on attempt 3, got attempts=%d err=%v health=%+v", attempts, err, health)
	}
}

func TestExecutorRejectsUnsafeWingetUnlistedBenchmarkPlaintextMSIAndExpiredManifest(t *testing.T) {
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	auditPath := filepath.Join(t.TempDir(), "sec-audit.jsonl")
	now := time.Now().UTC()
	runner := &stubRunner{}
	exec := &Executor{
		AllowAutoHeal: true,
		DeviceID:      "d1",
		PublicKey:     kp.PublicKey,
		Runner:        runner,
		AuditSink:     NewLocalAuditSink(auditPath),
		NowFunc:       func() time.Time { return now },
	}

	// 1. Unsafe Winget ID injection attempt
	badWinget := &protocol.SignedTaskManifest{
		ProtocolVersion: protocol.ProtocolVersion,
		TaskID:          "t-unsafe-winget",
		JobID:           "j1",
		DeviceID:        "d1",
		ActionType:      protocol.ActionWingetUpgrade,
		PackageID:       "7zip.7zip; calc.exe",
		IssuedAt:        now.Add(-time.Minute),
		ExpiresAt:       now.Add(time.Hour),
		ApprovedBy:      "admin@southerncross.gov.au",
	}
	_ = signTask(badWinget, kp.PrivateKey)
	res := exec.Execute(context.Background(), badWinget)
	if res.Status != "failed" || !strings.Contains(res.ErrorMessage, "not the ID of a Winget package") || len(runner.calls) != 0 {
		t.Fatalf("expected unsafe Winget ID rejection, got %+v calls=%v", res, runner.calls)
	}

	// 2. Unlisted benchmark fix ID
	badBench := &protocol.SignedTaskManifest{
		ProtocolVersion: protocol.ProtocolVersion,
		TaskID:          "t-unsafe-bench",
		JobID:           "j1",
		DeviceID:        "d1",
		ActionType:      protocol.ActionBenchmarkFix,
		BenchmarkFixID:  "arbitrary_shell_escape",
		IssuedAt:        now.Add(-time.Minute),
		ExpiresAt:       now.Add(time.Hour),
		ApprovedBy:      "admin@southerncross.gov.au",
	}
	_ = signTask(badBench, kp.PrivateKey)
	res = exec.Execute(context.Background(), badBench)
	if res.Status != "failed" || !strings.Contains(res.ErrorMessage, "not one of the fixes") || len(runner.calls) != 0 {
		t.Fatalf("expected unlisted benchmark fix rejection, got %+v calls=%v", res, runner.calls)
	}

	// 3. Plaintext HTTP MSI URL rejected
	httpMSI := &protocol.SignedTaskManifest{
		ProtocolVersion: protocol.ProtocolVersion,
		TaskID:          "t-http-msi",
		JobID:           "j1",
		DeviceID:        "d1",
		ActionType:      protocol.ActionMSIInstall,
		DownloadURL:     "http://insecure.example.invalid/pkg.msi",
		ExpectedSHA256:  strings.Repeat("a", 64),
		IssuedAt:        now.Add(-time.Minute),
		ExpiresAt:       now.Add(time.Hour),
		ApprovedBy:      "admin@southerncross.gov.au",
	}
	_ = signTask(httpMSI, kp.PrivateKey)
	res = exec.Execute(context.Background(), httpMSI)
	if res.Status != "failed" || !strings.Contains(res.ErrorMessage, "https://") {
		t.Fatalf("expected https-only MSI rejection, got %+v", res)
	}

	// 4. Expired Ed25519 manifest rejected
	expired := &protocol.SignedTaskManifest{
		ProtocolVersion: protocol.ProtocolVersion,
		TaskID:          "t-expired",
		JobID:           "j1",
		DeviceID:        "d1",
		ActionType:      protocol.ActionWingetUpgrade,
		PackageID:       "7zip.7zip",
		IssuedAt:        now.Add(-5 * time.Hour),
		ExpiresAt:       now.Add(-time.Minute),
		ApprovedBy:      "admin@southerncross.gov.au",
	}
	_ = signTask(expired, kp.PrivateKey)
	res = exec.Execute(context.Background(), expired)
	if res.Status != "rejected_signature" || len(runner.calls) != 0 {
		t.Fatalf("expected expired task manifest to be rejected, got %+v", res)
	}

	// All 4 blocked attempts must be persisted to the local JSONL SIEM audit sink.
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit sink: %v", err)
	}
	if lines := strings.Split(strings.TrimSpace(string(raw)), "\n"); len(lines) != 4 {
		t.Fatalf("expected 4 security rejections in local SIEM audit sink, got %d", len(lines))
	}
}

func TestListeningPortParsersAcrossMacOSLinuxAndWindows(t *testing.T) {
	darwinOut := `COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
postgres  412 _pg    6u  IPv4 0x1234      0t0  TCP *:5432 (LISTEN)
numbat    901 root   8u  IPv4 0x5678      0t0  TCP 127.0.0.1:8480 (LISTEN)
`
	macPorts := ParseDarwinListeningPorts(darwinOut)
	if len(macPorts) != 2 || macPorts[0].Port != 5432 || macPorts[0].Exposure != "all_interfaces" || macPorts[1].Exposure != "loopback" {
		t.Fatalf("unexpected macOS parsed listening ports: %+v", macPorts)
	}

	linuxOut := `State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
LISTEN 0      128    0.0.0.0:5432       0.0.0.0:*         users:(("postgres",pid=1122,fd=5))
LISTEN 0      128    127.0.0.1:6379     0.0.0.0:*         users:(("redis-server",pid=900,fd=6))
`
	lnxPorts := ParseLinuxSSListeningPorts(linuxOut)
	if len(lnxPorts) != 2 || lnxPorts[0].ProcessName != "postgres" || lnxPorts[0].Exposure != "all_interfaces" || lnxPorts[1].Exposure != "loopback" {
		t.Fatalf("unexpected Linux parsed listening ports: %+v", lnxPorts)
	}

	var winSnap protocol.TelemetrySnapshot
	if err := ParseWindowsInventory(`<<<NUMBAT{"os_name":"Windows Server 2022","listening_ports":[{"port":3389,"protocol":"tcp","bind_address":"0.0.0.0","process_name":"svchost"},{"port":5985,"protocol":"tcp","bind_address":"::","process_name":"System"}]}NUMBAT>>>`, &winSnap); err != nil {
		t.Fatal(err)
	}
	if ports := winSnap.SecurityPosture.ListeningPorts; len(ports) != 2 || ports[0].Port != 3389 || ports[0].Exposure != "all_interfaces" {
		t.Fatalf("unexpected Windows parsed listening ports: %+v", ports)
	}
}

func TestDiagnosticsBundleRedactionAndPlatformBenchmarkParsers(t *testing.T) {
	if !ParseDarwinGatekeeper("assessments enabled\n") || ParseDarwinGatekeeper("assessments disabled\n") {
		t.Fatal("ParseDarwinGatekeeper failed")
	}
	if !ParseDarwinSIP("System Integrity Protection status: enabled.\n") || ParseDarwinSIP("System Integrity Protection status: disabled.\n") {
		t.Fatal("ParseDarwinSIP failed")
	}
	if !ParseLinuxAutoUpgrades("APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n") {
		t.Fatal("ParseLinuxAutoUpgrades failed to detect enabled config")
	}
	if ParseLinuxAutoUpgrades("APT::Periodic::Unattended-Upgrade \"0\";\n") {
		t.Fatal("ParseLinuxAutoUpgrades incorrectly reported enabled for 0")
	}
	if !ParseLinuxSecureBoot("SecureBoot enabled\n") || ParseLinuxSecureBoot("SecureBoot disabled\n") {
		t.Fatal("ParseLinuxSecureBoot failed")
	}

	// Verify BuildDiagnostics computes binary hash, pins key fingerprint, reaches server, and NEVER leaks AgentToken.
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/health" {
			_, _ = w.Write([]byte(`{"status":"ok","audit_chain_valid":true}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "agent-state.json")
	secretToken := "nbat_SUPER_SECRET_AGENT_TOKEN_DO_NOT_LEAK"
	if err := SaveState(stateFile, &LocalState{
		ServerURL:           srv.URL,
		DeviceID:            "dev-diag-1",
		AgentToken:          secretToken,
		SigningPublicKeyB64: kp.PublicKeyBase64(),
		AssignedRing:        protocol.RingCanary,
		PollIntervalSeconds: 300,
		EnrolledAt:          time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveState: %v", err)
	}

	diag := BuildDiagnostics(context.Background(), DiagnosticsOptions{
		StateFile:     stateFile,
		AllowAutoHeal: false,
	})
	raw, _ := json.Marshal(diag)
	if strings.Contains(string(raw), secretToken) {
		t.Fatal("CRITICAL: DiagnosticBundle leaked secret AgentToken!")
	}
	if !diag.Enrolled || !diag.SigningKeyPinned || diag.PinnedKeyFingerprint == "" || diag.BinarySHA256 == "" || !diag.ServerReachable {
		t.Fatalf("unexpected diagnostic bundle: %+v", diag)
	}
}

func TestSyncSigningKeyRotatesPinnedKeyVerifiesNewTasksAndLogsAuditEvent(t *testing.T) {
	kpOld, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("keygen old: %v", err)
	}
	kpNew, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("keygen new: %v", err)
	}

	tmpDir := t.TempDir()
	stateFile := filepath.Join(tmpDir, "agent-state.json")
	auditPath := filepath.Join(tmpDir, "agent-audit.jsonl")
	st := &LocalState{
		ServerURL:           "https://numbat.internal",
		DeviceID:            "dev-rot-1",
		AgentToken:          "nbat_test",
		SigningPublicKeyB64: kpOld.PublicKeyBase64(),
		AssignedRing:        protocol.RingCanary,
		PollIntervalSeconds: 300,
		EnrolledAt:          time.Now().UTC(),
	}
	if err := SaveState(stateFile, st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	now := time.Now().UTC()
	exec := &Executor{
		AllowAutoHeal: true,
		DeviceID:      "dev-rot-1",
		PublicKey:     kpOld.PublicKey,
		AuditSink:     NewLocalAuditSink(auditPath),
		NowFunc:       func() time.Time { return now },
	}

	// Malformed key must be rejected without clobbering existing pinned key.
	if rotated, err := SyncSigningKey(st, stateFile, &protocol.HeartbeatResponse{
		Status:              "ok",
		SigningPublicKeyB64: "not-a-valid-ed25519-key",
	}, exec, exec.AuditSink); err == nil || rotated {
		t.Fatalf("expected error rejecting malformed signing key, got rotated=%v err=%v", rotated, err)
	}
	if st.SigningPublicKeyB64 != kpOld.PublicKeyBase64() {
		t.Fatal("malformed rotation overwrote existing pinned signing key")
	}

	// A new key without proof from the old one must be refused, even though it is well formed.
	if rotated, err := SyncSigningKey(st, stateFile, &protocol.HeartbeatResponse{
		Status:              "ok",
		SigningPublicKeyB64: kpNew.PublicKeyBase64(),
		KeyRotatedAt:        now.Format(time.RFC3339),
	}, exec, exec.AuditSink); err == nil || rotated || st.SigningPublicKeyB64 != kpOld.PublicKeyBase64() {
		t.Fatalf("expected an unendorsed signing key to be refused, got rotated=%v err=%v", rotated, err)
	}

	// Valid key rotation must update disk state, executor key, and local SIEM audit sink.
	proof, err := protocol.EndorseNextKey(kpOld, kpNew.PublicKey, now)
	if err != nil {
		t.Fatalf("endorse next key: %v", err)
	}
	rotated, err := SyncSigningKey(st, stateFile, &protocol.HeartbeatResponse{
		Status:              "ok",
		SigningPublicKeyB64: kpNew.PublicKeyBase64(),
		KeyRotatedAt:        now.Format(time.RFC3339),
		KeyEndorsements:     []protocol.SigningKeyEndorsement{proof},
	}, exec, exec.AuditSink)
	if err != nil || !rotated {
		t.Fatalf("expected valid key rotation to succeed, got rotated=%v err=%v", rotated, err)
	}
	reloaded, err := LoadState(stateFile)
	if err != nil || reloaded.SigningPublicKeyB64 != kpNew.PublicKeyBase64() {
		t.Fatalf("expected rotated key persisted to disk, got %+v err=%v", reloaded, err)
	}

	// Old-key manifest must now fail signature verification, while new-key dry-run manifest succeeds.
	oldManifest := &protocol.SignedTaskManifest{
		ProtocolVersion: protocol.ProtocolVersion,
		TaskID:          "task-old-key",
		JobID:           "job-1",
		DeviceID:        "dev-rot-1",
		ActionType:      protocol.ActionWingetUpgrade,
		PackageID:       "7zip.7zip",
		DryRun:          true,
		IssuedAt:        now.Add(-time.Minute),
		ExpiresAt:       now.Add(time.Hour),
		ApprovedBy:      "admin@southerncross.gov.au",
	}
	_ = signTask(oldManifest, kpOld.PrivateKey)
	if res := exec.Execute(context.Background(), oldManifest); res.Status != "rejected_signature" {
		t.Fatalf("expected old-key manifest rejected after rotation, got %+v", res)
	}

	newManifest := *oldManifest
	newManifest.TaskID = "task-new-key"
	newManifest.SignatureB64 = ""
	_ = signTask(&newManifest, kpNew.PrivateKey)
	if res := exec.Execute(context.Background(), &newManifest); res.Status != "skipped_dry_run" {
		t.Fatalf("expected new-key manifest accepted after rotation, got %+v", res)
	}

	raw, err := os.ReadFile(auditPath)
	if err != nil || !strings.Contains(string(raw), "agent.signing_key.updated") {
		t.Fatalf("expected agent.signing_key.updated in local JSONL audit sink, got err=%v content=%s", err, string(raw))
	}
}

func TestClientTLSPinningAcceptsLeafAndSPKIAndRejectsMismatch(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer ts.Close()

	leaf := ts.Certificate()
	caPath := filepath.Join(t.TempDir(), "test-ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatalf("write CA PEM: %v", err)
	}

	leafSum := sha256.Sum256(leaf.Raw)
	spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	leafHex := hex.EncodeToString(leafSum[:])
	spkiHex := "sha256:" + strings.ToUpper(hex.EncodeToString(spkiSum[:]))

	// 1. Leaf certificate SHA-256 pin must succeed.
	cLeaf, err := NewClientWithTLS(ts.URL, "", caPath, leafHex)
	if err != nil {
		t.Fatalf("NewClientWithTLS leaf: %v", err)
	}
	cLeaf.MaxRetries = 1
	if _, err := cLeaf.CheckHealth(context.Background()); err != nil {
		t.Fatalf("expected matching leaf SHA-256 pin to pass, got %v", err)
	}

	// 2. SPKI SHA-256 pin (with sha256: prefix and uppercase) must succeed.
	cSPKI, err := NewClientWithTLS(ts.URL, "", caPath, spkiHex)
	if err != nil {
		t.Fatalf("NewClientWithTLS SPKI: %v", err)
	}
	cSPKI.MaxRetries = 1
	if _, err := cSPKI.CheckHealth(context.Background()); err != nil {
		t.Fatalf("expected matching SPKI SHA-256 pin to pass, got %v", err)
	}

	// 3. Mismatched valid-length pin must fail handshake.
	badPin := strings.Repeat("a", 64)
	cBad, err := NewClientWithTLS(ts.URL, "", caPath, badPin)
	if err != nil {
		t.Fatalf("NewClientWithTLS badPin: %v", err)
	}
	cBad.MaxRetries = 1
	if _, err := cBad.CheckHealth(context.Background()); err == nil {
		t.Fatal("expected mismatched TLS SHA-256 pin to reject server certificate")
	}

	// 4. Malformed pin must fail fast at client creation.
	if _, err := NewClientWithTLS(ts.URL, "", caPath, "not-a-sha256"); err == nil {
		t.Fatal("expected malformed TLS pin to fail validation")
	}
}

func TestEvaluateLocalAttackSurface(t *testing.T) {
	// 1. Hardened Windows endpoint must score 0 (Grade A) with zero precursors.
	clean := &protocol.TelemetrySnapshot{
		Hostname:    "CBR-HARDENED-01",
		OS:          "windows",
		OSVersion:   "24H2",
		Arch:        "amd64",
		LocalAdmins: []string{"Administrator"},
		Hardware: protocol.HardwareInfo{
			TPMVersion: "2.0",
			SecureBoot: true,
		},
		SecurityPosture: protocol.SecurityPosture{
			AVProduct:              "Microsoft Defender",
			AVEnabled:              true,
			AVRealtimeProtection:   true,
			DiskEncrypted:          true,
			EncryptionMethod:       "BitLocker",
			FirewallEnabled:        true,
			SMBv1Disabled:          true,
			ASRRulesCount:          12,
			ControlledFolderAccess: true,
			OfficeMacrosRestricted: true,
			OSCriticalPending:      0,
			ListeningPorts: []protocol.ListeningService{
				{Port: 5432, Protocol: "tcp", BindAddress: "127.0.0.1", Exposure: "loopback"},
			},
		},
	}
	cleanRep := EvaluateLocalAttackSurface(clean)
	if cleanRep.TotalSignals != 0 || !cleanRep.OfflineReadOnly {
		t.Fatalf("a well set up computer should have nothing to report, got %+v", cleanRep)
	}
	if !strings.Contains(RenderLocalAttackSurfaceText(cleanRep), "It found nothing.") {
		t.Fatalf("unexpected clean text output: %s", RenderLocalAttackSurfaceText(cleanRep))
	}

	// 2. A badly set up one has all ten problems, with the most serious first.
	exposed := &protocol.TelemetrySnapshot{
		Hostname:    "SYD-LEGACY-01",
		OS:          "windows",
		OSVersion:   "22H2",
		Arch:        "amd64",
		LocalAdmins: []string{"Administrator", "svc_backup", "j.smith"},
		Hardware: protocol.HardwareInfo{
			TPMVersion: "None",
			SecureBoot: false,
		},
		SecurityPosture: protocol.SecurityPosture{
			AVProduct:              "Microsoft Defender",
			AVEnabled:              false,
			AVRealtimeProtection:   false,
			DiskEncrypted:          false,
			EncryptionMethod:       "None",
			FirewallEnabled:        false,
			SMBv1Disabled:          false,
			ASRRulesCount:          2,
			OfficeMacrosRestricted: false,
			OSCriticalPending:      3,
			OSPatchesPending:       7,
			ListeningPorts: []protocol.ListeningService{
				{Port: 3389, Protocol: "tcp", BindAddress: "0.0.0.0", Exposure: "all_interfaces"},
				{Port: 5432, Protocol: "tcp", BindAddress: "0.0.0.0", Exposure: "all_interfaces"},
			},
		},
	}
	expRep := EvaluateLocalAttackSurface(exposed)
	if expRep.TotalSignals != 10 {
		t.Fatalf("expected 10 signals, got %+v", expRep)
	}
	if expRep.CriticalCount != 4 || expRep.HighCount != 6 {
		t.Fatalf("expected 4 critical and 6 high signals, got critical=%d high=%d", expRep.CriticalCount, expRep.HighCount)
	}
	txt := RenderLocalAttackSurfaceText(expRep)
	for _, want := range []string{
		"Critical: The disk is not encrypted", "Microsoft Defender is installed, but it is off.", "PostgreSQL (port 5432), RDP (port 3389).",
		"Secure Boot is off, and no TPM was found.", "3 critical system updates are waiting", "Auto-Heal can do this.", "Nothing was changed, and nothing was sent.",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("the report should say %q:\n%s", want, txt)
		}
	}
	if strings.LastIndex(txt, "Critical: ") > strings.Index(txt, "High: ") {
		t.Error("the most serious should come first")
	}
}

func TestExecutorRefusesTasksSignedForAnotherDevice(t *testing.T) {
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	m := &protocol.SignedTaskManifest{
		TaskID: "t", JobID: "j", DeviceID: "dev-a", ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: "disable_smbv1",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	if err := signTask(m, kp.PrivateKey); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"dev-b", ""} {
		runner := &stubRunner{}
		e := &Executor{AllowAutoHeal: true, DeviceID: id, PublicKey: kp.PublicKey, Runner: runner}
		if res := e.Execute(context.Background(), m); res.Status != protocol.TaskResultRejectedDevice || len(runner.calls) != 0 {
			t.Fatalf("device %q ran a task signed for dev-a: %+v", id, res)
		}
	}
}

func TestExecutorDoesNotRunWhenReplayJournalCannotBeWritten(t *testing.T) {
	kp, _ := protocol.GenerateSigningKeyPair()
	now := time.Now().UTC()
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m := &protocol.SignedTaskManifest{
		TaskID: "t", JobID: "j", DeviceID: "d", ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: "disable_smbv1",
		IssuedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	_ = signTask(m, kp.PrivateKey)
	runner := &stubRunner{}
	e := &Executor{AllowAutoHeal: true, DeviceID: "d", PublicKey: kp.PublicKey, Runner: runner, ReplayGuard: NewReplayGuard(filepath.Join(blocker, "journal.json"))}
	if res := e.Execute(context.Background(), m); res.Status != "failed" || len(runner.calls) != 0 {
		t.Fatalf("task ran without replay protection: %+v", res)
	}
}

func TestInstallerExitCodesAndWingetDiscovery(t *testing.T) {
	for _, c := range []struct {
		action protocol.HealActionType
		code   uint32
		ok     bool
	}{
		{protocol.ActionMSIInstall, 3010, true},
		{protocol.ActionMSIInstall, 1603, false},
		{protocol.ActionMSIInstall, 1618, false},
		{protocol.ActionWingetUpgrade, 0x8A15002B, true},
		{protocol.ActionWingetUpgrade, 0x8A150014, false},
		{protocol.ActionAppUninstall, 0x8A150014, true},
		{protocol.ActionWingetUpgrade, 0x8A15010B, true},
		{protocol.ActionWingetUpgrade, 0x8A15010E, true},
		{protocol.ActionAppUninstall, 0x8A15010E, false},
		{protocol.ActionWingetUpgrade, 0x8A150101, false},
	} {
		if _, ok := describeExit(c.action, int(c.code)); ok != c.ok {
			t.Errorf("%s exit %#x: success=%v, want %v", c.action, c.code, ok, c.ok)
		}
	}
	base := `C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_`
	got := newestWinget([]string{base + `1.9.1_x64__8wekyb3d8bbwe\winget.exe`, base + `1.28.0_x64__8wekyb3d8bbwe\winget.exe`, base + `1.10.3_x64__8wekyb3d8bbwe\winget.exe`})
	if !strings.Contains(got, "_1.28.0_") {
		t.Fatalf("picked an old winget: %s", got)
	}
}

type argsRunner struct{ args []string }

func (r *argsRunner) Run(_ context.Context, _ string, args ...string) (string, int, error) {
	r.args = args
	return "", 0, nil
}

func TestWingetInstallsAnExactVersionOnlyWhenPinned(t *testing.T) {
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for _, pin := range []bool{false, true} {
		m := &protocol.SignedTaskManifest{
			ProtocolVersion: protocol.ProtocolVersion, TaskID: "t", JobID: "j", DeviceID: "d", ActionType: protocol.ActionWingetUpgrade,
			PackageID: "Google.Chrome", TargetVersion: "143.0.10", PinVersion: pin, IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour),
		}
		if err := signTask(m, kp.PrivateKey); err != nil {
			t.Fatal(err)
		}
		runner := &argsRunner{}
		e := &Executor{AllowAutoHeal: true, DeviceID: "d", PublicKey: kp.PublicKey, Runner: runner, ReplayGuard: NewReplayGuard(filepath.Join(t.TempDir(), "journal.json"))}
		if res := e.Execute(context.Background(), m); res.Status != protocol.TaskResultSucceeded {
			t.Fatalf("pinned=%v: %+v", pin, res)
		}
		if got := strings.Contains(strings.Join(runner.args, " "), "--version 143.0.10"); got != pin {
			t.Errorf("pinned=%v ran winget %v", pin, runner.args)
		}
		// Nobody between the server and the agent can turn pinning on or off.
		m.PinVersion = !pin
		if res := e.Execute(context.Background(), m); res.Status == protocol.TaskResultSucceeded {
			t.Error("a changed manifest was accepted")
		}
	}
}

func TestLinuxPackagesSayWhatTheyWereBuiltFrom(t *testing.T) {
	deb := &protocol.TelemetrySnapshot{}
	ParseDpkgInventory("installed\tlibssl3t64\t3.0.13-0ubuntu3.4\topenssl\t3.0.13-0ubuntu3.4\n"+
		"installed\taspnetcore-runtime-8.0\t8.0.8-0ubuntu1~24.04.1\tdotnet8\t8.0.108-8.0.8-0ubuntu1~24.04.1\n"+
		"config-files\tlinux-image-6.8.0-31-generic\t6.8.0-31.31\tlinux-signed\t6.8.0-31.31\n", deb)
	if len(deb.InstalledSoftware) != 2 {
		t.Fatalf("a package that was removed is still listed: %+v", deb.InstalledSoftware)
	}
	if sw := deb.InstalledSoftware[0]; sw.Build().SourceName != "openssl" || sw.Build().SourceVersion != "" {
		t.Errorf("%+v", sw)
	}
	if sw := deb.InstalledSoftware[1]; sw.Build().SourceName != "dotnet8" || sw.Build().SourceVersion != "8.0.108-8.0.8-0ubuntu1~24.04.1" {
		t.Errorf("%+v", sw)
	}

	rpm := &protocol.TelemetrySnapshot{}
	ParseRPMInventory("cups-libs\t1:2.3.3op2-38.el9\tcups-2.3.3op2-38.el9.src.rpm\t(none)\n"+
		"postgresql-server\t0:15.5-1.module+el8.9.0+20785+1a1b2c3d\tpostgresql-15.5-1.module+el8.9.0+20785+1a1b2c3d.src.rpm\tpostgresql:15:8090020231114113712:a75119d5\n"+
		"gpg-pubkey\t0:fd431d51-4ae0493b\t(none)\t(none)\n", rpm)
	if len(rpm.InstalledSoftware) != 2 {
		t.Fatalf("%+v", rpm.InstalledSoftware)
	}
	if sw := rpm.InstalledSoftware[0]; sw.Version != "1:2.3.3op2-38.el9" || sw.Build().SourceName != "cups" || sw.Build().Module != "" {
		t.Errorf("%+v", sw)
	}
	if sw := rpm.InstalledSoftware[1]; sw.Version != "15.5-1.module+el8.9.0+20785+1a1b2c3d" || sw.Build().SourceName != "postgresql" || !strings.HasPrefix(sw.Build().Module, "postgresql:15:") {
		t.Errorf("%+v", sw)
	}
}

// answers runs nothing, and replies to each command with fixed text. A command it does not know is not installed.
type answers map[string]string

func (a answers) Run(_ context.Context, name string, _ ...string) (string, int, error) {
	if out, ok := a[name]; ok {
		return out, 0, nil
	}
	return "", 127, errors.New("not found")
}

func TestOnlyARuleThatRefusesEverythingIsAFirewall(t *testing.T) {
	nft := func(rules string) string {
		return "table ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tct state established,related accept\n\t\t" + rules + "\n\t}\n}\n"
	}
	for rules, want := range map[string]bool{
		"drop":   true,
		"reject": true,
		"counter packets 12 bytes 700 reject with icmp type host-prohibited": true,
		`log prefix "refused: " drop`:                                        true,
		`iifname != "lo" counter packets 0 bytes 0 drop`:                     true,
		`iifname "docker0" drop`:                                             false, // the other networks are open
		"accept\n\t\tdrop":                                                   false, // nothing reaches the second rule
		"counter packets 29 bytes 3133 jump ufw-reject-input":                false, // left behind when ufw is turned off
		"tcp dport 22 ip saddr @addr-set-sshd reject":                        false, // Fail2ban
		"ct state invalid drop":                                              false,
		`tcp dport 22 accept comment "do not reject"`:                        false,
	} {
		if refusesIncoming(nft(rules)) != want {
			t.Errorf("nft %q: want %v", rules, want)
		}
	}
	for rules, want := range map[string]bool{
		"-P INPUT DROP\n":   true,
		"-P INPUT ACCEPT\n": false,
		"-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n":          true,
		"-P INPUT ACCEPT\n-A INPUT ! -i lo -j DROP\n":                                                                             true,
		"-P INPUT ACCEPT\n-A INPUT -i docker0 -j DROP\n":                                                                          false,
		"-P INPUT ACCEPT\n-A INPUT -j ACCEPT\n-A INPUT -j DROP\n":                                                                 false,
		"-P INPUT ACCEPT\n-A INPUT -m comment --comment \"the rest\" -j DROP\n":                                                   true,
		"-P INPUT ACCEPT\n-A INPUT -s 203.0.113.9/32 -j DROP\n-A INPUT -m conntrack --ctstate INVALID -j DROP\n-A INPUT -j f2b\n": false,
	} {
		if iptablesRefusesIncoming(rules) != want {
			t.Errorf("iptables %q: want %v", rules, want)
		}
	}
}

func TestALinuxFirewallIsOnlyOffWhenSomethingSaysSo(t *testing.T) {
	const cloud = "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n"
	const docker = "table ip nat {\n\tchain POSTROUTING {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n\t}\n}\ntable ip filter {\n\tchain INPUT {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n\tchain FORWARD {\n\t\ttype filter hook forward priority filter; policy drop;\n\t}\n}\n"
	for name, tc := range map[string]struct {
		runner    answers
		on, known bool
	}{
		"ufw is on":                         {answers{"ufw": "Status: active\n"}, true, true},
		"ufw is off":                        {answers{"ufw": "Status: inactive\n"}, false, true},
		"firewalld is on":                   {answers{"firewall-cmd": "running\n"}, true, true},
		"firewalld is off":                  {answers{"firewall-cmd": "not running\n"}, false, true},
		"only nftables, which drops":        {answers{"nft": cloud}, true, true},
		"ufw is off, but nftables drops":    {answers{"ufw": "Status: inactive\n", "nft": cloud}, true, true},
		"only IPv6 is refused":              {answers{"nft": "table ip filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}\ntable ip6 filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\ntable arp filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n"}, false, true},
		"nftables only forwards containers": {answers{"nft": docker}, false, true},
		"only iptables, which drops":        {answers{"iptables": "-P INPUT ACCEPT\n-A INPUT -m state --state ESTABLISHED -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n"}, true, true},
		"only iptables, which does not":     {answers{"iptables": "-P INPUT ACCEPT\n"}, false, true},
		"nothing could be asked":            {answers{}, false, false},
	} {
		c := &Collector{Runner: tc.runner}
		if on, known := c.linuxFirewall(t.Context()); on != tc.on || known != tc.known {
			t.Errorf("%s: on=%v known=%v", name, on, known)
		}
	}
}

// nothingInstalled is a computer that has none of the programs.
type nothingInstalled struct{}

func (nothingInstalled) Run(_ context.Context, name string, _ ...string) (string, int, error) {
	return "", 1, &exec.Error{Name: name, Err: exec.ErrNotFound}
}

func TestAServerWithoutAFirewallProgramHasNoFirewall(t *testing.T) {
	if on, known := (&Collector{Runner: nothingInstalled{}}).linuxFirewall(t.Context()); on || !known {
		t.Errorf("on=%v known=%v", on, known)
	}
}

func TestTheSystemDiskDecidesWhetherItIsEncrypted(t *testing.T) {
	for name, tc := range map[string]struct {
		runner           answers
		encrypted, known bool
	}{
		"LUKS under LVM":              {answers{"findmnt": "/dev/mapper/vg-root\n", "lsblk": "lvm\ncrypt\npart\ndisk\n"}, true, true},
		"a plain partition":           {answers{"findmnt": "/dev/sda1\n", "lsblk": "part\ndisk\n"}, false, true},
		"Btrfs":                       {answers{"findmnt": "/dev/vda2[/root]\n", "lsblk": "part\ndisk\n"}, false, true},
		"a container":                 {answers{"findmnt": "overlay\n"}, false, false},
		"nothing to ask":              {answers{}, false, false},
		"a disk that cannot be shown": {answers{"findmnt": "/dev/root\n"}, false, false},
	} {
		if encrypted, known := (&Collector{Runner: tc.runner}).linuxDiskEncrypted(t.Context()); encrypted != tc.encrypted || known != tc.known {
			t.Errorf("%s: encrypted=%v known=%v", name, encrypted, known)
		}
	}
}

// defenderSays replies to "mdatp health --field <name>" the way Defender does.
type defenderSays map[string]string

func (d defenderSays) Run(_ context.Context, name string, args ...string) (string, int, error) {
	if name == "mdatp" && len(args) == 3 {
		return d[args[2]] + "\n", 0, nil
	}
	return "", 127, errors.New("not found")
}

func TestDefenderOnLinuxAndMac(t *testing.T) {
	on := defenderSays{"real_time_protection_enabled": "true", "definitions_status": `"up_to_date"`, "definitions_version": `"1.467.178.0"`, "passive_mode_enabled": "false"}
	var p protocol.SecurityPosture
	(&Collector{Runner: on}).defender(t.Context(), &p)
	if !p.AVRealtimeProtection || !p.AVSignaturesUpToDate || p.AVSignatureVersion != "1.467.178.0" || p.AVProduct == "" {
		t.Errorf("%+v", p)
	}
	p = protocol.SecurityPosture{}
	(&Collector{Runner: defenderSays{"real_time_protection_enabled": "false [managed]", "definitions_status": `"out_of_date"`}}).defender(t.Context(), &p)
	if p.AVRealtimeProtection || p.AVSignaturesUpToDate || p.AVProduct == "" {
		t.Errorf("it is installed, and not protecting: %+v", p)
	}
	p = protocol.SecurityPosture{}
	(&Collector{Runner: defenderSays{"real_time_protection_enabled": "true", "real_time_protection_available": "false"}}).defender(t.Context(), &p)
	if p.AVRealtimeProtection {
		t.Error("it is turned on, and does not work on this computer")
	}
	// XProtect, or another product, is what protects it in these.
	for _, runner := range []CommandRunner{defenderSays{"real_time_protection_enabled": "false", "passive_mode_enabled": "true"}, answers{}} {
		p = protocol.SecurityPosture{AVProduct: "macOS XProtect", AVRealtimeProtection: true}
		(&Collector{Runner: runner}).defender(t.Context(), &p)
		if p.AVProduct != "macOS XProtect" || !p.AVRealtimeProtection {
			t.Errorf("%+v", p)
		}
	}
}

func TestLinuxHardwareText(t *testing.T) {
	if got := parseMemTotal("MemTotal:       16341600 kB\nMemFree: 1 kB\n"); got != 16 {
		t.Errorf("%d GB", got)
	}
	if got := parseCPUModel("processor\t: 0\nmodel name\t: Intel(R) Xeon(R) Platinum 8370C\n", "model name"); got != "Intel(R) Xeon(R) Platinum 8370C" {
		t.Error(got)
	}
	if usefulSerial("To Be Filled By O.E.M.") != "" || usefulSerial("PF3ABCDE") != "PF3ABCDE" {
		t.Error("a placeholder is not a serial number")
	}
}

func TestMacHardwareAndFirewallText(t *testing.T) {
	if got := parseMacSerial("  {\n    \"IOPlatformUUID\" = \"1-2\"\n    \"IOPlatformSerialNumber\" = \"ABC123XYZ\"\n  }\n"); got != "ABC123XYZ" {
		t.Error(got)
	}
	for out, want := range map[string]bool{
		"Firewall is enabled. (State = 1)":                                         true,
		"Firewall is blocking all non-essential incoming connections. (State = 2)": true,
		"Firewall is disabled. (State = 0)":                                        false,
	} {
		if macFirewallOn(out) != want {
			t.Errorf("%q: want %v", out, want)
		}
	}
}

func TestASettingThatCouldNotBeReadIsNotAFailedCheck(t *testing.T) {
	ids := func(snap protocol.TelemetrySnapshot) string {
		var out []string
		for _, c := range evaluateCommonBenchmarks(&snap) {
			out = append(out, c.CheckID)
			if snap.OS != "windows" && strings.Contains(c.Remediation, "Auto-Heal") {
				t.Errorf("Auto-Heal cannot do this on %s: %s", snap.OS, c.Remediation)
			}
		}
		return strings.Join(out, " ")
	}
	all := "CIS-DISK-ENC CIS-HOST-FW E8-AV-REALTIME"
	for want, snap := range map[string]protocol.TelemetrySnapshot{
		all:                        {OS: "windows"},
		"CIS-DISK-ENC CIS-HOST-FW": {OS: "linux"},
		"E8-AV-REALTIME":           {OS: "linux", SecurityPosture: protocol.SecurityPosture{AVProduct: "Microsoft Defender for Endpoint", FailedSections: []string{protocol.SectionEncryption, protocol.SectionFirewall}}},
		"CIS-HOST-FW":              {OS: "darwin", SecurityPosture: protocol.SecurityPosture{AVProduct: "macOS XProtect", FailedSections: []string{protocol.SectionEncryption, protocol.SectionAntivirus}}},
	} {
		if got := ids(snap); got != want {
			t.Errorf("%s: got %q, want %q", snap.OS, got, want)
		}
	}
}

// oldRPM does not know about modules. It says so once for each package, and that it worked.
type oldRPM struct{ packages string }

func (r oldRPM) Run(_ context.Context, name string, args ...string) (string, int, error) {
	if name != "rpm" {
		return "", 1, &exec.Error{Name: name, Err: exec.ErrNotFound}
	}
	if strings.Contains(args[2], "MODULARITYLABEL") {
		return strings.Repeat("error: incorrect format: unknown tag: \"MODULARITYLABEL\"\n", 3), 0, nil
	}
	return r.packages, 0, nil
}

func TestAnAnswerWithoutPackagesIsNoAnswer(t *testing.T) {
	var snap protocol.TelemetrySnapshot
	(&Collector{Runner: oldRPM{"bash\t0:5.2-1\tbash-5.2-1.src.rpm\n"}}).linuxPackages(t.Context(), &snap)
	if len(snap.InstalledSoftware) != 1 || snap.InstalledSoftware[0].Version != "5.2-1" || len(snap.SecurityPosture.FailedSections) != 0 {
		t.Errorf("%+v", snap)
	}
	for _, runner := range []CommandRunner{oldRPM{""}, answers{"dpkg-query": ""}, nothingInstalled{}} {
		snap = protocol.TelemetrySnapshot{}
		(&Collector{Runner: runner}).linuxPackages(t.Context(), &snap)
		if !slices.Contains(snap.SecurityPosture.FailedSections, protocol.SectionSoftware) {
			t.Errorf("%#v: a computer with nothing installed at all was believed", runner)
		}
	}
}

// msiStart is how every MSI package starts.
const msiStart = "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"

// Installers come from other places than Numbat, can be big, and must not wait where other people can touch them.
func TestInstallersAreDownloadedSafely(t *testing.T) {
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"/app.msi": msiStart + "app", "/setup.msi": "MZ and the rest of an EXE", "/big.msi": msiStart + strings.Repeat("x", 100)}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(files[r.URL.Path])) }))
	defer srv.Close()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	// The pin is for Numbat's certificate, and this is another server.
	client, err := NewClientWithTLS("https://numbat.example.gov.au", "token", ca, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if client.Downloads.Timeout != 0 || client.HTTPClient.Timeout == 0 {
		t.Errorf("downloads stop after %s, and calls to Numbat after %s", client.Downloads.Timeout, client.HTTPClient.Timeout)
	}
	if resp, err := client.HTTPClient.Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Error("the pin no longer protects calls to Numbat")
	}

	work := filepath.Join(dir, "state")
	left := filepath.Join(work, "numbat-msi-left")
	if err := os.MkdirAll(left, 0o700); err != nil {
		t.Fatal(err)
	}
	defer func(was int64) { maxInstaller = was }(maxInstaller)
	maxInstaller = 50
	for path, want := range map[string]string{"/app.msi": "", "/setup.msi": "not an MSI package", "/big.msi": "larger than"} {
		runner := &argsRunner{}
		exec := &Executor{AllowAutoHeal: true, DeviceID: "d", PublicKey: kp.PublicKey, Runner: runner, HTTPClient: client.Downloads, WorkDir: work}
		sum := sha256.Sum256([]byte(files[path]))
		m := &protocol.SignedTaskManifest{
			ProtocolVersion: protocol.ProtocolVersion, TaskID: path, JobID: "j", DeviceID: "d", ActionType: protocol.ActionMSIInstall, DownloadURL: srv.URL + path,
			ExpectedSHA256: hex.EncodeToString(sum[:]), IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), ApprovedBy: "a@example.gov.au",
		}
		if err := signTask(m, kp.PrivateKey); err != nil {
			t.Fatal(err)
		}
		res := exec.Execute(t.Context(), m)
		if ran := len(runner.args) > 0; ran != (want == "") || !strings.Contains(res.ErrorMessage, want) {
			t.Errorf("%s: ran %v, %+v", path, ran, res)
		}
		if want == "" && !strings.HasPrefix(strings.Join(runner.args, " "), "/i "+work) {
			t.Errorf("it ran from somewhere else: %v", runner.args)
		}
	}
	if files, _ := os.ReadDir(work); len(files) != 0 {
		t.Errorf("left behind: %v", files)
	}
}

// signTask signs a task the way the server does, with the command that belongs to it.
func signTask(m *protocol.SignedTaskManifest, key ed25519.PrivateKey) error {
	if command, err := m.Command(); err == nil {
		m.CommandPreview = command
	}
	return protocol.SignTask(m, key)
}

// The approver read one thing, and the rest of the task says another.
func TestOnlyTheApprovedCommandRuns(t *testing.T) {
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*protocol.SignedTaskManifest){
		"another app":        func(m *protocol.SignedTaskManifest) { m.PackageID = "Contoso.SecuritySensor" },
		"an ID that is none": func(m *protocol.SignedTaskManifest) { m.PackageID, m.PackageName = "Old Toolbar", "Security Sensor" },
		"another action":     func(m *protocol.SignedTaskManifest) { m.ActionType = protocol.ActionWingetUpgrade },
		"nothing":            func(*protocol.SignedTaskManifest) {},
	} {
		m := &protocol.SignedTaskManifest{
			ProtocolVersion: protocol.ProtocolVersion, TaskID: "t", JobID: "j", DeviceID: "d", ActionType: protocol.ActionAppUninstall, PackageID: "Adobe.Flash",
			IssuedAt: time.Now(), ExpiresAt: time.Now().Add(time.Hour), ApprovedBy: "a",
		}
		if m.CommandPreview, err = m.Command(); err != nil {
			t.Fatal(err)
		}
		change(m)
		if err := protocol.SignTask(m, kp.PrivateKey); err != nil {
			t.Fatal(err)
		}
		runner := &argsRunner{}
		res := (&Executor{AllowAutoHeal: true, DeviceID: "d", PublicKey: kp.PublicKey, Runner: runner}).Execute(t.Context(), m)
		if ran := runner.args != nil; ran != (name == "nothing") {
			t.Errorf("%s: ran %v, %s", name, runner.args, res.ErrorMessage)
		}
	}
}
