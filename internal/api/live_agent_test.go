package api

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/agent"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/pkg/protocol"

	"github.com/jusso-dev/numbat/internal/auth"
)

type recordingRunner struct{ calls []string }

func (r *recordingRunner) Run(_ context.Context, name string, args ...string) (string, int, error) {
	r.calls = append(r.calls, name+" "+strings.Join(args, " "))
	return "ok", 0, nil
}

// TestRealAgentHealsAndProvesItOverTheWire drives the shipped agent client and executor against the HTTP
// API. Nothing is simulated except the Windows command itself.
func TestRealAgentHealsAndProvesItOverTheWire(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	ctx := context.Background()
	_, token, err := deps.Store.CreateEnrolmentToken(ctx, "live", protocol.RingCanary, true, time.Hour, "admin@example.gov.au")
	if err != nil {
		t.Fatal(err)
	}

	client := agent.NewClient(ts.URL, "")
	enrolled, err := client.Enrol(ctx, protocol.EnrolRequest{EnrolmentToken: token, Hostname: "LIVE-01", OS: "windows", AutoHealOptIn: true})
	if err != nil {
		t.Fatal(err)
	}
	state := &agent.LocalState{DeviceID: enrolled.DeviceID, SigningPublicKeyB64: enrolled.SigningPublicKeyB64}
	key, _ := protocol.DecodePublicKeyBase64(enrolled.SigningPublicKeyB64)
	runner := &recordingRunner{}
	exec := &agent.Executor{
		AllowAutoHeal: true, DeviceID: enrolled.DeviceID, PublicKey: key, Runner: runner,
		ReplayGuard: agent.NewReplayGuard(filepath.Join(t.TempDir(), "journal.json")),
	}
	inventory := func(cfa bool) {
		t.Helper()
		if err := client.SubmitTelemetry(ctx, &protocol.TelemetrySnapshot{
			Hostname: "LIVE-01", OS: "windows", OSName: "Windows 11 Enterprise", AutoHealOptIn: true,
			SecurityPosture: protocol.SecurityPosture{ControlledFolderAccess: cfa},
		}); err != nil {
			t.Fatal(err)
		}
	}
	inventory(false)

	op := &auth.Principal{ID: "op", Email: "op@example.gov.au", Role: auth.RoleOperator}
	ap := &auth.Principal{ID: "ap", Email: "ap@example.gov.au", Role: auth.RoleApprover}
	job, err := deps.Heal.CreateJob(ctx, op, heal.CreateJobInput{
		ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: "enable_controlled_folder_access", DeviceIDs: []string{enrolled.DeviceID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := deps.Heal.ApproveJob(ctx, ap, job.ID, heal.ApprovalInput{OutsideWindow: true, Reason: "Urgent, do not wait"}); err != nil {
		t.Fatal(err)
	}

	// The tenant key is rotated after approval and before the agent checks in.
	if _, _, err := deps.Heal.RotateSigningKey(ctx, &auth.Principal{ID: "ad", Email: "ad@example.gov.au", Role: auth.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	hb, err := client.Heartbeat(ctx, protocol.HeartbeatRequest{AutoHealOptIn: true})
	if err != nil || hb.PendingTasks != 1 {
		t.Fatalf("heartbeat: pending=%+v err=%v", hb, err)
	}
	if rotated, err := agent.SyncSigningKey(state, "", hb, exec, nil); err != nil || !rotated {
		t.Fatalf("agent could not follow the rotation: %v", err)
	}

	tasks, err := client.PollTasks(ctx)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("poll: %d tasks, err=%v", len(tasks), err)
	}
	res := exec.Execute(ctx, &tasks[0])
	if res.Status != protocol.TaskResultSucceeded || len(runner.calls) != 1 {
		t.Fatalf("execute: %+v calls=%v", res, runner.calls)
	}
	if script, _ := protocol.LookupHardeningScript("enable_controlled_folder_access"); !strings.Contains(runner.calls[0], script.PowerShell) {
		t.Fatalf("agent ran something other than the approved script: %s", runner.calls[0])
	}
	if err := client.ReportTaskResult(ctx, res); err != nil {
		t.Fatal(err)
	}

	verification := func() string {
		task, err := deps.Store.GetHealTask(ctx, tasks[0].TaskID)
		if err != nil {
			t.Fatal(err)
		}
		return task.VerificationStatus
	}
	if got := verification(); got != heal.VerificationPending {
		t.Fatalf("success report alone gave verification %q", got)
	}
	inventory(true)
	if got := verification(); got != heal.VerificationVerified {
		t.Fatalf("fresh inventory gave verification %q", got)
	}

	// An operator cannot use the demo simulator to invent evidence for a real endpoint.
	r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs/"+job.ID+"/simulate-ring", loginAs(t, ts.URL, "operator"), map[string]any{})
	defer r.Body.Close()
	if r.StatusCode == http.StatusOK {
		t.Fatal("simulated a ring that contains a real agent")
	}
}
