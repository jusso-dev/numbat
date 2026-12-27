package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// fixServer hands out one signed fix at a time and can be told to answer results with an error.
type fixServer struct {
	*httptest.Server
	queue    []*protocol.SignedTaskManifest
	answer   int
	reported []protocol.TaskResultRequest
}

func newFixServer(t *testing.T, queue ...*protocol.SignedTaskManifest) *fixServer {
	t.Helper()
	s := &fixServer{queue: queue}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/result") {
			if s.answer != 0 {
				http.Error(w, "no", s.answer)
				return
			}
			var res protocol.TaskResultRequest
			_ = json.NewDecoder(r.Body).Decode(&res)
			s.reported = append(s.reported, res)
			return
		}
		tasks := []*protocol.SignedTaskManifest{}
		if len(s.queue) > 0 {
			tasks, s.queue = s.queue[:1], s.queue[1:]
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"tasks": tasks})
	}))
	t.Cleanup(s.Close)
	return s
}

func signedFix(t *testing.T, kp *protocol.SigningKeyPair, id, script string) *protocol.SignedTaskManifest {
	t.Helper()
	now := time.Now().UTC()
	m := &protocol.SignedTaskManifest{
		ProtocolVersion: protocol.ProtocolVersion, TaskID: id, JobID: "j", DeviceID: "dev-1", ActionType: protocol.ActionBenchmarkFix,
		BenchmarkFixID: "disable_smbv1", CommandPreview: script, IssuedAt: now, ExpiresAt: now.Add(time.Hour), ApprovedBy: "ap@example.gov.au",
	}
	if err := protocol.SignTask(m, kp.PrivateKey); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestAResultOutlivesAServerThatIsRestarting(t *testing.T) {
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	script := approvedScript("disable_smbv1")
	srv := newFixServer(t, signedFix(t, kp, "t1", script), signedFix(t, kp, "t2", script))
	client := NewClient(srv.URL, "token")
	client.RetryBaseWait = time.Millisecond
	runner := &stubRunner{}
	exec := &Executor{AllowAutoHeal: true, DeviceID: "dev-1", PublicKey: kp.PublicKey, Runner: runner}
	path := filepath.Join(t.TempDir(), "unsent-results.json")

	srv.answer = http.StatusServiceUnavailable
	if ran, err := RunFixes(t.Context(), client, exec, OpenResultBox(path)); err == nil || ran != 1 {
		t.Fatalf("the agent should stop when it cannot report: ran=%d err=%v", ran, err)
	}

	// The agent restarts too. The first result is still there, and goes out before anything else.
	srv.answer = 0
	box := OpenResultBox(path)
	if err := box.Send(t.Context(), client.ReportTaskResult); err != nil {
		t.Fatal(err)
	}
	if ran, err := RunFixes(t.Context(), client, exec, box); err != nil || ran != 1 {
		t.Fatalf("ran=%d err=%v", ran, err)
	}
	if len(srv.reported) != 2 || srv.reported[0].TaskID != "t1" || srv.reported[1].TaskID != "t2" || len(runner.calls) != 2 {
		t.Fatalf("reported=%+v, commands run=%d", srv.reported, len(runner.calls))
	}
	if left := OpenResultBox(path).waiting; len(left) != 0 {
		t.Fatalf("delivered results are still waiting: %+v", left)
	}
}

func TestAResultTheServerRefusesDoesNotBlockTheNext(t *testing.T) {
	srv := newFixServer(t)
	client := NewClient(srv.URL, "token")
	client.RetryBaseWait = time.Millisecond
	box := OpenResultBox(filepath.Join(t.TempDir(), "unsent-results.json"))
	if err := box.Add(protocol.TaskResultRequest{TaskID: "gone", Status: protocol.TaskResultSucceeded}); err != nil {
		t.Fatal(err)
	}
	srv.answer = http.StatusConflict
	if err := box.Send(t.Context(), client.ReportTaskResult); err == nil {
		t.Fatal("a refusal should be logged")
	}
	if len(box.waiting) != 0 {
		t.Fatal("a refused result is still waiting")
	}

	// A sign-in problem can be fixed on the server, so the result is kept.
	if err := box.Add(protocol.TaskResultRequest{TaskID: "later", Status: protocol.TaskResultSucceeded}); err != nil {
		t.Fatal(err)
	}
	srv.answer = http.StatusUnauthorized
	if err := box.Send(t.Context(), client.ReportTaskResult); err == nil || len(box.waiting) != 1 {
		t.Fatalf("err=%v waiting=%d", err, len(box.waiting))
	}
	// It does not hold up the ones behind it.
	if err := box.Add(protocol.TaskResultRequest{TaskID: "next", Status: protocol.TaskResultSucceeded}); err != nil {
		t.Fatal(err)
	}
	err := box.Send(t.Context(), func(_ context.Context, res protocol.TaskResultRequest) error {
		if res.TaskID == "later" {
			return &StatusError{Code: http.StatusForbidden, Message: "blocked by a proxy"}
		}
		return nil
	})
	if err == nil || len(box.waiting) != 1 || box.waiting[0].TaskID != "later" {
		t.Fatalf("err=%v waiting=%+v", err, box.waiting)
	}
}

func TestOnlyTheApprovedScriptRuns(t *testing.T) {
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	runner := &stubRunner{}
	exec := &Executor{AllowAutoHeal: true, DeviceID: "dev-1", PublicKey: kp.PublicKey, Runner: runner}
	res := exec.Execute(t.Context(), signedFix(t, kp, "t1", "Set-SmbServerConfiguration -EnableSMB1Protocol $true"))
	if res.Status != protocol.TaskResultFailed || !strings.Contains(res.ErrorMessage, "different version") || len(runner.calls) != 0 {
		t.Fatalf("the agent ran something other than what was approved: %+v", res)
	}
}

func TestADamagedJournalTrustsNothingFromBeforeIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "executed-tasks.json")
	if err := os.WriteFile(path, []byte(`{"t1@2026`), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	key := func(issued time.Time) string {
		return ReplayKey(&protocol.SignedTaskManifest{TaskID: "t1", IssuedAt: issued})
	}
	guard := NewReplayGuard(path)
	if !guard.HasExecuted(key(now.Add(-time.Minute)), now) {
		t.Error("a fix from before the damage could run a second time")
	}
	later := time.Now().UTC().Add(time.Minute)
	if guard.HasExecuted(key(later), later) {
		t.Error("a new fix was refused")
	}
	// The agent restarts after running something, which writes a good journal.
	if err := guard.MarkExecuted(key(later), later); err != nil {
		t.Fatal(err)
	}
	if again := NewReplayGuard(path); !again.HasExecuted(key(now.Add(-time.Minute)), later) || !again.HasExecuted(key(later), later) {
		t.Error("the damage was forgotten after a restart")
	}
	if fresh := NewReplayGuard(filepath.Join(t.TempDir(), "none.json")); fresh.HasExecuted(key(now), now) {
		t.Error("a new endpoint has nothing to distrust")
	}
}
