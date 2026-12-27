package agent

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestACommandCannotHoldTheAgentUp(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("needs sh")
	}
	old := outputDelay
	outputDelay = 200 * time.Millisecond
	defer func() { outputDelay = old }()

	run := func(limit time.Duration, script string) (string, int, error, time.Duration) {
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		defer cancel()
		start := time.Now()
		out, code, err := ExecRunner{}.Run(ctx, "sh", "-c", script)
		return out, code, err, time.Since(start)
	}
	// An installer that starts the app when it is done, and the app keeps the output open.
	if out, code, err, took := run(time.Minute, "echo installed; sleep 20 &"); err != nil || code != 0 || strings.TrimSpace(out) != "installed" || took > 10*time.Second {
		t.Errorf("a finished installer: %q, %d, %v after %s", out, code, err, took)
	}
	// One that failed still says so.
	if _, code, err, took := run(time.Minute, "sleep 20 & exit 3"); err == nil || code != 3 || took > 10*time.Second {
		t.Errorf("a failed installer: %d, %v after %s", code, err, took)
	}
	// One that hangs, with something it started that hangs too.
	if out, _, err, took := run(300*time.Millisecond, "echo begun; sleep 20 & sleep 20"); err == nil || !strings.Contains(out, "begun") || took > 10*time.Second {
		t.Errorf("a hung installer: %q, %v after %s", out, err, took)
	}
}

// hungRunner never finishes by itself.
type hungRunner struct{ calls int }

func (r *hungRunner) Run(ctx context.Context, _ string, _ ...string) (string, int, error) {
	r.calls++
	<-ctx.Done()
	return "", -1, ctx.Err()
}

func TestAFixThatHangsIsStoppedAndExplained(t *testing.T) {
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	script := approvedScript("disable_smbv1")
	srv := newFixServer(t, signedFix(t, kp, "t1", script), signedFix(t, kp, "t2", script))
	runner := &hungRunner{}
	exec := &Executor{AllowAutoHeal: true, DeviceID: "dev-1", PublicKey: kp.PublicKey, Runner: runner, FixLimit: 50 * time.Millisecond}
	ran, err := RunFixes(t.Context(), NewClient(srv.URL, "token"), exec, OpenResultBox(filepath.Join(t.TempDir(), "unsent.json")))
	if err != nil || ran != 1 || runner.calls != 1 {
		t.Errorf("the next fix should wait for another check-in: ran %d, %d commands, %v", ran, runner.calls, err)
	}
	if len(srv.reported) != 1 || srv.reported[0].Status != protocol.TaskResultFailed || !strings.Contains(srv.reported[0].ErrorMessage, "stopped waiting") {
		t.Errorf("%+v", srv.reported)
	}

	// Stopping the agent itself is not a fix that hangs.
	ctx, stop := context.WithCancel(t.Context())
	stop()
	exec.FixLimit = time.Hour
	if res := exec.Execute(ctx, signedFix(t, kp, "t3", script)); res.Status != protocol.TaskResultFailed || strings.Contains(res.ErrorMessage, "stopped waiting") {
		t.Errorf("%+v", res)
	}
}
