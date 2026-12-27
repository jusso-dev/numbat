package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// Executor validates Ed25519 task signatures and executes strictly allowlisted Auto-Heal operations.
// By default AllowAutoHeal is false, enforcing read-only telemetry mode.
type Executor struct {
	mu            sync.RWMutex
	AllowAutoHeal bool
	// DeviceID is this endpoint's enrolled identity. A manifest signed for any other device is refused,
	// and an executor without an identity refuses everything.
	DeviceID    string
	PublicKey   ed25519.PublicKey
	Runner      CommandRunner
	HTTPClient  *http.Client
	ReplayGuard *ReplayGuard
	AuditSink   *LocalAuditSink
	// WingetPath overrides winget discovery. When empty the agent locates it, because winget is not on
	// PATH for the SYSTEM account that Intune installs the agent under.
	WingetPath string
	// WorkDir is where downloads go before they run. It has to be a folder that only the system and administrators can use,
	// because any user can add files to the temporary folder of an older Windows.
	WorkDir string
	NowFunc func() time.Time
	// FixLimit is how long one fix may take. It is an hour and a half unless a test needs less.
	FixLimit time.Duration
}

// fixLimit is how long one fix may take. The server gives up on a fix that it has not heard about for two hours, and what
// the agent says about it is more use than that.
const fixLimit = 90 * time.Minute

func (e *Executor) limit() time.Duration {
	if e.FixLimit > 0 {
		return e.FixLimit
	}
	return fixLimit
}

func (e *Executor) wingetPath() string {
	if e.WingetPath != "" {
		return e.WingetPath
	}
	return LocateWinget()
}

// SetPublicKey atomically updates the pinned server Ed25519 public key after verified rotation.
func (e *Executor) SetPublicKey(pub ed25519.PublicKey) {
	e.mu.Lock()
	e.PublicKey = pub
	e.mu.Unlock()
}

func (e *Executor) currentPublicKey() ed25519.PublicKey {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.PublicKey
}

// Execute verifies read-only opt-in, replay protection, Ed25519 cryptographic signature, expiry,
// and allowlist rules before running or dry-running a task manifest.
func (e *Executor) Execute(ctx context.Context, m *protocol.SignedTaskManifest) protocol.TaskResultRequest {
	nowFn := e.NowFunc
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn()
	res := protocol.TaskResultRequest{
		ProtocolVersion: protocol.ProtocolVersion,
		TaskID:          m.TaskID,
		JobID:           m.JobID,
		DeviceID:        m.DeviceID,
		CompletedAt:     now,
	}

	recordLocal := func(r protocol.TaskResultRequest) protocol.TaskResultRequest {
		if e.AuditSink != nil {
			_ = e.AuditSink.Write(LocalAuditEvent{
				Timestamp:    nowFn(),
				TaskID:       m.TaskID,
				JobID:        m.JobID,
				DeviceID:     m.DeviceID,
				ActionType:   m.ActionType,
				DryRun:       m.DryRun,
				ApprovedBy:   m.ApprovedBy,
				Status:       r.Status,
				ExitCode:     r.ExitCode,
				ErrorMessage: r.ErrorMessage,
			})
		}
		return r
	}

	if !e.AllowAutoHeal {
		res.Status = protocol.TaskResultRejectedReadOnly
		res.ExitCode = 1
		res.ErrorMessage = "endpoint agent is running in read-only telemetry mode (allow_auto_heal=false)"
		return recordLocal(res)
	}

	if e.ReplayGuard != nil && e.ReplayGuard.HasExecuted(ReplayKey(m), now) {
		res.Status = protocol.TaskResultRejectedReplay
		res.ExitCode = 1
		res.ErrorMessage = fmt.Sprintf("task %s was already processed on this endpoint (replay rejected)", m.TaskID)
		return recordLocal(res)
	}

	if err := protocol.VerifyTask(m, e.currentPublicKey(), now); err != nil {
		res.Status = protocol.TaskResultRejectedSignature
		res.ExitCode = 1
		res.ErrorMessage = "cryptographic task verification failed: " + err.Error()
		return recordLocal(res)
	}

	if e.DeviceID == "" || m.DeviceID != e.DeviceID {
		res.Status = protocol.TaskResultRejectedDevice
		res.ExitCode = 1
		res.ErrorMessage = fmt.Sprintf("task was signed for device %q, but this endpoint is %q", m.DeviceID, e.DeviceID)
		return recordLocal(res)
	}

	// Journal the task before running it. If the endpoint loses power halfway through, the task is not
	// silently repeated, and if the journal cannot be written the task does not run at all.
	if e.ReplayGuard != nil {
		if err := e.ReplayGuard.MarkExecuted(ReplayKey(m), now); err != nil {
			res.Status = protocol.TaskResultFailed
			res.ExitCode = 1
			res.ErrorMessage = "replay journal could not be written, so the task was not run: " + err.Error()
			return recordLocal(res)
		}
	}

	// What was approved is the command in the task. If the rest of the task comes to something else, it does not run.
	command, err := m.Command()
	if err != nil {
		res.Status = protocol.TaskResultFailed
		res.ExitCode = 2
		res.ErrorMessage = "the task was refused: " + err.Error()
		return recordLocal(res)
	}
	if command != m.CommandPreview {
		res.Status = protocol.TaskResultFailed
		res.ExitCode = 2
		res.ErrorMessage = "This agent has a different version of this fix from the one that was approved, so it did not run. Update the agent, then try again."
		return recordLocal(res)
	}

	if m.DryRun {
		res.Status = protocol.TaskResultDryRun
		res.ExitCode = 0
		res.Output = fmt.Sprintf("Verified Ed25519 signature (approved by %s). Dry-run plan: %s", m.ApprovedBy, m.CommandPreview)
		return recordLocal(res)
	}

	runner := e.Runner
	if runner == nil {
		runner = ExecRunner{}
	}

	var (
		out      string
		exitCode int
	)
	stopping := ctx
	ctx, cancel := context.WithTimeout(ctx, e.limit())
	defer cancel()

	// Command has checked every part of the task that is used here.
	switch m.ActionType {
	case protocol.ActionWingetUpgrade:
		args := []string{"upgrade", "--id", m.PackageID, "--exact", "--silent", "--accept-package-agreements", "--accept-source-agreements"}
		// The target is usually the version that fixed a vulnerability. Vendors often publish a slightly
		// different build to Winget, so asking for that exact one would fail.
		if m.PinVersion {
			args = append(args, "--version", m.TargetVersion)
		}
		out, exitCode, err = runner.Run(ctx, e.wingetPath(), args...)

	case protocol.ActionAppUninstall:
		which, app := "--id", m.PackageID
		if app == "" {
			which, app = "--name", m.PackageName
		}
		out, exitCode, err = runner.Run(ctx, e.wingetPath(), "uninstall", which, app, "--exact", "--silent", "--accept-source-agreements")

	case protocol.ActionMSIInstall:
		out, exitCode, err = e.executeVerifiedMSI(ctx, runner, m)

	case protocol.ActionBenchmarkFix:
		out, exitCode, err = runner.Run(ctx, "powershell.exe", hardeningArgs(command)...)
	}

	res.Output = clipOutput(out)
	res.ExitCode = exitCode
	res.CompletedAt = nowFn()
	note, benign := describeExit(m.ActionType, exitCode)
	if m.ActionType == protocol.ActionWingetUpgrade || m.ActionType == protocol.ActionAppUninstall {
		switch wingetProblem(exitCode, err) {
		case protocol.WingetMissing:
			note = "Winget is not installed on this endpoint. Install App Installer from Microsoft, or update the app another way."
		case protocol.WingetBroken:
			note = "Winget does not start for the system account on this endpoint. Install the Visual C++ runtime, or update the app another way."
		}
	}
	if note != "" {
		res.Output = strings.TrimSpace(res.Output + "\n" + note)
	}
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) && stopping.Err() == nil {
		note, benign = fmt.Sprintf("It was not done after %d minutes, so the agent stopped waiting for it. The installer may still finish, or it may be waiting for an answer that nobody can give.", int(e.limit().Minutes())), false
		res.Output = note
	}
	if benign {
		res.Status = protocol.TaskResultSucceeded
	} else if err != nil || exitCode != 0 {
		res.Status = protocol.TaskResultFailed
		if err != nil {
			res.ErrorMessage = err.Error()
		} else {
			res.ErrorMessage = fmt.Sprintf("command exited with non-zero code %d", exitCode)
		}
		if note != "" {
			res.ErrorMessage = note + " (" + res.ErrorMessage + ")"
		}
	} else {
		res.Status = protocol.TaskResultSucceeded
	}
	return recordLocal(res)
}

// ReplayKey identifies one signed issue of a task. An operator retry keeps the task ID but is signed
// again with a new issue time, so it is allowed to run while a copy of the first manifest is not.
func ReplayKey(m *protocol.SignedTaskManifest) string {
	return m.TaskID + "@" + m.IssuedAt.UTC().Format(time.RFC3339Nano)
}

// describeExit maps installer exit codes that are not plain success or failure. Windows Installer uses
// 1641 and 3010 for "installed, restart needed", and winget reports "nothing to upgrade" as an error.
func describeExit(action protocol.HealActionType, code int) (note string, success bool) {
	switch action {
	case protocol.ActionMSIInstall:
		switch code {
		case 1641, 3010:
			return "Installed. Windows needs a restart to finish.", true
		case 1618:
			return "Another installation is already in progress on this endpoint.", false
		}
	case protocol.ActionWingetUpgrade, protocol.ActionAppUninstall:
		switch uint32(code) {
		case 0x8A15002B, 0x8A15004F:
			if action == protocol.ActionWingetUpgrade {
				return "Winget found no applicable upgrade: the package is already current.", true
			}
		case 0x8A150014:
			return "Winget found no installed package that matches this identifier.", action == protocol.ActionAppUninstall
		case 0x8A150109, 0x8A15010B:
			return "Installed. Windows needs a restart to finish.", true
		case 0x8A15010E:
			return "A newer version is already installed.", action == protocol.ActionWingetUpgrade
		}
		return wingetFailures[uint32(code)], false
	}
	return "", false
}

// wingetFailures explain what a person can do about a failure. The codes are Microsoft's, from
// https://github.com/microsoft/winget-cli/blob/master/doc/windows/package-manager/winget/returnCodes.md
var wingetFailures = map[uint32]string{
	0x8A15000F: "Winget's list of packages could not be read. Try again later.",
	0x8A150010: "There is no installer for this version of Windows or this kind of processor.",
	0x8A150011: "The installer is not the one that Winget expects, so it was not run.",
	0x8A150050: "Winget cannot tell which version is installed, so it did not update it.",
	0x8A150056: "This installer only works for a person who is signed in, and the agent runs as the system. Update it with Intune instead.",
	0x8A150068: "Somebody has pinned this version in Winget on this endpoint.",
	0x8A15006D: "A service that Winget needs was not available. Try again later.",
	0x8A150101: "The app is open on this endpoint. Close it, then try again.",
	0x8A150102: "Another installation was in progress on this endpoint. Try again later.",
	0x8A150103: "A file that has to be replaced is open on this endpoint. Close the app or restart, then try again.",
	0x8A150104: "Something that this app needs is not installed.",
	0x8A150105: "The disk is full. Make space, then try again.",
	0x8A150106: "There was not enough memory. Close other apps, then try again.",
	0x8A150107: "The installer could not reach the internet.",
	0x8A15010A: "Windows needs a restart before this can be installed.",
	0x8A15010C: "Somebody at the endpoint cancelled it.",
	0x8A15010D: "Another version of the app is in the way. Remove it, then try again.",
	0x8A15010F: "A policy in your organisation stops this from being installed.",
	0x8A150110: "Something that this app needs could not be installed.",
	0x8A150111: "Another app is using this one. Close it, then try again.",
	0x8A150113: "This app does not support this version of Windows.",
	0x8A150114: "This installer cannot update an earlier version. Remove the app, then install the new one.",
}

// maxInstaller is the biggest installer that the agent downloads, in bytes.
var maxInstaller int64 = 2 << 30

// isMSI looks at the first bytes of a file. An MSI package is a compound file, and an EXE is not.
func isMSI(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	start := make([]byte, 8)
	_, err = io.ReadFull(f, start)
	return err == nil && bytes.Equal(start, []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
}

func (e *Executor) executeVerifiedMSI(ctx context.Context, runner CommandRunner, m *protocol.SignedTaskManifest) (string, int, error) {
	client := e.HTTPClient
	if client == nil {
		client = &http.Client{} // ctx says how long it may take, and a big installer on a slow link takes a while
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.DownloadURL, nil)
	if err != nil {
		return "", 1, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 1, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", 1, fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}

	if e.WorkDir != "" { // the agent does one fix at a time, so any that are there were left when it was stopped
		left, _ := filepath.Glob(filepath.Join(e.WorkDir, "numbat-msi-*"))
		for _, dir := range left {
			_ = os.RemoveAll(dir)
		}
	}
	tmpDir, err := os.MkdirTemp(e.WorkDir, "numbat-msi-*")
	if err != nil {
		return "", 1, err
	}
	defer os.RemoveAll(tmpDir)
	pkgPath := filepath.Join(tmpDir, "package.msi")
	f, err := os.Create(pkgPath)
	if err != nil {
		return "", 1, err
	}
	hasher := sha256.New()
	size, err := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(resp.Body, maxInstaller+1))
	if err = errors.Join(err, f.Close()); err != nil {
		return "", 1, err
	}
	if size > maxInstaller {
		return "", 1, fmt.Errorf("the installer is larger than %d MB, so it was not run", maxInstaller>>20)
	}

	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if !strings.EqualFold(actualHash, m.ExpectedSHA256) {
		return "", 3, fmt.Errorf("SHA-256 mismatch: expected %s, downloaded %s", m.ExpectedSHA256, actualHash)
	}
	if !isMSI(pkgPath) {
		return "", 1, errors.New("the file is not an MSI package, so it was not run")
	}
	return runner.Run(ctx, "msiexec.exe", "/i", pkgPath, "/qn", "/norestart")
}

// clipOutput keeps installer logs small enough to report without losing the end, where errors appear.
func clipOutput(out string) string {
	const limit = 8 << 10
	out = strings.TrimSpace(strings.ToValidUTF8(out, ""))
	if len(out) <= limit {
		return out
	}
	return "[earlier output trimmed]\n" + strings.ToValidUTF8(out[len(out)-limit:], "")
}

// hardeningArgs wraps an allowlisted script so the first error stops it and is reported as a failure.
// RemoteSigned is enough to load Microsoft's own modules, so the agent never asks for Bypass.
func hardeningArgs(script string) []string {
	return []string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "RemoteSigned", "-Command", "$ErrorActionPreference = 'Stop'; " + script}
}
