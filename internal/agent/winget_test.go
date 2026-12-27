package agent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// wingetRunner answers like Windows does when Winget cannot be used.
type wingetRunner struct {
	code int
	err  error
}

func (r wingetRunner) Run(_ context.Context, name string, _ ...string) (string, int, error) {
	if name == "powershell.exe" {
		return `<<<NUMBAT{"os_name":"Windows Server 2022","apps":[{"name":"7-Zip","version":"23.01","install_source":"registry"}],"failed":null}NUMBAT>>>`, 0, nil
	}
	return "", r.code, r.err
}

func TestTheAgentSaysWhenItCannotUseWinget(t *testing.T) {
	notFound := &exec.Error{Name: "winget", Err: exec.ErrNotFound}
	for name, tt := range map[string]struct {
		runner wingetRunner
		want   string
		says   string
	}{
		"not installed":            {wingetRunner{1, notFound}, protocol.WingetMissing, "Winget is not installed"},
		"removed since":            {wingetRunner{1, &fs.PathError{Op: "fork/exec", Path: "winget.exe", Err: fs.ErrNotExist}}, protocol.WingetMissing, "Winget is not installed"},
		"a part of it is missing":  {wingetRunner{0xC0000135, errors.New("exit status 0xc0000135")}, protocol.WingetBroken, "does not start"},
		"it ran, and found no app": {wingetRunner{0x8A150014, errors.New("exit status 0x8a150014")}, "", "no installed package"},
	} {
		snap := &protocol.TelemetrySnapshot{}
		if err := (&Collector{Runner: tt.runner, OS: "windows"}).collectWindows(t.Context(), snap); err != nil {
			t.Fatal(err)
		}
		if got := snap.SecurityPosture.WingetProblem; got != tt.want || len(snap.InstalledSoftware) != 1 {
			t.Errorf("%s: %q, with %d apps", name, got, len(snap.InstalledSoftware))
		}

		kp, err := protocol.GenerateSigningKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		m := &protocol.SignedTaskManifest{ProtocolVersion: protocol.ProtocolVersion, TaskID: "t", JobID: "j", DeviceID: "d", ActionType: protocol.ActionWingetUpgrade, PackageID: "7zip.7zip", CommandPreview: "x", IssuedAt: now, ExpiresAt: now.Add(time.Hour), ApprovedBy: "a"}
		if err := signTask(m, kp.PrivateKey); err != nil {
			t.Fatal(err)
		}
		res := (&Executor{AllowAutoHeal: true, DeviceID: "d", PublicKey: kp.PublicKey, Runner: tt.runner}).Execute(t.Context(), m)
		if res.Status != protocol.TaskResultFailed || !strings.Contains(res.ErrorMessage, tt.says) {
			t.Errorf("%s: %s, %s", name, res.Status, res.ErrorMessage)
		}
	}
}

func TestWingetIsMatchedToTheCopyForTheWholeComputer(t *testing.T) {
	snap := &protocol.TelemetrySnapshot{InstalledSoftware: []protocol.SoftwareItem{
		{Name: "Google Chrome", Version: "131.0.1", InstallSource: "registry"},
		{Name: "Google Chrome", Version: "120.0.1", InstallSource: protocol.SourceOneUser},
		{Name: "Zoom Workplace", Version: "6.1", InstallSource: protocol.SourceOneUser},
	}}
	row := func(cells ...any) string { return fmt.Sprintf("%-16s%-18s%-10s%-10s%s\r\n", cells...) }
	EnrichWingetOutput(row("Name", "Id", "Version", "Available", "Source")+strings.Repeat("-", 60)+"\r\n"+row("Google Chrome", "Google.Chrome", "131.0.1", "132.0.1", "winget"), snap)
	for i, want := range []string{"Google.Chrome", "", ""} {
		if got := snap.InstalledSoftware[i].WingetID; got != want {
			t.Errorf("%+v", snap.InstalledSoftware[i])
		}
	}
	if len(snap.InstalledSoftware) != 3 {
		t.Errorf("%d apps", len(snap.InstalledSoftware))
	}
}
