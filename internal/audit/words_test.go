package audit

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

// Names that look like actions and are not: alerts, and the start of names that are put together.
var notActions = map[string]bool{
	"attack_path.critical_discovered": true, "audit.chain_corrupted": true, "heal.ring_halted": true, "heal.approval_invalid": true, "m365.sync_failed": true,
	"scan.new_critical_exposure": true, "vuln.artex_detected": true, "scan.schedule_failed": true, "vuln.feeds_stale": true,
}

func TestEveryActionIsExplained(t *testing.T) {
	action := regexp.MustCompile(`"((?:agent|alerts|attack_paths|audit|auth|cloud|compliance|device|devices|heal|intune|m365|psa|report|request|sbom|scan|security|tenant|vuln)\.[a-z0-9_]+(?:\.[a-z0-9_]+)*)"`)
	files := 0
	for _, dir := range []string{"..", "../../cmd"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if d != nil && d.IsDir() && strings.HasSuffix(path, "agent") {
				return filepath.SkipDir // the agent keeps its own journal
			}
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || strings.HasSuffix(path, "audit/words.go") {
				return err
			}
			files++
			src, err := os.ReadFile(path)
			for _, m := range action.FindAllStringSubmatch(string(src), -1) {
				if said[m[1]] == "" && !notActions[m[1]] {
					t.Errorf("%s records %q, which the audit log page cannot explain", path, m[1])
				}
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 50 {
		t.Fatalf("only %d files were read, so this proves nothing", files)
	}
	for name := range said {
		if !strings.Contains(name, ".") || strings.Contains(said[name], "  ") {
			t.Errorf("check %q", name)
		}
	}
}

func TestSaid(t *testing.T) {
	for want, e := range map[string]Entry{
		`Approved the fix "Update 7-Zip"`:    {Action: "heal.job.approved", Details: map[string]any{"title": "Update 7-Zip"}},
		"Approved the fix":                   {Action: "heal.job.approved"},
		"Could not apply a fix to SYD-01":    {Action: "heal.task.failed", Details: map[string]any{"hostname": "SYD-01"}},
		"Removed the endpoint SYD-01":        {Action: "device.decommissioned", Details: map[string]any{"hostname": "SYD-01"}},
		"Accepted the risk of CVE-1":         {Action: "vuln.exception.created", Details: map[string]any{"cve_id": "CVE-1"}},
		"Changed how an endpoint is treated": {Action: "device.settings.updated"},
		"something.new":                      {Action: "something.new"},
	} {
		if got := e.Said(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	for want, e := range map[string]Entry{
		"The agent on SYD-01":   {ActorRole: "agent", ActorEmail: "agent@SYD-01"},
		"Numbat":                {ActorRole: "system", ActorEmail: "scheduler@numbat.local"},
		"claire@example.gov.au": {ActorRole: "admin", ActorEmail: "claire@example.gov.au"},
	} {
		if got := e.By(); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestFilters(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	l := NewLogger(st.DB())
	record := func(action, outcome string) {
		if _, err := l.Record(ctx, RecordInput{ActorID: "a", ActorEmail: "a@example.org", Action: action, ResourceType: "x", ResourceID: "1", Outcome: outcome}); err != nil {
			t.Fatal(err)
		}
	}
	before := time.Now().Add(-time.Second)
	record("heal.job.approved", "success")
	record("heal.task.succeeded", "succeeded")
	record("heal.task.failed", "failed")
	record("heal.job.self_approval_denied", "denied")
	record("auth.logout", "success")
	record("attack_paths.exported", "success")

	for name, tc := range map[string]struct {
		f    Filter
		want int
	}{
		"everything":             {Filter{}, 6},
		"fixes":                  {Filter{Kind: "fixes"}, 4},
		"the underscore is real": {Filter{Kind: "attack-paths"}, 1},
		"problems":               {Filter{Problems: true}, 2},
		"both":                   {Filter{Kind: "sign-in", Problems: true}, 0},
		"since":                  {Filter{From: before}, 6},
		"until":                  {Filter{To: before}, 0},
		"between":                {Filter{From: before, To: time.Now().Add(time.Minute)}, 6},
	} {
		entries, total, err := l.List(ctx, tc.f)
		if err != nil || total != tc.want || len(entries) != tc.want {
			t.Errorf("%s: got %d of %d, want %d (%v)", name, len(entries), total, tc.want, err)
		}
	}
	if got, _, _ := l.List(ctx, Filter{Limit: 2, Offset: 4}); len(got) != 2 || got[1].Seq != 1 {
		t.Fatalf("older entries should be a page away, got %+v", got)
	}
}
