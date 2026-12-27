package notify

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// People read these in Teams, away from Numbat, so each has to make sense on its own.
func TestAlertsAreInPlainWords(t *testing.T) {
	jargon := regexp.MustCompile(`(?i)sovereign|governance|risk.appetite|tamper|ledger|multi-vector|exploitation chain|choke|crown|\bSLA\b|suppression|\(s\)|exposure score| \| `)
	for _, kind := range []string{"attack_path.critical_discovered", "attack_path.risk_gate_breached", "attack_path.sla_overdue", "audit.chain_corrupted", "heal.ring_halted", "sla.48h_breach"} {
		ev := SampleEvent(kind, "Example Agency")
		if ev.EventType != kind || ev.Title == "" || ev.Summary == "" || ev.Timestamp.IsZero() || ev.Facts["Organisation"] != "Example Agency" {
			t.Errorf("%s is incomplete: %+v", kind, ev)
		}
		said := []string{ev.Title, ev.Summary}
		for k, v := range ev.Facts {
			said = append(said, k, v)
			if regexp.MustCompile(`[a-z][A-Z]`).MatchString(strings.ReplaceAll(k, "CVE", "")) {
				t.Errorf("%s: %q is a name for a program, not a reader", kind, k)
			}
		}
		if found := jargon.FindString(strings.Join(said, "\n")); found != "" {
			t.Errorf("%s says %q", kind, found)
		}
	}
	if ev := OverTheLimit("Nightly", 2, 0, 62, 25); !strings.Contains(ev.Summary, "allows a score of 25 out of 100, and it is 62") {
		t.Errorf("a check with only a score limit says %q", ev.Summary)
	}
	for want, got := range map[string]string{
		"1 new critical attack path":                                         NewCriticalPaths(1, 1, 3, "the daily check").Title,
		"3 new critical attack paths":                                        NewCriticalPaths(3, 4, 9, "the daily check").Title,
		"1 attack path is overdue":                                           PathsNeedAttention(1, 0, nil).Title,
		"2 accepted risks end within 3 days":                                 PathsNeedAttention(0, 2, nil).Title,
		"2 attack paths are overdue, and 1 accepted risk ends within 3 days": PathsNeedAttention(2, 1, nil).Title,
	} {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

// Settings offers a list of alerts. Offering one that is never sent under that name leaves people waiting for nothing.
func TestEveryAlertOnOfferIsSent(t *testing.T) {
	page, err := os.ReadFile("../../web/src/components/AlertChannels.tsx")
	if err != nil {
		t.Fatal(err)
	}
	offered := regexp.MustCompile(`\{ id: '([a-z0-9_.]+)', label:`).FindAllStringSubmatch(string(page), -1)
	if len(offered) < 5 {
		t.Fatalf("found only %d alerts in Settings, so this test is reading the wrong thing", len(offered))
	}
	var code strings.Builder
	err = filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		// notify.go holds the samples, which are not proof that anything is sent.
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || filepath.Base(path) == "notify.go" {
			return err
		}
		src, err := os.ReadFile(path)
		code.Write(src)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range offered {
		if !strings.Contains(code.String(), `EventType: "`+o[1]+`"`) {
			t.Errorf("Settings offers %q, but nothing sends it", o[1])
		}
	}
}
