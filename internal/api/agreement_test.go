package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func getJSON(t *testing.T, ts *httptest.Server, token, path string, into any) {
	t.Helper()
	res := doAPI(t, http.MethodGet, ts.URL+path, token, nil)
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: HTTP %d", path, res.StatusCode)
	}
	if err := json.NewDecoder(res.Body).Decode(into); err != nil {
		t.Fatal(err)
	}
}

// The number on Overview, the filter and the label on each row all have to mean the same thing.
func TestEveryPageAgreesWhatIsUsedInAttacks(t *testing.T) {
	ts, _ := setupTestAPIServer(t)
	admin := loginAs(t, ts.URL, "admin")
	var all, attacked struct {
		Findings []store.VulnFinding `json:"findings"`
		Total    int                 `json:"total"`
	}
	getJSON(t, ts, admin, "/api/v1/vulns?status=unresolved&limit=1000", &all)
	getJSON(t, ts, admin, "/api/v1/vulns?status=unresolved&kev_only=true&limit=1000", &attacked)
	labelled, onlyElsewhere := 0, 0
	for _, f := range all.Findings {
		if f.InKEV || f.ArtexExploited {
			labelled++
		}
		if f.ArtexExploited && !f.InKEV {
			onlyElsewhere++
		}
	}
	if onlyElsewhere == 0 {
		t.Fatal("the sample needs a flaw that is used in attacks but is not on CISA's list, or this proves nothing")
	}
	var dash struct {
		Health struct {
			Attacked int `json:"kev_findings"`
		} `json:"estate_health"`
	}
	getJSON(t, ts, admin, "/api/v1/dashboard", &dash)
	if labelled != attacked.Total || labelled != dash.Health.Attacked {
		t.Fatalf("%d rows carry the label, the filter finds %d, and Overview says %d", labelled, attacked.Total, dash.Health.Attacked)
	}
}

func TestHealthAgreesWithTheMicrosoft365Page(t *testing.T) {
	ts, _ := setupTestAPIServer(t)
	var health struct {
		Checks []healthCheck `json:"checks"`
	}
	getJSON(t, ts, loginAs(t, ts.URL, "admin"), "/api/v1/settings/health", &health)
	for _, c := range health.Checks {
		if c.ID == "microsoft-365" {
			if c.Status != "pass" {
				t.Fatalf("the sample estate shows Microsoft 365 results, but Health says %q", c.Detail)
			}
			return
		}
	}
	t.Fatal("Microsoft 365 is not checked")
}

func TestAFixThatIsAskedForIsNotOfferedAgain(t *testing.T) {
	job := func(action protocol.HealActionType, id, name, status string, dry bool, devices ...string) store.HealJob {
		j := store.HealJob{ActionType: action, PackageID: id, PackageName: name, Status: status, DryRun: dry}
		for _, d := range devices {
			j.Tasks = append(j.Tasks, store.HealTask{DeviceID: d})
		}
		return j
	}
	jobs := []store.HealJob{
		job(protocol.ActionWingetUpgrade, "7zip.7zip", "7-Zip", "pending_approval", false, "a"),
		job(protocol.ActionWingetUpgrade, "Google.Chrome", "Chrome", "dry_run_planned", true, "a"),
		job(protocol.ActionWingetUpgrade, "Git.Git", "Git", "completed", false, "a"),
		job(protocol.ActionAppUninstall, "", "Adobe Flash Player", "pending_approval", false, "a"),
		job(protocol.ActionAppUninstall, "", "Adobe Flash Player", "in_progress", false, "b"),
	}
	updates := []vuln.Update{
		{Key: "7zip", Kind: vuln.KindApplication, WingetID: "7Zip.7Zip"},
		{Key: "chrome", Kind: vuln.KindApplication, WingetID: "Google.Chrome"}, // a plan is not a request
		{Key: "git", Kind: vuln.KindApplication, WingetID: "Git.Git"},          // it is over
		{Key: "flash", Kind: vuln.KindRemove, InstalledName: "adobe flash player"},
		{Key: "linux", Kind: vuln.KindOperatingSystem},
	}
	want := func(device string, states ...string) {
		t.Helper()
		for i, u := range withFixes(updates, jobs, device) {
			if u.FixStatus != states[i] {
				t.Errorf("device %q, %s: got %q, want %q", device, u.Key, u.FixStatus, states[i])
			}
		}
	}
	want("", "pending_approval", "", "", "in_progress", "")
	want("a", "pending_approval", "", "", "pending_approval", "")
	want("b", "", "", "", "in_progress", "")
	if updates[0].FixStatus != "" {
		t.Error("the shared list was changed")
	}
}
