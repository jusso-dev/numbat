package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/store"
)

func TestSettingsCopyShowsWhatChangedAndHoldsNoSecrets(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	ctx, admin := context.Background(), loginAs(t, ts.URL, "admin")
	post := func(path string, body []byte) (int, http.Header, []byte) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+admin)
		req.Header.Set("Content-Type", "application/json")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		raw, _ := io.ReadAll(r.Body)
		return r.StatusCode, r.Header, raw
	}
	compare := func(file []byte) map[string]settingsChange {
		t.Helper()
		code, _, raw := post("/api/v1/settings/compare", file)
		var out struct{ Changes []settingsChange }
		if err := json.Unmarshal(raw, &out); err != nil || code != http.StatusOK {
			t.Fatalf("compare: %d %s", code, raw)
		}
		bySection := map[string]settingsChange{}
		for _, c := range out.Changes {
			bySection[c.Section] = c
		}
		return bySection
	}

	code, _, file := post("/api/v1/settings/copy", nil)
	if code != http.StatusOK {
		t.Fatalf("copy: %d %s", code, file)
	}
	seed, _, _ := deps.Store.GetSetting(ctx, store.SigningSeedKey)
	if seed == "" || strings.Contains(string(file), seed) || strings.Contains(string(file), "token_hash") {
		t.Fatal("the settings copy holds a secret")
	}
	if got := compare(file); len(got) != 0 {
		t.Fatalf("nothing has changed, but got %+v", got)
	}

	windows, err := deps.Store.ListMaintenanceWindows(ctx)
	if err != nil || len(windows) == 0 {
		t.Fatal("the sample estate has no maintenance window to change", err)
	}
	windows[0].Name = "Renamed"
	if err := deps.Store.UpsertMaintenanceWindow(ctx, windows[0]); err != nil {
		t.Fatal(err)
	}
	policies, err := deps.Store.ListHealPolicies(ctx)
	if err != nil || len(policies) == 0 {
		t.Fatal("the sample estate has no saved fix to remove", err)
	}
	if _, err := deps.Store.DB().Exec(`DELETE FROM heal_policies WHERE id = ?`, policies[0].ID); err != nil {
		t.Fatal(err)
	}
	got := compare(file)
	if len(got) != 2 || got["Maintenance windows"].Changed != 1 || got["Saved fixes"].Removed != 1 {
		t.Fatalf("want 1 changed window and 1 removed fix, got %+v", got)
	}

	for _, bad := range []string{"", "{", "[]", "{}", `{"exported_at":"2026-01-01T00:00:00Z"}`} {
		if code, _, _ := post("/api/v1/settings/compare", []byte(bad)); code != http.StatusBadRequest {
			t.Errorf("compared with %q: %d", bad, code)
		}
	}
}

func TestAFileCanBeCheckedAgainstTheAuditLog(t *testing.T) {
	ts, _ := setupTestAPIServer(t)
	auditor := loginAs(t, ts.URL, "auditor")
	r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/reports?format=csv", auditor, nil)
	report, _ := io.ReadAll(r.Body)
	r.Body.Close()

	check := func(raw []byte) (out struct {
		Known    bool
		Filename string
		MadeBy   string `json:"made_by"`
	}) {
		t.Helper()
		sum := sha256.Sum256(raw)
		r := doAPI(t, http.MethodGet, ts.URL+"/api/v1/audit/files/"+strings.ToUpper(hex.EncodeToString(sum[:])), auditor, nil)
		defer r.Body.Close()
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("check: %d %v", r.StatusCode, err)
		}
		return out
	}
	if got := check(report); !got.Known || got.Filename != "numbat-report.csv" || got.MadeBy != "assessor@example.org" {
		t.Fatalf("Numbat does not recognise its own report: %+v", got)
	}
	if got := check(append(report, ' ')); got.Known {
		t.Fatalf("a changed report was recognised: %+v", got)
	}
	r = doAPI(t, http.MethodGet, ts.URL+"/api/v1/audit/files/%25", auditor, nil)
	r.Body.Close()
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("a wildcard was accepted as a checksum: %d", r.StatusCode)
	}
}

func TestHealthChecksPutProblemsFirst(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	admin := loginAs(t, ts.URL, "admin")
	get := func() []healthCheck {
		t.Helper()
		r := doAPI(t, http.MethodGet, ts.URL+"/api/v1/settings/health", admin, nil)
		defer r.Body.Close()
		var out struct{ Checks []healthCheck }
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil || r.StatusCode != http.StatusOK {
			t.Fatalf("health: %d %v", r.StatusCode, err)
		}
		return out.Checks
	}
	find := func(checks []healthCheck, id string) healthCheck {
		t.Helper()
		for _, c := range checks {
			if c.ID == id {
				return c
			}
		}
		t.Fatalf("no %s check in %+v", id, checks)
		return healthCheck{}
	}
	before := get()
	if len(before) != 8 || before[0].Status == "pass" || before[len(before)-1].Status != "pass" {
		t.Fatalf("problems should come first: %+v", before)
	}
	for _, c := range before {
		if c.Status != "pass" && c.Action == "" {
			t.Errorf("%s has a problem but does not say what to do", c.ID)
		}
	}
	if find(before, "audit-log").Status != "warn" || find(before, "maintenance-windows").Status != "pass" {
		t.Fatalf("unexpected checks: %+v", before)
	}
	if _, err := deps.Store.DB().Exec(`UPDATE audit_log SET outcome = 'tampered' WHERE seq = 1`); err != nil {
		t.Fatal(err)
	}
	if after := get(); after[0].ID != "audit-log" || after[0].Status != "fail" {
		t.Fatalf("an altered audit log should come first: %+v", after[0])
	}
}
