package api

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestAuditSaysWhereItCameFromAndWhatWasRefused(t *testing.T) {
	ts, _ := setupTestAPIServer(t)
	admin, viewer := loginAs(t, ts.URL, "claire.henderson@southerncross.gov.au"), loginAs(t, ts.URL, "priya.shah@southerncross.gov.au")
	list := func(query string) (entries []struct {
		Said    string `json:"said"`
		By      string `json:"by"`
		Problem bool   `json:"problem"`
		IP      string `json:"ip_address"`
	}) {
		t.Helper()
		r := doAPI(t, http.MethodGet, ts.URL+"/api/v1/audit?"+query, admin, nil)
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("%s: HTTP %d", query, r.StatusCode)
		}
		var out struct {
			Entries json.RawMessage `json:"entries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(out.Entries, &entries); err != nil {
			t.Fatal(err)
		}
		return entries
	}

	// The engine records this one, and it knows nothing about the request.
	doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs", admin, map[string]any{"action_type": "winget_upgrade", "package_id": "Google.Chrome", "package_name": "Google Chrome", "dry_run": true}).Body.Close()
	fixes := list("kind=fixes&limit=1")
	if len(fixes) != 1 || fixes[0].Said != `Asked for the fix "Update Google Chrome"` || fixes[0].IP != "127.0.0.1" || fixes[0].Problem {
		t.Fatalf("got %+v", fixes)
	}

	if r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/scans/lan", viewer, map[string]any{"target": "10.0.0.0/24"}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("a viewer cannot scan, got HTTP %d", r.StatusCode)
	}
	// Looking at who did what is worth an entry too, and the same person doing it again is not.
	for range 3 {
		doAPI(t, http.MethodGet, ts.URL+"/api/v1/audit", viewer, nil).Body.Close()
	}
	refused := list("problems=true")
	if len(refused) != 2 || refused[0].Said != "Tried something their role does not allow" || refused[0].By != "priya.shah@southerncross.gov.au" || !refused[0].Problem {
		t.Fatalf("want one attempt to change something and one to read the audit log, got %+v", refused)
	}

	for _, query := range []string{"kind=nonsense", "from=yesterday"} {
		if r := doAPI(t, http.MethodGet, ts.URL+"/api/v1/audit?"+query, admin, nil); r.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: a filter that is not understood must not be ignored, got HTTP %d", query, r.StatusCode)
		}
	}
}
