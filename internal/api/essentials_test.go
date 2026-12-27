package api

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/essentials"
	"github.com/jusso-dev/numbat/internal/store"
)

func TestRatingAnEssentialsAction(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	post := func(who string, over map[string]any) (int, compliance.EssentialsView) {
		body := map[string]any{
			"action": "IT.PRO-06.2", "domain": "user-devices", "rating": "partially_effective", "statements": []string{"PE-3", "PE-1"},
			"reason": "Laptops that are rarely connected miss the deadline.", "evidence_ref": "SEC-1", "valid_days": 180,
		}
		for k, v := range over {
			body[k] = v
		}
		r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/compliance/essentials/ratings", loginAs(t, ts.URL, who), body)
		defer r.Body.Close()
		var view compliance.EssentialsView
		_ = json.NewDecoder(r.Body).Decode(&view)
		return r.StatusCode, view
	}
	for _, who := range []string{"viewer", "operator"} {
		if got, _ := post(who, nil); got != http.StatusForbidden {
			t.Errorf("%s could rate an action: HTTP %d", who, got)
		}
	}
	for name, over := range map[string]map[string]any{
		"unknown action":         {"action": "IT.PRO-99.1"},
		"unknown domain":         {"domain": "everything"},
		"domain it is not in":    {"domain": "governance-and-culture"},
		"a level":                {"rating": "ML2"},
		"no reason":              {"reason": "it is fine"},
		"statement of no action": {"statements": []string{"PE-1", "FE-44"}},
		"never reviewed":         {"valid_days": 4000},
	} {
		if got, _ := post("approver", over); got != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d", name, got)
		}
	}

	find := func(view compliance.EssentialsView, domain string) (essentials.DomainResult, essentials.ActionResult) {
		for _, d := range view.Assessment.Domains {
			for _, p := range d.Principles {
				for _, a := range p.Actions {
					if d.ID == domain && a.ID == "IT.PRO-06.2" {
						return d, a
					}
				}
			}
		}
		t.Fatalf("no result for %s", domain)
		return essentials.DomainResult{}, essentials.ActionResult{}
	}
	code, view := post("approver", nil)
	if code != http.StatusCreated {
		t.Fatalf("a valid rating was refused: HTTP %d", code)
	}
	if _, a := find(view, "user-devices"); a.Rating != store.RatedPartiallyEffective || a.Record == nil || a.Record.AssessedBy == "" || len(a.Record.Statements) != 2 || a.Record.Statements[0] != "PE-1" {
		t.Errorf("%+v %+v", a, a.Record)
	}
	if _, a := find(view, "business-systems"); a.Rating != store.RatedNotAssessed {
		t.Error("a rating in one domain counted in another")
	}
	if len(view.Framework.Principles) != 28 || view.Evidence["ISM-1694"].Status == "" {
		t.Errorf("%d principles, and evidence for ISM-1694 is %+v", len(view.Framework.Principles), view.Evidence["ISM-1694"])
	}

	// One that is not effective settles its principle, and withdrawing it takes that away again.
	if _, view = post("approver", map[string]any{"rating": "not_effective", "statements": []string{"NE-2"}}); true {
		if d, _ := find(view, "user-devices"); d.NotEffective != 1 || d.Percent == nil || *d.Percent != 0 {
			t.Errorf("%+v", d)
		}
	}
	if _, view = post("approver", map[string]any{"rating": "not_assessed", "statements": nil, "reason": "Rated the wrong domain by mistake."}); true {
		if d, a := find(view, "user-devices"); d.NotEffective != 0 || d.Percent != nil || a.Record != nil {
			t.Errorf("%+v %+v", d, a)
		}
	}
	history, err := deps.Store.ListEssentialsRatings(t.Context())
	if err != nil || len(history) < 3 || history[1].Rating != store.RatedNotEffective {
		t.Errorf("earlier ratings should be kept: %d, %v", len(history), err)
	}

	r := doAPI(t, http.MethodGet, ts.URL+"/api/v1/compliance/export?framework=asd-essentials", loginAs(t, ts.URL, "viewer"), nil)
	defer r.Body.Close()
	rows, err := csv.NewReader(r.Body).ReadAll()
	if err != nil || len(rows) != 213 || r.Header.Get("Content-Disposition") != `attachment; filename="numbat-compliance-asd-essentials.csv"` {
		t.Errorf("%d rows, %v, %s", len(rows), err, r.Header.Get("Content-Disposition"))
	}
}

func TestChoosingTheDomainsOfAnEndpoint(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	devices, err := deps.Store.ListDevices(t.Context(), false)
	if err != nil || len(devices) == 0 {
		t.Fatal(err)
	}
	id := devices[0].ID
	set := func(who string, domains ...string) (int, []string) {
		r := doAPI(t, http.MethodPatch, ts.URL+"/api/v1/devices/"+id, loginAs(t, ts.URL, who), map[string]any{"domains": domains})
		defer r.Body.Close()
		var got struct{ Device store.Device }
		_ = json.NewDecoder(r.Body).Decode(&got)
		return r.StatusCode, got.Device.Domains
	}
	if code, _ := set("viewer", "identity-services"); code != http.StatusForbidden {
		t.Errorf("a viewer could choose: HTTP %d", code)
	}
	for _, wrong := range []string{"governance-and-culture", "everything", "none"} {
		if code, _ := set("operator", "identity-services", wrong); code != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d", wrong, code)
		}
	}
	if code, got := set("operator", "user-devices", "identity-services", "user-devices"); code != http.StatusOK || !slices.Equal(got, []string{"identity-services", "user-devices"}) {
		t.Errorf("HTTP %d, %v", code, got)
	}
	if code, got := set("operator", []string{}...); code != http.StatusOK || len(got) != 0 {
		t.Errorf("none: HTTP %d, %v", code, got)
	}
}

func TestChoosingADomainForManyEndpoints(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	devices, err := deps.Store.ListDevices(t.Context(), false)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	usual := map[string][]string{}
	for _, d := range devices {
		ids = append(ids, d.ID)
		usual[d.ID] = d.Domains
	}
	change := func(body map[string]any) int {
		body["device_ids"] = ids
		r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/devices/bulk-update", loginAs(t, ts.URL, "operator"), body)
		defer r.Body.Close()
		return r.StatusCode
	}
	if code := change(map[string]any{"add_domain": "governance-and-culture"}); code != http.StatusBadRequest {
		t.Errorf("HTTP %d", code)
	}
	check := func(want func(before []string) []string) {
		t.Helper()
		after, err := deps.Store.ListDevices(t.Context(), false)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range after {
			if expected := want(usual[d.ID]); !slices.Equal(d.Domains, expected) || !d.DomainsChosen {
				t.Errorf("%s is in %v, not %v", d.Hostname, d.Domains, expected)
			}
		}
	}
	// It is added to the ones that Numbat went by, and does not replace them.
	if code := change(map[string]any{"add_domain": "business-systems"}); code != http.StatusOK {
		t.Fatalf("HTTP %d", code)
	}
	check(func(before []string) []string {
		all, _ := essentials.Current().EndpointDomains(append(slices.Clone(before), "business-systems"))
		return all
	})
	if code := change(map[string]any{"remove_domain": "business-systems"}); code != http.StatusOK {
		t.Fatalf("HTTP %d", code)
	}
	check(func(before []string) []string { return before })
}
