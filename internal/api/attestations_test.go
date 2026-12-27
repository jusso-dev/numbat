package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jusso-dev/numbat/internal/compliance"
)

func TestAttestationsNeedGovernanceRoleAndSubstance(t *testing.T) {
	ts, _ := setupTestAPIServer(t)
	post := func(who string, body map[string]any) int {
		r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/compliance/attestations", loginAs(t, ts.URL, who), body)
		defer r.Body.Close()
		return r.StatusCode
	}
	good := func(over map[string]any) map[string]any {
		b := map[string]any{"controls": []string{"ISM-1515"}, "outcome": "met", "statement": "Restored the finance system on 20 December.", "valid_days": 180}
		for k, v := range over {
			b[k] = v
		}
		return b
	}
	if got := post("operator", good(nil)); got != http.StatusForbidden {
		t.Errorf("an operator could sign off controls: HTTP %d", got)
	}
	for name, over := range map[string]map[string]any{
		"unknown control": {"controls": []string{"ISM-9999"}},
		"no controls":     {"controls": []string{}},
		"empty statement": {"statement": "yes"},
		"never expires":   {"valid_days": 4000},
		"made-up outcome": {"outcome": "probably"},
	} {
		if got := post("approver", good(over)); got != http.StatusBadRequest {
			t.Errorf("%s: HTTP %d", name, got)
		}
	}

	backups := func() string {
		r := doAPI(t, http.MethodGet, ts.URL+"/api/v1/compliance", loginAs(t, ts.URL, "viewer"), nil)
		defer r.Body.Close()
		var p compliance.PostureSummary
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Fatal(err)
		}
		return p.EssentialEightMatrix[7].AchievedML
	}
	if got := backups(); got != "Unconfirmed" {
		t.Fatalf("the sample restore test has expired, so backups should be unconfirmed, got %s", got)
	}
	if got := post("approver", good(nil)); got != http.StatusCreated {
		t.Fatalf("a valid attestation was refused: HTTP %d", got)
	}
	if got := backups(); got != "ML2" {
		t.Fatalf("renewing the restore test should confirm ML2, got %s", got)
	}
}
