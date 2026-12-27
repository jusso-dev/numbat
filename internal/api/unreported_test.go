package api

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// Between enrolling and its first inventory, nothing is known about an endpoint. That must not read as everything on it
// being off, which would raise alarms every time somebody installs the agent.
func TestEnrollingAnEndpointAccusesItOfNothing(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	admin := loginAs(t, ts.URL, "admin")
	type standing struct {
		Health struct {
			Counters []json.RawMessage `json:"counters"`
		} `json:"estate_health"`
		Paths struct {
			Total int `json:"total_paths"`
		} `json:"attack_path_summary"`
		Eight string `json:"essential_eight_result"`
	}
	look := func() (s standing, controls string) {
		t.Helper()
		getJSON(t, ts, admin, "/api/v1/dashboard", &s)
		var posture struct {
			Frameworks []struct {
				Controls []struct {
					ID     string `json:"control_id"`
					Status string `json:"status"`
				} `json:"controls"`
			} `json:"frameworks"`
		}
		getJSON(t, ts, admin, "/api/v1/compliance", &posture)
		raw, _ := json.Marshal(posture)
		return s, string(raw)
	}
	before, controlsBefore := look()
	if before.Paths.Total == 0 || len(before.Health.Counters) == 0 {
		t.Fatalf("the sample should have something to compare: %+v", before)
	}

	_, token, err := deps.Store.CreateEnrolmentToken(t.Context(), "Adelaide", protocol.RingPilot, false, time.Hour, "sam@agency.gov.au")
	if err != nil {
		t.Fatal(err)
	}
	res := doAPI(t, http.MethodPost, ts.URL+"/api/v1/agent/enrol", "", protocol.EnrolRequest{ProtocolVersion: protocol.ProtocolVersion, EnrolmentToken: token, Hostname: "ADL-LT77", OS: "windows", Arch: "amd64"})
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("enrol: HTTP %d", res.StatusCode)
	}
	if _, err := deps.Vuln.EvaluateEstate(t.Context()); err != nil {
		t.Fatal(err)
	}

	after, controlsAfter := look()
	was, _ := json.Marshal(before.Health.Counters)
	is, _ := json.Marshal(after.Health.Counters)
	if string(was) != string(is) {
		t.Errorf("Protection changed:\n%s\n%s", was, is)
	}
	if after.Paths.Total != before.Paths.Total || after.Eight != before.Eight {
		t.Errorf("attack paths went from %d to %d, and the Essential Eight from %q to %q", before.Paths.Total, after.Paths.Total, before.Eight, after.Eight)
	}
	if controlsBefore != controlsAfter {
		t.Error("the result of a compliance control changed")
	}
}
