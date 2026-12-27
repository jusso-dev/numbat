package api

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/jusso-dev/numbat/internal/store"
)

func TestASavedFixKeepsTheExactVersion(t *testing.T) {
	ts, _ := setupTestAPIServer(t)
	admin := loginAs(t, ts.URL, "admin")
	post := func(path string, body map[string]any, into any) int {
		r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/policies"+path, admin, body)
		defer r.Body.Close()
		if into != nil {
			_ = json.NewDecoder(r.Body).Decode(into)
		}
		return r.StatusCode
	}
	fix := map[string]any{"name": "Chrome for the records system", "action_type": "winget_upgrade", "package_id": "Google.Chrome", "package_name": "Google Chrome", "target_version": "131.0.6778.205", "pin_version": true, "enabled": true}
	var saved struct{ Policy store.HealPolicy }
	if code := post("", fix, &saved); code != http.StatusOK || !saved.Policy.PinVersion {
		t.Fatalf("HTTP %d, %+v", code, saved.Policy)
	}
	var made struct{ Job store.HealJob }
	if code := post("/"+saved.Policy.ID+"/run", map[string]any{"dry_run": true}, &made); code != http.StatusCreated || !made.Job.PinVersion || made.Job.TargetVersion != "131.0.6778.205" {
		t.Errorf("HTTP %d, %+v", code, made.Job)
	}

	delete(fix, "target_version")
	if code := post("", fix, nil); code != http.StatusBadRequest {
		t.Errorf("an exact version that does not say which: HTTP %d", code)
	}
}
