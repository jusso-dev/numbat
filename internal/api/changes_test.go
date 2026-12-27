package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// Whoever asks for a change can hang up at any moment. It still has to be made in full, and to be in the audit log.
func TestAChangeIsFinishedAndRecordedWhenTheCallerIsGone(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	admin := loginAs(t, ts.URL, "admin")
	devices := must(deps.Store.ListDevices(t.Context(), false))
	ids := make([]string, 0, len(devices))
	for _, d := range devices {
		ids = append(ids, d.ID)
	}
	raw, _ := json.Marshal(map[string]any{"device_ids": ids, "add_tag": "checked"})
	gone, hangUp := context.WithCancel(t.Context())
	hangUp()
	req := httptest.NewRequestWithContext(gone, http.MethodPost, "/api/v1/devices/bulk-update", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer "+admin)
	rec := httptest.NewRecorder()
	NewServer(deps).Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
	}
	entries, _, err := deps.Audit.List(t.Context(), audit.Filter{Action: "devices.bulk_updated"})
	if err != nil || len(entries) != 1 {
		t.Fatalf("%v, %d entries", err, len(entries))
	}
	// Even one that somebody writes with the context of a caller who is gone.
	if _, err := deps.Audit.Record(gone, audit.RecordInput{Action: "auth.logout", ResourceType: "session"}); err != nil {
		t.Error(err)
	}
}

func TestAChangeThatBreaksOffIsRecorded(t *testing.T) {
	_, deps := setupTestAPIServer(t)
	s := NewServer(deps)
	p := must(deps.Auth.DemoPrincipal("admin"))
	token := must(deps.Auth.StartSession(t.Context(), *p, "127.0.0.1", "test"))
	call := func(method string, h http.HandlerFunc) int {
		req := httptest.NewRequest(method, "/api/v1/something", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		s.requireAuth(auth.PermSettingsManage, h)(httptest.NewRecorder(), req)
		entries, _, err := deps.Audit.List(t.Context(), audit.Filter{Action: "request.failed"})
		if err != nil {
			t.Fatal(err)
		}
		return len(entries)
	}
	broken := func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusInternalServerError, "the disk is full")
	}
	if n := call(http.MethodPost, broken); n != 1 {
		t.Errorf("%d entries about a change that broke off", n)
	}
	if n := call(http.MethodGet, broken); n != 1 {
		t.Error("a page that could not be read is not a change")
	}
	if n := call(http.MethodPost, func(w http.ResponseWriter, r *http.Request) {
		s.recordAccess(r, "tenant.settings.exported", "settings", "x", nil)
		broken(w, r)
	}); n != 1 {
		t.Error("it had its own entry already")
	}
	crash := func(http.ResponseWriter, *http.Request) { panic("a mistake in Numbat") }
	func() {
		defer func() { _ = recover() }() // the web server does this
		call(http.MethodPost, crash)
	}()
	if n := call(http.MethodGet, broken); n != 2 {
		t.Errorf("%d entries, and one is about a crash", n)
	}
}

// What the database refuses is not something that the caller got wrong.
func TestADatabaseFaultIsNotTheCallersMistake(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	operator, approver := loginAs(t, ts.URL, "operator"), loginAs(t, ts.URL, "approver")
	call := func(token, path string, body any) (int, []byte) {
		r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/heal/jobs"+path, token, body)
		defer r.Body.Close()
		raw, _ := io.ReadAll(r.Body)
		return r.StatusCode, raw
	}
	code, raw := call(operator, "", map[string]any{"action_type": "benchmark_fix", "benchmark_fix_id": "enable_controlled_folder_access", "device_ids": []string{"dev-syd-ws-02"}})
	var made struct {
		Job store.HealJob `json:"job"`
	}
	if err := json.Unmarshal(raw, &made); err != nil || made.Job.ID == "" {
		t.Fatalf("HTTP %d: %s", code, raw)
	}
	run := func(query string) {
		if _, err := deps.Store.DB().ExecContext(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	run(`CREATE TRIGGER broken BEFORE UPDATE ON heal_jobs BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	if code, raw := call(approver, "/"+made.Job.ID+"/approve", map[string]any{"reason": "The board said yes"}); code != http.StatusInternalServerError || !strings.Contains(string(raw), "the database failed") {
		t.Errorf("HTTP %d: %s", code, raw)
	}
	if _, n, err := deps.Audit.List(t.Context(), audit.Filter{Action: "request.failed"}); err != nil || n != 1 {
		t.Errorf("%v, %d entries", err, n)
	}
	run(`DROP TRIGGER broken`)
	if code, raw := call(approver, "/no-such-fix/approve", nil); code != http.StatusNotFound {
		t.Errorf("HTTP %d: %s", code, raw)
	}
	if code, raw := call(approver, "/"+made.Job.ID+"/approve", map[string]any{"fingerprint": "of something else"}); code != http.StatusBadRequest || !strings.Contains(string(raw), "has changed since you opened it") {
		t.Errorf("HTTP %d: %s", code, raw)
	}
}

func TestNobodyKnowsTheScoreBeforeAnEndpointReports(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	admin := loginAs(t, ts.URL, "admin")
	scored := func() bool {
		r := doAPI(t, http.MethodGet, ts.URL+"/api/v1/metrics", admin, nil)
		defer r.Body.Close()
		raw, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(raw), "numbat_devices_total") {
			t.Fatalf("%s", raw)
		}
		return strings.Contains(string(raw), "numbat_zero_trust_score_pct")
	}
	if !scored() {
		t.Error("the sample estate has a score")
	}
	for _, d := range must(deps.Store.ListDevices(t.Context(), false)) {
		if err := deps.Store.DeleteDevice(t.Context(), d.ID); err != nil {
			t.Fatal(err)
		}
	}
	ts.Config.Handler = NewServer(deps).Handler()
	if scored() {
		t.Error("an empty estate has no score, and 0 is not the same")
	}
}

// What the vulnerability data says about a CVE is not for an analyst to play down. That is accepting a risk.
func TestNobodyCanReplaceWhatTheDataSaysAboutACVE(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	ctx := t.Context()
	analyst := loginAs(t, ts.URL, "analyst")
	const known = "CVE-2027-1111"
	data := store.CVEAdvisory{CVEID: known, Title: "Chrome", CVSSScore: 9.8, Severity: "critical", InKEV: true, Source: "nvd", UpdatedAt: time.Now()}
	load := func(advisories ...store.CVEAdvisory) {
		t.Helper()
		if err := deps.Store.ReplaceDataset(ctx, advisories, nil, nil, store.DatasetSource{AsOf: "2026-12-27", KeepProducts: true, KeepReleases: true}, map[string]string{}); err != nil {
			t.Fatal(err)
		}
	}
	load(data)
	advisory := func(id string) store.CVEAdvisory {
		t.Helper()
		for _, a := range must(deps.Store.ListCVEAdvisories(ctx)) {
			if a.CVEID == id {
				return a
			}
		}
		t.Fatalf("%s is gone", id)
		return store.CVEAdvisory{}
	}
	own := func(id string) map[string]any {
		return map[string]any{"cve_id": id, "title": "Nothing to see", "product_key": "no such app", "affected_product": "No such app"}
	}
	post := func(path string, body any) int {
		r := doAPI(t, http.MethodPost, ts.URL+path, analyst, body)
		defer r.Body.Close()
		return r.StatusCode
	}
	if code := post("/api/v1/vulns/advisories", own(known)); code != http.StatusConflict {
		t.Errorf("HTTP %d", code)
	}
	// A file with a mistake in it is not imported at all.
	const upload = "/api/v1/vulns/feeds/import"
	if code := post(upload, map[string]any{"advisories": []any{own("ORG-2026-7"), map[string]any{}}}); code != http.StatusBadRequest {
		t.Errorf("HTTP %d", code)
	}
	for _, a := range must(deps.Store.ListCVEAdvisories(ctx)) {
		if a.CVEID == "ORG-2026-7" {
			t.Error("half of the file was imported")
		}
	}
	// One from another Numbat server can have a CVE that the data has by now. That one is left out, and named.
	r := doAPI(t, http.MethodPost, ts.URL+upload, analyst, map[string]any{"advisories": []any{own("ORG-2026-7"), own(known)}})
	var done struct {
		Imported int      `json:"imported_advisories"`
		LeftOut  []string `json:"left_out"`
	}
	err := json.NewDecoder(r.Body).Decode(&done)
	_ = r.Body.Close()
	if err != nil || done.Imported != 1 || len(done.LeftOut) != 1 || done.LeftOut[0] != known {
		t.Errorf("HTTP %d, %v, %+v", r.StatusCode, err, done)
	}
	if code := post(upload, map[string]any{"advisories": []any{own(known)}}); code != http.StatusConflict {
		t.Errorf("HTTP %d", code)
	}
	if a := advisory(known); a.Severity != "critical" || !a.InKEV {
		t.Errorf("%+v", a)
	}

	// Somebody is quick, and writes one before the data has it. Then the data decides how bad it is.
	if code := post("/api/v1/vulns/advisories", own("CVE-2027-2222")); code != http.StatusCreated {
		t.Fatalf("HTTP %d", code)
	}
	data.CVEID = "CVE-2027-2222"
	load(data)
	early := func() {
		t.Helper()
		if a := advisory("CVE-2027-2222"); a.Severity != "critical" || !a.InKEV || a.ProductKey != "no such app" {
			t.Errorf("%+v", a)
		}
	}
	early()
	if code := post("/api/v1/vulns/advisories", own("CVE-2027-2222")); code != http.StatusConflict {
		t.Errorf("they had written it, but the data has it now: HTTP %d", code)
	}
	early()
	// The data drops it, so it is theirs again.
	data.CVEID = known
	if err := deps.Store.ReplaceDataset(ctx, []store.CVEAdvisory{data}, nil, nil, store.DatasetSource{AsOf: "2026-12-28"}, map[string]string{}); err != nil {
		t.Fatal(err)
	}
	if code := post("/api/v1/vulns/advisories", own("CVE-2027-2222")); code != http.StatusCreated {
		t.Errorf("HTTP %d", code)
	}
}

// The ID of an endpoint decides which fixes it gets, so two must never be the same.
func TestEndpointIDsAreLongEnoughToBeUnique(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	_, token, err := deps.Store.CreateEnrolmentToken(t.Context(), "t", protocol.RingPilot, false, time.Hour, "admin")
	if err != nil {
		t.Fatal(err)
	}
	r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/agent/enrol", "", protocol.EnrolRequest{ProtocolVersion: protocol.ProtocolVersion, EnrolmentToken: token, Hostname: "PC", OS: "windows"})
	defer r.Body.Close()
	var out protocol.EnrolResponse
	if err := json.NewDecoder(r.Body).Decode(&out); err != nil || uuid.Validate(strings.TrimPrefix(out.DeviceID, "dev-")) != nil {
		t.Errorf("%v, %q", err, out.DeviceID)
	}
}

func TestStrangersAreRecordedOnce(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	for range 3 {
		r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/agent/enrol", "", protocol.EnrolRequest{ProtocolVersion: protocol.ProtocolVersion, EnrolmentToken: "nbt_guess", Hostname: strings.Repeat("x", 500), OS: "windows"})
		_ = r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("HTTP %d", r.StatusCode)
		}
	}
	entries, _, err := deps.Audit.List(t.Context(), audit.Filter{Action: "agent.enrol_refused"})
	if err != nil || len(entries) != 1 || entries[0].IPAddress != "127.0.0.1" || len(entries[0].Details["says_it_is"].(string)) > 70 {
		t.Errorf("%v, %+v", err, entries)
	}
}

func TestTheCallersAddressIsReadWithOrWithoutAPort(t *testing.T) {
	for header, want := range map[string]string{
		"203.0.113.9": "203.0.113.9", "203.0.113.9:51234": "203.0.113.9", "10.0.0.1, 203.0.113.9:51234": "203.0.113.9",
		"2001:db8::1": "2001:db8::1", "[2001:db8::1]:443": "2001:db8::1", "[2001:db8::1]": "2001:db8::1", "nonsense": "192.0.2.1", "": "192.0.2.1",
	} {
		var got string
		req := httptest.NewRequest(http.MethodGet, "/", nil) // from 192.0.2.1
		req.Header.Set("X-Forwarded-For", header)
		behindProxies(1, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = clientIP(r) })).ServeHTTP(httptest.NewRecorder(), req)
		if got != want {
			t.Errorf("%q: %q, want %q", header, got, want)
		}
	}
}

func TestReadingMicrosoft365AgainNeedsItsOwnPermission(t *testing.T) {
	ts, _ := setupTestAPIServer(t)
	for _, who := range []string{"admin", "analyst"} { // in this order, because an answer lists earlier scans too
		token := loginAs(t, ts.URL, who)
		direct := doAPI(t, http.MethodPost, ts.URL+"/api/v1/m365/sync", token, nil)
		_ = direct.Body.Close()
		scan := doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/scan", token, map[string]any{"sync_m365": true})
		out, _ := io.ReadAll(scan.Body)
		_ = scan.Body.Close()
		if allowed := direct.StatusCode == http.StatusOK; allowed == strings.Contains(string(out), "you cannot read Microsoft 365 again") {
			t.Errorf("%s: %d directly, and a scan says %.300s", who, direct.StatusCode, out)
		}
	}
}

// A token in a script can leak. One for forty endpoints is no use to an attacker after the fortieth.
func TestAnEnrolmentTokenLetsInNoMoreThanItMay(t *testing.T) {
	ts, _ := setupTestAPIServer(t)
	admin := loginAs(t, ts.URL, "admin")
	enrol := func(token string) int {
		r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/agent/enrol", "", protocol.EnrolRequest{ProtocolVersion: protocol.ProtocolVersion, EnrolmentToken: token, Hostname: "PC", OS: "windows"})
		_ = r.Body.Close()
		return r.StatusCode
	}
	for limit, want := range map[int][]int{0: {201, 201, 201}, 2: {201, 201, 401}} {
		r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/intune/tokens", admin, map[string]any{"name": "t", "default_ring": "pilot", "max_uses": limit})
		var out struct {
			Token string `json:"plaintext_token"`
		}
		err := json.NewDecoder(r.Body).Decode(&out)
		_ = r.Body.Close()
		if err != nil || out.Token == "" {
			t.Fatalf("HTTP %d, %v", r.StatusCode, err)
		}
		for i, code := range want {
			if got := enrol(out.Token); got != code {
				t.Errorf("limit %d, endpoint %d: HTTP %d, want %d", limit, i+1, got, code)
			}
		}
	}
	if r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/intune/tokens", admin, map[string]any{"name": "t", "max_uses": -1}); r.StatusCode != http.StatusBadRequest {
		t.Errorf("a limit below nothing: HTTP %d", r.StatusCode)
	}
}
