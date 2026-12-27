package api

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestAnEndpointThatEnrolsAgainKeepsItsHistory(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	st, ctx := deps.Store, t.Context()
	admin, operator := loginAs(t, ts.URL, "admin"), loginAs(t, ts.URL, "operator")
	month := time.Now().UTC().Add(-30 * 24 * time.Hour)
	apps := []protocol.SoftwareItem{{Name: "Google Chrome", Version: "128.0.6613.119", WingetID: "Google.Chrome"}, {Name: "7-Zip", Version: "24.06", WingetID: "7zip.7zip"}}
	add := func(id, serial string, created, seen time.Time, change func(*store.Device)) {
		t.Helper()
		d := &store.Device{ID: id, Hostname: "ADL-LT77", OS: "windows", OSName: "Windows 11 Enterprise", RolloutRing: protocol.RingPilot, Hardware: protocol.HardwareInfo{SerialNumber: serial}, CreatedAt: created, LastSeenAt: seen, Software: apps}
		if change != nil {
			change(d)
		}
		if err := st.UpsertDevice(ctx, d, store.HashSecret("token-"+id)); err != nil {
			t.Fatal(err)
		}
	}
	add("old", "SER77", month, month.Add(20*24*time.Hour), func(d *store.Device) {
		d.RolloutRing, d.Tags, d.AutoHealPermitted, d.InternetFacing = protocol.RingBroad, []string{"crown-jewel:payroll"}, true, true
	})
	add("new", "SER77", time.Now().UTC().Add(-time.Hour), time.Now().UTC(), func(d *store.Device) { d.Tags = []string{"adelaide"} })
	post := func(token, path string, want int) {
		t.Helper()
		res := doAPI(t, http.MethodPost, ts.URL+path, token, nil)
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s: HTTP %d, want %d", path, res.StatusCode, want)
		}
	}
	if _, err := deps.Vuln.EvaluateEstate(ctx); err != nil {
		t.Fatal(err)
	}
	findings, _ := st.ListVulnFindings(ctx, "old", "", store.StatusUnresolved, false)
	if len(findings) < 2 {
		t.Fatalf("both old apps should have known flaws, found %d", len(findings))
	}
	for _, f := range findings {
		if err := st.SetFindingFirstDetected(ctx, f.ID, month); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.CreateVulnException(ctx, &store.VulnException{ID: "ex", CVEID: findings[0].CVEID, DeviceID: "old", Reason: "Month end", ApprovedBy: "sam@agency.gov.au", ExpiresAt: time.Now().Add(48 * time.Hour)}); err != nil {
		t.Fatal(err)
	}

	var detail struct {
		Older []struct {
			ID string `json:"id"`
		} `json:"older_records"`
	}
	getJSON(t, ts, admin, "/api/v1/devices/new", &detail)
	if len(detail.Older) != 1 || detail.Older[0].ID != "old" {
		t.Fatalf("the older record should be offered: %+v", detail)
	}
	post(operator, "/api/v1/devices/new/join-older", http.StatusForbidden)
	post(admin, "/api/v1/devices/old/join-older", http.StatusConflict) // it only goes one way
	post(admin, "/api/v1/devices/new/join-older", http.StatusOK)

	if _, err := st.GetDevice(ctx, "old"); err == nil {
		t.Fatal("the older record is still there")
	}
	d, err := st.GetDevice(ctx, "new")
	if err != nil {
		t.Fatal(err)
	}
	if d.RolloutRing != protocol.RingBroad || !d.InternetFacing || !slices.Contains(d.Tags, "crown-jewel:payroll") || !slices.Contains(d.Tags, "adelaide") {
		t.Errorf("what people decided about it was lost: %+v", d)
	}
	if d.AutoHealPermitted {
		t.Error("joining records let Auto-Heal change an endpoint that its enrolment did not allow")
	}
	if _, err := st.AuthenticateAgent(ctx, "token-new"); err != nil {
		t.Errorf("the agent that is reporting was cut off: %v", err)
	}
	if _, err := st.AuthenticateAgent(ctx, "token-old"); err == nil {
		t.Error("the older record's token still works")
	}
	findings, _ = st.ListVulnFindings(ctx, "new", "", store.StatusUnresolved, false)
	for _, f := range findings {
		accepted := f.Status == "accepted_risk"
		if f.FirstDetectedAt.After(month.Add(time.Minute)) || (!accepted && f.SLAStatus != "overdue") {
			t.Errorf("enrolling again gave %s more time: first seen %s, %s", f.CVEID, f.FirstDetectedAt, f.SLAStatus)
		}
	}
	exceptions, _ := st.ListVulnExceptions(ctx)
	if !slices.ContainsFunc(exceptions, func(e store.VulnException) bool { return e.ID == "ex" && e.DeviceID == "new" }) {
		t.Error("the accepted risk did not follow the computer")
	}
	var entries struct {
		Entries []json.RawMessage `json:"entries"`
	}
	getJSON(t, ts, admin, "/api/v1/audit?search=Joined", &entries)
	if len(entries.Entries) != 1 || !strings.Contains(string(entries.Entries[0]), "SER77") {
		t.Errorf("the audit log should say which records were joined: %s", entries.Entries)
	}
	post(admin, "/api/v1/devices/new/join-older", http.StatusConflict)
}
