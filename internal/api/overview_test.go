package api

import (
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func TestSomeNames(t *testing.T) {
	for want, names := range map[string][]string{
		"": nil, "a": {"a"}, "a and b": {"a", "b"}, "a, b and c": {"a", "b", "c"}, "a, b and 2 more": {"a", "b", "c", "d"},
	} {
		if got := some(names); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestOverviewSaysWhatNeedsAttention(t *testing.T) {
	ctx := t.Context()
	rig := newSignInRig(t, "")
	st := rig.store
	ve := vuln.NewEngine(st)
	mc := m365.NewConnector(st, m365.GraphConfig{})
	kp := must(st.EnsureSigningKeyPair(ctx))
	srv := NewServer(Dependencies{
		Store: st, Audit: rig.log, Auth: rig.auth, Vuln: ve, M365: mc, Compliance: compliance.NewEngine(st, ve, mc, rig.log),
		Heal: heal.NewEngine(st, rig.log, heal.NewPSAClient(st, deliver.New(nil, false)), kp),
	})
	titles := func() string {
		t.Helper()
		posture := must(srv.deps.Compliance.Evaluate(ctx))
		items := must(srv.attention(ctx, posture, must(ve.Updates(ctx)), must(st.ListDevices(ctx, false))))
		var out []string
		seenWarning := false
		for _, i := range items {
			if i.Detail == "" || i.Action == "" || i.Page == "" {
				t.Errorf("%q does not say what to do", i.Title)
			}
			if seenWarning = seenWarning || i.Level == "warning"; seenWarning && i.Level == "critical" {
				t.Error("something critical is below a warning")
			}
			out = append(out, i.Title)
		}
		return strings.Join(out, "; ")
	}

	const fresh = "No endpoints are enrolled; Nobody is told when something goes wrong"
	if got := titles(); got != fresh {
		t.Fatalf("on a new server: %s", got)
	}
	// The sample organisation has cloud settings that are wrong, and one of them is critical.
	srv.deps.Cloud = cloud.NewConnector(st, cloud.Config{})
	srv.deps.Cloud.UseSample()
	if got := titles(); !strings.HasPrefix(got, "10 cloud settings let in more people than they should; ") {
		t.Fatalf("with cloud settings: %s", got)
	}
	srv.deps.Cloud = cloud.NewConnector(st, cloud.Config{Atlassian: cloud.AtlassianConfig{Site: "http://127.0.0.1:1"}})
	if err := srv.deps.Cloud.Sync(ctx); err == nil {
		t.Fatal("nothing answers there")
	}
	if got := titles(); !strings.Contains(got, "Jira and Confluence could not be read") || strings.Contains(got, "cloud settings let") {
		t.Fatalf("with a site that does not answer: %s", got)
	}
	srv.deps.Cloud = nil
	// The first backup is made within a day, so a server that has only just started has done nothing wrong.
	srv.deps.BackupDir = t.TempDir()
	if got := titles(); got != fresh {
		t.Fatalf("on a new server with backups: %s", got)
	}
	if _, err := rig.log.Record(ctx, audit.RecordInput{Action: "tenant.initialised", ResourceType: "tenant"}); err != nil {
		t.Fatal(err)
	}
	if got := titles(); got != fresh {
		t.Fatalf("minutes after it was set up: %s", got)
	}
	if _, err := st.DB().Exec(`UPDATE audit_log SET timestamp = ? WHERE seq = 1`, time.Now().Add(-4*24*time.Hour).UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if got := titles(); !strings.Contains(got, "The database is not being backed up") {
		t.Fatalf("four days without a backup: %s", got)
	}
	srv.deps.BackupDir = ""
	if _, err := st.DB().Exec(`DELETE FROM audit_log`); err != nil {
		t.Fatal(err)
	}
	rig.log = audit.NewLogger(st.DB())
	srv.deps.Audit = rig.log

	_ = st.UpsertAlertChannel(ctx, store.AlertChannel{ID: "c", Provider: "teams", Name: "SecOps", URL: "https://x.example", Enabled: true})
	_ = st.CreateAlertEvent(ctx, &store.AlertEvent{ChannelID: "c", ChannelName: "SecOps", Delivery: store.Delivery{Status: deliver.Failed, Error: "refused"}})
	for host, seen := range map[string]time.Time{"QUIET-01": time.Now().Add(-30 * 24 * time.Hour), "FINE-01": time.Now()} {
		if err := st.UpsertDevice(ctx, &store.Device{ID: host, Hostname: host, OS: "windows", LastSeenAt: seen}, ""); err != nil {
			t.Fatal(err)
		}
	}
	for host, why := range map[string]string{"UBU-01": store.UncheckedNoData, "UBU-02": store.UncheckedOldData, "FED-01": store.UncheckedNotCovered} {
		d := &store.Device{ID: host, Hostname: host, OS: "linux", LastSeenAt: time.Now()}
		if err := st.UpsertDevice(ctx, d, ""); err != nil {
			t.Fatal(err)
		}
		if err := st.SetUnchecked(ctx, d, why); err != nil {
			t.Fatal(err)
		}
	}
	got := titles()
	for _, want := range []string{"1 endpoint has stopped reporting", "The last alert did not arrive", "2 endpoints are not fully checked for vulnerabilities", "1 endpoint runs a system that Numbat cannot check"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q: %s", want, got)
		}
	}
	if strings.Contains(got, "No endpoints") || strings.Contains(got, "Nobody is told") {
		t.Errorf("still says what has been fixed: %s", got)
	}

	for range 2 {
		if _, err := rig.log.Record(ctx, audit.RecordInput{Action: "x", ResourceType: "y"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.DB().Exec(`UPDATE audit_log SET outcome = 'x' WHERE seq = 1`); err != nil {
		t.Fatal(err)
	}
	if got := titles(); !strings.HasPrefix(got, "The audit log was altered") {
		t.Fatalf("an altered audit log should come first: %s", got)
	}
}
