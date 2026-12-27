package endpoint

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

var now = time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

func healthy() store.Device {
	return store.Device{
		ID: "d", Hostname: "SYD-01", OS: "windows", OSName: "Windows 11 Enterprise", OSVersion: "25H2", OSBuild: "26200.1", LastSeenAt: now.Add(-time.Hour),
		Hardware: protocol.HardwareInfo{TPMVersion: "2.0", SecureBoot: true},
		SecurityPosture: protocol.SecurityPosture{
			AVProduct: "Microsoft Defender Antivirus", AVEnabled: true, AVRealtimeProtection: true, AVSignaturesUpToDate: true, DiskEncrypted: true, FirewallEnabled: true,
			HardeningReported: true, SMBv1Disabled: true, WindowsLAPSEnabled: true, OfficeMacrosRestricted: true, ControlledFolderAccess: true, ASRRulesCount: protocol.ASRBaselineBlockCount(),
		},
	}
}

func ids(problems []Problem) string {
	out := make([]string, len(problems))
	for i, p := range problems {
		out[i] = p.ID
	}
	return strings.Join(out, " ")
}

func TestProblems(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*store.Device)
		want   string
	}{
		"nothing wrong": {func(*store.Device) {}, ""},
		"serious first": {func(d *store.Device) {
			d.SecurityPosture.WindowsLAPSEnabled, d.SecurityPosture.DiskEncrypted, d.Hardware.SecureBoot = false, false, false
		}, "disk secure-boot laps"},
		"support has ended": {func(d *store.Device) { d.OSVersion, d.OSBuild = "23H2", "22631.3880" }, "os-ended"},
		"support ends soon": {func(d *store.Device) {
			d.OSName, d.OSVersion, d.OSBuild = "Windows Server 2016 Datacenter", "1607", "14393.1"
		}, "os-ending"},
		// A false value from an agent that could not look is unknown, not bad.
		"settings never reported": {func(d *store.Device) {
			d.SecurityPosture.HardeningReported, d.SecurityPosture.SMBv1Disabled, d.SecurityPosture.WindowsLAPSEnabled = false, false, false
		}, ""},
		"could not read": {func(d *store.Device) {
			d.SecurityPosture.DiskEncrypted, d.SecurityPosture.FailedSections = false, []string{protocol.SectionEncryption}
		}, "unread"},
		"nobody knows whether LAPS works": {func(d *store.Device) {
			d.SecurityPosture.WindowsLAPSEnabled, d.SecurityPosture.FailedSections = false, []string{protocol.SectionLAPS}
		}, "unread"},
		"an older agent could not read any of it": {func(d *store.Device) {
			d.SecurityPosture.WindowsLAPSEnabled, d.SecurityPosture.FailedSections = false, []string{protocol.SectionHardening}
		}, "unread"},
		"a Linux server has no antivirus to report": {func(d *store.Device) {
			*d = store.Device{OS: "linux", OSName: "Ubuntu 24.04", LastSeenAt: now, SecurityPosture: protocol.SecurityPosture{DiskEncrypted: true, FirewallEnabled: true}}
		}, ""},
		"quiet": {func(d *store.Device) { d.LastSeenAt = now.Add(-3 * 24 * time.Hour) }, "quiet"},
	} {
		d := healthy()
		tc.change(&d)
		if got := ids(Problems(&d, now)); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestNoProblemsIsAnEmptyList(t *testing.T) {
	d := healthy()
	if raw, _ := json.Marshal(Problems(&d, now)); string(raw) != "[]" {
		t.Fatalf("the console expects a list, got %s", raw)
	}
}

func TestFixesAreOnlyOfferedWhereAutoHealWorks(t *testing.T) {
	d := healthy()
	d.SecurityPosture.FirewallEnabled = false
	if got := Problems(&d, now); len(got) != 1 || got[0].FixID != "enable_firewall_all" {
		t.Fatalf("want the firewall fix, got %+v", got)
	}
	d.OS = "darwin"
	if got := Problems(&d, now); len(got) == 0 || got[0].FixID != "" {
		t.Fatalf("Auto-Heal cannot change a Mac, got %+v", got)
	}
}

func TestReport(t *testing.T) {
	d := healthy()
	d.Hostname, d.Tags = "<script>alert(1)</script>", []string{"crown-jewel:board-papers", "executive"}
	d.SecurityPosture.DiskEncrypted = false
	d.LocalAdmins = []string{"Administrator"}
	r := Report{
		OrganisationName: "Example Agency", PreparedBy: "liam@example.gov.au", At: now, Device: &d, Problems: Problems(&d, now),
		Updates: []vuln.Update{{Software: "Google Chrome", UpdateTo: "131", Endpoints: []vuln.UpdateEndpoint{{Installed: "128", CVEs: 2, Exploited: 1, Overdue: true, DueAt: now}}}},
		Paths: []attackpath.DiscoveredPath{
			{Title: "Someone could read board papers", Steps: []string{"First"}, DefenderKQL: "DeviceInfo", BreakTheChain: []attackpath.RemediationAction{{Title: "Encrypt the disk", Breaks: true}, {Title: "Not enough", Breaks: false}}},
			{Title: "Another way", DefenderKQL: "DeviceInfo"},
		},
	}
	raw, err := r.HTML()
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	for _, want := range []string{"Its disk is not encrypted", "Update to 131 or later", "1 used in attacks", "Overdue", "board papers", "Encrypt the disk", "Example Agency"} {
		if !strings.Contains(doc, want) {
			t.Errorf("the report should contain %q", want)
		}
	}
	for _, not := range []string{"<script>", "Not enough", "\u2014", "http://", "https://"} {
		if strings.Contains(doc, not) {
			t.Errorf("the report should not contain %q", not)
		}
	}
	if n := strings.Count(doc, "<pre>DeviceInfo"); n != 1 {
		t.Errorf("each search should appear once, got %d", n)
	}

	d = healthy()
	if raw, err = (Report{Device: &d, At: now}).HTML(); err != nil || !strings.Contains(string(raw), "Nothing that Numbat checks for") {
		t.Fatalf("an endpoint with nothing wrong still gets a report: %v", err)
	}
}

func TestAnEndpointThatHasNotReportedIsNotAccusedOfAnything(t *testing.T) {
	d := &store.Device{Hostname: "ADL-LT77", OS: "windows", OSName: "windows", LastSeenAt: time.Now()}
	got := Problems(d, time.Now())
	if len(got) != 1 || got[0].ID != "no-inventory" || got[0].Serious {
		t.Fatalf("nothing is known about it yet, but it is said to have %+v", got)
	}
	d.OSName = "Windows 11 Enterprise"
	if got := Problems(d, time.Now()); len(got) < 3 {
		t.Fatalf("once it reports, what is off counts: %+v", got)
	}
}
