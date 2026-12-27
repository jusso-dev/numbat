package attackpath

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func sampleInput(t *testing.T) Input {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatal(err)
	}
	ve := vuln.NewEngine(st)
	if _, err := ve.LoadBundledFeeds(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := ve.EvaluateEstate(ctx); err != nil {
		t.Fatal(err)
	}
	snap, err := m365.NewDemoConnector(st).Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	devices, _ := st.ListDevices(ctx, true)
	findings, _ := st.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false)
	scans, _ := st.ListScanRuns(ctx, "")
	return Input{Devices: devices, Findings: findings, Scans: scans, M365: snap}
}

// withFixes runs the whole analysis again on the whole estate, which is the slow and certain way to check.
func withFixes(in Input, pol Policy, fixes ...change) map[string]bool {
	m := applicable(in)
	m.keepWeakPaths = true
	inOrder(fixes...)(&m)
	left := map[string]bool{}
	for _, p := range discover(m, pol) {
		left[p.ID] = true
	}
	return left
}

func TestAFixIsOnlyCreditedWithPathsItReallyBreaks(t *testing.T) {
	in := sampleInput(t)
	res := Analyze(in)
	pol := NormalizePolicy(nil)
	if len(res.Paths) < 10 {
		t.Fatalf("only %d paths on the sample estate", len(res.Paths))
	}
	changes := map[string]change{}
	for _, p := range res.Paths {
		var all []change
		for _, act := range p.BreakTheChain {
			if act.change == nil {
				t.Errorf("%s: %q does not say what it changes", p.ID, act.Title)
				continue
			}
			changes[act.ID] = act.change
			all = append(all, act.change)
			if gone := !withFixes(in, pol, act.change)[p.ID]; gone != act.Breaks {
				t.Errorf("%s: %q is said to break it: %v, but running the analysis again says %v", p.ID, act.Title, act.Breaks, gone)
			}
		}
		if withFixes(in, pol, all...)[p.ID] {
			t.Errorf("%s is still there after every fix it recommends", p.ID)
		}
		if len(p.ChokePointIDs) == 0 {
			if len(p.NeedsAll) < 2 {
				t.Errorf("%s has no fix that works: %+v", p.ID, p.NeedsAll)
			}
			for i := range p.NeedsAll {
				var rest []change
				for j, id := range p.NeedsAll {
					if i != j {
						rest = append(rest, changes[id])
					}
				}
				if !withFixes(in, pol, rest...)[p.ID] {
					t.Errorf("%s does not need %s", p.ID, p.NeedsAll[i])
				}
			}
		}
	}
	for _, c := range res.ChokePoints {
		left := withFixes(in, pol, changes[c.ID])
		for _, id := range c.AffectedPathIDs {
			if left[id] {
				t.Errorf("%q does not break %s", c.Title, id)
			}
		}
		if c.PathsBroken != len(c.AffectedPathIDs) {
			t.Errorf("%q: %d paths, but %d listed", c.Title, c.PathsBroken, len(c.AffectedPathIDs))
		}
	}
	if again := Analyze(in); len(again.Paths) != len(res.Paths) || len(again.ChokePoints) != len(res.ChokePoints) {
		t.Error("trying out fixes changed the estate itself")
	}
}

func TestWindowsSettingsAreNotWeaknessesOnOtherSystems(t *testing.T) {
	mac := store.Device{ID: "mac", Hostname: "SYD-MAC-01", OS: "darwin", OSName: "macOS 15", Criticality: "critical", LastSeenAt: time.Now(),
		SecurityPosture: protocol.SecurityPosture{AVRealtimeProtection: true, FirewallEnabled: true, DiskEncrypted: true}}
	linux := mac
	linux.ID, linux.Hostname, linux.OS = "lin", "CBR-LNX-01", "linux"
	silent := mac
	silent.ID, silent.Hostname, silent.OS = "win", "SYD-WS-01", "windows" // has not reported its hardening settings
	silent.Hardware = protocol.HardwareInfo{SecureBoot: true, TPMVersion: "2.0"}
	silent.SecurityPosture.OfficeMacrosRestricted = true
	if res := Analyze(Input{Devices: []store.Device{mac, linux, silent}}); len(res.Paths) != 0 {
		for _, p := range res.Paths {
			t.Errorf("%s: %s", p.ID, p.Title)
		}
	}
}

func TestSharedAdminAdviceIsToRemoveTheAccount(t *testing.T) {
	dev := func(id string) store.Device {
		return store.Device{ID: id, Hostname: "WS-" + id, OS: "windows", LastSeenAt: time.Now(), LocalAdmins: []string{`BUILTIN\Administrator`, `AGENCY\helpdesk`},
			SecurityPosture: protocol.SecurityPosture{AVRealtimeProtection: true, FirewallEnabled: true, DiskEncrypted: true, OfficeMacrosRestricted: true}}
	}
	res := Analyze(Input{Devices: []store.Device{dev("1"), dev("2"), dev("3")}})
	if len(res.Paths) != 1 || len(res.Paths[0].BreakTheChain) != 1 {
		t.Fatalf("got %+v", res.Paths)
	}
	act := res.Paths[0].BreakTheChain[0]
	if !act.Breaks || !strings.Contains(act.Title, `Remove AGENCY\helpdesk`) || act.AutoHealReady {
		t.Fatalf("got %+v", act)
	}
	for _, p := range res.Paths {
		for _, a := range p.BreakTheChain {
			if strings.Contains(a.Title+a.Summary, "LAPS") {
				t.Errorf("LAPS does not manage domain accounts: %s", a.Title)
			}
		}
	}
}

func TestEveryWayInHasToBeClosed(t *testing.T) {
	d := store.Device{ID: "1", Hostname: "EDGE", OS: "windows", InternetFacing: true, LastSeenAt: time.Now(),
		Hardware:        protocol.HardwareInfo{SecureBoot: true, TPMVersion: "2.0"},
		SecurityPosture: protocol.SecurityPosture{AVRealtimeProtection: true, FirewallEnabled: true, DiskEncrypted: true, OfficeMacrosRestricted: true}}
	f := func(cve, sw string) store.VulnFinding {
		return store.VulnFinding{DeviceID: "1", Hostname: "EDGE", CVEID: cve, SoftwareName: sw, FixedVersion: "2", UpdateTo: "3", RiskTier: "extreme", InKEV: true, Status: "open", RealRiskScore: 90}
	}
	one := Analyze(Input{Devices: []store.Device{d}, Findings: []store.VulnFinding{f("CVE-1", "Tomcat"), f("CVE-2", "Tomcat")}})
	if p := one.Paths[0]; len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks || p.BreakTheChain[0].Title != "Update Tomcat to 3 or later" {
		t.Fatalf("one update fixes both: %+v", p.BreakTheChain)
	}
	two := Analyze(Input{Devices: []store.Device{d}, Findings: []store.VulnFinding{f("CVE-1", "Tomcat"), f("CVE-3", "OpenSSL")}})
	p := two.Paths[0]
	if len(p.ChokePointIDs) != 0 || !slices.Equal(p.NeedsAll, []string{"update-tomcat", "update-openssl"}) {
		t.Fatalf("updating one leaves the other way in: %+v needs %v", p.ChokePointIDs, p.NeedsAll)
	}
	half := Simulate(two, []string{"update-tomcat"})
	if both := Simulate(two, []string{"update-tomcat", "update-openssl"}); half.PathsBrokenCount != 0 || both.PathsBrokenCount != 1 {
		t.Fatalf("the simulation breaks %d with one and %d with both", half.PathsBrokenCount, both.PathsBrokenCount)
	}
}

func TestDesktopAppsAreNotAWayInFromTheInternet(t *testing.T) {
	d := store.Device{ID: "1", Hostname: "EDGE", OS: "windows", InternetFacing: true, LastSeenAt: time.Now(), Hardware: protocol.HardwareInfo{SecureBoot: true, TPMVersion: "2.0"},
		SecurityPosture: protocol.SecurityPosture{AVRealtimeProtection: true, FirewallEnabled: true, DiskEncrypted: true, OfficeMacrosRestricted: true}}
	res := Analyze(Input{Devices: []store.Device{d}, Findings: []store.VulnFinding{
		{DeviceID: "1", Hostname: "EDGE", CVEID: "CVE-2025-0411", SoftwareName: "7-Zip 23.01 (x64)", WingetID: "7zip.7zip", FixedVersion: "24.09", InKEV: true, RiskTier: "extreme", Status: "open"},
	}})
	if len(res.Paths) != 0 {
		t.Fatalf("got %s", res.Paths[0].Title)
	}
}

// Twice the endpoints may take about twice as long, and not four times. How long that is depends on the computer.
func TestLargeEstatesAreAnalysedQuickly(t *testing.T) {
	took := analyseEstate(t, 3000)
	if took < 20*time.Second {
		return
	}
	if half := analyseEstate(t, 1500); took > half*33/10 {
		t.Errorf("3000 endpoints took %s, and half of them %s", took, half)
	}
}

func analyseEstate(t *testing.T, size int) time.Duration {
	t.Helper()
	in := Input{}
	for i := range size {
		id := fmt.Sprint(i)
		d := store.Device{ID: id, Hostname: "WS-" + id, OS: "windows", LastSeenAt: time.Now(), InternetFacing: i%50 == 0, LocalAdmins: []string{`AGENCY\helpdesk`, `AGENCY\user` + id, "a", "b"},
			SecurityPosture: protocol.SecurityPosture{HardeningReported: true, AVRealtimeProtection: i%3 > 0, FirewallEnabled: true, DiskEncrypted: i%4 > 0}}
		in.Devices = append(in.Devices, d)
		in.Findings = append(in.Findings, store.VulnFinding{DeviceID: id, Hostname: d.Hostname, CVEID: "CVE-1", SoftwareName: "Tomcat", UpdateTo: "3", FixedVersion: "3", InKEV: true, RiskTier: "extreme", Status: "open"})
	}
	start := time.Now()
	res := Analyze(in)
	took := time.Since(start)
	t.Logf("%d endpoints, %d paths and %d fixes in %s", len(in.Devices), len(res.Paths), len(res.ChokePoints), took.Round(time.Millisecond))
	return took
}

func TestAViewKeepsTheWorstPathsAndTheWholeSummary(t *testing.T) {
	res := Analyze(sampleInput(t))
	if v, matched := res.View("", 1000, nil); matched != len(res.Paths) || len(v.Paths) != len(res.Paths) || len(v.ChokePoints) != len(res.ChokePoints) {
		t.Fatal("a small estate should be sent whole")
	}
	last := res.Paths[len(res.Paths)-1].ID
	v, matched := res.View("", 3, map[string]bool{last: true})
	if matched != len(res.Paths) || len(v.Paths) != 4 || v.Paths[0].ID != res.Paths[0].ID || v.Paths[3].ID != last {
		t.Fatalf("got %d paths of %d", len(v.Paths), matched)
	}
	if !reflect.DeepEqual(v.Summary, res.Summary) || len(v.GraphNodes) >= len(res.GraphNodes) || len(res.Paths) == 4 {
		t.Fatal("the summary should describe the whole estate, and the graph only what is shown")
	}
	known := map[string]bool{}
	for _, n := range v.GraphNodes {
		known[n.ID] = true
	}
	for _, e := range v.GraphEdges {
		if !known[e.From] || !known[e.To] {
			t.Errorf("an edge goes nowhere: %s to %s", e.From, e.To)
		}
	}
	if found, n := res.View("syd-exec", 100, nil); n == 0 || n == len(res.Paths) || len(found.Paths) != n {
		t.Fatalf("searching found %d", n)
	}
	if res.CVEPaths()["CVE-2025-3248"] == 0 {
		t.Error("a CVE on a path was not counted")
	}
}
