package vuln

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// estate returns an engine over a small dataset: 40 monthly Windows fixes, a few browser flaws and one that
// only affects a middle range of versions.
func estate(t *testing.T) (*Engine, *store.Store, *feeds.Dataset) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	d := &feeds.Dataset{Schema: feeds.SchemaVersion, GeneratedAt: time.Now().UTC().Add(-time.Hour)}
	add := func(cve string, cvss float64, kev bool, published string, ranges ...feeds.Affected) {
		d.Advisories = append(d.Advisories, feeds.Advisory{CVE: cve, Title: cve, CVSS: cvss, KEV: kev, Published: published, Source: "test"})
		for _, r := range ranges {
			r.CVE = cve
			d.Affected = append(d.Affected, r)
		}
	}
	for i := range 40 {
		add(fmt.Sprintf("CVE-2026-1%03d", i), 5+float64(i%4), i == 7, "2026-11-10",
			feeds.Affected{Product: "os:windows_11_24h2", Before: "26100.9974", Hotpatch: "26100.9911"},
			feeds.Affected{Product: "os:windows_server_2022", Before: "20348.5870"})
	}
	add("CVE-2026-0001", 4.3, false, "2026-01-13", feeds.Affected{Product: "os:windows_11_24h2", Before: "26100.7600"})
	add("CVE-2026-2000", 9.8, true, "2026-12-01", feeds.Affected{Product: "google_chrome", Before: "143.0.10"})
	add("CVE-2026-2001", 6.5, false, "2026-10-01", feeds.Affected{Product: "google_chrome", Before: "142.0.5", Platform: "darwin"})
	add("CVE-2026-3000", 8.1, false, "2026-06-01", feeds.Affected{Product: "nodejs", From: "22.0.0", Before: "22.9.0"}, feeds.Affected{Product: "nodejs", From: "20.0.0", Before: "20.18.0"})
	e := NewEngine(st)
	if err := e.install(context.Background(), d, feedModeImported); err != nil {
		t.Fatal(err)
	}
	return e, st, d
}

func enrol(t *testing.T, st *store.Store, id, os, name, build string, software ...protocol.SoftwareItem) {
	t.Helper()
	if err := st.UpsertDevice(context.Background(), &store.Device{ID: id, Hostname: id, OS: os, OSName: name, OSVersion: build, OSBuild: build, Software: software, LastSeenAt: time.Now()}, ""); err != nil {
		t.Fatal(err)
	}
}

func findings(t *testing.T, e *Engine, st *store.Store, id string) []store.VulnFinding {
	t.Helper()
	if _, err := e.EvaluateDevice(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	fs, err := st.ListVulnFindings(context.Background(), id, "", store.StatusUnresolved, false)
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func cves(fs []store.VulnFinding) string {
	var out []string
	for _, f := range fs {
		out = append(out, f.CVEID)
	}
	return strings.Join(out, " ")
}

func TestOneMissedUpdateIsOneJobNotAThousandRows(t *testing.T) {
	e, st, _ := estate(t)
	enrol(t, st, "pc", "windows", "Microsoft Windows 11 Enterprise", "26100.7500")
	fs := findings(t, e, st, "pc")
	total := 0
	for _, f := range fs {
		total += 1 + f.AlsoFixed
	}
	if total != 41 || len(fs) > perProduct+3 {
		t.Fatalf("expected 41 CVEs in a handful of rows, got %d in %d", total, len(fs))
	}
	list := cves(fs)
	if !strings.Contains(list, "CVE-2026-1007") {
		t.Error("the exploited CVE was folded away")
	}
	if !strings.Contains(list, "CVE-2026-0001") {
		t.Error("the longest outstanding fix was folded away, so its deadline would be missed")
	}
	if !strings.Contains(fs[0].RemediationHint, "26100.9974") || !strings.Contains(fs[0].RemediationHint, "all 41") {
		t.Errorf("the advice should name the one update that fixes everything: %s", fs[0].RemediationHint)
	}
	health, err := e.ComputeEstateHealth(context.Background())
	if err != nil || health.OpenFindings != 41 {
		t.Errorf("estate totals ignore the folded CVEs: %+v err=%v", health.OpenFindings, err)
	}
}

func TestPatchedSystemsAreClean(t *testing.T) {
	e, st, _ := estate(t)
	for name, build := range map[string]string{"full update": "26100.9974", "newer than the update": "26100.10253", "hotpatched": "26100.9911"} {
		enrol(t, st, "pc", "windows", "Microsoft Windows 11 Enterprise", build)
		if fs := findings(t, e, st, "pc"); len(fs) != 0 {
			t.Errorf("%s: still vulnerable to %s", name, cves(fs))
		}
	}
	// Server 2025 shares build 26100 with Windows 11 24H2 and has no advisories here.
	enrol(t, st, "srv", "windows", "Microsoft Windows Server 2025 Datacenter", "26100.1")
	if fs := findings(t, e, st, "srv"); len(fs) != 0 {
		t.Errorf("a server was matched against client fixes: %s", cves(fs))
	}
}

func TestSoftwareIsMatchedByRangePlatformAndExactProduct(t *testing.T) {
	e, st, _ := estate(t)
	chrome := func(v string) protocol.SoftwareItem { return protocol.SoftwareItem{Name: "Google Chrome", Version: v} }
	node := func(v string) protocol.SoftwareItem { return protocol.SoftwareItem{Name: "Node.js", Version: v} }
	for _, c := range []struct {
		name, os string
		sw       protocol.SoftwareItem
		want     string
	}{
		{"old Chrome on Windows", "windows", chrome("142.0.1"), "CVE-2026-2000"},
		{"old Chrome on a Mac", "darwin", chrome("142.0.1"), "CVE-2026-2000 CVE-2026-2001"},
		{"current Chrome", "windows", chrome("143.0.10"), ""},
		{"Chrome with no version", "windows", chrome(""), ""},
		{"a lookalike name", "windows", protocol.SoftwareItem{Name: "Chrome Remote Desktop Host", Version: "1.0"}, ""},
		{"Node 22 before its fix", "windows", node("22.5.1"), "CVE-2026-3000"},
		{"Node 20 after its own fix", "windows", node("20.18.1"), ""},
		{"Node 18, never affected", "windows", node("18.1.0"), ""},
	} {
		enrol(t, st, "d", c.os, "Unknown OS", "1", c.sw)
		if got := cves(findings(t, e, st, "d")); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestDatasetImportKeepsYourOwnAdvisoriesAndRefusesOldData(t *testing.T) {
	ctx := context.Background()
	e, st, d := estate(t)
	own := store.CVEAdvisory{CVEID: "ACSC-2026-1", Title: "Payroll flaw", ProductKey: "contoso payroll", VersionLT: "5.0", CVSSScore: 9.1}
	if err := st.UpsertCVEAdvisory(ctx, own); err != nil {
		t.Fatal(err)
	}
	enrol(t, st, "d", "windows", "x", "1", protocol.SoftwareItem{Name: "Contoso Payroll Client", Version: "4.2"}, protocol.SoftwareItem{Name: "Google Chrome", Version: "142.0.1"})
	file := func(at time.Time) *bytes.Buffer {
		next := *d
		next.GeneratedAt = at
		next.Advisories = append([]feeds.Advisory{{CVE: "CVE-2027-1", Title: "New", CVSS: 7}}, d.Advisories...)
		next.Affected = append([]feeds.Affected{{CVE: "CVE-2027-1", Product: "google_chrome", Before: "144.0"}}, d.Affected...)
		var buf bytes.Buffer
		if err := next.Write(&buf); err != nil {
			t.Fatal(err)
		}
		return &buf
	}
	if _, err := e.ReadDataset(ctx, file(time.Now().Add(-48*time.Hour))); err == nil {
		t.Fatal("an older dataset replaced a newer one")
	}
	next, err := e.ReadDataset(ctx, file(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	if err := e.StartImport(ctx, next, func(err error) { done <- err }); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if state := e.SyncState(); state.Running || !state.FromFile || state.Error != "" || state.FinishedAt.IsZero() {
		t.Fatalf("after the import: %+v", state)
	}
	if got := cves(findings(t, e, st, "d")); !strings.Contains(got, "ACSC-2026-1") || !strings.Contains(got, "CVE-2027-1") {
		t.Fatalf("after the import: %s", got)
	}
}

func TestOneDataUpdateAtATime(t *testing.T) {
	e, _, d := estate(t)
	finish, done := make(chan struct{}), make(chan error, 1)
	if err := e.inBackground(SyncStatus{FromFile: true}, func() error { <-finish; return errors.New("the disk is full") }, func(err error) { done <- err }); err != nil {
		t.Fatal(err)
	}
	if err := e.StartImport(context.Background(), d, nil); !errors.Is(err, ErrSyncRunning) {
		t.Fatalf("a second update started while one was running: %v", err)
	}
	close(finish)
	<-done
	if state := e.SyncState(); state.Running || state.Error != "the disk is full" {
		t.Fatalf("a failed update has to say so: %+v", state)
	}
	if err := e.StartImport(context.Background(), d, func(err error) { done <- err }); err != nil {
		t.Fatalf("a failed update blocked the next one: %v", err)
	}
	<-done
}

func TestSampleEstateNeverDownloads(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := NewEngine(st)
	if _, err := e.LoadBundledFeeds(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := e.StartOnlineSync(context.Background(), nil); err == nil {
		t.Fatal("demo mode reached out to the internet")
	}
}

// The dataset that ships must load, and must judge real machines sensibly.
func TestBuiltInDataset(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := NewEngine(st)
	started := time.Now()
	if err := e.LoadBuiltIn(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Logf("loaded in %s", time.Since(started).Round(time.Millisecond))
	if n, _ := st.CountCVEAdvisories(context.Background()); n < 10000 {
		t.Fatalf("only %d CVEs ship with this version", n)
	}
	app := func(name, version string) protocol.SoftwareItem {
		return protocol.SoftwareItem{Name: name, Version: version}
	}
	for _, c := range []struct {
		name, os, osName, build string
		sw                      []protocol.SoftwareItem
		vulnerable              bool
	}{
		{"Windows 11 24H2 from early 2025", "windows", "Microsoft Windows 11 Enterprise", "26100.2894", nil, true},
		{"Windows Server 2019 from 2024", "windows", "Microsoft Windows Server 2019 Standard", "17763.6532", nil, true},
		{"Windows 11 24H2 with a build newer than any fix", "windows", "Microsoft Windows 11 Pro", "26100.99999", nil, false},
		{"old Chrome", "windows", "x", "1", []protocol.SoftwareItem{app("Google Chrome", "129.0.6668.58")}, true},
		{"Chrome newer than any fix", "windows", "x", "1", []protocol.SoftwareItem{app("Google Chrome", "999.0")}, false},
		{"old 7-Zip", "windows", "x", "1", []protocol.SoftwareItem{app("7-Zip 23.01 (x64)", "23.01")}, true},
		{"software nobody tracks", "windows", "x", "1", []protocol.SoftwareItem{app("Contoso Payroll", "1.0")}, false},
	} {
		enrol(t, st, "d", c.os, c.osName, c.build, c.sw...)
		fs := findings(t, e, st, "d")
		more := 0
		for _, f := range fs {
			more += f.AlsoFixed
		}
		t.Logf("%s: %d findings and %d more fixed by the same update", c.name, len(fs), more)
		if (len(fs) > 0) != c.vulnerable {
			t.Errorf("%s: vulnerable=%v, want %v", c.name, len(fs) > 0, c.vulnerable)
		}
		for i, f := range fs {
			if i < 3 {
				t.Logf("   %s cvss=%.1f kev=%v %s | %s", f.CVEID, f.CVSSScore, f.InKEV, f.RiskTier, f.RemediationHint)
			}
		}
	}
}

func TestUpdatesGroupFindingsIntoJobs(t *testing.T) {
	ctx := context.Background()
	e, st, _ := estate(t)
	chrome := func(name, v string) protocol.SoftwareItem {
		return protocol.SoftwareItem{Name: name, Version: v, WingetID: "Google.Chrome"}
	}
	enrol(t, st, "a", "windows", "Microsoft Windows 11 Enterprise", "26100.7500", chrome("Google Chrome", "142.0.1"))
	enrol(t, st, "b", "darwin", "macOS", "1", chrome("Google Chrome", "141.0"))
	enrol(t, st, "c", "windows", "x", "1", chrome("Google Chrome", "143.0.10"))
	enrol(t, st, "d", "windows", "x", "1", protocol.SoftwareItem{Name: "Node.js", Version: "20.1.0"})
	if _, err := e.EvaluateEstate(ctx); err != nil {
		t.Fatal(err)
	}
	updates, err := e.Updates(ctx)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Update{}
	for _, u := range updates {
		by[u.Software] = u
	}
	if len(updates) != 3 {
		t.Fatalf("expected Chrome, Windows and Node.js, got %+v", updates)
	}
	if updates[0].RiskScore < updates[1].RiskScore || updates[1].RiskScore < updates[2].RiskScore {
		t.Error("the most urgent update is not first")
	}
	c := by["Google Chrome"]
	if c.UpdateTo != "143.0.10" || c.Kind != KindApplication || c.WingetID != "Google.Chrome" || len(c.Endpoints) != 2 || c.CVEs != 2 || strings.Join(c.Exploited, " ") != "CVE-2026-2000" {
		t.Errorf("Chrome: %+v", c)
	}
	w := by["Windows 11 24H2"]
	if w.Kind != KindOperatingSystem || w.UpdateTo != "26100.9974" || w.CVEs != 41 || len(w.Endpoints) != 1 || w.Endpoints[0].CVEs != 41 {
		t.Errorf("Windows: %+v", w)
	}
	// Node.js 20 lost support in April 2026. People use it, so the advice is to move to a newer one, not to remove it.
	if n := by["Node.js"]; n.Kind != KindApplication {
		t.Errorf("%+v", n)
	}
	found, err := st.ListVulnFindings(ctx, "d", "", "", false)
	if err != nil || len(found) != 1 || !strings.HasPrefix(found[0].RemediationHint, "Move to Node.js 24. The vendor stopped fixing flaws in this version of Node.js on 30 April 2026") {
		t.Errorf("%v %+v", err, found)
	}
}

func TestTheLastAffectedVersionIsNotCalledUnfixed(t *testing.T) {
	adv := func(id string) *store.CVEAdvisory { return &store.CVEAdvisory{CVEID: id} }
	for name, tc := range map[string]struct {
		hits           []hit
		fix, newerThan string
	}{
		"only the last affected version is known": {[]hit{{adv: adv("a"), last: "10.1.56"}}, "", "10.1.56"},
		"a fix covers it":                         {[]hit{{adv: adv("a"), last: "10.1.40"}, {adv: adv("b"), fix: "10.1.56"}}, "10.1.56", ""},
		"the fix is not high enough":              {[]hit{{adv: adv("a"), last: "10.1.56"}, {adv: adv("b"), fix: "10.1.56"}}, "", "10.1.56"},
		"nothing has been published":              {[]hit{{adv: adv("a")}}, "", ""},
	} {
		if fix, newer := highestFix(tc.hits); fix != tc.fix || newer != tc.newerThan {
			t.Errorf("%s: got %q and %q", name, fix, newer)
		}
	}
	got := groupUpdates([]store.VulnFinding{{DeviceID: "d", SoftwareName: "Apache Tomcat 10", NewerThan: "10.1.56"}})
	if len(got) != 1 || got[0].Kind != KindApplication || got[0].NewerThan != "10.1.56" {
		t.Fatalf("%+v", got)
	}
}

func TestCheckingEveryEndpointCarriesOnInTheBackground(t *testing.T) {
	e, st, _ := estate(t)
	enrol(t, st, "a", "windows", "Microsoft Windows 11 Enterprise", "26100.7500", protocol.SoftwareItem{Name: "Google Chrome", Version: "142.0.1", WingetID: "Google.Chrome"})
	open := make(chan int, 1)
	if err := e.StartCheck(t.Context(), func(n int, err error) {
		if err != nil {
			t.Error(err)
		}
		open <- n
	}); err != nil {
		t.Fatal(err)
	}
	if n := <-open; n == 0 {
		t.Error("nothing was found on an endpoint with an old Chrome")
	}
	if s := e.SyncState(); s.Running || !s.Checking || s.FinishedAt.IsZero() {
		t.Errorf("%+v", s)
	}
}

func TestSomebodysOwnCopyDoesNotHideTheOneForTheWholeComputer(t *testing.T) {
	e, st, _ := estate(t)
	whole := protocol.SoftwareItem{Name: "Google Chrome", Version: "142.0.1", InstallSource: "registry", WingetID: "Google.Chrome"}
	own := protocol.SoftwareItem{Name: "Google Chrome", Version: "120.0.1", InstallSource: protocol.SourceOneUser}
	for name, software := range map[string][]protocol.SoftwareItem{"own copy last": {whole, own}, "own copy first": {own, whole}} {
		enrol(t, st, "pc", "windows", "Microsoft Windows 11 Enterprise", "26100.9999", software...)
		if fs := findings(t, e, st, "pc"); len(fs) != 1 || fs[0].InstalledVersion != "142.0.1" {
			t.Errorf("%s: %+v", name, fs)
		}
	}
	// Once that one is up to date, what is left is theirs.
	whole.Version = "143.0.10"
	enrol(t, st, "pc", "windows", "Microsoft Windows 11 Enterprise", "26100.9999", whole, own)
	if fs := findings(t, e, st, "pc"); len(fs) != 1 || fs[0].InstalledVersion != "120.0.1" {
		t.Errorf("%+v", fs)
	}
}

// Two numbers on the same page must not contradict each other, and what nobody looked at has no score.
func TestASystemThatNeedsAnUpdateIsNotUpToDate(t *testing.T) {
	e, st, _ := estate(t)
	counter := func(h *EstateHealth, key string) HealthCounter {
		for _, c := range h.Counters {
			if c.Key == key {
				return c
			}
		}
		t.Fatalf("no %s", key)
		return HealthCounter{}
	}
	health := func() *EstateHealth {
		if _, err := e.EvaluateEstate(t.Context()); err != nil {
			t.Fatal(err)
		}
		h, err := e.ComputeEstateHealth(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	h := health()
	if h.OverallScorePct != 0 || counter(h, "os_updates").Status != "unknown" {
		t.Errorf("a server without endpoints scores %d, %+v", h.OverallScorePct, counter(h, "os_updates"))
	}
	// Windows says that no update is waiting, because it has not looked. Its build says otherwise.
	for build, passing := range map[string]int{"26100.7500": 0, "26100.9974": 1} {
		d := &store.Device{ID: "pc", Hostname: "PC", OS: "windows", OSName: "Microsoft Windows 11 Enterprise", OSBuild: build, SecurityPosture: protocol.SecurityPosture{OSSupported: true}}
		if err := st.UpsertDevice(t.Context(), d, ""); err != nil {
			t.Fatal(err)
		}
		if c := counter(health(), "os_updates"); c.Passing != passing || c.Total != 1 {
			t.Errorf("build %s: %d of %d are up to date", build, c.Passing, c.Total)
		}
	}
}
