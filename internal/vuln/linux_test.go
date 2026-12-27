package vuln

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func linuxEstate(t *testing.T) (*Engine, *store.Store) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	d := &feeds.Dataset{Schema: feeds.SchemaVersion, GeneratedAt: time.Now()}
	for _, id := range []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5", "CVE-6", "CVE-7", "CVE-8", "CVE-9", "CVE-10", "CVE-11", "CVE-12"} {
		d.Advisories = append(d.Advisories, feeds.Advisory{CVE: id, Title: id, CVSS: 7.5, Published: "2026-01-01"})
	}
	d.Linux = []feeds.DistroFix{
		{Release: "ubuntu:24.04", Advisory: "USN-1", CVEs: []string{"CVE-1"}, Packages: []string{"openssl"}, Fixed: "3.0.13-0ubuntu3.4"},
		{Release: "ubuntu:24.04", Advisory: "USN-2", CVEs: []string{"CVE-2"}, Packages: []string{"openssl"}, Fixed: "3.0.13-0ubuntu3.18"},
		{Release: "ubuntu:22.04", Advisory: "USN-2", CVEs: []string{"CVE-2"}, Packages: []string{"openssl"}, Fixed: "3.0.2-0ubuntu1.20"},
		{Release: "ubuntu:24.04", Advisory: "USN-3", CVEs: []string{"CVE-3"}, Packages: []string{"linux", "linux-aws"}, Fixed: "6.8.0-48.48"},
		{Release: "ubuntu:24.04", Advisory: "USN-4", CVEs: []string{"CVE-4"}, Packages: []string{"python-pip"}, Fixed: "24.0+dfsg-1ubuntu1.3+esm6", Pro: true},
		{Release: "rocky:9", Advisory: "RLSA-5", CVEs: []string{"CVE-5"}, Packages: []string{"cups", "cups-libs"}, Fixed: "1:2.3.3op2-39.el9_8"},
		{Release: "rocky:8", Advisory: "RLSA-6", CVEs: []string{"CVE-6"}, Packages: []string{"postgresql-server"}, Fixed: "0:15.6-1.module+el8.9.0+1+aaaa", Module: "postgresql:15"},
		{Release: "rocky:8", Advisory: "RLSA-7", CVEs: []string{"CVE-7"}, Packages: []string{"postgresql-server"}, Fixed: "0:13.14-1.module+el8.9.0+2+bbbb", Module: "postgresql:13"},
		{Release: "rocky:9", Advisory: "RLSA-9", CVEs: []string{"CVE-9"}, Packages: []string{"krb5"}, Fixed: "0:1.21.1-4.el9_5"},
		{Release: "rhel:8", Advisory: "RHSA-10", CVEs: []string{"CVE-10"}, Packages: []string{"ipa-server"}, Fixed: "0:4.9.13-14.module+el8.10.0+1+aaaa", Module: "idm:client idm:DL1"},
		{Release: "rocky:9", Advisory: "RLSA-12", CVEs: []string{"CVE-12"}, Packages: []string{"bind-libs"}, Fixed: "2:9.16.23-40.el9_8.13"},
		{Release: "debian:12", CVEs: []string{"CVE-11"}, Packages: []string{"linux"}, Fixed: "6.1.119-1"},
		{Release: "rocky:9", Advisory: "RLSA-8", CVEs: []string{"CVE-8"}, Packages: []string{"kernel", "kernel-core", "kernel-headers"}, Fixed: "0:5.14.0-503.15.1.el9_5"},
	}
	e := NewEngine(st)
	if err := e.install(t.Context(), d, feedModeImported); err != nil {
		t.Fatal(err)
	}
	return e, st
}

func deb(name, version, source string) protocol.SoftwareItem {
	return protocol.SoftwareItem{Name: name, Version: version, PackageBuild: &protocol.PackageBuild{SourceName: source}, InstallSource: "dpkg"}
}

func TestLinuxPackagesAreJudgedByTheirDistribution(t *testing.T) {
	rpm := func(name, version, source, module string) protocol.SoftwareItem {
		return protocol.SoftwareItem{Name: name, Version: version, PackageBuild: &protocol.PackageBuild{SourceName: source, Module: module}, InstallSource: "rpm"}
	}
	const noble, rocky9, rocky8 = "Ubuntu 24.04.1 LTS", "Rocky Linux 9.5 (Blue Onyx)", "Rocky Linux 8.9 (Green Obsidian)"
	for name, tc := range map[string]struct {
		os, running string
		software    []protocol.SoftwareItem
		want        []string // "software CVE hint"
	}{
		"one source, several packages": {noble, "", []protocol.SoftwareItem{deb("libssl3t64", "3.0.13-0ubuntu3.2", "openssl"), deb("openssl", "3.0.13-0ubuntu3.2", "")},
			[]string{"openssl CVE-1 Update openssl to 3.0.13-0ubuntu3.18 or later with apt. This fixes 2 known vulnerabilities.", "openssl CVE-2 Update openssl to 3.0.13-0ubuntu3.18"}},
		"partly patched":          {noble, "", []protocol.SoftwareItem{deb("openssl", "3.0.13-0ubuntu3.4", "")}, []string{"openssl CVE-2 Update"}},
		"fully patched":           {noble, "", []protocol.SoftwareItem{deb("openssl", "3.0.13-0ubuntu3.18", "")}, nil},
		"another release":         {"Ubuntu 22.04.5 LTS", "", []protocol.SoftwareItem{deb("openssl", "3.0.2-0ubuntu1.18", "")}, []string{"openssl CVE-2 Update openssl to 3.0.2-0ubuntu1.20 or later"}},
		"a release nobody covers": {"Ubuntu 25.04", "", []protocol.SoftwareItem{deb("openssl", "1", "")}, nil},
		"only in Ubuntu Pro":      {noble, "", []protocol.SoftwareItem{deb("python3-pip", "24.0+dfsg-1ubuntu1", "python-pip")}, []string{"python-pip CVE-4 Update python-pip to 24.0+dfsg-1ubuntu1.3+esm6 or later. This fix is only in Ubuntu Pro"}},
		"the running kernel": {noble, "6.8.0-45-generic", []protocol.SoftwareItem{deb("linux-image-6.8.0-45-generic", "6.8.0-45.45", "linux-signed"), deb("linux-headers-6.8.0-45", "6.8.0-45.45", "linux")},
			[]string{"Linux kernel CVE-3 Update Linux kernel to 6.8.0-48.48 or later with apt, then restart."}},
		"an old kernel that does not run": {noble, "6.8.0-48-generic", []protocol.SoftwareItem{deb("linux-image-6.8.0-45-generic", "6.8.0-45.45", "linux-signed"), deb("linux-image-6.8.0-48-generic", "6.8.0-48.48", "linux-signed")}, nil},
		"a fixed kernel that has not started": {noble, "6.8.0-45-generic", []protocol.SoftwareItem{deb("linux-image-6.8.0-45-generic", "6.8.0-45.45", "linux-signed"), deb("linux-image-6.8.0-48-generic", "6.8.0-48.48", "linux-signed")},
			[]string{"Linux kernel CVE-3 A kernel with the fix is installed, but this endpoint still runs the old one. Restart it."}},
		"a kernel for one cloud":        {noble, "6.8.0-1010-aws", []protocol.SoftwareItem{deb("linux-image-6.8.0-1010-aws", "6.8.0-1010.10", "linux-signed-aws")}, nil},
		"an epoch":                      {rocky9, "", []protocol.SoftwareItem{rpm("cups-libs", "1:2.3.3op2-38.el9_7", "cups", "")}, []string{"cups CVE-5 Update cups to 1:2.3.3op2-39.el9_8 or later with dnf."}},
		"an epoch that Rocky cut short": {rocky9, "", []protocol.SoftwareItem{rpm("bind-libs", "32:9.16.23-34.el9_6", "bind", "")}, []string{"bind CVE-12 Update bind to 32:9.16.23-40.el9_8.13 or later with dnf."}},
		"the same, patched":             {rocky9, "", []protocol.SoftwareItem{rpm("bind-libs", "32:9.16.23-40.el9_8.13", "bind", "")}, nil},
		"the right module stream": {rocky8, "", []protocol.SoftwareItem{rpm("postgresql-server", "13.13-1.module+el8.9.0+3+cccc", "postgresql", "postgresql:13:8090:abcd")},
			[]string{"postgresql CVE-7 Update postgresql to 0:13.14-1.module+el8.9.0+2+bbbb"}},
		"a notice that names only the source": {rocky9, "", []protocol.SoftwareItem{rpm("krb5-libs", "1.21.1-3.el9", "krb5", "")}, []string{"krb5 CVE-9 Update krb5 to"}},
		"a package with a version of its own": {rocky9, "", []protocol.SoftwareItem{{Name: "krb5-plugin", Version: "0.9-1.el9", InstallSource: "rpm", PackageBuild: &protocol.PackageBuild{SourceName: "krb5", SourceVersion: "1.21.1-4.el9_5"}}}, nil},
		"a notice for two streams":            {"Red Hat Enterprise Linux 8.10 (Ootpa)", "", []protocol.SoftwareItem{rpm("ipa-server", "4.9.11-5.module+el8.8.0+1+bbbb", "ipa", "idm:DL1:8080:abcd")}, []string{"ipa CVE-10"}},
		"a Debian kernel": {"Debian GNU/Linux 12 (bookworm)", "6.1.0-18-amd64", []protocol.SoftwareItem{{Name: "linux-image-6.1.0-18-amd64", Version: "6.1.76-1", InstallSource: "dpkg", PackageBuild: &protocol.PackageBuild{SourceName: "linux-signed-amd64", SourceVersion: "6.1.76+1"}}},
			[]string{"Linux kernel CVE-11 Update Linux kernel to 6.1.119-1 or later with apt, then restart."}},
		"PostGIS is not PostgreSQL": {noble, "", []protocol.SoftwareItem{deb("postgresql-16-postgis-3", "3.4.2+dfsg-1.pgdg24.04+1", "postgis")}, nil},
		"a Red Hat kernel": {rocky9, "5.14.0-503.14.1.el9_5.x86_64", []protocol.SoftwareItem{rpm("kernel-core", "5.14.0-503.14.1.el9_5", "kernel", ""), rpm("kernel-headers", "5.14.0-503.11.1.el9_5", "kernel", "")},
			[]string{"Linux kernel CVE-8 Update Linux kernel to"}},
	} {
		t.Run(name, func(t *testing.T) {
			e, st := linuxEstate(t)
			if err := st.UpsertDevice(t.Context(), &store.Device{ID: "d", Hostname: "D", OS: "linux", OSName: tc.os, OSBuild: tc.running, Software: tc.software}, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := e.EvaluateDevice(t.Context(), "d"); err != nil {
				t.Fatal(err)
			}
			found, err := st.ListVulnFindings(t.Context(), "d", "", "", false)
			if err != nil {
				t.Fatal(err)
			}
			if len(found) != len(tc.want) {
				t.Fatalf("got %+v", found)
			}
			for _, want := range tc.want {
				ok := false
				for _, f := range found {
					ok = ok || strings.HasPrefix(f.SoftwareName+" "+f.CVEID+" "+f.RemediationHint, want)
				}
				if !ok {
					t.Errorf("nothing says %q: %+v", want, found)
				}
			}
		})
	}
}

func TestMissingUpdatesAreCountedForLinux(t *testing.T) {
	const noble = "Ubuntu 24.04.1 LTS"
	old := []protocol.SoftwareItem{deb("openssl", "3.0.13-0ubuntu3", ""), deb("python3-pip", "24.0+dfsg-1ubuntu1", "python-pip")}
	for name, tc := range map[string]struct {
		os       string
		failed   []string
		software []protocol.SoftwareItem
		waiting  int
		known    bool
	}{
		"one is waiting, and one needs Ubuntu Pro": {noble, []string{protocol.SectionUpdates, protocol.SectionPorts}, old, 1, true},
		"nothing is waiting":                       {noble, []string{protocol.SectionUpdates}, []protocol.SoftwareItem{deb("openssl", "3.0.13-0ubuntu3.18", "")}, 0, true},
		"the agent's own count is replaced":        {noble, nil, old, 1, true},
		"a release nobody covers":                  {"Ubuntu 25.04", []string{protocol.SectionUpdates}, old, 7, false},
		"its packages could not be read":           {noble, []string{protocol.SectionUpdates, protocol.SectionSoftware}, old, 7, false},
	} {
		t.Run(name, func(t *testing.T) {
			e, st := linuxEstate(t)
			d := &store.Device{ID: "d", Hostname: "D", OS: "linux", OSName: tc.os, Software: tc.software, LastSeenAt: time.Now(),
				SecurityPosture: protocol.SecurityPosture{FirewallEnabled: true, OSPatchesPending: 7, OSCriticalPending: 7, FailedSections: tc.failed}}
			if err := st.UpsertDevice(t.Context(), d, ""); err != nil {
				t.Fatal(err)
			}
			for range 2 { // the second time, there is nothing to change
				if _, err := e.EvaluateDevice(t.Context(), "d"); err != nil {
					t.Fatal(err)
				}
			}
			got, err := st.GetDevice(t.Context(), "d")
			if err != nil {
				t.Fatal(err)
			}
			if p := got.SecurityPosture; got.Knows(protocol.SectionUpdates) != tc.known || p.OSPatchesPending != tc.waiting || !p.FirewallEnabled {
				t.Errorf("known=%v %+v", got.Knows(protocol.SectionUpdates), p)
			}
			if slices.Contains(tc.failed, protocol.SectionPorts) && got.Knows(protocol.SectionPorts) {
				t.Error("the other parts it could not read are still unread")
			}
		})
	}
}

func TestACriticalUpdateFixesAFlawThatMatters(t *testing.T) {
	flaw := func(score float64, used, pro bool) hit {
		return hit{adv: &store.CVEAdvisory{CVSSScore: score, InKEV: used}, pro: pro}
	}
	waiting, critical := waitingUpdates([]*linuxPackage{
		{name: "vim", hits: []hit{flaw(7.8, false, false)}},
		{name: "openssl", hits: []hit{flaw(5, false, false), flaw(9.8, false, false)}},
		{name: "sudo", hits: []hit{flaw(7.8, true, false)}},
		{name: "python-pip", hits: []hit{flaw(9.8, true, true)}},
		{name: "curl", hits: []hit{flaw(5, false, false), flaw(9.8, false, true)}},
	})
	if waiting != 4 || critical != 2 {
		t.Errorf("%d waiting, %d critical", waiting, critical)
	}
}

func TestEachReleaseHasItsOwnUpdate(t *testing.T) {
	e, st := linuxEstate(t)
	for id, d := range map[string]*store.Device{
		"a": {OSName: "Ubuntu 24.04.1 LTS", Software: []protocol.SoftwareItem{deb("openssl", "3.0.13-0ubuntu3", "")}},
		"b": {OSName: "Ubuntu 22.04.5 LTS", Software: []protocol.SoftwareItem{deb("openssl", "3.0.2-0ubuntu1.1", "")}},
	} {
		d.ID, d.Hostname, d.OS = id, id, "linux"
		if err := st.UpsertDevice(t.Context(), d, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.EvaluateEstate(t.Context()); err != nil {
		t.Fatal(err)
	}
	updates, err := e.Updates(t.Context())
	if err != nil || len(updates) != 2 {
		t.Fatalf("one version cannot fix both releases: %+v %v", updates, err)
	}
}

func TestNewDataReplacesTheOldLinuxFixes(t *testing.T) {
	e, st := linuxEstate(t)
	d := &feeds.Dataset{Schema: feeds.SchemaVersion, GeneratedAt: time.Now(), Advisories: []feeds.Advisory{{CVE: "CVE-9"}},
		Linux: []feeds.DistroFix{{Release: "ubuntu:24.04", CVEs: []string{"CVE-9"}, Packages: []string{"curl"}, Fixed: "2"}}}
	if err := e.install(t.Context(), d, feedModeImported); err != nil {
		t.Fatal(err)
	}
	if n, err := st.CountCVEAdvisories(t.Context()); err != nil || n != 1 {
		t.Errorf("%d CVEs are left from two datasets: %v", n, err)
	}
	if raw, _, err := st.DistroFixes(t.Context(), "rocky:9"); err != nil || raw != nil {
		t.Errorf("fixes from the old dataset are still there: %s %v", raw, err)
	}
	if raw, _, _ := st.DistroFixes(t.Context(), "ubuntu:24.04"); !strings.Contains(string(raw), "curl") || strings.Contains(string(raw), "openssl") {
		t.Errorf("%s", raw)
	}
}

func TestAnUpdateWithPartsMissingFixesNothing(t *testing.T) {
	e, st := linuxEstate(t)
	mac := &feeds.Dataset{Schema: feeds.SchemaVersion, GeneratedAt: time.Now(), Advisories: []feeds.Advisory{{CVE: "CVE-9", CVSS: 9}, {CVE: "CVE-1", CVSS: 7.5}, {CVE: "CVE-2", CVSS: 7.5}},
		Affected: []feeds.Affected{{CVE: "CVE-9", Product: "os:macos_26", Before: "26.7.5"}, {CVE: "CVE-9", Product: "google_chrome", Before: "143"}},
		Linux:    []feeds.DistroFix{{Release: "ubuntu:24.04", CVEs: []string{"CVE-1", "CVE-2"}, Packages: []string{"openssl"}, Fixed: "3.0.13-0ubuntu3.18"}}}
	if err := e.install(t.Context(), mac, feedModeOnline); err != nil {
		t.Fatal(err)
	}
	for _, d := range []*store.Device{
		{ID: "lnx", OS: "linux", OSName: "Ubuntu 24.04.1 LTS", Software: []protocol.SoftwareItem{deb("openssl", "3.0.13-0ubuntu3", "")}},
		{ID: "mac", OS: "darwin", OSName: "macOS", OSVersion: "26.7.2", Software: []protocol.SoftwareItem{{Name: "Google Chrome", Version: "142.0", InstallSource: "app_bundle"}}},
	} {
		d.Hostname = d.ID
		if err := st.UpsertDevice(t.Context(), d, ""); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		t.Helper()
		n, err := e.EvaluateEstate(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	if before != 4 {
		t.Fatalf("expected two flaws on each, got %d", before)
	}
	// The next download reaches almost nothing.
	partial := &feeds.Dataset{Schema: feeds.SchemaVersion, GeneratedAt: time.Now(), Advisories: []feeds.Advisory{{CVE: "CVE-10", CVSS: 5}},
		Affected: []feeds.Affected{{CVE: "CVE-10", Product: "firefox", Before: "1"}}, Sources: []feeds.Source{{Name: "Ubuntu security notices", Missing: []string{"everything"}}}}
	if err := e.install(t.Context(), partial, feedModeOnline); err != nil {
		t.Fatal(err)
	}
	if after := count(); after != before {
		t.Fatalf("a download that failed part way took the open vulnerabilities from %d to %d", before, after)
	}
	// A complete one has the last word, except about a release that it has nothing for.
	partial.Sources = nil
	if err := e.install(t.Context(), partial, feedModeOnline); err != nil {
		t.Fatal(err)
	}
	unchecked := func() string {
		d, err := st.GetDevice(t.Context(), "lnx")
		if err != nil {
			t.Fatal(err)
		}
		return d.Unchecked
	}
	if after := count(); after != 2 || unchecked() != store.UncheckedNoData {
		t.Fatalf("losing the data for Ubuntu is not the same as fixing it: %d flaws, unchecked=%q", after, unchecked())
	}
	partial.Linux = []feeds.DistroFix{{Release: "ubuntu:24.04", CVEs: []string{"CVE-10"}, Packages: []string{"bash"}, Fixed: "9"}}
	if err := e.install(t.Context(), partial, feedModeOnline); err != nil {
		t.Fatal(err)
	}
	if after := count(); after != 0 || unchecked() != "" {
		t.Fatalf("%d flaws are left from data that has been replaced, unchecked=%q", after, unchecked())
	}
}

func TestASystemThatCannotBeCheckedIsNotClean(t *testing.T) {
	e, st := linuxEstate(t)
	for id, d := range map[string]*store.Device{
		"checked":   {OS: "linux", OSName: "Ubuntu 24.04.1 LTS", Software: []protocol.SoftwareItem{deb("openssl", "3.0.13-0ubuntu3.18", "")}},
		"no-data":   {OS: "linux", OSName: "Debian GNU/Linux 13 (trixie)", Software: []protocol.SoftwareItem{deb("openssl", "3.5.1-1", "")}},
		"no-source": {OS: "linux", OSName: "Fedora Linux 43 (Server Edition)", Software: []protocol.SoftwareItem{{Name: "bash", Version: "5.3.0-1.fc43", InstallSource: "rpm"}}},
		"retired":   {OS: "linux", OSName: "Ubuntu 20.04.6 LTS", Software: []protocol.SoftwareItem{deb("bash", "5.0-6ubuntu1", "")}},
		"silent":    {OS: "linux", OSName: "linux"},
	} {
		d.ID, d.Hostname = id, id
		if err := st.UpsertDevice(t.Context(), d, ""); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.EvaluateEstate(t.Context()); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"checked": "", "no-data": store.UncheckedNoData, "no-source": store.UncheckedNotCovered, "retired": store.UncheckedNotCovered, "silent": ""} {
		if d, err := st.GetDevice(t.Context(), id); err != nil || d.Unchecked != want {
			t.Errorf("%s: unchecked=%q, want %q (%v)", id, d.Unchecked, want, err)
		}
	}
	h, err := e.ComputeEstateHealth(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range h.Counters {
		if c.Key == "device_vulnerabilities" && (c.Passing != 1 || c.Total != 1) {
			t.Errorf("only one endpoint is known to be fine, and the score says %d of %d", c.Passing, c.Total)
		}
		if c.Key == "software_patching" && c.Total != 1 {
			t.Errorf("packages that nobody could check are counted: %d", c.Total)
		}
	}
	if len(h.Unchecked) != 3 {
		t.Errorf("got %v", h.Unchecked)
	}
}

func TestEveryPackageOfAVulnerableSourceIsShown(t *testing.T) {
	e, st := linuxEstate(t)
	d := &feeds.Dataset{Schema: feeds.SchemaVersion, GeneratedAt: time.Now(), Advisories: []feeds.Advisory{{CVE: "CVE-1", Title: "x", CVSS: 7.5, Published: "2026-01-01"}}, Linux: []feeds.DistroFix{
		{Release: "rhel:9", Advisory: "RHSA-1", CVEs: []string{"CVE-1"}, Packages: []string{"perl-Errno"}, Fixed: "0:1.30-481.1.el9_6"},
		{Release: "rhel:9", Advisory: "RHSA-1", CVEs: []string{"CVE-1"}, Packages: []string{"perl-libs"}, Fixed: "4:5.32.1-481.1.el9_6"},
	}}
	if err := e.install(t.Context(), d, feedModeImported); err != nil {
		t.Fatal(err)
	}
	part := func(name, version, sourceVersion string) protocol.SoftwareItem {
		return protocol.SoftwareItem{Name: name, Version: version, InstallSource: "rpm", PackageBuild: &protocol.PackageBuild{SourceName: "perl", SourceVersion: sourceVersion}}
	}
	dev := &store.Device{ID: "d", Hostname: "D", OS: "linux", OSName: "Red Hat Enterprise Linux 9.6 (Plow)", LastSeenAt: time.Now(),
		Software: []protocol.SoftwareItem{part("perl-Errno", "1.30-481.el9", "5.32.1-481.el9"), part("perl-libs", "4:5.32.1-481.el9", "")}}
	if err := st.UpsertDevice(t.Context(), dev, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.EvaluateDevice(t.Context(), "d"); err != nil {
		t.Fatal(err)
	}
	found, err := st.ListVulnFindings(t.Context(), "d", "", "", false)
	if err != nil || len(found) != 1 || found[0].InstalledVersion != "4:5.32.1-481.el9" || found[0].UpdateTo != "4:5.32.1-481.1.el9_6" {
		t.Fatalf("got %+v %v", found, err)
	}
	for _, sw := range BuildFleetSoftwareCatalogue([]store.Device{*dev}, found) {
		if sw.OpenVulnCount != 1 {
			t.Errorf("%s looks patched", sw.Name)
		}
	}
}

// withData gives an estate one Ubuntu endpoint that is missing an update, and data of some age about it.
func withData(t *testing.T, age time.Duration) (e *Engine, st *store.Store, ubuntu func() *store.Device) {
	t.Helper()
	e, st = linuxEstate(t)
	d := &feeds.Dataset{Schema: feeds.SchemaVersion, GeneratedAt: time.Now().Add(-age), Advisories: []feeds.Advisory{{CVE: "CVE-1", CVSS: 9.8}},
		Affected: []feeds.Affected{{CVE: "CVE-1", Product: "firefox", Before: "1"}}, Linux: []feeds.DistroFix{{Release: "ubuntu:24.04", CVEs: []string{"CVE-1"}, Packages: []string{"openssl"}, Fixed: "3.0.13-0ubuntu3.18"}}}
	if err := e.install(t.Context(), d, feedModeOnline); err != nil {
		t.Fatal(err)
	}
	dev := &store.Device{ID: "d", Hostname: "D", OS: "linux", OSName: "Ubuntu 24.04.1 LTS", LastSeenAt: time.Now(), Software: []protocol.SoftwareItem{deb("openssl", "3.0.13-0ubuntu3", "")},
		SecurityPosture: protocol.SecurityPosture{OSPatchesPending: 30, OSCriticalPending: 4}}
	if err := st.UpsertDevice(t.Context(), dev, ""); err != nil {
		t.Fatal(err)
	}
	return e, st, func() *store.Device {
		t.Helper()
		if _, err := e.EvaluateDevice(t.Context(), "d"); err != nil {
			t.Fatal(err)
		}
		got, err := st.GetDevice(t.Context(), "d")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
}

func TestOldDataDoesNotSayThatNothingIsMissing(t *testing.T) {
	_, _, ubuntu := withData(t, StaleAfter+time.Hour)
	if p := ubuntu().SecurityPosture; p.OSPatchesPending != 30 || p.OSCriticalPending != 4 {
		t.Errorf("the endpoint knows better than old data: %+v", p)
	}
	_, _, ubuntu = withData(t, time.Hour)
	if p := ubuntu().SecurityPosture; p.OSPatchesPending != 1 || p.OSCriticalPending != 1 {
		t.Errorf("%+v", p)
	}
}

func TestAnUpgradeKeepsWhatTheServerDownloaded(t *testing.T) {
	// The file that ships with a new version is newer than the last download, and has nothing about Ubuntu.
	ships := func() *feeds.Dataset {
		return &feeds.Dataset{Schema: feeds.SchemaVersion, GeneratedAt: time.Now(), Advisories: []feeds.Advisory{{CVE: "CVE-2", CVSS: 5}}, Affected: []feeds.Affected{{CVE: "CVE-2", Product: "firefox", Before: "2"}},
			Sources: []feeds.Source{{Name: "Ubuntu security notices", Omitted: true}}}
	}
	for age, want := range map[time.Duration]string{time.Hour: "", 60 * 24 * time.Hour: store.UncheckedOldData} {
		e, st, ubuntu := withData(t, age)
		if err := e.install(t.Context(), ships(), feedModeBuiltIn); err != nil {
			t.Fatal(err)
		}
		if d := ubuntu(); d.OpenVulnCount != 1 || d.Unchecked != want {
			t.Errorf("data that was %s old: %d open, unchecked=%q, want %q", age, d.OpenVulnCount, d.Unchecked, want)
		}
		// Nothing was missing from the rest, so it is replaced and not added to.
		var ranges []string
		if err := st.EachAffected(t.Context(), func(a store.AffectedVersion) { ranges = append(ranges, a.CVEID) }); err != nil || strings.Join(ranges, " ") != "CVE-2" {
			t.Errorf("an old entry is still there: %v %v", ranges, err)
		}
	}
}

func TestTheServerOnlyShipsWhatItMay(t *testing.T) {
	d, err := feeds.Read(bytes.NewReader(builtInDataset))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]int{}
	for _, f := range d.Linux {
		family, _, _ := strings.Cut(f.Release, ":")
		have[family]++
	}
	for _, family := range []string{"ubuntu", "debian", "amzn", "ol"} {
		if have[family] > 0 {
			t.Errorf("there are %d fixes for %s. Make the file with numbat-feeds -to-ship", have[family], family)
		}
	}
	for _, family := range []string{"rhel", "rocky", "alma", "sles", "leap", "azl"} {
		if have[family] == 0 {
			t.Errorf("there is nothing for %s", family)
		}
	}
	if !d.Omits() || d.Incomplete() {
		t.Errorf("a server has to know that something was left out, and nothing else may be missing: %+v", d.Sources)
	}
}

func TestUpdatesAreNamedTheWayTheSystemNamesThem(t *testing.T) {
	finding := func(os, name, version, winget, hint string) store.VulnFinding {
		return store.VulnFinding{DeviceID: os + name, Hostname: os, DeviceOS: os, CVEID: "CVE-1", SoftwareName: name, InstalledVersion: version, WingetID: winget, UpdateTo: "9", RemediationHint: hint, Status: "open"}
	}
	got := map[string]string{}
	for _, u := range groupUpdates([]store.VulnFinding{
		finding("linux", "git", "1:2.43.0-1ubuntu7.3", "", ""),
		finding("windows", "Git version 2.40.0", "2.40.0", "Git.Git", ""),
		finding("linux", linuxKernel, "5.14.0-741.22.1.el9_9", "", restartHint),
	}) {
		got[u.Endpoints[0].Hostname+" "+u.Software] = u.Kind + ": " + u.Instruction()
	}
	want := map[string]string{
		"linux git":          "application: Update to 9 or later.",
		"windows Git":        "application: Update to 9 or later.",
		"linux Linux kernel": "restart: Restart the endpoint. The fixed version is installed, and the old one is still running.",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
}

func TestLinuxFindingsReachThePackagesTheyAreAbout(t *testing.T) {
	kernel := func(v string) protocol.SoftwareItem {
		return deb("linux-image-"+v+"-generic", v+".45", "linux-signed")
	}
	d := store.Device{ID: "d", Hostname: "D", OS: "linux", OSName: "Ubuntu 24.04.1 LTS", OSVersion: "24.04", LastSeenAt: time.Now(), Software: []protocol.SoftwareItem{
		deb("libkrb5-3", "1.20.1-6", "krb5"), deb("libk5crypto3", "1.20.1-6", "krb5"), deb("bash", "5.2.21-2", ""), kernel("6.8.0-45"), kernel("6.8.0-48"),
		{Name: "libpam0g", Version: "1.5.3-5+b1", InstallSource: "dpkg", PackageBuild: &protocol.PackageBuild{SourceName: "pam", SourceVersion: "1.5.3-5"}},
	}}
	found := func(name, version string, more int) store.VulnFinding {
		return store.VulnFinding{DeviceID: "d", Hostname: "D", DeviceOS: "linux", CVEID: "CVE-" + name, SoftwareName: name, InstalledVersion: version, AlsoFixed: more, RiskTier: "high", RealRiskScore: 50, Status: "open"}
	}
	findings := []store.VulnFinding{found("krb5", "1.20.1-6", 2), found(linuxKernel, "6.8.0-45.45", 0), found("pam", "1.5.3-5", 0)}

	want := map[string]int{"libkrb5-3": 3, "libk5crypto3": 3, "linux-image-6.8.0-45-generic": 1, "linux-image-6.8.0-48-generic": 0, "bash": 0, "libpam0g": 1}
	for _, sw := range BuildFleetSoftwareCatalogue([]store.Device{d}, findings) {
		if sw.OpenVulnCount != want[sw.Name] {
			t.Errorf("%s has %d, want %d", sw.Name, sw.OpenVulnCount, want[sw.Name])
		}
	}
	affects := map[string]int{}
	for _, v := range BuildCycloneDXSBOM("Agency", "D", []store.Device{d}, findings).Vulnerabilities {
		affects[v.ID] = len(v.Affects)
	}
	if affects["CVE-krb5"] != 2 || affects["CVE-"+linuxKernel] != 1 || affects["CVE-pam"] != 1 {
		t.Errorf("the SBOM does not say what is affected: %v", affects)
	}
}

func TestEveryFamilyIsJudgedByItsOwnRules(t *testing.T) {
	rpm := func(name, version, source, sourceVersion string) protocol.SoftwareItem {
		return protocol.SoftwareItem{Name: name, Version: version, InstallSource: "rpm", PackageBuild: &protocol.PackageBuild{SourceName: source, SourceVersion: sourceVersion}}
	}
	fix := func(release, fixed string, packages ...string) feeds.DistroFix {
		return feeds.DistroFix{Release: release, Advisory: "N", CVEs: []string{"CVE-1"}, Packages: packages, Fixed: fixed}
	}
	const sles, leap, azure, amazon, oracle = "SUSE Linux Enterprise Server 15 SP7", "openSUSE Leap 16.0", "Microsoft Azure Linux 3.0", "Amazon Linux 2023.9.20251208", "Oracle Linux Server 9.6"
	fixes := []feeds.DistroFix{
		fix("sles:15.7", "6.4.0-150700.53.20.1", "kernel-default", "kernel-default-devel", "kernel-source"), fix("sles:15.7", "3.2.3-150700.5.1", "libopenssl3", "openssl-3"),
		fix("sles:15.7", "20250101-150700.1.1", "kernel-firmware-all"),
		fix("leap:16.0", "3.5.0-160000.4.1", "libopenssl3"),
		fix("azl:3", "1.28.1-2", "nginx"), fix("azl:3", "6.6.157.1-1", "kernel"),
		fix("amzn:2023", "6.12.60-80.120.amzn2023", "kernel6.12"), fix("amzn:2023", "6.1.170-200.300.amzn2023", "kernel"),
		fix("ol:9", "6.12.0-107.59.3.el9uek", "kernel-uek-core"), fix("ol:9", "5.15.0-320.200.4.el9uek", "kernel-uek-core"), fix("ol:9", "5.14.0-611.16.1.el9_7", "kernel-core"),
	}
	for name, tc := range map[string]struct {
		os, running string
		software    []protocol.SoftwareItem
		want        string
	}{
		"SUSE, by package":               {sles, "", []protocol.SoftwareItem{rpm("libopenssl3", "3.2.3-150700.3.1", "openssl-3", "")}, "openssl-3 3.2.3-150700.3.1: Update openssl-3 to 3.2.3-150700.5.1 or later with zypper."},
		"SUSE, patched":                  {sles, "", []protocol.SoftwareItem{rpm("libopenssl3", "3.2.3-150700.5.1", "openssl-3", "")}, ""},
		"SUSE's running kernel":          {sles, "6.4.0-150700.53.11-default", []protocol.SoftwareItem{rpm("kernel-default", "6.4.0-150700.53.11.1", "kernel-default", "")}, "Linux kernel 6.4.0-150700.53.11.1: Update Linux kernel to 6.4.0-150700.53.20.1 or later with zypper, then restart."},
		"SUSE's fixed kernel, not run":   {sles, "6.4.0-150700.53.11-default", []protocol.SoftwareItem{rpm("kernel-default", "6.4.0-150700.53.11.1", "kernel-default", ""), rpm("kernel-default", "6.4.0-150700.53.20.1", "kernel-default", "")}, "Linux kernel 6.4.0-150700.53.11.1: " + restartHint},
		"SUSE's old kernel, not run":     {sles, "6.4.0-150700.53.20-default", []protocol.SoftwareItem{rpm("kernel-default", "6.4.0-150700.53.2.1", "kernel-default", ""), rpm("kernel-default", "6.4.0-150700.53.20.1", "kernel-default", "")}, ""},
		"SUSE's kernel headers":          {sles, "6.4.0-150700.53.20-default", []protocol.SoftwareItem{rpm("kernel-default-devel", "6.4.0-150700.53.2.1", "kernel-default", "")}, ""},
		"firmware is not a kernel":       {sles, "", []protocol.SoftwareItem{rpm("kernel-firmware-all", "20240101-150700.1.1", "kernel-firmware", "")}, "kernel-firmware 20240101-150700.1.1: Update kernel-firmware to 20250101-150700.1.1 or later with zypper."},
		"openSUSE":                       {leap, "", []protocol.SoftwareItem{rpm("libopenssl3", "3.5.0-160000.3.1", "openssl-3", "")}, "openssl-3 3.5.0-160000.3.1: Update openssl-3 to 3.5.0-160000.4.1 or later with zypper."},
		"Azure Linux, by source":         {azure, "", []protocol.SoftwareItem{rpm("nginx-filesystem", "1.28.1-1.azl3", "nginx", "")}, "nginx 1.28.1-1.azl3: Update nginx to 1.28.1-2 or later with tdnf."},
		"Azure Linux, patched":           {azure, "", []protocol.SoftwareItem{rpm("nginx", "1.28.1-2.azl3", "nginx", "")}, ""},
		"Azure Linux's kernel":           {azure, "6.6.130.1-3.azl3", []protocol.SoftwareItem{rpm("kernel", "6.6.130.1-3.azl3", "kernel", "")}, "Linux kernel 6.6.130.1-3.azl3: Update Linux kernel to 6.6.157.1-1 or later with tdnf, then restart."},
		"Amazon's second kernel":         {amazon, "6.12.40-60.100.amzn2023.x86_64", []protocol.SoftwareItem{rpm("kernel6.12", "6.12.40-60.100.amzn2023", "kernel6.12", ""), rpm("kernel", "6.1.100-1.amzn2023", "kernel", "")}, "Linux kernel 6.12.40-60.100.amzn2023: Update Linux kernel to 6.12.60-80.120.amzn2023 or later with dnf and --releasever=latest, then restart."},
		"Oracle's own kernel":            {oracle, "5.15.0-310.184.5.el9uek.x86_64", []protocol.SoftwareItem{rpm("kernel-uek-core", "5.15.0-310.184.5.el9uek", "kernel-uek", ""), rpm("kernel-core", "5.14.0-570.12.1.el9_6", "kernel", "")}, "Linux kernel 5.15.0-310.184.5.el9uek: Update Linux kernel to 5.15.0-320.200.4.el9uek or later with dnf, then restart."},
		"Oracle's own kernel, patched":   {oracle, "5.15.0-320.200.4.el9uek.x86_64", []protocol.SoftwareItem{rpm("kernel-uek-core", "5.15.0-320.200.4.el9uek", "kernel-uek", "")}, ""},
		"a newer kernel of another kind": {oracle, "5.14.0-570.12.1.el9_6.x86_64", []protocol.SoftwareItem{rpm("kernel-core", "5.14.0-570.12.1.el9_6", "kernel", ""), rpm("kernel-uek-core", "6.12.0-107.59.3.el9uek", "kernel-uek", "")}, "Linux kernel 5.14.0-570.12.1.el9_6: Update Linux kernel to 5.14.0-611.16.1.el9_7 or later with dnf, then restart."},
	} {
		e, st := linuxEstate(t)
		d := &feeds.Dataset{Schema: feeds.SchemaVersion, GeneratedAt: time.Now(), Advisories: []feeds.Advisory{{CVE: "CVE-1", Title: "x", CVSS: 7.5, Published: "2026-01-01"}}, Linux: fixes}
		if err := e.install(t.Context(), d, feedModeImported); err != nil {
			t.Fatal(err)
		}
		dev := &store.Device{ID: "d", Hostname: "D", OS: "linux", OSName: tc.os, OSBuild: tc.running, Software: tc.software, LastSeenAt: time.Now()}
		if err := st.UpsertDevice(t.Context(), dev, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := e.EvaluateDevice(t.Context(), "d"); err != nil {
			t.Fatal(err)
		}
		found, err := st.ListVulnFindings(t.Context(), "d", "", "", false)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		for _, f := range found {
			got += f.SoftwareName + " " + f.InstalledVersion + ": " + f.RemediationHint
		}
		if got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tc.want)
		}
		if UpdateCommand(dev) == "" {
			t.Errorf("%s: there is no command to update it", name)
		}
	}
}

func TestTheServerKnowsWhatADownloadCouldNotGet(t *testing.T) {
	e, _, _ := withData(t, time.Hour)
	if missing, err := e.MissingSources(t.Context()); err != nil || len(missing) != 0 {
		t.Fatalf("%v %v", missing, err)
	}
	d := &feeds.Dataset{Schema: feeds.SchemaVersion, GeneratedAt: time.Now(), Advisories: []feeds.Advisory{{CVE: "CVE-1"}}, Affected: []feeds.Affected{{CVE: "CVE-1", Product: "firefox", Before: "1"}},
		Sources: []feeds.Source{{Name: "Ubuntu security notices", Missing: []string{"everything"}}, {Name: "SUSE security notices", Missing: []string{"sles:16.0", "sles:16.1"}}, {Name: "Oracle Linux errata", Omitted: true}, {Name: "FIRST EPSS"}}}
	if err := e.install(t.Context(), d, feedModeOnline); err != nil {
		t.Fatal(err)
	}
	missing, err := e.MissingSources(t.Context())
	if err != nil || strings.Join(missing, "; ") != "Ubuntu security notices; SUSE security notices (sles:16.0, sles:16.1)" {
		t.Errorf("%q %v", missing, err)
	}
}
