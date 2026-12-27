package feeds

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const (
	ubuntuNotice = `{"id":"USN-1","summary":"pip vulnerabilities","published":"2026-06-02T09:04:10Z","upstream":["UBUNTU-CVE-2026-30","UBUNTU-CVE-2026-31"],"affected":[
		{"package":{"ecosystem":"Ubuntu:Pro:22.04:LTS","name":"python-pip"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"22.0.2+dfsg-1ubuntu0.4+esm1"}]}],
		 "database_specific":{"cves_map":{"cves":[{"id":"CVE-2026-30"},{"id":"CVE-2026-31"}]}}},
		{"package":{"ecosystem":"Ubuntu:24.04:LTS","name":"python-pip"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"24.0+dfsg-1ubuntu1.3"}]}],
		 "ecosystem_specific":{"availability":"No subscription required","binaries":[{"binary_name":"python3-pip","binary_version":"24.0+dfsg-1ubuntu1.3"}]},
		 "database_specific":{"cves_map":{"cves":[{"id":"CVE-2026-30","severity":[{"type":"Ubuntu","score":"medium"}]}]}}},
		{"package":{"ecosystem":"Ubuntu:18.04:LTS","name":"python-pip"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"9"}]}]}]}`
	ubuntuCVE = `{"id":"UBUNTU-CVE-2026-30","published":"2026-05-28T20:15:00Z","details":"pip can be tricked.","upstream":["CVE-2026-30"],
		"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}]}`
	debianTracker = `{"openssl":{"CVE-2026-32":{"description":"A flaw in OpenSSL.","releases":{
		"bookworm":{"status":"resolved","fixed_version":"3.0.15-1~deb12u1"},"trixie":{"status":"resolved","fixed_version":"3.5.0-1"},"sid":{"status":"resolved","fixed_version":"3.6.0-1"}}},
		"CVE-2026-33":{"releases":{"bookworm":{"status":"open"}}}},
		"linux":{"CVE-2026-35":{"releases":{"bookworm":{"status":"resolved","fixed_version":"6.1.119-1"},"trixie":{"status":"resolved","fixed_version":"0"}}}}}`
	redHatAdvisory = `{"id":"RHSA-2024:0973","published":"2024-10-22T02:04:40Z","upstream":["CVE-2026-34"],"summary":"Red Hat Security Advisory: postgresql:15 security update",
		"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:U/C:H/I:H/A:H"}],"affected":[
		{"package":{"ecosystem":"Red Hat:enterprise_linux:8::appstream","name":"postgresql"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0:15.6-1.module+el8.9.0+1+aaaa"}]}]},
		{"package":{"ecosystem":"Red Hat:enterprise_linux:8::appstream","name":"postgresql-debuginfo"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0:15.6-1.module+el8.9.0+1+aaaa"}]}]},
		{"package":{"ecosystem":"Red Hat:rhel_eus:8.8::appstream","name":"postgresql"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"0:15.6-1.module+el8.8.0+1+aaaa"}]}]}]}`
)

const (
	// SUSE lists a notice once for each module and service pack, with the version of every package that it built.
	suseNotice = `{"id":"SUSE-SU-2026:1","published":"2026-12-01T10:00:00Z","summary":"Security update for openssl-3","upstream":["CVE-2026-40","CVE-2026-41"],"affected":[
		{"package":{"ecosystem":"SUSE:Linux Enterprise Module for Basesystem 15 SP7","name":"openssl-3"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"3.2.3-150700.5.1"}]}],
		 "ecosystem_specific":{"binaries":[{"libopenssl3":"3.2.3-150700.5.1","openssl-3":"3.2.3-150700.5.1"}]}},
		{"package":{"ecosystem":"SUSE:Linux Enterprise Server for SAP Applications 15 SP7","name":"openssl-3"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"3.2.3-150700.5.1"}]}],
		 "ecosystem_specific":{"binaries":[{"openssl-3":"3.2.3-150700.5.1"}]}},
		{"package":{"ecosystem":"SUSE:Linux Enterprise Server 15 SP6-LTSS","name":"openssl-3"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"3.1.4-150600.9"}]}],
		 "ecosystem_specific":{"binaries":[{"openssl-3":"3.1.4-150600.9"}]}},
		{"package":{"ecosystem":"SUSE:Linux Micro 6.1","name":"openssl-3"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"3.1.4-9"}]}]},
		{"package":{"ecosystem":"openSUSE:Leap 16.0","name":"openssl-3"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"3.5.0-160000.4.1"}]}],
		 "ecosystem_specific":{"binaries":[{"libopenssl3":"3.5.0-160000.4.1"}]}}]}`
	azureFlaw = `{"id":"AZL-1","published":"2026-09-09T01:17:18Z","upstream":["CVE-2026-42"],"summary":"CVE-2026-42 affecting package nginx for versions less than 1.28.1-2","details":"nginx reads past the end.",
		"affected":[{"package":{"ecosystem":"Azure Linux:3","name":"nginx"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.28.1-2"}]}]}]}`
	amazonNotices = `<?xml version="1.0"?><updates><update type="security"><id>ALAS2023-2026-1</id><title>Amazon Linux 2023 - ALAS2023-2026-1: Important priority package update for vim</title><issued date="2026-01-07 18:41:00"/>
		<references><reference id="CVE-2026-43" type="cve"/><reference id="ALAS" type="self"/></references><pkglist><collection><package name="vim-minimal" version="9.1.1" release="1.amzn2023" epoch="2" arch="x86_64"/>
		<package name="vim-minimal" version="9.1.1" release="1.amzn2023" epoch="2" arch="aarch64"/><package name="vim-debuginfo" version="9.1.1" release="1.amzn2023" epoch="2" arch="x86_64"/></collection></pkglist></update></updates>`
	oracleNotices = `<updates><update type="security"><id>ELSA-2026-1</id><title> openssl security update</title><issued date="2026-11-19 00:00:00"/><references><reference id="CVE-2026-44" type="cve"/></references><pkglist>
		<collection><package name="openssl" version="3.5.1" release="4.0.1.el9_9" epoch="1" arch="x86_64"/><package name="openssl" version="3.0.7" release="18.0.4.el9_2_fips" epoch="10" arch="x86_64"/><package name="openssl" version="3.5.1" release="4.0.1.el9_9" epoch="1" arch="src"/></collection>
		<collection><module name="nodejs" stream="24"/><package name="nodejs" version="24.1.0" release="1.module+el9+1+aaaa" epoch="0" arch="x86_64"/></collection></pkglist></update></updates>`
	nvdYear = `{"resultsPerPage":2,"format":"NVD_CVE","vulnerabilities":[{"cve":{"id":"CVE-2026-40","vulnStatus":"Analyzed","published":"2026-11-30T00:00:00","descriptions":[{"lang":"en","value":"OpenSSL frees memory twice."}],
		"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]}}},{"cve":{"id":"CVE-2026-99999","vulnStatus":"Analyzed"}}]}`
)

func TestEveryDistributionIsRead(t *testing.T) {
	fixes := func(b *Builder) (list []string, d *Dataset) {
		d, err := b.Build(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range d.Linux {
			if f.Release != "debian:12" && f.Release != "rhel:8" && !strings.HasPrefix(f.Release, "ubuntu:") {
				list = append(list, strings.TrimSpace(strings.Join([]string{f.Release, f.Advisory, strings.Join(f.Packages, "+"), f.Fixed, f.Module}, " ")))
			}
		}
		return list, d
	}
	got, _ := fixes(mockFeeds(t, nil))
	want := []string{
		"amzn:2023 ALAS2023-2026-1 vim-minimal 2:9.1.1-1.amzn2023",
		"azl:3 AZL-1 nginx 1.28.1-2",
		"leap:16.0 SUSE-SU-2026:1 libopenssl3 3.5.0-160000.4.1",
		"ol:9 ELSA-2026-1 openssl 1:3.5.1-4.0.1.el9_9",
		"ol:9 ELSA-2026-1 nodejs 24.1.0-1.module+el9+1+aaaa nodejs:24",
		"sles:15.7 SUSE-SU-2026:1 libopenssl3+openssl-3 3.2.3-150700.5.1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got:\n%s", strings.Join(got, "\n"))
	}

	// What goes inside the server has nothing from the publishers that have not said Numbat may pass it on.
	b := mockFeeds(t, map[string]http.HandlerFunc{})
	b.ToShip = true
	for _, address := range []*string{&b.Endpoints.Ubuntu, &b.Endpoints.Debian, &b.Endpoints.Amazon, &b.Endpoints.Oracle, &b.Endpoints.Office} {
		*address = "http://127.0.0.1:1/never"
	}
	got, d := fixes(b)
	for _, line := range got {
		if !strings.HasPrefix(line, "azl:") && !strings.HasPrefix(line, "leap:") && !strings.HasPrefix(line, "sles:") {
			t.Errorf("this may not ship: %s", line)
		}
	}
	omitted := 0
	for _, s := range d.Sources {
		if s.Omitted {
			omitted++
		}
	}
	if omitted != 5 || !slices.Equal(d.LeftOutProducts(), []string{Office365}) || !d.Omits() || d.Incomplete() {
		t.Errorf("%d sources are marked as left out, and a server has to keep what it has of them: %v", omitted, d.Omits())
	}
	for _, a := range d.Advisories {
		if a.CVE == "CVE-2026-30" || a.CVE == "CVE-2026-32" || a.CVE == "CVE-2026-43" {
			t.Errorf("%s is only known from a source that does not ship", a.CVE)
		}
	}
}

func TestAListThatWasNotUnderstoodIsMissing(t *testing.T) {
	b := mockFeeds(t, nil)
	b.EveryLinuxHas = []string{"openssl", "openssl-3", "linux"}
	d, err := b.Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for _, f := range d.Linux {
		have[f.Release] = true
	}
	// The samples have OpenSSL or a kernel for these, and only something else for Ubuntu, Azure Linux and the others.
	if len(have) != 3 || !have["debian:12"] || !have["sles:15.7"] || !have["ol:9"] {
		t.Errorf("kept %v", have)
	}
	missing := map[string]string{}
	for _, s := range d.Sources {
		missing[s.Name] = strings.Join(s.Missing, " ")
	}
	for name, want := range map[string]string{"Ubuntu security notices": "ubuntu:22.04 ubuntu:24.04 ubuntu:26.04", "Debian security tracker": "debian:13", "Azure Linux vulnerability data": "azl:3", "Oracle Linux errata": "ol:10 ol:8", "SUSE security notices": "sles:16.0 sles:16.1"} {
		if missing[name] != want {
			t.Errorf("%s: missing %q, want %q", name, missing[name], want)
		}
	}
	if !d.Incomplete() {
		t.Error("a server would throw away the good data that it has")
	}
}

func TestNVDRatesWhatDistributionsDoNot(t *testing.T) {
	l := newLinuxData()
	if err := l.add([]byte(suseNotice)); err != nil {
		t.Fatal(err)
	}
	for i := range worthAFile {
		id := fmt.Sprintf("CVE-2026-9%03d", i)
		l.cve(id)
		l.fixes = append(l.fixes, DistroFix{CVEs: []string{id}})
	}
	if missing := mockFeeds(t, nil).describe(t.Context(), l); len(missing) != 0 {
		t.Fatal(missing)
	}
	if a := l.cves["CVE-2026-40"]; a.CVSS != 9.8 || a.Title != "OpenSSL frees memory twice." || a.Published != "2026-12-01" {
		t.Errorf("%+v", a)
	}
	if a := l.cves["CVE-2026-41"]; a.CVSS != 0 || a.Title != "Security update for openssl-3" {
		t.Errorf("%+v", a)
	}
	if l.cves["CVE-2026-99999"] != nil {
		t.Error("a flaw that nothing here fixes was added")
	}
	down := mockFeeds(t, map[string]http.HandlerFunc{"/nvdfiles/": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }})
	l.cves["CVE-2026-40"].Vector = ""
	if missing := down.describe(t.Context(), l); !slices.Equal(missing, []string{"2026"}) {
		t.Errorf("nothing says that the ratings are missing: %v", missing)
	}
}

func TestLinuxAndMacFixesAreRead(t *testing.T) {
	d, err := mockFeeds(t, nil).Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range d.Linux {
		if !strings.HasPrefix(f.Release, "debian:") && !strings.HasPrefix(f.Release, "rhel:") && !strings.HasPrefix(f.Release, "ubuntu:") {
			continue
		}
		line := strings.Join([]string{f.Release, f.Advisory, strings.Join(f.CVEs, "+"), strings.Join(f.Packages, "+"), f.Fixed, f.Module}, " ")
		if f.Pro {
			line += "pro"
		}
		got = append(got, strings.TrimSpace(line))
	}
	want := []string{
		"debian:12  CVE-2026-32 openssl 3.0.15-1~deb12u1",
		"debian:12  CVE-2026-35 linux 6.1.119-1",
		"rhel:8 RHSA-2024:0973 CVE-2026-34 postgresql 15.6-1.module+el8.9.0+1+aaaa postgresql:15",
		"ubuntu:22.04 USN-1 CVE-2026-30+CVE-2026-31 python-pip 22.0.2+dfsg-1ubuntu0.4+esm1 pro",
		"ubuntu:24.04 USN-1 CVE-2026-30 python-pip 24.0+dfsg-1ubuntu1.3",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got:\n%s", strings.Join(got, "\n"))
	}
	adv := map[string]Advisory{}
	for _, a := range d.Advisories {
		adv[a.CVE] = a
	}
	if a := adv["CVE-2026-30"]; a.CVSS != 7.5 || a.Title != "pip can be tricked." || a.Published != "2026-05-28" {
		t.Errorf("%+v", a)
	}
	if a := adv["CVE-2026-34"]; a.CVSS != 8 || a.Title != "postgresql:15 security update" {
		t.Errorf("%+v", a)
	}
	if a := adv["CVE-2026-20"]; a.CVSS != 7.8 || !a.Exploited || a.Title != "A kernel flaw." {
		t.Errorf("%+v", a)
	}
	mac := slices.DeleteFunc(slices.Clone(d.Affected), func(a Affected) bool { return !strings.HasPrefix(a.Product, "os:macos") })
	if len(mac) != 1 || mac[0] != (Affected{CVE: "CVE-2026-20", Product: "os:macos_26", Before: "26.7.5", Platform: "darwin"}) {
		t.Errorf("%+v", mac)
	}
}

func TestHalfAListOfFixesIsNotUsed(t *testing.T) {
	broken := func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(debianTracker[:len(debianTracker)/2]))
	}
	d, err := mockFeeds(t, map[string]http.HandlerFunc{"/debian": broken}).Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(d.Linux, func(f DistroFix) bool { return f.Release == "debian:12" }) {
		t.Error("fixes were kept from a list that was cut short")
	}
	i := slices.IndexFunc(d.Sources, func(s Source) bool { return strings.HasPrefix(s.Name, "Debian") })
	if i < 0 || len(d.Sources[i].Missing) == 0 {
		t.Error("nothing says that Debian is missing")
	}
}

func TestBaseScoreFollowsTheSpecification(t *testing.T) {
	for vector, want := range map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10, "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1, "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N": 5.9, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
		"CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:L": 6.4,
	} {
		if got, ok := BaseScore(vector); !ok || got != want {
			t.Errorf("%s: got %v, want %v", vector, got, want)
		}
	}
	for _, vector := range []string{"", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "CVSS:3.1/AV:N/AC:L"} {
		if _, ok := BaseScore(vector); ok {
			t.Errorf("%q should not have a score", vector)
		}
	}
}

func TestEveryModuleInANoticeIsKept(t *testing.T) {
	notice := func(id, summary string) string {
		return `{"id":"` + id + `","summary":"` + summary + `","upstream":["CVE-1"],"affected":[{"package":{"ecosystem":"Rocky Linux:8","name":"p"},"ranges":[{"events":[{"fixed":"0:1-1.module+el8.9.0+1+aaaa"}]}]}]}`
	}
	for summary, want := range map[string]string{
		"Red Hat Security Advisory: idm:DL1 security update":                        "idm:DL1",
		"Important: virt:rhel and virt-devel:rhel security update":                  "virt:rhel virt-devel:rhel",
		"Red Hat Security Advisory: perl-App-cpanminus:1.7044 security update":      "perl-App-cpanminus:1.7044",
		"Moderate: container-tools:rhel8 security, bug fix, and enhancement update": "container-tools:rhel8",
	} {
		l := newLinuxData()
		if err := l.add([]byte(notice("RLSA-1", summary))); err != nil || len(l.fixes) != 1 || l.fixes[0].Module != want {
			t.Errorf("%s: %+v %v", summary, l.fixes, err)
		}
	}
	l := newLinuxData()
	for _, id := range []string{"LSN-0103-1", "RXSA-2024:1"} {
		if err := l.add([]byte(notice(id, "x:y"))); err != nil || len(l.fixes) != 0 {
			t.Errorf("%s is not a fix in a package: %+v", id, l.fixes)
		}
	}
}
