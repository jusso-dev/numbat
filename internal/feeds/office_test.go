package feeds

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
)

// officePage has the shape of Microsoft's page, with less on it.
const officePage = `<nav><h2 id="ms--in-this-article">In this article</h2></nav><div class="content"><p>These release notes</p>
<h2 id="december-8-2026">December 8, 2026</h2>
<p>Current Channel: Version 2611 (Build 20625.20206)<br>
Monthly Enterprise Channel: Version 2611 (Build 20625.20204)<br>
Monthly Enterprise Channel: Version 2610 (Build 20527.20278)<br>
Semi-Annual Enterprise Channel (receives Monthly Enterprise Channel builds): Version 2609 (Build 20430.20332)<br>
Windows Server 2016: Version 2602 (Build 19725.20796)<br>
Office LTSC 2024 Volume Licensed: Version 2408 (Build 17932.21216)<br>
Office LTSC 2021 Volume Licensed: Version 2108 (Build 14334.21116)</p>
<h3 id="excel">Excel</h3>
<ul>
<li><a href="https://portal.msrc.microsoft.com/security-guidance/advisory/CVE-2026-5000" data-linktype="external">CVE-2026-5000</a></li>
<li><a href="https://portal.msrc.microsoft.com/security-guidance/advisory/CVE-2026-5001" data-linktype="external">CVE-2026-5001</a></li>
<li><a href="https://portal.msrc.microsoft.com/security-guidance/advisory/CVE-2026-9999" data-linktype="external">CVE-2026-9999</a></li>
</ul>
<h2 id="november-10-2026">November 10, 2026</h2>
<p>Current Channel: Version 2610 (Build 20527.20100)<br>
Monthly Enterprise Channel: Version 2609 (Build 20430.20200)<br>
Monthly Enterprise Channel: Version 2608 (Build 20326.20300 rolled back)</p>
<ul>
<li><a href="https://portal.msrc.microsoft.com/security-guidance/advisory/CVE-2026-5001" data-linktype="external">CVE-2026-5001</a></li>
<li><a href="https://portal.msrc.microsoft.com/security-guidance/advisory/CVE-2026-5002" data-linktype="external">CVE-2026-5002</a></li>
</ul>
<h2>Feedback</h2></div>`

const microsoftServers = `{
 "ProductTree":{"FullProductName":[
  {"ProductID":"365","Value":"Microsoft 365 Apps for Enterprise for 64-bit Systems"},{"ProductID":"L21","Value":"Microsoft Office LTSC 2021 for 64-bit editions"},
  {"ProductID":"L24","Value":"Microsoft Office LTSC 2024 for 32-bit editions"},{"ProductID":"mac","Value":"Microsoft Office 365 for Mac"},{"ProductID":"16","Value":"Microsoft Office 2016 (64-bit edition)"},
  {"ProductID":"xr","Value":"Microsoft Exchange Server Subscription Edition RTM"},{"ProductID":"x1","Value":"Microsoft Exchange Server Subscription Edition CU1"},
  {"ProductID":"sg","Value":"Microsoft SQL Server 2022 for x64-based Systems (GDR)"},{"ProductID":"sc","Value":"Microsoft SQL Server 2022 for x64-based Systems (CU28)"},
  {"ProductID":"5c","Value":"Microsoft SQL Server 2025 for x64-based Systems (CU11)"}]},
 "Vulnerability":[
  {"CVE":"CVE-2026-5000","Title":{"Value":"Excel flaw"},"CVSSScoreSets":[{"BaseScore":7.8,"Vector":"CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H/E:U"}],"Remediations":[
    {"Type":2,"FixedBuild":"https://aka.ms/OfficeSecurityReleases","ProductID":["365"]},{"Type":2,"FixedBuild":"16.0.14334.21116","ProductID":["L21"]},
    {"Type":2,"FixedBuild":"16.0.17932.21216","ProductID":["L24"]},{"Type":2,"FixedBuild":"16.118.26120614","ProductID":["mac"]},{"Type":2,"FixedBuild":"16.0.5569.1003","ProductID":["16"]}]},
  {"CVE":"CVE-2026-5001","Title":{"Value":"Fixed twice"},"Remediations":[{"Type":2,"FixedBuild":"https://aka.ms/OfficeSecurityReleases","ProductID":["365"]}]},
  {"CVE":"CVE-2026-5002","Title":{"Value":"Word flaw"},"Remediations":[{"Type":2,"FixedBuild":"https://aka.ms/OfficeSecurityReleases","ProductID":["365"]}]},
  {"CVE":"CVE-2026-5003","Title":{"Value":"Not on the page yet"},"Remediations":[{"Type":2,"FixedBuild":"https://aka.ms/OfficeSecurityReleases","ProductID":["365"]}]},
  {"CVE":"CVE-2026-5010","Title":{"Value":"Exchange flaw"},"Remediations":[{"Type":2,"FixedBuild":"15.02.2956.006","ProductID":["x1"]},{"Type":2,"FixedBuild":"15.02.2562.058","ProductID":["xr"]}]},
  {"CVE":"CVE-2026-5011","Title":{"Value":"SQL Server flaw"},"Remediations":[{"Type":2,"FixedBuild":"16.0.4335.5","ProductID":["sc"]},{"Type":2,"FixedBuild":"16.0.1230.4","ProductID":["sg"]}]},
  {"CVE":"CVE-2026-5012","Title":{"Value":"Only in cumulative updates"},"Remediations":[{"Type":2,"FixedBuild":"16.0.4335.5","ProductID":["sc"]},{"Type":2,"FixedBuild":"17.0.5075.4","ProductID":["5c"]}]}]}`

func withServers(override map[string]http.HandlerFunc) map[string]http.HandlerFunc {
	if override == nil {
		override = map[string]http.HandlerFunc{}
	}
	override["/msrc/cvrf/"] = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(microsoftServers)) }
	return override
}

// has reports whether a version of a product has a flaw, the way that a server decides it.
func has(d *Dataset, product, cve, version string) bool {
	return slices.ContainsFunc(d.Affected, func(a Affected) bool {
		return a.Product == product && a.CVE == cve && !lessVersion(version, a.From) && lessVersion(version, a.Before)
	})
}

func TestEachBranchHasItsOwnFix(t *testing.T) {
	d, err := mockFeeds(t, withServers(nil)).Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		product, cve, version string
		want                  bool
	}{
		{Office365, "CVE-2026-5000", "16.0.20625.20202", true},
		{Office365, "CVE-2026-5000", "16.0.20625.20204", false}, // the first of two builds in one branch
		{Office365, "CVE-2026-5000", "16.0.20700.20000", false},
		{Office365, "CVE-2026-5000", "16.0.20527.20277", true},
		{Office365, "CVE-2026-5000", "16.0.20527.20278", false},
		{Office365, "CVE-2026-5000", "16.0.20600.20100", true}, // between two branches, so it has neither fix
		{Office365, "CVE-2026-5000", "16.0.19725.20796", false},
		{Office365, "CVE-2026-5000", "16.0.17932.21216", true},  // that is the fix for LTSC, and this is not LTSC
		{Office365, "CVE-2026-5001", "16.0.20527.20100", false}, // in November already, and again in December
		{Office365, "CVE-2026-5002", "16.0.20326.20300", true},  // Microsoft withdrew that build
		{"office_ltsc_2021", "CVE-2026-5000", "16.0.14334.21115", true},
		{"office_ltsc_2021", "CVE-2026-5000", "16.0.14334.21116", false},
		{"office_ltsc_2024", "CVE-2026-5000", "16.0.17932.21000", true},
		{officeMac, "CVE-2026-5000", "16.117", true},
		{officeMac, "CVE-2026-5000", "16.118", false},
		{"exchange_se", "CVE-2026-5010", "15.02.2562.017", true},
		{"exchange_se", "CVE-2026-5010", "15.02.2562.058", false},
		{"exchange_se", "CVE-2026-5010", "15.02.2956.003", true},
		{"exchange_se", "CVE-2026-5010", "15.02.2956.006", false},
		{"sql_server_2022", "CVE-2026-5011", "16.0.1000.6", true},
		{"sql_server_2022", "CVE-2026-5011", "16.0.1230.4", false},
		{"sql_server_2022", "CVE-2026-5011", "16.0.4085.2", true},
		{"sql_server_2022", "CVE-2026-5011", "16.0.4335.5", false},
		{"sql_server_2022", "CVE-2026-5012", "16.0.1000.6", false}, // the branch with only security fixes does not have this one
		{"sql_server_2022", "CVE-2026-5012", "16.0.4085.2", true},
		{"sql_server_2025", "CVE-2026-5012", "17.0.4005.7", true}, // the branch began at 4000, and is past 5000 now
		{"sql_server_2025", "CVE-2026-5012", "17.0.1000.7", false},
	} {
		if got := has(d, c.product, c.cve, c.version); got != c.want {
			t.Errorf("%s %s has %s: %v", c.product, c.version, c.cve, got)
		}
	}
	cves := map[string]Advisory{}
	for _, a := range d.Advisories {
		cves[a.CVE] = a
	}
	if _, listed := cves["CVE-2026-5003"]; listed || cves["CVE-2026-5000"].CVSS != 7.8 || d.Incomplete() {
		t.Errorf("a flaw without a known fix is listed: %v, incomplete %v", listed, d.Incomplete())
	}
	for _, a := range d.Affected {
		if want := map[bool]string{true: "darwin", false: "windows"}[a.Product == officeMac]; ProductByKey(a.Product) != nil && a.Product != "google_chrome" && a.Platform != want {
			t.Errorf("%+v is not for %s", a, want)
		}
	}
}

// If the page cannot be read or understood, the server has to know, so that it keeps what it had.
func TestAnOfficePageThatIsNotUnderstoodIsMissing(t *testing.T) {
	for name, answer := range map[string]http.HandlerFunc{
		"gone": func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) },
		"redrawn": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, "<h2>What is new</h2><p>See the app.</p>")
		},
		"no builds": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprint(w, strings.ReplaceAll(officePage, "Build", "Number"))
		},
	} {
		d, err := mockFeeds(t, withServers(map[string]http.HandlerFunc{"/office": answer})).Build(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !d.Incomplete() || has(d, Office365, "CVE-2026-5000", "16.0.20527.20277") || !has(d, "office_ltsc_2021", "CVE-2026-5000", "16.0.14334.21115") {
			t.Errorf("%s: incomplete %v", name, d.Incomplete())
		}
	}
	b := mockFeeds(t, withServers(nil))
	b.ToShip = true
	d, err := b.Build(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !d.Omits() || has(d, Office365, "CVE-2026-5000", "16.0.20527.20277") || !has(d, "exchange_se", "CVE-2026-5010", "15.02.2562.017") {
		t.Error("the copy to ship has to leave Microsoft 365 Apps out, and nothing else of Microsoft's")
	}
}

func TestMicrosoftProductsAreRecognised(t *testing.T) {
	for _, c := range []struct{ name, version, want string }{
		{"Microsoft 365 Apps for enterprise - en-us", "16.0.20527.20278", Office365},
		{"Microsoft 365 Apps for business - en-gb", "16.0.20527.20278", Office365},
		{"Microsoft 365 - en-us", "16.0.20527.20278", Office365},
		{"Microsoft Office Home and Business 2021 - en-us", "16.0.20527.20278", Office365},
		{"Microsoft Office Professional Plus 2019 - en-us", "16.0.10417.20100", ""}, // a volume licence, with builds of its own
		{"Microsoft Office Professional Plus 2016", "16.0.4266.1001", ""},           // from an installer file
		{"Microsoft Office LTSC Professional Plus 2021 - en-us", "16.0.14334.20900", "office_ltsc_2021"},
		{"Microsoft Office LTSC Standard 2024 - en-us", "16.0.17932.20500", "office_ltsc_2024"},
		{"Microsoft Word", "16.117", officeMac},
		{"Microsoft Exchange Server Subscription Edition", "15.02.2562.017", "exchange_se"},
		{"Microsoft Exchange Server 2019 Cumulative Update 14", "15.02.1544.014", "exchange_2019"},
		{"Microsoft Exchange Client Language Pack - English", "15.2.1544.4", ""},
		{"Microsoft SharePoint Server Subscription Edition", "16.0.20326.20440", "sharepoint_se"},
		{"Microsoft SharePoint Server 2019", "16.0.10417.20018", "sharepoint_2019"},
		{"Microsoft SQL Server 2022 (64-bit)", "16.0.1230.4", "sql_server_2022"},
		{"Microsoft SQL Server 2022 Setup (English)", "16.0.1230.4", ""},
		{"Microsoft SQL Server Management Studio - 20.2", "20.2.30.0", ""},
	} {
		got := ""
		if p, _, ok := Identify(c.name, c.version, ""); ok {
			got = p.Key
		}
		if got != c.want {
			t.Errorf("%s %s is %q, not %q", c.name, c.version, got, c.want)
		}
	}
}
