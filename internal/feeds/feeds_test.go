package feeds

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ulikunitz/xz"
)

func TestIdentifyMatchesProductsNotLookalikes(t *testing.T) {
	for _, c := range []struct{ name, version, winget, key, want string }{
		{"Google Chrome", "143.0.1", "", "google_chrome", "143.0.1"},
		{"Chrome Remote Desktop Host", "143.0.1", "", "", ""},
		{"Mozilla Firefox (x64 en-US)", "146.0", "", "firefox", "146.0"},
		{"Mozilla Firefox 140.5.0 ESR (x64 en-US)", "140.5.0", "", "firefox_esr", "140.5.0"},
		{"Mozilla Maintenance Service", "146.0", "", "", ""},
		{"Python 3.12.4 (64-bit)", "3.12.4150.0", "", "python", "3.12.4"},
		{"Python Launcher", "3.12.4150.0", "", "", ""},
		{"Microsoft Windows Desktop Runtime - 8.0.11 (x64)", "64.44.23191", "", "dotnet_8", "8.0.11"},
		{"Git", "2.45.0", "Git.Git", "git", "2.45.0"},
		{"GitHub Desktop", "3.4", "", "", ""},
		{"Zoom Workplace (64-bit)", "6.2.11 (50939)", "", "zoom", "6.2.11 (50939)"},
		{"ZoomText 2024", "2024.1", "", "", ""},
		{"Adobe Acrobat (64-bit)", "24.002.20965", "", "acrobat", "24.002.20965"},
		{"Adobe Acrobat Update Service", "1.0", "", "", ""},
		{"Some repackaged browser", "1", "Google.Chrome", "google_chrome", "1"},
		{"7-Zip 24.07 (x64)", "24.07", "", "7zip", "24.07"},
	} {
		p, v, ok := Identify(c.name, c.version, c.winget)
		if got := func() string {
			if ok {
				return p.Key
			}
			return ""
		}(); got != c.key || v != c.want {
			t.Errorf("%q: got %q %q, want %q %q", c.name, got, v, c.key, c.want)
		}
	}
}

const msrcSample = `{
 "ProductTree":{"FullProductName":[
  {"ProductID":"1","Value":"Windows 11 Version 24H2 for x64-based Systems"},{"ProductID":"2","Value":"Windows Server 2022 (Server Core installation)"},
  {"ProductID":"3","Value":"Visual Studio Code"},{"ProductID":"4","Value":"Azure Linux 3.0"}]},
 "Vulnerability":[
  {"CVE":"CVE-2026-1","Title":{"Value":"Kernel <b>flaw</b>"},"CVSSScoreSets":[{"BaseScore":5.5},{"BaseScore":7.8}],
   "Threats":[{"Type":1,"Description":{"Value":"Publicly Disclosed:No;Exploited:Yes;Latest"}}],
   "Remediations":[
    {"Type":2,"SubType":"Security Hotpatch Update","FixedBuild":"10.0.26100.9911","ProductID":["1"]},
    {"Type":2,"SubType":"Security Update","FixedBuild":"10.0.26100.9974","ProductID":["1"]},
    {"Type":2,"SubType":"Security Update","FixedBuild":"10.0.20348.5870","ProductID":["2"]},
    {"Type":3,"SubType":"5132043","FixedBuild":"","ProductID":["1"]}]},
  {"CVE":"CVE-2026-2","Title":{"Value":"Editor flaw"},"Remediations":[{"Type":2,"FixedBuild":"1.145.3","ProductID":["3"]}]},
  {"CVE":"CVE-2026-3","Title":{"Value":"Not tracked"},"Remediations":[{"Type":2,"FixedBuild":"0:1.4.7-7.azl4","ProductID":["4"]}]}]}`

const nvdSample = `{"totalResults":5,"vulnerabilities":[
 {"cve":{"id":"CVE-2026-10","published":"2026-11-01T00:00:00","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"Use after free \u2014 bad"}],
  "metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":5}},{"type":"Primary","cvssData":{"baseScore":8.8}}]},
  "configurations":[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"143.0.10"}]},
   {"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-2026-11","published":"2026-11-01T00:00:00","vulnStatus":"Analyzed",
  "configurations":[{"operator":"AND","nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"143.0.10"}]},
   {"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:google:android:-:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-2026-12","published":"2026-11-01T00:00:00","vulnStatus":"Analyzed",
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*"}]}]}]}},
 {"cve":{"id":"CVE-2026-13","published":"2026-11-01T00:00:00","vulnStatus":"Rejected",
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndIncluding":"999"}]}]}]}},
 {"cve":{"id":"CVE-2010-1","published":"2010-01-01T00:00:00","vulnStatus":"Analyzed",
  "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:5.0:*:*:*:*:*:*:*"}]}]}]}}]}`

func mockFeeds(t *testing.T, override map[string]http.HandlerFunc) *Builder {
	t.Helper()
	month := time.Now().Format("2006-Jan")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for prefix, h := range override {
			if strings.HasPrefix(r.URL.Path, prefix) {
				h(w, r)
				return
			}
		}
		switch {
		case r.URL.Path == "/msrc/updates":
			_, _ = w.Write([]byte(`{"value":[{"ID":"` + month + `","InitialReleaseDate":"` + time.Now().Format(time.RFC3339) + `","CurrentReleaseDate":"2026-12-10T08:00:00Z"},{"ID":"2016-Jan","InitialReleaseDate":"2016-01-12T08:00:00Z"}]}`))
		case strings.HasPrefix(r.URL.Path, "/msrc/cvrf/"):
			if !strings.HasSuffix(r.URL.Path, month) {
				t.Errorf("asked for a month outside the window: %s", r.URL.Path)
			}
			_, _ = w.Write([]byte(msrcSample))
		case r.URL.Path == "/nvd":
			// Nothing in the request may come from a customer's inventory.
			for k := range r.URL.Query() {
				if k != "virtualMatchString" && k != "resultsPerPage" && k != "startIndex" {
					t.Errorf("unexpected NVD parameter %q", k)
				}
			}
			if r.URL.Query().Get("virtualMatchString") == "cpe:2.3:o:apple:macos" {
				_, _ = w.Write([]byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-20","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"A kernel flaw."}],"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":7.8,"vectorString":"CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}}]}}}]}`))
				return
			}
			if r.URL.Query().Get("virtualMatchString") == "cpe:2.3:a:google:chrome" {
				_, _ = w.Write([]byte(nvdSample))
				return
			}
			_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
		case r.URL.Path == "/sofa":
			_, _ = w.Write([]byte(`{"LastCheck":"2026-12-26T06:40:00Z","OSVersions":[{"SecurityReleases":[
				{"ProductVersion":"26.7.5","ReleaseDate":"2026-12-21T00:00:00Z","CVEs":{"CVE-2026-20":{}},"ActivelyExploitedCVEs":["CVE-2026-20"]},
				{"ProductVersion":"26.0","ReleaseDate":"2025-09-15T00:00:00Z","CVEs":{"CVE-2025-1":{}},"ActivelyExploitedCVEs":[]}]}]}`))
		case r.URL.Path == "/ubuntu":
			x, err := xz.NewWriter(w)
			if err != nil {
				t.Error(err)
				return
			}
			files := tar.NewWriter(x)
			for name, body := range map[string]string{"usn/USN-1.json": ubuntuNotice, "cve/UBUNTU-CVE-2026-30.json": ubuntuCVE} {
				_ = files.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))})
				_, _ = files.Write([]byte(body))
			}
			_ = files.Close()
			_ = x.Close()
		case r.URL.Path == "/debian":
			_, _ = w.Write([]byte(debianTracker))
		case strings.HasPrefix(r.URL.Path, "/osv/"):
			files := zip.NewWriter(w)
			for publisher, notice := range map[string]string{"Red Hat": redHatAdvisory, "/SUSE": suseNotice, "openSUSE": suseNotice, "Azure Linux": azureFlaw} {
				if strings.Contains(r.URL.Path, publisher) {
					f, _ := files.Create("notice.json")
					_, _ = f.Write([]byte(notice))
				}
			}
			_ = files.Close()
		case r.URL.Path == "/al/mirror.list":
			_, _ = fmt.Fprintf(w, "http://%s/al/x86_64/\n", r.Host)
		case strings.HasSuffix(r.URL.Path, "/repodata/repomd.xml"):
			_, _ = w.Write([]byte(`<repomd xmlns="http://linux.duke.edu/metadata/repo"><data type="primary"><location href="repodata/primary.xml.gz"/></data><data type="updateinfo"><location href="repodata/updateinfo.xml.gz"/></data></repomd>`))
		case strings.HasSuffix(r.URL.Path, "/repodata/updateinfo.xml.gz"):
			gz := gzip.NewWriter(w)
			switch {
			case strings.HasPrefix(r.URL.Path, "/al/"):
				_, _ = gz.Write([]byte(amazonNotices))
			case strings.HasPrefix(r.URL.Path, "/ol/OL9/appstream/"):
				_, _ = gz.Write([]byte(oracleNotices))
			default:
				_, _ = gz.Write([]byte(`<updates><update type="bugfix"><id>ELBA-1</id></update></updates>`))
			}
			_ = gz.Close()
		case strings.HasPrefix(r.URL.Path, "/nvdfiles/"):
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(nvdYear))
			_ = gz.Close()
		case r.URL.Path == "/office":
			_, _ = w.Write([]byte(officePage))
		case r.URL.Path == "/kev":
			_, _ = w.Write([]byte(`{"dateReleased":"2026-12-23","vulnerabilities":[{"cveID":"CVE-2026-10","dueDate":"2026-12-30","knownRansomwareCampaignUse":"Known"},{"cveID":"CVE-2010-1"}]}`))
		case r.URL.Path == "/epss":
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte("#model_version:v1,score_date:2026-12-25T00:00:00Z\ncve,epss,percentile\nCVE-2026-10,0.91,0.99\n"))
			_ = gz.Close()
		}
	}))
	t.Cleanup(srv.Close)
	b := NewBuilder("")
	b.HTTP, b.Wait, b.EveryLinuxHas = srv.Client(), time.Millisecond, nil // the samples are too small
	b.Endpoints = Endpoints{MSRC: srv.URL + "/msrc", NVD: srv.URL + "/nvd", KEV: srv.URL + "/kev", EPSS: srv.URL + "/epss", Ubuntu: srv.URL + "/ubuntu", Debian: srv.URL + "/debian", OSV: srv.URL + "/osv", SOFA: srv.URL + "/sofa",
		NVDFiles: srv.URL + "/nvdfiles", Amazon: srv.URL + "/al/mirror.list", Oracle: srv.URL + "/ol", Office: srv.URL + "/office"}
	return b
}

func TestBuildCombinesFeedsAndSurvivesARoundTrip(t *testing.T) {
	d, err := mockFeeds(t, nil).Build(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := d.Write(&buf); err != nil {
		t.Fatal(err)
	}
	if d, err = Read(&buf); err != nil {
		t.Fatal(err)
	}

	adv := map[string]Advisory{}
	for _, a := range d.Advisories {
		adv[a.CVE] = a
	}
	affected := map[string]Affected{}
	for _, a := range d.Affected {
		affected[a.CVE+" "+a.Product] = a
	}
	if a := adv["CVE-2026-1"]; a.Title != "Kernel flaw" || a.CVSS != 7.8 || !a.Exploited {
		t.Errorf("Microsoft advisory is wrong: %+v", a)
	}
	if a := affected["CVE-2026-1 os:windows_11_24h2"]; a.Before != "26100.9974" || a.Hotpatch != "26100.9911" {
		t.Errorf("the hotpatch was mistaken for the full fix: %+v", a)
	}
	if affected["CVE-2026-1 os:windows_server_2022"].Before != "20348.5870" || affected["CVE-2026-2 vscode"].Before != "1.145.3" {
		t.Errorf("one CVE should cover every release it affects: %+v", d.Affected)
	}
	if a := adv["CVE-2026-10"]; a.CVSS != 8.8 || !a.KEV || !a.Ransomware || a.EPSS != 0.91 || strings.Contains(a.Title, "\u2014") {
		t.Errorf("NVD advisory is wrong: %+v", a)
	}
	if affected["CVE-2026-10 google_chrome"].Platform != "windows" {
		t.Error("a Windows-only flaw was not limited to Windows")
	}
	for cve, why := range map[string]string{
		"CVE-2026-3": "a product Numbat does not track", "CVE-2026-11": "an Android-only flaw",
		"CVE-2026-12": "an entry with no version, which would flag patched installs", "CVE-2026-13": "a rejected CVE",
	} {
		if _, ok := adv[cve]; ok {
			t.Errorf("%s was included, but it is %s", cve, why)
		}
	}
	if affected["CVE-2010-1 google_chrome"].Through != "5.0" {
		t.Error("an old CVE that is known to be exploited should be kept")
	}
}

func TestBuildReportsGapsAndRefusesNothing(t *testing.T) {
	down := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
	d, err := mockFeeds(t, map[string]http.HandlerFunc{"/epss": down}).Build(context.Background())
	if err != nil {
		t.Fatalf("missing EPSS scores should not stop the build: %v", err)
	}
	if last := d.Sources[len(d.Sources)-1]; len(last.Missing) == 0 {
		t.Errorf("the gap was not recorded: %+v", d.Sources)
	}
	for _, essential := range []string{"/kev", "/msrc/cvrf", "/nvd"} {
		if _, err := mockFeeds(t, map[string]http.HandlerFunc{essential: down}).Build(context.Background()); err == nil {
			t.Errorf("a dataset was built without %s", essential)
		}
	}
}

func TestReadRefusesUnsafeDatasets(t *testing.T) {
	ok := func() *Dataset {
		return &Dataset{Schema: SchemaVersion, GeneratedAt: time.Now(), Advisories: []Advisory{{CVE: "CVE-1"}}, Affected: []Affected{{CVE: "CVE-1", Product: "git", Before: "2"}}}
	}
	for name, change := range map[string]func(*Dataset){
		"future format":         func(d *Dataset) { d.Schema++ },
		"empty":                 func(d *Dataset) { d.Affected = nil },
		"no date":               func(d *Dataset) { d.GeneratedAt = time.Time{} },
		"unknown CVE":           func(d *Dataset) { d.Affected[0].CVE = "CVE-2" },
		"matches every version": func(d *Dataset) { d.Affected[0].Before = "" },
	} {
		d := ok()
		change(d)
		var buf bytes.Buffer
		_ = d.Write(&buf)
		if _, err := Read(&buf); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Read(strings.NewReader(`{"schema":2}`)); err == nil {
		t.Error("an uncompressed file was accepted")
	}
}
