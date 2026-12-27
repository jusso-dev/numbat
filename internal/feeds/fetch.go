package feeds

import (
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Endpoints are the public feeds. They can point at an internal mirror.
type Endpoints struct {
	MSRC string
	NVD  string
	KEV  string
	EPSS string
	// Ubuntu is Canonical's archive of notices, Debian is Debian's security tracker, and OSV holds the Red Hat family.
	Ubuntu string
	Debian string
	OSV    string
	SOFA   string
	// NVDFiles has every CVE of a year in one file. Amazon and Oracle publish notices beside their packages.
	NVDFiles string
	Amazon   string
	Oracle   string
	// Office is where Microsoft says which build of Microsoft 365 Apps fixes what.
	Office string
}

// DefaultEndpoints are the publishers' own addresses.
var DefaultEndpoints = Endpoints{
	MSRC: "https://api.msrc.microsoft.com/cvrf/v3.0",
	NVD:  "https://services.nvd.nist.gov/rest/json/cves/2.0",
	KEV:  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
	EPSS: "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",

	Ubuntu: "https://security-metadata.canonical.com/osv/osv-all.tar.xz",
	Debian: "https://security-tracker.debian.org/tracker/data/json",
	OSV:    "https://osv-vulnerabilities.storage.googleapis.com",
	SOFA:   "https://sofafeed.macadmins.io/v2/macos_data_feed.json",

	NVDFiles: "https://nvd.nist.gov/feeds/json/cve/2.0",
	Amazon:   "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list",
	Oracle:   "https://yum.oracle.com/repo/OracleLinux",
	Office:   "https://learn.microsoft.com/en-us/officeupdates/microsoft365-apps-security-updates",
}

// Hosts lists every computer that the feeds come from, for the people who have to allow them.
func (e Endpoints) Hosts() []string {
	var hosts []string
	for _, address := range []string{e.MSRC, e.Office, e.NVD, e.KEV, e.EPSS, e.Ubuntu, e.Debian, e.OSV, e.SOFA, e.NVDFiles, e.Amazon, e.Oracle} {
		if u, err := url.Parse(address); err == nil && u.Hostname() != "" && !slices.Contains(hosts, u.Hostname()) {
			hosts = append(hosts, u.Hostname())
		}
	}
	return hosts
}

// sameHost reports whether two addresses are on one computer.
func sameHost(a, b string) bool {
	x, errX := url.Parse(strings.TrimSpace(a))
	y, errY := url.Parse(b)
	return errX == nil && errY == nil && x.Host != "" && x.Host == y.Host && x.Scheme == y.Scheme
}

// Builder downloads the feeds and turns them into a Dataset.
type Builder struct {
	Endpoints Endpoints
	HTTP      *http.Client
	NVDKey    string
	// Months is how many monthly Microsoft releases to include.
	Months int
	// Since drops third-party CVEs published earlier, unless they are known to be exploited.
	Since time.Time
	// Wait is the pause between NVD requests. NVD allows 5 requests in 30 seconds without a key.
	Wait time.Duration
	// ToShip leaves out the sources that Numbat may not pass on. Each server downloads those from their publisher.
	ToShip bool
	// EveryLinuxHas are packages to look for in what was read about each Linux release. It is only empty in tests.
	EveryLinuxHas []string
	Log           func(format string, args ...any)
}

// NewBuilder returns a Builder with the publishers' addresses and polite limits.
func NewBuilder(nvdKey string) *Builder {
	wait := 6500 * time.Millisecond
	if nvdKey != "" {
		wait = 700 * time.Millisecond
	}
	return &Builder{
		Endpoints: DefaultEndpoints, HTTP: &http.Client{Timeout: 3 * time.Minute}, NVDKey: nvdKey,
		Months: 24, Since: time.Now().AddDate(-5, 0, 0), Wait: wait, Log: func(string, ...any) {}, EveryLinuxHas: everyLinuxHas,
	}
}

// Build downloads everything. A missing Microsoft month or NVD product is recorded in Sources and the rest
// is kept, because one unavailable page should not cost the whole update.
func (b *Builder) Build(ctx context.Context) (*Dataset, error) {
	d := &Dataset{Schema: SchemaVersion, GeneratedAt: time.Now().UTC().Truncate(time.Second)}
	adv := map[string]*Advisory{}

	kev, kevDate, err := b.kev(ctx)
	if err != nil {
		return nil, fmt.Errorf("CISA KEV: %w", err)
	}
	d.Sources = append(d.Sources, Source{Name: "CISA Known Exploited Vulnerabilities", URL: b.Endpoints.KEV, AsOf: kevDate})

	office := map[string]bool{}
	msrc, err := b.msrc(ctx, d, adv, office)
	if err != nil {
		return nil, fmt.Errorf("Microsoft security updates: %w", err)
	}
	d.Sources = append(d.Sources, msrc, b.office(ctx, d, office))
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// What only affects Microsoft 365 Apps is of no use without a build that fixes it.
	for i := range d.Affected {
		delete(office, d.Affected[i].CVE)
	}
	for cve := range office {
		delete(adv, cve)
	}

	mac, err := b.macOS(ctx, d, adv)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		b.Log("macOS releases are missing: %v", err)
		mac.Missing = []string{"everything"}
	}
	d.Sources = append(d.Sources, mac)

	nvd, err := b.nvd(ctx, d, adv, kev)
	if err != nil {
		return nil, fmt.Errorf("NVD: %w", err)
	}
	d.Sources = append(d.Sources, nvd)

	d.Sources = append(d.Sources, b.linux(ctx, d, adv)...)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	epss, epssDate, err := b.epss(ctx)
	epssSource := Source{Name: "FIRST EPSS", URL: b.Endpoints.EPSS, AsOf: epssDate}
	if err != nil {
		b.Log("EPSS scores are missing: %v", err)
		epssSource.Missing = []string{"all scores"}
	}
	d.Sources = append(d.Sources, epssSource)

	for cve, a := range adv {
		if k, ok := kev[cve]; ok {
			a.KEV, a.KEVDue, a.Ransomware = true, k.DueDate, strings.EqualFold(k.Ransomware, "Known")
		}
		a.EPSS = epss[cve]
		d.Advisories = append(d.Advisories, *a)
	}
	d.tidy()
	return d, d.Validate()
}

type httpError struct {
	status int
	url    string
}

func (e *httpError) Error() string { return fmt.Sprintf("%s returned HTTP %d", e.url, e.status) }

func (b *Builder) get(ctx context.Context, u string, header map[string]string, read func(io.Reader) error) error {
	var last error
	for attempt := range 4 {
		if attempt > 0 {
			// Public feeds and corporate proxies both limit request rates, so each wait is much longer than the last.
			if err := sleep(ctx, time.Duration(attempt*attempt)*b.Wait); err != nil {
				return err
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return err
		}
		// This says nothing about who is asking or what they run.
		req.Header.Set("User-Agent", "vulnerability-feed-client")
		for k, v := range header {
			req.Header.Set(k, v)
		}
		resp, err := b.HTTP.Do(req)
		if err != nil {
			last = err
			continue
		}
		if resp.StatusCode == http.StatusOK {
			err = read(resp.Body)
			_ = resp.Body.Close()
			if err == nil {
				return nil
			}
			last = err
			continue
		}
		_ = resp.Body.Close()
		last = &httpError{resp.StatusCode, u}
		// NVD answers 403 as well as 429 when it is asked too often.
		if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusBadRequest {
			return last
		}
	}
	return last
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func decode(dst any) func(io.Reader) error {
	return func(r io.Reader) error { return json.NewDecoder(io.LimitReader(r, maxDatasetBytes)).Decode(dst) }
}

type kevEntry struct {
	CVE        string `json:"cveID"`
	DueDate    string `json:"dueDate"`
	Ransomware string `json:"knownRansomwareCampaignUse"`
}

func (b *Builder) kev(ctx context.Context) (map[string]kevEntry, string, error) {
	var doc struct {
		Released        string     `json:"dateReleased"`
		Vulnerabilities []kevEntry `json:"vulnerabilities"`
	}
	if err := b.get(ctx, b.Endpoints.KEV, nil, decode(&doc)); err != nil {
		return nil, "", err
	}
	if len(doc.Vulnerabilities) == 0 {
		return nil, "", errors.New("the list is empty")
	}
	out := make(map[string]kevEntry, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		out[v.CVE] = v
	}
	return out, doc.Released, nil
}

func (b *Builder) epss(ctx context.Context) (map[string]float64, string, error) {
	out := map[string]float64{}
	date := ""
	err := b.get(ctx, b.Endpoints.EPSS, nil, func(r io.Reader) error {
		gz, err := gzip.NewReader(r)
		if err != nil {
			return err
		}
		rows := csv.NewReader(gz)
		rows.FieldsPerRecord = -1
		rows.ReuseRecord = true
		for {
			rec, err := rows.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if strings.HasPrefix(rec[0], "#") {
				for _, f := range rec {
					if _, v, ok := strings.Cut(f, "score_date:"); ok {
						date = v
					}
				}
				continue
			}
			if len(rec) >= 2 && strings.HasPrefix(rec[0], "CVE-") {
				out[strings.Clone(rec[0])], _ = strconv.ParseFloat(rec[1], 64)
			}
		}
		if len(out) == 0 {
			return errors.New("the file has no scores")
		}
		return nil
	})
	return out, date, err
}

// --- Microsoft ---

type msrcDoc struct {
	ProductTree struct {
		FullProductName []struct {
			ProductID string `json:"ProductID"`
			Value     string `json:"Value"`
		} `json:"FullProductName"`
	} `json:"ProductTree"`
	Vulnerability []struct {
		CVE   string `json:"CVE"`
		Title struct {
			Value string `json:"Value"`
		} `json:"Title"`
		Threats []struct {
			Type        int `json:"Type"`
			Description struct {
				Value string `json:"Value"`
			} `json:"Description"`
		} `json:"Threats"`
		CVSSScoreSets []struct {
			BaseScore float64 `json:"BaseScore"`
			Vector    string  `json:"Vector"`
		} `json:"CVSSScoreSets"`
		Remediations []struct {
			Type       int      `json:"Type"`
			SubType    string   `json:"SubType"`
			FixedBuild string   `json:"FixedBuild"`
			ProductID  []string `json:"ProductID"`
		} `json:"Remediations"`
		RevisionHistory []struct {
			Date string `json:"Date"`
		} `json:"RevisionHistory"`
	} `json:"Vulnerability"`
}

const (
	msrcThreatExploitStatus = 1
	msrcVendorFix           = 2
)

var (
	msrcClient = regexp.MustCompile(`(?i)^Windows (10|11) Version (\d\dH\d) for `)
	msrcServer = regexp.MustCompile(`^Windows Server (2012 R2|2016|2019|2022|2025)(?: \(Server Core installation\))?$`)
	buildRe    = regexp.MustCompile(`^\d+(\.\d+)+$`)
)

// msrcProduct maps one of Microsoft's product names to a Numbat key.
func msrcProduct(name string) string {
	if m := msrcClient.FindStringSubmatch(name); m != nil {
		return "os:windows_" + m[1] + "_" + strings.ToLower(m[2])
	}
	if m := msrcServer.FindStringSubmatch(name); m != nil {
		return "os:windows_server_" + strings.ReplaceAll(strings.ToLower(m[1]), " ", "_")
	}
	for i := range Products {
		if p := &Products[i]; p.MSRC != nil && p.MSRC.MatchString(name) {
			return p.Key
		}
	}
	return ""
}

// msrc reads Microsoft's monthly releases. It puts the CVEs in office for which they do not say which build of Microsoft 365
// Apps has the fix.
func (b *Builder) msrc(ctx context.Context, d *Dataset, adv map[string]*Advisory, office map[string]bool) (Source, error) {
	src := Source{Name: "Microsoft Security Update Guide", URL: b.Endpoints.MSRC}
	var list struct {
		Value []struct {
			ID      string `json:"ID"`
			Initial string `json:"InitialReleaseDate"`
			Current string `json:"CurrentReleaseDate"`
		} `json:"value"`
	}
	jsonHeader := map[string]string{"Accept": "application/json"}
	if err := b.get(ctx, b.Endpoints.MSRC+"/updates", jsonHeader, decode(&list)); err != nil {
		return src, err
	}
	oldest := time.Now().AddDate(0, -b.Months, 0).Format(time.DateOnly)
	fetched := 0
	for _, u := range list.Value {
		if u.Initial < oldest {
			continue
		}
		b.Log("Microsoft: %s", u.ID)
		var doc msrcDoc
		if err := b.get(ctx, b.Endpoints.MSRC+"/cvrf/"+url.PathEscape(u.ID), jsonHeader, decode(&doc)); err != nil {
			if ctx.Err() != nil {
				return src, ctx.Err()
			}
			b.Log("Microsoft: %s is missing: %v", u.ID, err)
			src.Missing = append(src.Missing, u.ID)
			continue
		}
		fetched++
		src.AsOf = max(src.AsOf, u.Current)
		addMSRC(d, adv, office, &doc, u.Initial)
	}
	if fetched == 0 {
		return src, errors.New("no monthly release could be read")
	}
	return src, nil
}

func addMSRC(d *Dataset, adv map[string]*Advisory, office map[string]bool, doc *msrcDoc, released string) {
	names := make(map[string]string, len(doc.ProductTree.FullProductName))
	for _, p := range doc.ProductTree.FullProductName {
		if key := msrcProduct(p.Value); key != "" {
			names[p.ProductID] = key
		}
	}
	for i := range doc.Vulnerability {
		v := &doc.Vulnerability[i]
		// One product can list a hotpatch and a full update. The full update decides, and the hotpatch
		// build is kept as another way to be patched.
		type fix struct{ full, hotpatch string }
		fixes, branches, elsewhere := map[string]fix{}, map[string][]string{}, false
		for _, r := range v.Remediations {
			if r.Type != msrcVendorFix {
				continue
			}
			if !buildRe.MatchString(r.FixedBuild) {
				elsewhere = elsewhere || slices.ContainsFunc(r.ProductID, func(id string) bool { return names[id] == Office365 })
				continue
			}
			for _, id := range r.ProductID {
				key := names[id]
				if key == "" {
					continue
				}
				build := r.FixedBuild
				if strings.HasPrefix(key, "os:") {
					build = strings.TrimPrefix(strings.TrimPrefix(build, "10.0."), "6.3.")
				} else if key == officeMac {
					build = strings.Join(strings.SplitN(build, ".", 3)[:2], ".") // an app on a Mac only shows these two numbers
				}
				if p := ProductByKey(key); p != nil && (p.OwnBuilds || p.Second > 0) {
					branches[key] = append(branches[key], build)
					continue
				}
				f := fixes[key]
				if strings.Contains(r.SubType, "Hotpatch") {
					f.hotpatch = build
				} else if f.full == "" || lessVersion(build, f.full) {
					// A CVE can be fixed again in a later release. The first fix is the one that counts.
					f.full = build
				}
				fixes[key] = f
			}
		}
		if len(fixes)+len(branches) == 0 && !elsewhere || !strings.HasPrefix(v.CVE, "CVE-") {
			continue
		}
		if elsewhere {
			office[v.CVE] = true
		}
		a := adv[v.CVE]
		if a == nil {
			a = &Advisory{CVE: v.CVE, Title: clean(v.Title.Value, 160), Published: firstDate(released), Source: "Microsoft"}
			for _, rev := range v.RevisionHistory {
				if day := firstDate(rev.Date); day > "2000" && day < a.Published {
					a.Published = day
				}
			}
			adv[v.CVE] = a
		}
		for _, s := range v.CVSSScoreSets {
			if s.BaseScore > a.CVSS {
				a.CVSS, a.Vector = s.BaseScore, baseVector(s.Vector)
			}
		}
		for _, t := range v.Threats {
			if t.Type == msrcThreatExploitStatus && strings.Contains(t.Description.Value, "Exploited:Yes") {
				a.Exploited = true
			}
		}
		for key, f := range fixes {
			if f.full == "" {
				f.full, f.hotpatch = f.hotpatch, ""
			}
			entry := Affected{CVE: v.CVE, Product: key, Before: f.full, Hotpatch: f.hotpatch}
			if !strings.HasPrefix(key, "os:") {
				entry.Platform = "windows"
				switch key {
				case "vscode", "microsoft_edge":
					entry.Platform = ""
				case officeMac:
					entry.Platform = "darwin"
				}
			}
			d.Affected = append(d.Affected, entry)
		}
		for key, builds := range branches {
			d.Affected = append(d.Affected, ProductByKey(key).unfixed(v.CVE, builds)...)
		}
	}
}

// unfixed turns the builds that fix a flaw, one for each branch, into the ranges of builds that have it.
func (p *Product) unfixed(cve string, builds []string) []Affected {
	branch := func(build string) int {
		parts := strings.Split(build, ".")
		if len(parts) < 3 {
			return 0
		}
		n, _ := strconv.Atoi(parts[2])
		if p.Second > 0 {
			return min(1, n/p.Second)
		}
		return n
	}
	// from is the start of what is not in any lower branch.
	from := func(build string, next int) string {
		parts := strings.SplitN(build, ".", 3)
		return parts[0] + "." + parts[1] + "." + strconv.Itoa(next)
	}
	slices.SortFunc(builds, func(a, b string) int {
		if lessVersion(a, b) {
			return -1
		}
		return btoi(lessVersion(b, a))
	})
	var out []Affected
	last := -1
	for _, b := range builds {
		n := branch(b)
		if n == last {
			continue // the first fix in a branch is the one that counts
		}
		a := Affected{CVE: cve, Product: p.Key, Before: b, Platform: "windows"}
		switch {
		case p.Second > 0 && n == 1:
			a.From = from(b, p.Second)
		case p.OwnBuilds && last >= 0:
			a.From = from(b, last+1)
		}
		out = append(out, a)
		last = n
	}
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- NVD ---

type nvdPage struct {
	Total           int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	Status       string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics        map[string][]nvdMetric `json:"metrics"`
	Configurations []struct {
		Operator string    `json:"operator"`
		Nodes    []nvdNode `json:"nodes"`
	} `json:"configurations"`
}

type nvdMetric struct {
	Type string `json:"type"`
	Data struct {
		Score  float64 `json:"baseScore"`
		Vector string  `json:"vectorString"`
	} `json:"cvssData"`
}

type nvdNode struct {
	Matches []struct {
		Vulnerable bool   `json:"vulnerable"`
		Criteria   string `json:"criteria"`
		StartIncl  string `json:"versionStartIncluding"`
		StartExcl  string `json:"versionStartExcluding"`
		EndExcl    string `json:"versionEndExcluding"`
		EndIncl    string `json:"versionEndIncluding"`
	} `json:"cpeMatch"`
}

func (b *Builder) nvd(ctx context.Context, d *Dataset, adv map[string]*Advisory, kev map[string]kevEntry) (Source, error) {
	src := Source{Name: "NIST National Vulnerability Database", URL: b.Endpoints.NVD, AsOf: time.Now().UTC().Format(time.RFC3339)}
	header := map[string]string{}
	if b.NVDKey != "" {
		header["apiKey"] = b.NVDKey
	}
	// Two products can share a CPE, such as Firefox and Firefox ESR, so each name is only asked for once.
	byCPE := map[string][]*Product{}
	var order []string
	for i := range Products {
		for _, c := range Products[i].CPE {
			if byCPE[c] == nil {
				order = append(order, c)
			}
			byCPE[c] = append(byCPE[c], &Products[i])
		}
	}
	if err := b.rateMacOS(ctx, adv, header); err != nil {
		if ctx.Err() != nil {
			return src, ctx.Err()
		}
		b.Log("NVD: ratings for macOS are missing: %v", err)
		src.Missing = append(src.Missing, "apple:macos")
	}
	read := 0
	for i, cpe := range order {
		if i > 0 {
			if err := sleep(ctx, b.Wait); err != nil {
				return src, err
			}
		}
		b.Log("NVD: %s (%d of %d)", cpe, i+1, len(order))
		if err := b.nvdProduct(ctx, d, adv, kev, header, cpe, byCPE[cpe]); err != nil {
			if ctx.Err() != nil {
				return src, ctx.Err()
			}
			var he *httpError
			if errors.As(err, &he) && he.status == http.StatusNotFound {
				continue // NVD has no such name
			}
			b.Log("NVD: %s is missing: %v", cpe, err)
			src.Missing = append(src.Missing, cpe)
			continue
		}
		read++
	}
	if read == 0 {
		return src, errors.New("no product could be read")
	}
	return src, nil
}

func (b *Builder) nvdProduct(ctx context.Context, d *Dataset, adv map[string]*Advisory, kev map[string]kevEntry, header map[string]string, cpe string, products []*Product) error {
	return b.nvdPages(ctx, "cpe:2.3:a:"+cpe, header, func(v *nvdCVE) {
		_, exploited := kev[v.ID]
		if v.Status == "Rejected" || (firstDate(v.Published) < b.Since.Format(time.DateOnly) && !exploited) {
			return
		}
		entries := nvdAffected(v, cpe, products)
		if len(entries) == 0 {
			return
		}
		d.Affected = append(d.Affected, entries...)
		if known := adv[v.ID]; known != nil && known.CVSS == 0 {
			// Microsoft lists the Chromium flaws it fixes in Edge, but does not rate them.
			known.CVSS, known.Vector = v.rating()
		}
		if adv[v.ID] == nil {
			score, vector := v.rating()
			adv[v.ID] = &Advisory{CVE: v.ID, Title: v.title(), Published: firstDate(v.Published), CVSS: score, Vector: vector, Source: "NVD"}
		}
	})
}

const nvdPageSize = 2000

// nvdPages reads everything NVD has about one product.
func (b *Builder) nvdPages(ctx context.Context, cpe string, header map[string]string, each func(*nvdCVE)) error {
	for start := 0; ; start += nvdPageSize {
		q := url.Values{"virtualMatchString": {cpe}, "resultsPerPage": {strconv.Itoa(nvdPageSize)}, "startIndex": {strconv.Itoa(start)}}
		var page nvdPage
		if err := b.get(ctx, b.Endpoints.NVD+"?"+q.Encode(), header, decode(&page)); err != nil {
			return err
		}
		for i := range page.Vulnerabilities {
			each(&page.Vulnerabilities[i].CVE)
		}
		if start+nvdPageSize >= page.Total {
			return nil
		}
		if err := sleep(ctx, b.Wait); err != nil {
			return err
		}
	}
}

func (v *nvdCVE) title() string {
	for _, d := range v.Descriptions {
		if d.Lang == "en" {
			return clean(d.Value, 220)
		}
	}
	return v.ID
}

// baseVector drops the parts of a vector that change over time, such as whether a fix is out.
func baseVector(v string) string {
	if i := strings.Index(v, "/E:"); i > 0 {
		v = v[:i]
	}
	return v
}

// rating prefers NIST's own CVSS 3.1 rating, then the newest rating anyone has given.
func (v *nvdCVE) rating() (score float64, vector string) {
	for _, set := range []string{"cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"} {
		ms := v.Metrics[set]
		if i := slices.IndexFunc(ms, func(m nvdMetric) bool { return m.Type == "Primary" }); i >= 0 {
			return ms[i].Data.Score, baseVector(ms[i].Data.Vector)
		}
		if len(ms) > 0 {
			return ms[0].Data.Score, baseVector(ms[0].Data.Vector)
		}
	}
	return 0, ""
}

// cpeParts splits a CPE 2.3 name, where a colon inside a field is escaped with a backslash.
func cpeParts(s string) []string {
	var parts []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			cur.WriteByte(s[i])
			i++
			cur.WriteByte(s[i])
		case s[i] == ':':
			parts = append(parts, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(s[i])
		}
	}
	return append(parts, cur.String())
}

var cpePlatforms = map[string]string{
	"windows": "windows", "macos": "darwin", "mac_os": "darwin", "mac_os_x": "darwin", "linux": "linux", "linux_kernel": "linux",
	"android": "other", "iphone_os": "other", "ipados": "other", "ios": "other", "chrome_os": "other",
}

func nvdAffected(v *nvdCVE, cpe string, products []*Product) []Affected {
	var out []Affected
	for _, c := range v.Configurations {
		// "Chrome, running on Android" is an AND of two nodes. The second one names the platform.
		platforms := map[string]bool{}
		if c.Operator == "AND" {
			for _, n := range c.Nodes {
				for _, m := range n.Matches {
					if p := cpeParts(m.Criteria); !m.Vulnerable && len(p) > 4 && p[2] == "o" {
						platforms[cpePlatforms[p[4]]] = true
					}
				}
			}
		}
		for _, n := range c.Nodes {
			for _, m := range n.Matches {
				p := cpeParts(m.Criteria)
				if !m.Vulnerable || len(p) < 11 || p[3]+":"+p[4] != cpe {
					continue
				}
				a := Affected{CVE: v.ID, From: m.StartIncl, Before: m.EndExcl, Through: m.EndIncl}
				if a.From == "" && m.StartExcl != "" {
					a.From = justAbove(m.StartExcl)
				}
				if a.Before == "" && a.Through == "" {
					// Either one exact version, or "every version", which would flag even a patched install.
					if p[5] == "*" || p[5] == "-" {
						continue
					}
					a.From, a.Through = unescape(p[5]), unescape(p[5])
				}
				target := cpePlatforms[p[10]]
				if target == "other" {
					continue
				}
				want := []string{target}
				if target == "" && len(platforms) > 0 {
					want = nil
					for _, os := range []string{"windows", "darwin", "linux"} {
						if platforms[os] {
							want = append(want, os)
						}
					}
					if platforms[""] || len(want) == 3 {
						want = []string{""}
					}
				}
				for _, product := range products {
					if !product.matchesEdition(p[8], p[9]) {
						continue
					}
					for _, os := range want {
						e := a
						e.Product, e.Platform = product.Key, os
						out = append(out, e)
					}
				}
			}
		}
	}
	return out
}

// justAbove turns "after this version" into a first affected version. Versions compare part by part, and a missing part
// counts as zero, so this is above the version itself and below any real one that follows it.
func justAbove(v string) string { return unescape(v) + ".0.0.0.1" }

func (p *Product) matchesEdition(language, edition string) bool {
	unset := func(s string) bool { return s == "*" || s == "-" || s == "" }
	if p.Edition == "" {
		// Unlabelled entries, and labels that do not mark a separate release line.
		return unset(edition) || (edition != "esr" && edition != "lts" && edition != "classic")
	}
	return edition == p.Edition || language == p.Edition || (unset(edition) && p.Edition != "esr")
}

func unescape(s string) string { return strings.ReplaceAll(s, `\`, "") }

func firstDate(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

var (
	tagRe   = regexp.MustCompile(`<[^>]+>`)
	spaceRe = regexp.MustCompile(`\s+`)
)

// clean turns feed text into one plain line. Feed text is shown in the UI and in reports, so markup goes.
func clean(s string, limit int) string {
	s = strings.TrimSpace(spaceRe.ReplaceAllString(html.UnescapeString(tagRe.ReplaceAllString(s, " ")), " "))
	s = strings.NewReplacer("\u2014", "-", "\u2013", "-").Replace(s)
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	cut := string(r[:limit])
	if i := strings.LastIndexByte(cut, ' '); i > limit/2 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,;:") + "..."
}

func lessVersion(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m < n
		}
	}
	return len(x) < len(y)
}
