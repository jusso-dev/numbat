package vuln

import (
	"cmp"
	"context"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// version is a parsed version number. An empty version means the text held no digits.
type version []int

func compare(a, b version) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var x, y int
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// affected is one range of vulnerable versions, ready to compare.
type affected struct {
	adv                             *store.CVEAdvisory
	from, before, through, hotpatch version
	fix, last                       string // first fixed version and last affected one, as published. Usually one is known.
	platform                        string
}

// covers reports whether an installed version is vulnerable.
func (a *affected) covers(v version, platform string) bool {
	switch {
	case a.platform != "" && a.platform != platform:
		return false
	case len(a.from) > 0 && compare(v, a.from) < 0:
		return false
	case len(a.hotpatch) > 0 && compare(v, a.hotpatch) == 0:
		return false
	case len(a.before) > 0:
		return compare(v, a.before) < 0
	case len(a.through) > 0:
		return compare(v, a.through) <= 0
	}
	return true // an advisory that names no version covers all of them
}

// namedProduct holds advisories for software outside the product catalogue, matched on whole words.
type namedProduct struct {
	name    *regexp.Regexp
	entries []affected
}

// index answers "what affects this product" without reading the database. It is rebuilt when the
// advisories change, not each time an endpoint reports.
type index struct {
	revision   int64
	byProduct  map[string][]affected
	named      []namedProduct
	advisories int
	byCVE      map[string]*store.CVEAdvisory

	distroMu sync.Mutex
	distros  map[string]distroIndex
}

func (e *Engine) currentIndex(ctx context.Context) (*index, error) {
	e.indexMu.Lock()
	defer e.indexMu.Unlock()
	rev := e.store.AdvisoryRevision()
	if e.idx != nil && e.idx.revision == rev {
		return e.idx, nil
	}
	idx, err := e.buildIndex(ctx, rev)
	if err != nil {
		return nil, err
	}
	e.idx = idx
	return idx, nil
}

func (e *Engine) buildIndex(ctx context.Context, rev int64) (*index, error) {
	advisories, err := e.store.ListCVEAdvisories(ctx)
	if err != nil {
		return nil, err
	}
	idx := &index{revision: rev, byProduct: map[string][]affected{}, advisories: len(advisories), distros: map[string]distroIndex{}}
	byCVE := make(map[string]*store.CVEAdvisory, len(advisories))
	idx.byCVE = byCVE

	// Tens of thousands of entries share a few thousand versions, so each one is parsed once.
	parsed := map[string]version{}
	parse := func(s string) version {
		if s == "" {
			return nil
		}
		v, ok := parsed[s]
		if !ok {
			v = splitVersionTokens(s)
			parsed[s] = v
		}
		return v
	}

	named := map[string]*namedProduct{}
	for i := range advisories {
		a := &advisories[i]
		byCVE[a.CVEID] = a
		if a.ProductKey == "" {
			continue // its affected versions are stored separately
		}
		entry := affected{adv: a, before: parse(a.VersionLT), fix: a.FixedVersion, platform: strings.ToLower(a.OSFamily)}
		if strings.HasPrefix(a.ProductKey, "os:") {
			idx.byProduct[a.ProductKey] = append(idx.byProduct[a.ProductKey], entry)
			continue
		}
		if p, _, ok := feeds.Identify(a.ProductKey, "", a.WingetID); ok {
			idx.byProduct[p.Key] = append(idx.byProduct[p.Key], entry)
			continue
		}
		key := strings.ToLower(a.ProductKey)
		if named[key] == nil {
			named[key] = &namedProduct{name: wholeWords(key)}
		}
		named[key].entries = append(named[key].entries, entry)
	}
	for _, n := range named {
		idx.named = append(idx.named, *n)
	}

	err = e.store.EachAffected(ctx, func(r store.AffectedVersion) {
		adv := byCVE[r.CVEID]
		if adv == nil {
			return
		}
		idx.byProduct[r.Product] = append(idx.byProduct[r.Product], affected{
			adv: adv, from: parse(r.From), before: parse(r.Before), through: parse(r.Through), hotpatch: parse(r.Hotpatch),
			fix: r.Before, last: r.Through, platform: r.Platform,
		})
	})
	return idx, err
}

// wholeWords matches a product name inside a longer one, so "git" matches "Git 2.45" but not "Digital".
func wholeWords(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(?:^|[^a-z0-9])` + regexp.QuoteMeta(name) + `(?:$|[^a-z0-9])`)
}

// forSoftware returns the ranges that apply to an installed application, and the version to compare.
func (x *index) forSoftware(name, installed, wingetID string) ([][]affected, string) {
	var sets [][]affected
	if p, v, ok := feeds.Identify(name, installed, wingetID); ok {
		installed = v
		if entries := x.byProduct[p.Key]; len(entries) > 0 {
			sets = append(sets, entries)
		}
	}
	for i := range x.named {
		if x.named[i].name.MatchString(name) {
			sets = append(sets, x.named[i].entries)
		}
	}
	return sets, installed
}

// distroPackage reports whether software came from a Linux distribution's own packages. Distributions fix flaws without
// moving to the vendor's next version, so the vendor's version numbers say nothing about them.
func distroPackage(sw *protocol.SoftwareItem) bool {
	return sw.InstallSource == "dpkg" || sw.InstallSource == "rpm"
}

// softwareIDs are the ways that a finding can refer to some installed software: by its name and version. One about a
// distribution's package uses the source that the package was built from. The source krb5 makes libkrb5-3 and
// libk5crypto3, for example, and neither of them is called krb5. A package can also have a version of its own.
func softwareIDs(sw *protocol.SoftwareItem) []string {
	if _, vendor := vendorName(sw); vendor || !distroPackage(sw) {
		return []string{nameAndVersion(sw.Name, sw.Version)}
	}
	build := sw.Build()
	name := cmp.Or(build.SourceName, sw.Name)
	if kernelPackage(sw.Name, name) {
		if kernelImage(sw.Name, sw.InstallSource == "dpkg") {
			name = linuxKernel
		}
		return []string{nameAndVersion(name, sw.Version)}
	}
	ids := []string{nameAndVersion(name, sw.Version)}
	if build.SourceVersion != "" && build.SourceVersion != sw.Version {
		ids = append(ids, nameAndVersion(name, build.SourceVersion))
	}
	return ids
}

// findingID is the softwareIDs entry for what a finding is about.
func findingID(f *store.VulnFinding) string {
	return nameAndVersion(f.SoftwareName, f.InstalledVersion)
}

// nameAndVersion leaves the epoch out, because the packages made from one source can have different ones.
func nameAndVersion(name, version string) string {
	if epoch, rest, ok := strings.Cut(version, ":"); ok && epoch != "" && strings.Trim(epoch, "0123456789") == "" {
		version = rest
	}
	return strings.ToLower(strings.TrimSpace(name)) + "|" + strings.TrimSpace(version)
}

// vendorPackages are Linux packages that the vendor makes, with its own version numbers, and what the catalogue calls them.
var vendorPackages = map[string]string{
	"google-chrome-stable": "Google Chrome", "microsoft-edge-stable": "Microsoft Edge", "code": "Visual Studio Code", "zoom": "Zoom Workplace",
}

// vendorName returns the catalogue's name for a Linux package if its vendor made it. PostgreSQL and Node.js also come
// from the distributions, and only the vendor's own packages say so in the version.
func vendorName(sw *protocol.SoftwareItem) (string, bool) {
	switch {
	case vendorPackages[sw.Name] != "":
		return vendorPackages[sw.Name], true
	case strings.Trim(strings.TrimPrefix(sw.Name, "postgresql-"), "0123456789") == "" && strings.Contains(sw.Version, "pgdg"):
		return "PostgreSQL", true
	case sw.Name == "nodejs" && strings.Contains(sw.Version, "nodesource"):
		return "Node.js", true
	}
	return "", false
}

// hit is a CVE that applies to one installed product.
type hit struct {
	adv  *store.CVEAdvisory
	fix  string
	last string // last affected version, where no fix is named
	// target and pro are for Linux packages: what to update to, and whether that needs Ubuntu Pro.
	target string
	pro    bool
	own    bool // see linuxPackage
	risk   RealRiskResult
}

// matchVersions finds every CVE affecting an installed version. Software that does not report a version
// cannot be judged, so it matches only advisories that cover every version.
func matchVersions(sets [][]affected, installed, platform string) []hit {
	v := version(splitVersionTokens(installed))
	seen := map[string]int{}
	var hits []hit
	for _, entries := range sets {
		for i := range entries {
			a := &entries[i]
			ranged := len(a.before) > 0 || len(a.through) > 0
			if (len(v) == 0 && ranged) || !a.covers(v, platform) {
				continue
			}
			if at, dup := seen[a.adv.CVEID]; dup {
				// Listed twice, for example for two release branches. The nearest fix is the useful one.
				if h := &hits[at]; a.fix != "" && (h.fix == "" || CompareVersions(a.fix, h.fix) < 0) {
					h.fix = a.fix
				}
				continue
			}
			seen[a.adv.CVEID] = len(hits)
			hits = append(hits, hit{adv: a.adv, fix: a.fix, last: a.last})
		}
	}
	return hits
}

// perProduct is how many findings are kept for one product on one endpoint, besides the ones that always
// are. A PC two months behind on Windows updates is missing over a thousand fixes, but it is one job.
const perProduct = 10

// chooseFindings picks the CVEs to record individually and returns how many were left out. It always keeps
// known exploited CVEs, any already being tracked, and the longest outstanding fix of each kind, because
// compliance deadlines depend on those.
func chooseFindings(hits []hit, tracked func(cve string) bool) (keep []hit, leftOut int) {
	slices.SortFunc(hits, func(a, b hit) int {
		if a.risk.Score != b.risk.Score {
			if a.risk.Score > b.risk.Score {
				return -1
			}
			return 1
		}
		return strings.Compare(b.adv.CVEID, a.adv.CVEID)
	})
	oldest, oldestUrgent := -1, -1
	for i := range hits {
		if oldest < 0 || hits[i].adv.PublishedAt < hits[oldest].adv.PublishedAt {
			oldest = i
		}
		if isUrgent(hits[i].adv) && (oldestUrgent < 0 || hits[i].adv.PublishedAt < hits[oldestUrgent].adv.PublishedAt) {
			oldestUrgent = i
		}
	}
	for i := range hits {
		a := hits[i].adv
		if i < perProduct || i == oldest || i == oldestUrgent || a.InKEV || a.ArtexExploited || tracked(a.CVEID) {
			keep = append(keep, hits[i])
		} else {
			leftOut++
		}
	}
	return keep, leftOut
}

func isUrgent(a *store.CVEAdvisory) bool {
	return a.InKEV || a.ArtexExploited || a.CVSSScore >= 9
}

// highestFix is the version that clears every hit at once. Where a vendor names only the last affected version, that is
// returned as newerThan if it is the higher one, because then no exact version is known to clear them all.
func highestFix(hits []hit) (fix, newerThan string) {
	for _, h := range hits {
		if h.fix != "" && (fix == "" || CompareVersions(h.fix, fix) > 0) {
			fix = h.fix
		}
		if h.fix == "" && h.last != "" && (newerThan == "" || CompareVersions(h.last, newerThan) > 0) {
			newerThan = h.last
		}
	}
	if newerThan != "" && (fix == "" || CompareVersions(newerThan, fix) >= 0) {
		return "", newerThan
	}
	return fix, ""
}
