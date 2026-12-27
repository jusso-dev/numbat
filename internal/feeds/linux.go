package feeds

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/ulikunitz/xz"
)

// DistroFix says which version of some packages fixes some CVEs, in one release of a Linux distribution. Distributions
// fix flaws in the version they shipped, so the vendor's own version numbers say nothing about them.
type DistroFix struct {
	// Release is the distribution and its version, such as ubuntu:24.04 or rhel:9.
	Release string `json:"r"`
	// Advisory is the distribution's own number for the fix, such as USN-7057-1.
	Advisory string   `json:"id"`
	CVEs     []string `json:"c"`
	// Packages are source packages for Debian, Ubuntu and Azure Linux, and the packages themselves for the others.
	Packages []string `json:"p"`
	Fixed    string   `json:"v"`
	// Module limits a fix to one stream of a Red Hat module, such as postgresql:15. A few notices cover two, with a space
	// between them.
	Module string `json:"m,omitempty"`
	// Pro is set when the fix is only in Ubuntu Pro.
	Pro bool `json:"pro,omitempty"`
}

// LinuxReleases are the ones that still get free security updates. Older ones are reported as unsupported.
var LinuxReleases = map[string]bool{
	"ubuntu:22.04": true, "ubuntu:24.04": true, "ubuntu:26.04": true, "debian:12": true, "debian:13": true,
	"rhel:8": true, "rhel:9": true, "rhel:10": true, "rocky:8": true, "rocky:9": true, "rocky:10": true, "alma:8": true, "alma:9": true, "alma:10": true,
	"ol:8": true, "ol:9": true, "ol:10": true, "sles:15.7": true, "sles:16.0": true, "sles:16.1": true, "leap:16.0": true, "leap:16.1": true, "azl:3": true, "amzn:2023": true,
}

// LinuxRelease turns an operating system release such as os:ubuntu_24.04 into the name its fixes are kept under. It is
// empty for a release that nothing here covers.
func LinuxRelease(key string) string {
	name := strings.Replace(strings.TrimPrefix(key, "os:"), "_", ":", 1)
	if LinuxReleases[name] {
		return name
	}
	return ""
}

var debianNames = map[string]string{"bookworm": "debian:12", "trixie": "debian:13"}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvRecord struct {
	ID        string        `json:"id"`
	Summary   string        `json:"summary"`
	Details   string        `json:"details"`
	Published string        `json:"published"`
	Withdrawn string        `json:"withdrawn"`
	Upstream  []string      `json:"upstream"`
	Severity  []osvSeverity `json:"severity"`
	Affected  []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
		// Specific is where SUSE lists the version of each package that it built, by name. Ubuntu has a list with the same
		// name in another form, which is not needed.
		Specific struct {
			Binaries []map[string]string `json:"binaries"`
		} `json:"ecosystem_specific"`
		Database struct {
			Map struct {
				CVEs []struct {
					ID       string        `json:"id"`
					Severity []osvSeverity `json:"severity"`
				} `json:"cves"`
			} `json:"cves_map"`
		} `json:"database_specific"`
	} `json:"affected"`
}

// releaseOf turns an OSV ecosystem into a release that Numbat assesses, or "" for any other.
func releaseOf(ecosystem string) (release string, pro bool) {
	name, rest, _ := strings.Cut(ecosystem, ":")
	major := func(s string) string { m, _, _ := strings.Cut(s, "."); return m }
	switch name {
	case "Ubuntu":
		if v, ok := strings.CutPrefix(rest, "Pro:"); ok {
			rest, pro = v, true
		}
		version, lts, _ := strings.Cut(rest, ":")
		if lts == "LTS" {
			release = "ubuntu:" + version
		}
	case "Red Hat":
		// Extended support has its own ecosystems, such as rhel_eus:9.6, which only paying customers get.
		if v, ok := strings.CutPrefix(rest, "enterprise_linux:"); ok {
			version, _, _ := strings.Cut(v, ":")
			release = "rhel:" + major(version)
		}
	case "Rocky Linux":
		release = "rocky:" + major(rest)
	case "AlmaLinux":
		release = "alma:" + major(rest)
	case "Azure Linux":
		release = "azl:" + major(rest)
	case "openSUSE":
		release = strings.Replace(rest, "Leap ", "leap:", 1)
	case "SUSE":
		if m := suseProduct.FindStringSubmatch(rest); m != nil {
			release = "sles:" + strings.Replace(m[1], " SP", ".", 1)
		}
	}
	if !LinuxReleases[release] {
		return "", false
	}
	return release, pro
}

// suseProduct matches SUSE Linux Enterprise Server, its modules and its extensions. Each module of a service pack has its
// own name. Long Term Service Pack Support, which ends in -LTSS, is a subscription.
var suseProduct = regexp.MustCompile(`^(?:Linux Enterprise|Package Hub|Real Time Module)\b.* (\d+(?: SP|\.)\d+)$`)

// linuxData collects fixes, and what is known about the CVEs in them.
type linuxData struct {
	fixes []DistroFix
	cves  map[string]*Advisory
	// described holds the CVEs whose title says what the flaw is. The others have the title of a notice.
	described map[string]bool
	seen      map[string]bool // notices, because SUSE and openSUSE both list the ones they share
}

func newLinuxData() *linuxData {
	return &linuxData{cves: map[string]*Advisory{}, described: map[string]bool{}, seen: map[string]bool{}}
}

func (l *linuxData) cve(id string) *Advisory {
	a := l.cves[id]
	if a == nil {
		a = &Advisory{CVE: id}
		l.cves[id] = a
	}
	return a
}

func (a *Advisory) rate(severity []osvSeverity) {
	for _, s := range severity {
		if score, ok := BaseScore(s.Score); ok && a.Vector == "" {
			a.CVSS, a.Vector = score, baseVector(s.Score)
		}
	}
}

var moduleRe = regexp.MustCompile(`[A-Za-z0-9][A-Za-z0-9_.+-]*:[A-Za-z0-9][A-Za-z0-9_.+-]*`)

// add reads one record: a security notice with fixes in it, or Ubuntu's description of a CVE.
func (l *linuxData) add(raw []byte) error {
	var r osvRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return err
	}
	// Livepatch notices give the version from which a running kernel can be patched, not one that has the fix. Rocky's RXSA
	// notices are for kernels outside its standard repositories.
	if r.Withdrawn != "" || strings.HasPrefix(r.ID, "LSN-") || strings.HasPrefix(r.ID, "RXSA-") || l.seen[r.ID] {
		return nil
	}
	l.seen[r.ID] = true
	if id, ok := strings.CutPrefix(r.ID, "UBUNTU-CVE-"); ok {
		a := l.cve("CVE-" + id)
		a.Published = firstDate(r.Published)
		a.Title, l.described[a.CVE] = clean(r.Details, 160), true
		a.rate(r.Severity)
		return nil
	}
	var all []string
	for _, u := range r.Upstream {
		if u = strings.TrimPrefix(u, "UBUNTU-"); strings.HasPrefix(u, "CVE-") {
			all = append(all, u)
		}
	}
	type key struct {
		release, fixed string
		pro            bool
		cves           string
	}
	groups := map[key]*DistroFix{}
	for i := range r.Affected {
		p := &r.Affected[i]
		release, pro := releaseOf(p.Package.Ecosystem)
		if release == "" || strings.HasSuffix(p.Package.Name, "-debuginfo") || strings.HasSuffix(p.Package.Name, "-debugsource") {
			continue
		}
		cves := all
		if listed := p.Database.Map.CVEs; len(listed) > 0 {
			cves = nil
			for _, c := range listed {
				if strings.HasPrefix(c.ID, "CVE-") {
					cves = append(cves, c.ID)
					l.cve(c.ID).rate(c.Severity)
				}
			}
		}
		fixed := ""
		for _, rg := range p.Ranges {
			for _, e := range rg.Events {
				fixed = cmp.Or(fixed, strings.TrimPrefix(e.Fixed, "0:")) // an epoch of zero is left out, as people write it
			}
		}
		if fixed == "" || fixed == "0" || len(cves) == 0 {
			continue
		}
		cves = slices.Compact(slices.Sorted(slices.Values(cves)))
		builds := map[string]string{p.Package.Name: fixed}
		if suse := strings.HasPrefix(release, "sles:") || strings.HasPrefix(release, "leap:"); suse && len(p.Specific.Binaries) > 0 {
			builds = map[string]string{}
			for _, b := range p.Specific.Binaries {
				maps.Copy(builds, b)
			}
		}
		for name, fixed := range builds {
			if strings.HasSuffix(name, "-debuginfo") || strings.HasSuffix(name, "-debugsource") {
				continue
			}
			k := key{release, fixed, pro, strings.Join(cves, " ")}
			f := groups[k]
			if f == nil {
				f = &DistroFix{Release: release, Advisory: r.ID, CVEs: cves, Fixed: fixed, Pro: pro}
				// A module has several streams side by side, each with its own fix. Only the summary says which this is.
				if strings.Contains(fixed, ".module+") || strings.Contains(fixed, ".module_") {
					if f.Module = strings.Join(moduleRe.FindAllString(r.Summary, -1), " "); f.Module == "" {
						continue
					}
				}
				groups[k] = f
			}
			if !slices.Contains(f.Packages, name) {
				f.Packages = append(f.Packages, name)
			}
		}
	}
	for _, f := range groups {
		slices.Sort(f.Packages)
		l.fixes = append(l.fixes, *f)
		for _, id := range f.CVEs {
			a := l.cve(id)
			if strings.HasPrefix(r.ID, "AZL-") && !l.described[id] {
				a.Title, l.described[id] = clean(r.Details, 160), true // each of these is about one flaw
			}
			if a.Title == "" {
				a.Title = clean(strings.TrimPrefix(r.Summary, "Red Hat Security Advisory: "), 160)
			}
			if a.Published == "" {
				a.Published = firstDate(r.Published)
			}
			// The rating of a notice is that of its worst flaw, so it only stands in for a CVE with none of its own.
			if a.Vector == "" {
				a.rate(r.Severity)
			}
		}
	}
	return nil
}

// Debian marks the versions it fixes in a stable release, such as 3.0.15-1~deb12u1.
var debianStable = regexp.MustCompile(`deb1[0-9]u[0-9]`)

// debianUpdate reports whether a fix came as an update to a stable release. The kernel is the exception to the marking:
// stable releases get new versions of it, such as 6.1.76-1.
func debianUpdate(pkg, fixed string) bool {
	return debianStable.MatchString(fixed) || (pkg == "linux" && fixed != "" && fixed != "0")
}

// addDebian reads Debian's security tracker, which lists every CVE in every package.
func (l *linuxData) addDebian(file *os.File) error {
	dec := json.NewDecoder(bufio.NewReaderSize(file, 1<<20))
	if _, err := dec.Token(); err != nil {
		return err
	}
	type key struct{ release, pkg, fixed string }
	groups := map[key][]string{}
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return err
		}
		var cves map[string]struct {
			Description string `json:"description"`
			Releases    map[string]struct {
				Status string `json:"status"`
				Fixed  string `json:"fixed_version"`
			} `json:"releases"`
		}
		if err := dec.Decode(&cves); err != nil {
			return err
		}
		for id, c := range cves {
			if !strings.HasPrefix(id, "CVE-") {
				continue
			}
			for codename, rel := range c.Releases {
				// Most fixes were in the release from the start. The rest came as an update, and only those can be missing.
				if release := debianNames[codename]; release != "" && rel.Status == "resolved" && debianUpdate(fmt.Sprint(name), rel.Fixed) {
					k := key{release, fmt.Sprint(name), rel.Fixed}
					groups[k] = append(groups[k], id)
					if a := l.cve(id); !l.described[id] && c.Description != "" {
						a.Title, l.described[id] = clean(c.Description, 160), true
					}
				}
			}
		}
	}
	for k, cves := range groups {
		slices.Sort(cves)
		l.fixes = append(l.fixes, DistroFix{Release: k.release, CVEs: cves, Packages: []string{k.pkg}, Fixed: k.fixed})
	}
	return nil
}

// addZip reads a zip of OSV records.
func (l *linuxData) addZip(file *os.File) error {
	about, err := file.Stat()
	if err != nil {
		return err
	}
	z, err := zip.NewReader(file, about.Size())
	if err != nil {
		return err
	}
	for _, f := range z.File {
		if !strings.HasSuffix(f.Name, ".json") {
			continue
		}
		body, err := f.Open()
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(body, maxRecord))
		_ = body.Close()
		if err != nil {
			return err
		}
		if err := l.add(raw); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	return nil
}

// addUbuntu reads Canonical's archive, a compressed tar of notices and CVEs.
func (l *linuxData) addUbuntu(file *os.File) error {
	x, err := xz.NewReader(bufio.NewReaderSize(file, 1<<20))
	if err != nil {
		return err
	}
	t := tar.NewReader(x)
	read := 0
	for {
		h, err := t.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if !strings.HasSuffix(h.Name, ".json") {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(t, maxRecord))
		if err != nil {
			return err
		}
		if err := l.add(raw); err != nil {
			return fmt.Errorf("%s: %w", h.Name, err)
		}
		read++
	}
	if read == 0 {
		return errors.New("the archive is empty")
	}
	return nil
}

const (
	maxDownload = 512 << 20
	maxRecord   = 32 << 20
)

// save downloads a large file to disk. Reading one takes longer than the publisher would wait.
func (b *Builder) save(ctx context.Context, url string, read func(*os.File) error) error {
	tmp, err := os.CreateTemp("", "numbat-feed-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	slow := *b
	client := *b.HTTP
	client.Timeout = 15 * time.Minute
	slow.HTTP = &client
	if err := slow.get(ctx, url, nil, func(r io.Reader) error {
		if err := tmp.Truncate(0); err != nil {
			return err
		}
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return err
		}
		n, err := io.Copy(tmp, io.LimitReader(r, maxDownload))
		if err == nil && n == maxDownload {
			return errors.New("the file is too large")
		}
		return err
	}); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	return read(tmp)
}

// everyLinuxHas are packages that have had flaws in every release there is. The names are those of the source or of the
// package, whichever the notices use.
var everyLinuxHas = []string{"glibc", "openssl", "openssl-3", "linux", "kernel", "kernel-core", "kernel-default"}

// sourceOf says where the fixes for each distribution come from.
var sourceOf = map[string]string{
	"ubuntu": "Ubuntu security notices", "debian": "Debian security tracker", "rhel": "Red Hat security advisories", "rocky": "Rocky Linux security advisories", "alma": "AlmaLinux security advisories",
	"sles": "SUSE security notices", "leap": "openSUSE security notices", "azl": "Azure Linux vulnerability data", "amzn": "Amazon Linux security notices", "ol": "Oracle Linux errata",
}

// dropUnread removes the releases that have no fix for anything that every Linux system has, and says that they are
// missing. A publisher can change its format, and a list that was not understood would make everything look patched.
func (l *linuxData) dropUnread(sources []Source, everyLinuxHas []string) {
	if len(everyLinuxHas) == 0 {
		return
	}
	read := map[string]bool{}
	for i := range l.fixes {
		f := &l.fixes[i]
		read[f.Release] = read[f.Release] || slices.ContainsFunc(f.Packages, func(p string) bool { return slices.Contains(everyLinuxHas, p) })
	}
	l.fixes = slices.DeleteFunc(l.fixes, func(f DistroFix) bool { return !read[f.Release] })
	for _, release := range slices.Sorted(maps.Keys(LinuxReleases)) {
		family, _, _ := strings.Cut(release, ":")
		for i := range sources {
			if s := &sources[i]; s.Name == sourceOf[family] && !read[release] && !s.Omitted && !slices.Contains(s.Missing, "everything") {
				s.Missing = append(s.Missing, release)
			}
		}
	}
}

func (b *Builder) linux(ctx context.Context, d *Dataset, adv map[string]*Advisory) []Source {
	l := newLinuxData()
	file := func(url string, read func(*os.File) error) func() error {
		return func() error { return b.save(ctx, url, read) }
	}
	osv := func(name string) string { return b.Endpoints.OSV + "/" + name + "/all.zip" }
	var sources []Source
	for _, s := range []struct {
		name, url string
		read      func() error
		// ships is set for the licences that let Numbat pass the data on. Ubuntu's asks for the same licence in return.
		// Oracle's is marked as its copyright, and nothing says what Amazon's or Debian's is.
		ships bool
	}{
		{"Ubuntu security notices", b.Endpoints.Ubuntu, file(b.Endpoints.Ubuntu, l.addUbuntu), false},
		{"Debian security tracker", b.Endpoints.Debian, file(b.Endpoints.Debian, l.addDebian), false},
		{"Red Hat security advisories", osv("Red%20Hat"), file(osv("Red%20Hat"), l.addZip), true},
		{"Rocky Linux security advisories", osv("Rocky%20Linux"), file(osv("Rocky%20Linux"), l.addZip), true},
		{"AlmaLinux security advisories", osv("AlmaLinux"), file(osv("AlmaLinux"), l.addZip), true},
		{"SUSE security notices", osv("SUSE"), file(osv("SUSE"), l.addZip), true},
		{"openSUSE security notices", osv("openSUSE"), file(osv("openSUSE"), l.addZip), true},
		{"Azure Linux vulnerability data", osv("Azure%20Linux"), file(osv("Azure%20Linux"), l.addZip), true},
		{"Amazon Linux security notices", b.Endpoints.Amazon, func() error { return b.amazon(ctx, l) }, false},
		{"Oracle Linux errata", b.Endpoints.Oracle, func() error { return b.oracle(ctx, l) }, false},
	} {
		if ctx.Err() != nil {
			return sources
		}
		if b.ToShip && !s.ships {
			sources = append(sources, Source{Name: s.name, URL: s.url, Omitted: true})
			continue
		}
		b.Log("%s", s.name)
		src := Source{Name: s.name, URL: s.url, AsOf: d.GeneratedAt.Format(time.RFC3339)}
		before := len(l.fixes)
		if err := s.read(); err != nil {
			b.Log("%s are missing: %v", s.name, err)
			l.fixes = l.fixes[:before] // half a list would say that the rest is fixed
			src.Missing = []string{"everything"}
		}
		sources = append(sources, src)
	}
	l.dropUnread(sources, b.EveryLinuxHas)
	nvd := Source{Name: "NVD ratings for Linux", URL: b.Endpoints.NVDFiles, AsOf: d.GeneratedAt.Format(time.RFC3339), Missing: b.describe(ctx, l)}
	sources = append(sources, nvd)

	d.Linux = l.fixes
	for i := range d.Linux {
		for _, id := range d.Linux[i].CVEs {
			if a := adv[id]; a != nil {
				if a.CVSS == 0 {
					a.CVSS, a.Vector = l.cves[id].CVSS, l.cves[id].Vector
				}
				continue
			}
			a := *l.cves[id]
			a.Source = "Linux distributions"
			adv[id] = &a
		}
	}
	return sources
}
