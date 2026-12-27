package vuln

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/osinfo"
	"github.com/jusso-dev/numbat/internal/store"
)

// distroIndex holds one release's fixes by package, and the date of the data.
type distroIndex struct {
	fixes map[string][]*feeds.DistroFix
	asOf  time.Time
}

// distro loads the fixes for one release the first time an endpoint needs them.
func (e *Engine) distro(ctx context.Context, idx *index, release string) (distroIndex, error) {
	var none distroIndex
	idx.distroMu.Lock()
	defer idx.distroMu.Unlock()
	if d, ok := idx.distros[release]; ok {
		return d, nil
	}
	raw, asOf, err := e.store.DistroFixes(ctx, release)
	if err != nil {
		return none, err
	}
	var fixes []feeds.DistroFix
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &fixes); err != nil {
			return none, fmt.Errorf("read the fixes for %s: %w", release, err)
		}
	}
	d := distroIndex{fixes: map[string][]*feeds.DistroFix{}}
	d.asOf, _ = time.Parse(time.RFC3339, asOf)
	for i := range fixes {
		for _, p := range fixes[i].Packages {
			d.fixes[p] = append(d.fixes[p], &fixes[i])
		}
	}
	idx.distros[release] = d
	return d, nil
}

// of returns the fixes listed under any of some names.
func (d distroIndex) of(names []string) []*feeds.DistroFix {
	if len(names) == 1 {
		return d.fixes[names[0]]
	}
	var all []*feeds.DistroFix
	for _, n := range names {
		all = append(all, d.fixes[n]...)
	}
	return all
}

const linuxKernel = "Linux kernel"

// linuxPackage is what one source package has installed on an endpoint. A source such as openssl makes several packages,
// which are updated together, so they count as one.
type linuxPackage struct {
	name    string
	version string
	// own is set while the version is one that only some of the packages use. perl-Errno 1.30 is a part of perl 5.32.1.
	own  bool
	hits []hit
	at   map[string]int // where each CVE is in hits
	// restart is set when the fixed kernel is installed, but an older one is still running.
	restart bool
}

// waitingUpdates counts the packages that have a security update waiting. An update is critical when it fixes a flaw that
// is used in attacks or is rated critical. One that needs Ubuntu Pro is left out, because it is not there to install.
func waitingUpdates(packages []*linuxPackage) (waiting, critical int) {
	for _, p := range packages {
		free := slices.DeleteFunc(slices.Clone(p.hits), func(h hit) bool { return h.pro })
		if len(free) == 0 {
			continue
		}
		waiting++
		if slices.ContainsFunc(free, func(h hit) bool { return h.adv.InKEV || h.adv.CVSSScore >= 9 }) {
			critical++
		}
	}
	return waiting, critical
}

// judgeLinux finds what is missing from the packages that a distribution made. The answer is nil when there are no fixes to
// judge them by.
func (e *Engine) judgeLinux(ctx context.Context, idx *index, dev *store.Device, release string) ([]*linuxPackage, error) {
	fixes, err := e.distro(ctx, idx, release)
	if err != nil || len(fixes.fixes) == 0 {
		return nil, err
	}
	family, _, _ := strings.Cut(release, ":")
	deb := family == "ubuntu" || family == "debian"
	compare := compareRPM
	if deb {
		compare = compareDeb
	}
	found := map[string]*linuxPackage{}
	newestKernel := map[string]string{} // by package, because some systems have two kinds of kernel
	runningKernel := ""
	for i := range dev.Software {
		sw := &dev.Software[i]
		if !distroPackage(sw) {
			continue
		}
		if _, vendor := vendorName(sw); vendor {
			continue
		}
		build := sw.Build()
		source, version, lookup := cmp.Or(build.SourceName, sw.Name), sw.Version, sw.Name
		if deb {
			// Notices for Debian and Ubuntu name the source package, whose version can differ from the package's own.
			version, lookup = cmp.Or(build.SourceVersion, sw.Version), source
		}
		name := source
		own := !deb && build.SourceVersion != ""
		names := []string{lookup}
		switch family {
		case "rocky":
			// Rocky's notices often name only the source, and not the packages made from it. That is safe to use for the
			// ones that share its version.
			if build.SourceName != "" && build.SourceVersion == "" {
				names = append(names, build.SourceName)
			}
		case "azl":
			// Azure Linux's are about the source.
			version, names, own = cmp.Or(build.SourceVersion, sw.Version), []string{source}, false
		}
		if family == "azl" || family == "sles" || family == "leap" {
			_, version = splitEpoch(version) // theirs have none
		}
		if kernelPackage(sw.Name, source) {
			if !kernelImage(sw.Name, deb) {
				continue // headers and tools do not run
			}
			if deb {
				// The signed copy has its own source, and on Debian a version of its own: 6.1.76+1 for 6.1.76-1.
				version, lookup = sw.Version, strings.Replace(lookup, "linux-signed", "linux", 1)
				if family == "debian" {
					lookup = "linux"
				}
				names = []string{lookup}
			}
			kind := sw.Name
			if deb {
				kind = "" // each one has its own name
			}
			if have := newestKernel[kind]; have == "" || compare(version, have) > 0 {
				newestKernel[kind] = version
			}
			if !kernelRuns(sw.Name, version, dev.OSBuild, family) {
				continue // an old kernel that is not running is only taking up space
			}
			name, runningKernel = linuxKernel, kind
		}
		for _, f := range fixes.of(names) {
			fixed := f.Fixed
			if family == "rocky" {
				fixed = wholeEpoch(version, fixed)
			}
			if family == "ol" && name == linuxKernel && kernelLine(fixed) != kernelLine(version) {
				continue
			}
			if !sameModule(f.Module, build.Module) || compare(version, fixed) >= 0 {
				continue
			}
			p := found[name]
			if p == nil {
				p = &linuxPackage{name: name, version: version, own: own, at: map[string]int{}}
				found[name] = p
			}
			if (p.own && !own) || (p.own == own && compare(version, p.version) < 0) {
				p.version, p.own = version, own
			}
			for _, cve := range f.CVEs {
				p.add(idx.byCVE[cve], hit{fix: fixed, pro: f.Pro, own: own}, compare)
			}
		}
	}
	out := make([]*linuxPackage, 0, len(found))
	for _, p := range found {
		if len(p.hits) == 0 {
			continue
		}
		if p.name == linuxKernel {
			p.restart = !slices.ContainsFunc(p.hits, func(h hit) bool { return compare(newestKernel[runningKernel], h.fix) < 0 })
		}
		// One update brings every fix, so each finding says to go to the newest. Ubuntu Pro is a separate decision.
		highest := map[bool]string{}
		for _, h := range p.hits {
			if h.own == p.own && (highest[h.pro] == "" || compare(h.fix, highest[h.pro]) > 0) {
				highest[h.pro] = h.fix
			}
		}
		for i := range p.hits {
			h := &p.hits[i]
			if h.pro && highest[false] != "" && compare(highest[false], h.fix) >= 0 {
				h.pro = false // a free update has since gone past the version that Ubuntu Pro had first
			}
			h.target = cmp.Or(highest[h.pro], h.fix)
			if h.own != p.own {
				h.fix = h.target // so that it is comparable with the version that is shown
			}
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b *linuxPackage) int { return cmp.Compare(a.name, b.name) })
	return out, nil
}

// add records a CVE once, with the nearest fix. A free fix is better than one in Ubuntu Pro, and one with the version
// numbers of the source is better than one that only a few of its packages use.
func (p *linuxPackage) add(adv *store.CVEAdvisory, found hit, compare func(a, b string) int) {
	if adv == nil {
		return
	}
	found.adv = adv
	i, seen := p.at[adv.CVEID]
	if !seen {
		p.at[adv.CVEID] = len(p.hits)
		p.hits = append(p.hits, found)
		return
	}
	h := &p.hits[i]
	switch {
	case h.own != found.own:
		if h.own {
			*h = found
		}
	case h.pro != found.pro:
		if h.pro {
			*h = found
		}
	case compare(found.fix, h.fix) < 0:
		*h = found
	}
}

// sameModule reports whether a fix is for the module stream that a package came from. Neither has one for most packages.
func sameModule(fix, installed string) bool {
	stream := moduleStream(installed)
	return fix == stream || (stream != "" && slices.Contains(strings.Fields(fix), stream))
}

// moduleStream shortens a label such as postgresql:15:8090020231114:a75119d5 to the part that notices use.
func moduleStream(label string) string {
	parts := strings.SplitN(label, ":", 3)
	if len(parts) < 2 {
		return ""
	}
	return parts[0] + ":" + parts[1]
}

// packageTools are what each distribution installs updates with, and the command that installs them all.
var packageTools = map[string]struct{ name, updateAll string }{
	"ubuntu": {"apt", "sudo apt update && sudo apt upgrade"},
	"debian": {"apt", "sudo apt update && sudo apt upgrade"},
	"rhel":   {"dnf", "sudo dnf upgrade --refresh"},
	"rocky":  {"dnf", "sudo dnf upgrade --refresh"},
	"alma":   {"dnf", "sudo dnf upgrade --refresh"},
	"ol":     {"dnf", "sudo dnf upgrade --refresh"},
	"sles":   {"zypper", "sudo zypper refresh && sudo zypper update"},
	"leap":   {"zypper", "sudo zypper refresh && sudo zypper update"},
	"azl":    {"tdnf", "sudo tdnf upgrade --refresh"},
	// Without this, Amazon Linux stays on the release that it was installed with.
	"amzn": {"dnf and --releasever=latest", "sudo dnf upgrade --releasever=latest"},
}

// UpdateCommand installs every update on an endpoint. It is empty when Numbat does not know how.
func UpdateCommand(dev *store.Device) string {
	family, _, _ := strings.Cut(feeds.LinuxRelease(osinfo.Identify(dev.OSHost()).Key), ":")
	return packageTools[family].updateAll
}

// restartHint is how a finding says that the update is already there.
const restartHint = "A kernel with the fix is installed, but this endpoint still runs the old one. Restart it."

func linuxHint(p *linuxPackage, h *hit, release string, total int) string {
	family, _, _ := strings.Cut(release, ":")
	tool := packageTools[family].name
	switch {
	case p.restart:
		return restartHint
	case h.pro:
		return fmt.Sprintf("Update %s to %s or later. This fix is only in Ubuntu Pro, which is a subscription.", p.name, h.target)
	}
	hint := fmt.Sprintf("Update %s to %s or later with %s", p.name, h.target, tool)
	if p.name == linuxKernel {
		hint += ", then restart"
	}
	if total > 1 {
		return hint + fmt.Sprintf(". This fixes %d known vulnerabilities.", total)
	}
	return hint + "."
}
