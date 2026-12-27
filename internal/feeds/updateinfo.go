package feeds

import (
	"cmp"
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

// Amazon and Oracle publish their notices next to their packages, in the format that dnf reads.

// oracleRepos are the repositories that every Oracle Linux installation starts with, and its own kernels. The arm64
// packages have the same versions.
var oracleRepos = map[string][]string{
	"ol:8":  {"OL8/baseos/latest", "OL8/appstream", "OL8/UEKR6", "OL8/UEKR7"},
	"ol:9":  {"OL9/baseos/latest", "OL9/appstream", "OL9/UEKR7", "OL9/UEKR8"},
	"ol:10": {"OL10/baseos/latest", "OL10/appstream", "OL10/UEKR8"},
}

type updateNotice struct {
	Type       string `xml:"type,attr"`
	ID         string `xml:"id"`
	Title      string `xml:"title"`
	Issued     issued `xml:"issued"`
	References []struct {
		Type string `xml:"type,attr"`
		ID   string `xml:"id,attr"`
	} `xml:"references>reference"`
	Collections []struct {
		Module struct {
			Name   string `xml:"name,attr"`
			Stream string `xml:"stream,attr"`
		} `xml:"module"`
		Packages []struct {
			Name    string `xml:"name,attr"`
			Version string `xml:"version,attr"`
			Release string `xml:"release,attr"`
			Epoch   string `xml:"epoch,attr"`
			Arch    string `xml:"arch,attr"`
		} `xml:"package"`
	} `xml:"pkglist>collection"`
}

type issued struct {
	Date string `xml:"date,attr"`
}

// addNotices reads the notices of one repository.
func (l *linuxData) addNotices(release string, r io.Reader) error {
	dec := xml.NewDecoder(r)
	read := 0
	for {
		t, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		start, ok := t.(xml.StartElement)
		if !ok || start.Name.Local != "update" {
			continue
		}
		var n updateNotice
		if err := dec.DecodeElement(&n, &start); err != nil {
			return err
		}
		read++
		l.addNotice(release, &n)
	}
	if read == 0 {
		return errors.New("the list of notices is empty")
	}
	return nil
}

func (l *linuxData) addNotice(release string, n *updateNotice) {
	var cves []string
	for _, ref := range n.References {
		if ref.Type == "cve" && strings.HasPrefix(ref.ID, "CVE-") {
			cves = append(cves, ref.ID)
		}
	}
	if len(cves) == 0 {
		return
	}
	cves = slices.Compact(slices.Sorted(slices.Values(cves)))
	groups := map[[2]string]*DistroFix{}
	for _, c := range n.Collections {
		module := ""
		if c.Module.Name != "" {
			module = c.Module.Name + ":" + c.Module.Stream
		}
		for _, p := range c.Packages {
			// Builds that were certified, or that patch a running system, have an epoch of their own to stop ordinary
			// updates from replacing them. Next to those, every ordinary package would look old.
			if p.Arch == "src" || strings.Contains(p.Release, "fips") || strings.Contains(p.Release, "ksplice") || strings.HasSuffix(p.Name, "-debuginfo") || strings.HasSuffix(p.Name, "-debugsource") {
				continue
			}
			fixed := p.Version + "-" + p.Release
			if p.Epoch != "" && p.Epoch != "0" {
				fixed = p.Epoch + ":" + fixed
			}
			k := [2]string{fixed, module}
			f := groups[k]
			if f == nil {
				f = &DistroFix{Release: release, Advisory: n.ID, CVEs: cves, Fixed: fixed, Module: module}
				groups[k] = f
			}
			if !slices.Contains(f.Packages, p.Name) {
				f.Packages = append(f.Packages, p.Name)
			}
		}
	}
	for _, f := range groups {
		slices.Sort(f.Packages)
		l.fixes = append(l.fixes, *f)
	}
	if len(groups) == 0 {
		return
	}
	for _, id := range cves {
		a := l.cve(id)
		a.Title = cmp.Or(a.Title, clean(strings.TrimSpace(n.Title), 160))
		a.Published = cmp.Or(a.Published, firstDate(n.Issued.Date))
	}
}

// addRepository downloads the notices of one dnf repository.
func (b *Builder) addRepository(ctx context.Context, l *linuxData, release, base string) error {
	var index struct {
		Data []struct {
			Type     string `xml:"type,attr"`
			Location struct {
				Href string `xml:"href,attr"`
			} `xml:"location"`
		} `xml:"data"`
	}
	if err := b.get(ctx, base+"/repodata/repomd.xml", nil, func(r io.Reader) error {
		return xml.NewDecoder(io.LimitReader(r, maxRecord)).Decode(&index)
	}); err != nil {
		return err
	}
	for _, d := range index.Data {
		if d.Type != "updateinfo" {
			continue
		}
		return b.save(ctx, base+"/"+d.Location.Href, func(f *os.File) error {
			z, err := gzip.NewReader(f)
			if err != nil {
				return err
			}
			return l.addNotices(release, io.LimitReader(z, maxDownload))
		})
	}
	return fmt.Errorf("%s has no list of notices", base)
}

// amazon reads the notices for Amazon Linux 2023. A small file says where the current ones are.
func (b *Builder) amazon(ctx context.Context, l *linuxData) error {
	mirror := ""
	if err := b.get(ctx, b.Endpoints.Amazon, nil, func(r io.Reader) error {
		raw, err := io.ReadAll(io.LimitReader(r, 4096))
		mirror, _, _ = strings.Cut(strings.TrimSpace(string(raw)), "\n")
		return err
	}); err != nil {
		return err
	}
	if !sameHost(mirror, b.Endpoints.Amazon) {
		return fmt.Errorf("the list of mirrors names another host: %q", mirror)
	}
	return b.addRepository(ctx, l, "amzn:2023", strings.TrimRight(strings.TrimSpace(mirror), "/"))
}

func (b *Builder) oracle(ctx context.Context, l *linuxData) error {
	for _, release := range []string{"ol:8", "ol:9", "ol:10"} {
		for _, repo := range oracleRepos[release] {
			if err := b.addRepository(ctx, l, release, b.Endpoints.Oracle+"/"+repo+"/x86_64"); err != nil {
				return fmt.Errorf("%s: %w", repo, err)
			}
		}
	}
	return nil
}
