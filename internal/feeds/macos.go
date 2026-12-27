package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

// macOS reads which flaws each release of macOS fixed, from the SOFA project of the Mac Admins community. Apple
// publishes the same for people to read, and only since September 2026 for programs.
func (b *Builder) macOS(ctx context.Context, d *Dataset, adv map[string]*Advisory) (Source, error) {
	src := Source{Name: "SOFA, from the Mac Admins community", URL: b.Endpoints.SOFA}
	var feed struct {
		LastCheck  string `json:"LastCheck"`
		OSVersions []struct {
			SecurityReleases []struct {
				Version   string                     `json:"ProductVersion"`
				Date      string                     `json:"ReleaseDate"`
				CVEs      map[string]json.RawMessage `json:"CVEs"`
				Exploited []string                   `json:"ActivelyExploitedCVEs"`
			} `json:"SecurityReleases"`
		} `json:"OSVersions"`
	}
	if err := b.get(ctx, b.Endpoints.SOFA, nil, decode(&feed)); err != nil {
		return src, err
	}
	src.AsOf = feed.LastCheck
	found := 0
	for _, version := range feed.OSVersions {
		for _, r := range version.SecurityReleases {
			major, minor, ok := strings.Cut(r.Version, ".")
			if !ok || minor == "0" {
				continue // what the first release fixed was only ever in an older macOS
			}
			for id := range r.CVEs {
				if !strings.HasPrefix(id, "CVE-") {
					continue
				}
				found++
				d.Affected = append(d.Affected, Affected{CVE: id, Product: "os:macos_" + major, Before: r.Version, Platform: "darwin"})
				if adv[id] == nil {
					adv[id] = &Advisory{CVE: id, Title: "A flaw that macOS " + r.Version + " fixes", Published: firstDate(r.Date), Source: "Apple"}
				}
			}
			for _, id := range r.Exploited {
				if adv[id] != nil {
					adv[id].Exploited = true
				}
			}
		}
	}
	if found == 0 {
		return src, errors.New("the list is empty")
	}
	return src, nil
}

// rateMacOS adds NVD's rating and description to the flaws in macOS, which Apple does not rate.
func (b *Builder) rateMacOS(ctx context.Context, adv map[string]*Advisory, header map[string]string) error {
	return b.nvdPages(ctx, "cpe:2.3:o:apple:macos", header, func(v *nvdCVE) {
		a := adv[v.ID]
		if a == nil || a.Source != "Apple" || v.Status == "Rejected" {
			return
		}
		if a.CVSS == 0 {
			a.CVSS, a.Vector = v.rating()
		}
		if t := v.title(); t != v.ID {
			a.Title = t
		}
	})
}
