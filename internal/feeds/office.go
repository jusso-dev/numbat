package feeds

import (
	"context"
	"fmt"
	"html"
	"io"
	"regexp"
	"strings"
	"time"
)

const (
	// Office365 is Microsoft 365 Apps, and the editions of Office that get the same updates.
	Office365 = "m365_apps"
	officeMac = "office_mac"

	officeNotes = "Microsoft 365 Apps release notes"
)

// maxPage bounds a web page. The one about Office is under half a megabyte.
const maxPage = 16 << 20

var (
	officeDay = regexp.MustCompile(`(?s)<h2[^>]*>\s*([A-Z][a-z]+ \d{1,2}, \d{4})\s*</h2>`)
	// officeBuild leaves out the volume licensed editions. They have fewer features, so fewer flaws, and their own builds in the
	// security updates.
	officeBuild = regexp.MustCompile(`(?m)^([^:\n]*): Version \d+ \(Build (\d+\.\d+)\b([^)\n]*)\)`)
	officeCVE   = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
	lineBreak   = regexp.MustCompile(`<br\s*/?>|</p>|</li>`)
	anyTag      = regexp.MustCompile(`<[^>]*>`)
)

// officeRelease is one day on which Microsoft released security updates for Office: a build for each channel, and what they fix.
type officeRelease struct {
	day    time.Time
	builds []string
	cves   []string
}

// readOffice reads Microsoft's release notes for security updates to Office, newest first.
func readOffice(page string) []officeRelease {
	var out []officeRelease
	days := officeDay.FindAllStringSubmatchIndex(page, -1)
	for i, at := range days {
		end := len(page)
		if i+1 < len(days) {
			end = days[i+1][0]
		}
		day, err := time.Parse("January 2, 2006", page[at[2]:at[3]])
		if err != nil {
			continue
		}
		body := page[at[1]:end]
		r := officeRelease{day: day, cves: officeCVE.FindAllString(body, -1)}
		text := html.UnescapeString(anyTag.ReplaceAllString(lineBreak.ReplaceAllString(body, "\n"), ""))
		for _, m := range officeBuild.FindAllStringSubmatch(text, -1) {
			if !strings.Contains(m[1], "LTSC") && !strings.Contains(m[1], "Volume Licensed") && !strings.Contains(m[3], "rolled back") {
				r.builds = append(r.builds, "16.0."+m[2])
			}
		}
		if len(r.builds) > 0 && len(r.cves) > 0 {
			out = append(out, r)
		}
	}
	return out
}

// office finds out which builds of Microsoft 365 Apps have these flaws. A flaw that is not on the page yet is left out,
// because nothing says what fixes it.
func (b *Builder) office(ctx context.Context, d *Dataset, cves map[string]bool) Source {
	src := Source{Name: officeNotes, URL: b.Endpoints.Office}
	if b.ToShip {
		src.Omitted = true // the terms of the site do not say that others may pass it on
		return src
	}
	fail := func(why string, args ...any) Source {
		b.Log("Microsoft 365 Apps: "+why, args...)
		src.Missing = []string{"everything"}
		return src
	}
	var page []byte
	err := b.get(ctx, b.Endpoints.Office, nil, func(r io.Reader) (err error) {
		page, err = io.ReadAll(io.LimitReader(r, maxPage))
		return err
	})
	if err != nil {
		return fail("the release notes are missing: %v", err)
	}
	releases := readOffice(string(page))
	p, found := ProductByKey(Office365), map[string]bool{}
	for i := len(releases) - 1; i >= 0; i-- { // the first fix is the one that counts
		r := &releases[i]
		src.AsOf = r.day.Format(time.DateOnly)
		for _, cve := range r.cves {
			if cves[cve] && !found[cve] {
				found[cve] = true
				d.Affected = append(d.Affected, p.unfixed(cve, append([]string(nil), r.builds...))...)
			}
		}
	}
	// Nearly all of them are there. If not, the page has changed, and what was understood of it cannot be trusted.
	if len(found)*4 < len(cves)*3 {
		d.Affected = without(d.Affected, Office365)
		return fail("%s", fmt.Sprintf("the release notes only have %d of %d flaws, so they were not understood", len(found), len(cves)))
	}
	if n := len(cves) - len(found); n > 0 {
		b.Log("Microsoft 365 Apps: %d of %d flaws are not in the release notes yet", n, len(cves))
	}
	return src
}

func without(list []Affected, product string) []Affected {
	kept := list[:0]
	for _, a := range list {
		if a.Product != product {
			kept = append(kept, a)
		}
	}
	return kept
}
