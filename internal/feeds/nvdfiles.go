package feeds

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
)

// Most distributions say which flaws they fixed, and not how bad each one is. NVD publishes a file for each year that does.

// worthAFile is how many flaws of one year have to be without a rating before its file, of up to 30 MB, is downloaded.
const worthAFile = 20

// describe adds ratings and descriptions from NVD to the CVEs that have none. It returns the years that it could not get.
func (b *Builder) describe(ctx context.Context, l *linuxData) (missing []string) {
	need := map[string]int{}
	for i := range l.fixes {
		for _, id := range l.fixes[i].CVEs {
			if a := l.cves[id]; a.Vector == "" && len(id) > 8 {
				need[id[4:8]]++
			}
		}
	}
	for _, year := range slices.Sorted(maps.Keys(need)) {
		if need[year] < worthAFile || ctx.Err() != nil {
			continue
		}
		b.Log("NVD ratings for %s", year)
		if err := b.save(ctx, fmt.Sprintf("%s/nvdcve-2.0-%s.json.gz", b.Endpoints.NVDFiles, year), l.addNVD); err != nil {
			b.Log("the NVD ratings for %s are missing: %v", year, err)
			missing = append(missing, year)
		}
	}
	return missing
}

// addNVD reads a year of NVD. It is far too big to hold in memory at once.
func (l *linuxData) addNVD(file *os.File) error {
	z, err := gzip.NewReader(bufio.NewReaderSize(file, 1<<20))
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bufio.NewReaderSize(z, 1<<20))
	for {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if t == "vulnerabilities" {
			break
		}
	}
	if _, err := dec.Token(); err != nil { // the start of the list
		return err
	}
	for dec.More() {
		var item struct {
			CVE nvdCVE `json:"cve"`
		}
		if err := dec.Decode(&item); err != nil {
			return err
		}
		a := l.cves[item.CVE.ID]
		if a == nil || strings.EqualFold(item.CVE.Status, "Rejected") {
			continue
		}
		if a.Vector == "" {
			a.CVSS, a.Vector = item.CVE.rating()
		}
		if !l.described[item.CVE.ID] {
			a.Title, l.described[item.CVE.ID] = clean(item.CVE.title(), 160), true
		}
		if a.Published == "" {
			a.Published = firstDate(item.CVE.Published)
		}
	}
	return nil
}
