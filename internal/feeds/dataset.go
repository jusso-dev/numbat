package feeds

import (
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// SchemaVersion changes when an older Numbat could misread a dataset.
const SchemaVersion = 2

// maxDatasetBytes bounds a decompressed dataset, so a hostile file cannot exhaust memory.
const maxDatasetBytes = 512 << 20

// Dataset is everything Numbat needs to assess an estate without the internet.
type Dataset struct {
	Schema      int        `json:"schema"`
	GeneratedAt time.Time  `json:"generated_at"`
	Sources     []Source   `json:"sources"`
	Advisories  []Advisory `json:"advisories"`
	Affected    []Affected `json:"affected"`
	// Linux holds the fixes that distributions have made to their own packages.
	Linux []DistroFix `json:"linux,omitempty"`
}

// Source records where data came from and how fresh it was.
type Source struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	AsOf string `json:"as_of"`
	// Missing lists parts that could not be fetched, so gaps are visible rather than silent.
	Missing []string `json:"missing,omitempty"`
	// Omitted is set when the source is not in this file, because its licence is not one that Numbat can pass it on under.
	Omitted bool `json:"omitted,omitempty"`
}

// Advisory is one CVE.
type Advisory struct {
	CVE       string  `json:"cve"`
	Title     string  `json:"title"`
	Published string  `json:"published"` // YYYY-MM-DD
	CVSS      float64 `json:"cvss,omitempty"`
	// Vector is the CVSS vector behind the score. It says how the flaw is reached, and what an attacker needs first.
	Vector     string  `json:"vector,omitempty"`
	EPSS       float64 `json:"epss,omitempty"`
	KEV        bool    `json:"kev,omitempty"`
	KEVDue     string  `json:"kev_due,omitempty"`
	Ransomware bool    `json:"ransomware,omitempty"`
	// Exploited is set when the vendor reports attacks, even if CISA has not listed the CVE.
	Exploited bool   `json:"exploited,omitempty"`
	Source    string `json:"source"`
}

// Affected says which versions of a product a CVE affects.
type Affected struct {
	CVE     string `json:"cve"`
	Product string `json:"product"` // a Product key, or an operating system release key such as os:windows_11_24h2
	From    string `json:"from,omitempty"`
	// Before is the first fixed version. Through is the last affected one, used when no fix is named.
	Before  string `json:"before,omitempty"`
	Through string `json:"through,omitempty"`
	// Hotpatch is a lower build that also contains the fix, for Windows devices that install hotpatches.
	Hotpatch string `json:"hotpatch,omitempty"`
	// Platform limits the entry to windows, darwin or linux.
	Platform string `json:"platform,omitempty"`
}

// Omits reports whether some distributions were left out on purpose. What a server already has for them is then kept.
func (d *Dataset) Omits() bool {
	return slices.ContainsFunc(d.Sources, func(s Source) bool { return s.Omitted })
}

// LeftOutProducts are the applications that were left out on purpose. What a server already has about them is then kept.
func (d *Dataset) LeftOutProducts() []string {
	if slices.ContainsFunc(d.Sources, func(s Source) bool { return s.Omitted && s.Name == officeNotes }) {
		return []string{Office365}
	}
	return nil
}

// Incomplete reports whether part of the data could not be fetched. What a server already has of it is then kept.
func (d *Dataset) Incomplete() bool {
	return slices.ContainsFunc(d.Sources, func(s Source) bool { return len(s.Missing) > 0 })
}

// tidy sorts and removes duplicates, so the same inputs always give the same file.
func (d *Dataset) tidy() {
	slices.SortFunc(d.Advisories, func(a, b Advisory) int { return strings.Compare(a.CVE, b.CVE) })
	d.Advisories = slices.CompactFunc(d.Advisories, func(a, b Advisory) bool { return a.CVE == b.CVE })
	slices.SortFunc(d.Affected, func(a, b Affected) int {
		for _, c := range []int{
			strings.Compare(a.Product, b.Product), strings.Compare(a.CVE, b.CVE), strings.Compare(a.From, b.From),
			strings.Compare(a.Before, b.Before), strings.Compare(a.Through, b.Through), strings.Compare(a.Platform, b.Platform),
		} {
			if c != 0 {
				return c
			}
		}
		return strings.Compare(a.Hotpatch, b.Hotpatch)
	})
	d.Affected = slices.Compact(d.Affected)
	slices.SortFunc(d.Linux, func(a, b DistroFix) int {
		return cmp.Or(strings.Compare(a.Release, b.Release), strings.Compare(a.Advisory, b.Advisory), strings.Compare(a.Fixed, b.Fixed), slices.Compare(a.Packages, b.Packages), slices.Compare(a.CVEs, b.CVEs))
	})
}

// Validate rejects a dataset that would leave Numbat blind or that this version cannot read.
func (d *Dataset) Validate() error {
	switch {
	case d.Schema != SchemaVersion:
		return fmt.Errorf("this dataset uses format %d, and this version of Numbat reads format %d", d.Schema, SchemaVersion)
	case len(d.Advisories) == 0 || len(d.Affected) == 0:
		return errors.New("the dataset is empty")
	case d.GeneratedAt.IsZero():
		return errors.New("the dataset has no date")
	}
	known := make(map[string]bool, len(d.Advisories))
	for i := range d.Advisories {
		known[d.Advisories[i].CVE] = true
	}
	for i := range d.Affected {
		a := &d.Affected[i]
		if !known[a.CVE] {
			return fmt.Errorf("%s has affected versions but no details", a.CVE)
		}
		if a.Product == "" || (a.Before == "" && a.Through == "") {
			return fmt.Errorf("%s has an entry that would match every version of %q", a.CVE, a.Product)
		}
	}
	for i := range d.Linux {
		f := &d.Linux[i]
		if f.Release == "" || f.Fixed == "" || len(f.Packages) == 0 || len(f.CVEs) == 0 {
			return fmt.Errorf("the Linux fix %s is incomplete", f.Advisory)
		}
		for _, id := range f.CVEs {
			if !known[id] {
				return fmt.Errorf("%s is fixed in %s, but has no details", id, f.Release)
			}
		}
	}
	return nil
}

// Write saves the dataset as compressed JSON.
func (d *Dataset) Write(w io.Writer) error {
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(gz).Encode(d); err != nil {
		return err
	}
	return gz.Close()
}

// Read loads and validates a dataset written by Write.
func Read(r io.Reader) (*Dataset, error) {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("not a Numbat dataset: %w", err)
	}
	limited := &io.LimitedReader{R: gz, N: maxDatasetBytes + 1}
	var d Dataset
	if err := json.NewDecoder(limited).Decode(&d); err != nil {
		if limited.N <= 0 {
			return nil, errors.New("the dataset is too large")
		}
		return nil, fmt.Errorf("read dataset: %w", err)
	}
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return &d, nil
}
