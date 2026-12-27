package vuln

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

const (
	settingFeedSync   = "cve_feed_last_sync"
	settingFeedMode   = "cve_feed_mode"
	settingFeedSource = "cve_feed_sources"

	feedModeSample   = "sample"
	feedModeBuiltIn  = "built_in"
	feedModeImported = "imported"
	feedModeOnline   = "online"
)

// StaleAfter is how old vulnerability data can be before Numbat warns about it. The Essential Eight expects
// scanners to use an up-to-date database.
const StaleAfter = 7 * 24 * time.Hour

// builtInDataset ships inside the server, so an isolated installation has real coverage from the start.
//
//go:embed dataset.json.gz
var builtInDataset []byte

// ErrSampleEstate is returned when real feeds are requested for the sample estate.
var ErrSampleEstate = errors.New("the sample estate uses sample advisories, so there is nothing to download")

// ErrSyncRunning means the data is already being replaced.
var ErrSyncRunning = errors.New("the vulnerability data is already being updated")

// SyncStatus describes the latest time the data was replaced, by a download or from a file.
type SyncStatus struct {
	FromFile bool `json:"from_file"`
	// Checking is set when the data stays as it is, and only the endpoints are checked again.
	Checking   bool      `json:"checking,omitempty"`
	Running    bool      `json:"running"`
	Step       string    `json:"step,omitempty"`
	StartedAt  time.Time `json:"started_at,omitzero"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	Error      string    `json:"error,omitempty"`
}

// SyncState returns how the latest update is going.
func (e *Engine) SyncState() SyncStatus {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	return e.sync
}

func (e *Engine) step(format string, args ...any) {
	e.syncMu.Lock()
	e.sync.Step = fmt.Sprintf(format, args...)
	e.syncMu.Unlock()
}

// LoadBuiltIn installs the dataset that ships with this version, unless a newer one is already in use.
func (e *Engine) LoadBuiltIn(ctx context.Context) error {
	d, err := feeds.Read(bytes.NewReader(builtInDataset))
	if err != nil {
		return fmt.Errorf("built-in vulnerability dataset: %w", err)
	}
	if raw, ok, err := e.store.GetSetting(ctx, settingFeedSync); err != nil {
		return err
	} else if have, err := time.Parse(time.RFC3339, raw); ok && err == nil && !d.GeneratedAt.After(have) {
		return nil
	}
	return e.install(ctx, d, feedModeBuiltIn)
}

// ReadDataset checks a file made by numbat-feeds. An older file than the one in use is refused, because it would hide
// vulnerabilities that are already known.
func (e *Engine) ReadDataset(ctx context.Context, r io.Reader) (*feeds.Dataset, error) {
	if e.sample {
		return nil, ErrSampleEstate
	}
	d, err := feeds.Read(r)
	if err != nil {
		return nil, err
	}
	if d.GeneratedAt.After(time.Now().Add(24 * time.Hour)) {
		return nil, errors.New("the dataset is dated in the future")
	}
	if raw, ok, _ := e.store.GetSetting(ctx, settingFeedSync); ok {
		if have, err := time.Parse(time.RFC3339, raw); err == nil && d.GeneratedAt.Before(have) {
			return nil, fmt.Errorf("this dataset is from %s, and Numbat already has one from %s", when.Date(d.GeneratedAt), when.Date(have))
		}
	}
	return d, nil
}

// StartImport puts a dataset into use in the background, then re-assesses the estate. That can take longer than a
// browser waits. done is called with the outcome.
func (e *Engine) StartImport(ctx context.Context, d *feeds.Dataset, done func(error)) error {
	return e.inBackground(SyncStatus{FromFile: true}, func() error {
		return e.use(ctx, d, feedModeImported)
	}, done)
}

// StartOnlineSync downloads the public feeds in the background, then re-assesses the estate. Whole feeds
// are fetched for a fixed product list, so the requests say nothing about what is installed here. done is
// called with the outcome.
func (e *Engine) StartOnlineSync(ctx context.Context, done func(*feeds.Dataset, error)) error {
	if e.sample {
		return ErrSampleEstate
	}
	var d *feeds.Dataset
	return e.inBackground(SyncStatus{}, func() (err error) {
		d, err = e.syncOnline(ctx)
		return err
	}, func(err error) {
		if done != nil {
			done(d, err)
		}
	})
}

// StartCheck checks every endpoint against the data already in use. done is called with how many vulnerabilities are open.
func (e *Engine) StartCheck(ctx context.Context, done func(int, error)) error {
	matched := 0
	return e.inBackground(SyncStatus{Checking: true, Step: "Checking every endpoint"}, func() (err error) {
		matched, err = e.EvaluateEstate(ctx)
		return err
	}, func(err error) { done(matched, err) })
}

// inBackground runs one update or check at a time.
func (e *Engine) inBackground(as SyncStatus, work func() error, done func(error)) error {
	e.syncMu.Lock()
	if e.sync.Running {
		e.syncMu.Unlock()
		return ErrSyncRunning
	}
	if as.Step == "" {
		as.Step = "Starting"
	}
	as.Running, as.StartedAt = true, time.Now().UTC()
	e.sync = as
	e.syncMu.Unlock()

	go func() {
		err := work()
		e.syncMu.Lock()
		e.sync.Running, e.sync.Step, e.sync.FinishedAt = false, "", time.Now().UTC()
		if err != nil {
			e.sync.Error = err.Error()
		}
		e.syncMu.Unlock()
		if done != nil {
			done(err)
		}
	}()
	return nil
}

func (e *Engine) use(ctx context.Context, d *feeds.Dataset, mode string) error {
	e.step("Saving")
	if err := e.install(ctx, d, mode); err != nil {
		return err
	}
	e.step("Checking every endpoint")
	_, err := e.EvaluateEstate(ctx)
	return err
}

func (e *Engine) syncOnline(ctx context.Context) (*feeds.Dataset, error) {
	b := *e.builder
	b.Log = e.step
	d, err := b.Build(ctx)
	if err != nil {
		return nil, err
	}
	return d, e.use(ctx, d, feedModeOnline)
}

// MissingSources lists the parts of the vulnerability data that the latest download could not get.
func (e *Engine) MissingSources(ctx context.Context) ([]string, error) {
	raw, ok, err := e.store.GetSetting(ctx, settingFeedSource)
	if err != nil || !ok {
		return nil, err
	}
	var sources []feeds.Source
	if err := json.Unmarshal([]byte(raw), &sources); err != nil {
		return nil, err
	}
	var missing []string
	for _, s := range sources {
		switch {
		case slices.Contains(s.Missing, "everything"):
			missing = append(missing, s.Name)
		case len(s.Missing) > 0:
			missing = append(missing, fmt.Sprintf("%s (%s)", s.Name, strings.Join(s.Missing, ", ")))
		}
	}
	return missing, nil
}

// OfficeUnchecked counts the endpoints with Microsoft 365 Apps, if the vulnerability data has nothing about that.
func (e *Engine) OfficeUnchecked(ctx context.Context) (int, error) {
	idx, err := e.currentIndex(ctx)
	if err != nil || len(idx.byProduct[feeds.Office365]) > 0 || e.sample {
		return 0, err
	}
	devices, err := e.store.ListDevices(ctx, true)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range devices {
		if slices.ContainsFunc(devices[i].Software, func(sw protocol.SoftwareItem) bool {
			p, _, known := feeds.Identify(sw.Name, sw.Version, sw.WingetID)
			return known && p.Key == feeds.Office365
		}) {
			n++
		}
	}
	return n, nil
}

// FeedAge returns how old the vulnerability data is.
func (e *Engine) FeedAge(ctx context.Context, now time.Time) (time.Duration, bool) {
	raw, ok, err := e.store.GetSetting(ctx, settingFeedSync)
	if err != nil || !ok {
		return 0, false
	}
	at, err := time.Parse(time.RFC3339, raw)
	return now.Sub(at), err == nil
}

func (e *Engine) install(ctx context.Context, d *feeds.Dataset, mode string) error {
	now := time.Now().UTC()
	advisories := make([]store.CVEAdvisory, 0, len(d.Advisories))
	for _, a := range d.Advisories {
		advisories = append(advisories, store.CVEAdvisory{
			CVEID: a.CVE, Title: a.Title, CVSSScore: a.CVSS, CVSSVector: a.Vector, Severity: severityFor(a.CVSS), InKEV: a.KEV, KEVDueDate: a.KEVDue,
			EPSSScore: a.EPSS, ArtexExploited: a.Exploited, Ransomware: a.Ransomware, Source: a.Source, PublishedAt: a.Published, UpdatedAt: now,
		})
	}
	ranges := make([]store.AffectedVersion, 0, len(d.Affected))
	for _, a := range d.Affected {
		ranges = append(ranges, store.AffectedVersion{CVEID: a.CVE, Product: a.Product, From: a.From, Before: a.Before, Through: a.Through, Hotpatch: a.Hotpatch, Platform: a.Platform})
	}
	byRelease := map[string][]feeds.DistroFix{}
	for _, f := range d.Linux {
		byRelease[f.Release] = append(byRelease[f.Release], f)
	}
	distros := make(map[string][]byte, len(byRelease))
	for release, fixes := range byRelease {
		raw, err := json.Marshal(fixes)
		if err != nil {
			return err
		}
		distros[release] = raw
	}
	return e.store.ReplaceDataset(ctx, advisories, ranges, distros, store.DatasetSource{
		AsOf: d.GeneratedAt.UTC().Format(time.RFC3339), KeepProducts: d.Incomplete(), KeepReleases: d.Incomplete() || d.Omits(), Keep: d.LeftOutProducts(),
	}, map[string]string{
		settingFeedSync:   d.GeneratedAt.UTC().Format(time.RFC3339),
		settingFeedMode:   mode,
		settingFeedSource: mustJSON(d.Sources),
	})
}

func severityFor(cvss float64) string {
	switch {
	case cvss >= 9:
		return "critical"
	case cvss >= 7:
		return "high"
	case cvss >= 4:
		return "medium"
	}
	return "low"
}
