package vuln

import (
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/osinfo"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// SovereignFeedBundle is a small checksummed list of advisories, for adding your own or a partner's to
// Numbat by hand. The full vulnerability dataset is a feeds.Dataset.
type SovereignFeedBundle struct {
	SchemaVersion string              `json:"schema_version"`
	ExportedAt    time.Time           `json:"exported_at"`
	Source        string              `json:"source"`
	Count         int                 `json:"count"`
	Advisories    []store.CVEAdvisory `json:"advisories"`
	SHA256        string              `json:"sha256"`
}

// sampleAdvisories are the hand-picked advisories behind the sample estate. Production uses the dataset.
//
//go:embed sovereign_cves.json
var sampleAdvisories []byte

// Engine matches endpoint inventories against the vulnerability dataset, scores the risk of each finding and
// tracks its deadline.
type Engine struct {
	store   *store.Store
	builder *feeds.Builder
	sample  bool

	indexMu sync.Mutex
	idx     *index

	syncMu sync.Mutex
	sync   SyncStatus
}

// HealthCounter represents one of the 6 Zero-Trust Estate Health Counters on the executive command desk.
type HealthCounter struct {
	Key        string `json:"key"`
	Label      string `json:"label"`
	ScorePct   int    `json:"score_pct"`
	Status     string `json:"status"` // healthy, warning, critical
	Passing    int    `json:"passing"`
	Total      int    `json:"total"`
	Summary    string `json:"summary"`
	ActionHint string `json:"action_hint"`
}

// EstateHealth summarises health counters and overdue fixes across the estate.
type EstateHealth struct {
	OverallScorePct int `json:"overall_score_pct"`
	// ScoreKnown is false while no endpoint has said anything to work a score out from. The score is not 0 then.
	ScoreKnown           bool `json:"score_known"`
	TotalDevices         int  `json:"total_devices"`
	AutoHealOptInDevices int  `json:"auto_heal_opt_in_devices"`
	// Unchecked lists the endpoints whose system could not be checked for vulnerabilities.
	Unchecked       []string        `json:"unchecked,omitempty"`
	OpenFindings    int             `json:"open_findings"`
	ExtremeFindings int             `json:"extreme_findings"`
	HighFindings    int             `json:"high_findings"`
	KEVFindings     int             `json:"kev_findings"` // attackers are known to use them, in CISA's list or another source
	ArtexFindings   int             `json:"artex_findings"`
	Overdue48hSLA   int             `json:"overdue_48h_sla"`
	Overdue14dSLA   int             `json:"overdue_14d_sla"`
	DueSoonSLA      int             `json:"due_soon_sla"`
	Counters        []HealthCounter `json:"counters"`
	CalculatedAt    time.Time       `json:"calculated_at"`
}

// NewEngine constructs a vulnerability and real-risk Engine.
func NewEngine(st *store.Store) *Engine {
	return &Engine{store: st, builder: feeds.NewBuilder("")}
}

// SetBuilder replaces the feed downloader, for a private mirror, an NVD key or tests.
func (e *Engine) SetBuilder(b *feeds.Builder) {
	e.builder = b
}

// LoadBundledFeeds loads the sample advisories that go with the sample estate.
func (e *Engine) LoadBundledFeeds(ctx context.Context) (int, error) {
	var advisories []store.CVEAdvisory
	if err := json.Unmarshal(sampleAdvisories, &advisories); err != nil {
		return 0, fmt.Errorf("parse sample advisories: %w", err)
	}
	now := time.Now().UTC()
	for _, a := range advisories {
		a.UpdatedAt = now
		if err := e.store.UpsertCVEAdvisory(ctx, a); err != nil {
			return 0, err
		}
	}
	e.sample = true
	return len(advisories), e.store.SetSettings(ctx, map[string]string{
		settingFeedSync: now.Format(time.RFC3339),
		settingFeedMode: feedModeSample,
	})
}

// ExportFeedBundle packages all cached advisories into a SHA-256 checksummed air-gap bundle.
func (e *Engine) ExportFeedBundle(ctx context.Context) (*SovereignFeedBundle, error) {
	all, err := e.store.ListCVEAdvisories(ctx)
	if err != nil {
		return nil, err
	}
	// Advisories from the dataset are left out. They are megabytes, and "numbat-feeds" makes a fresh copy.
	advisories := make([]store.CVEAdvisory, 0, 64)
	for _, a := range all {
		if a.ProductKey != "" {
			advisories = append(advisories, a)
		}
	}
	raw, err := json.Marshal(advisories)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return &SovereignFeedBundle{
		SchemaVersion: "1.0",
		ExportedAt:    time.Now().UTC(),
		Source:        "numbat-cache",
		Count:         len(advisories),
		Advisories:    advisories,
		SHA256:        hex.EncodeToString(sum[:]),
	}, nil
}

// ImportFeedBundle validates an offline air-gapped advisory bundle (including optional SHA-256 digest),
// saves its advisories, and immediately re-evaluates the estate. It leaves out CVEs that the vulnerability data has, and
// returns which they were.
func (e *Engine) ImportFeedBundle(ctx context.Context, bundle *SovereignFeedBundle) (imported, matched int, known []string, err error) {
	if bundle == nil || len(bundle.Advisories) == 0 {
		return 0, 0, nil, fmt.Errorf("feed bundle contains no advisories")
	}
	if bundle.SHA256 != "" {
		raw, err := json.Marshal(bundle.Advisories)
		if err != nil {
			return 0, 0, nil, err
		}
		sum := sha256.Sum256(raw)
		actual := hex.EncodeToString(sum[:])
		if !strings.EqualFold(actual, strings.TrimSpace(bundle.SHA256)) {
			return 0, 0, nil, fmt.Errorf("feed bundle SHA-256 verification failed: expected %s, got %s", bundle.SHA256, actual)
		}
	}

	now := time.Now().UTC()
	advisories := slices.Clone(bundle.Advisories)
	for i := range advisories {
		a := &advisories[i]
		a.CVEID = strings.ToUpper(strings.TrimSpace(a.CVEID))
		if a.CVEID == "" || a.ProductKey == "" || a.Title == "" {
			return 0, 0, nil, fmt.Errorf("advisory %d has no cve_id, product_key or title, so nothing was imported", i+1)
		}
		if a.Source == "" {
			a.Source = "airgap_import"
		}
		a.UpdatedAt = now
	}
	if known, err = e.store.SaveOwnAdvisories(ctx, advisories...); err != nil {
		return 0, 0, nil, err
	}
	if imported = len(advisories) - len(known); imported == 0 {
		return 0, 0, known, nil
	}
	matched, err = e.EvaluateEstate(ctx)
	return imported, matched, known, err
}

// RealRiskInput carries every factor contributing to Numbat's transparent Real-Risk calculation.
type RealRiskInput struct {
	CVSSScore      float64
	InKEV          bool
	EPSSScore      float64
	ArtexExploited bool
	InternetFacing bool
	Criticality    string // critical, high, standard
	IsOS           bool
	EndOfLife      bool
}

// RealRiskResult holds the calculated risk score, its tier and how long Numbat allows for the fix.
type RealRiskResult struct {
	Score          float64
	Tier           string // extreme, high, medium, low
	E8Strategy     string // Patch Applications | Patch Operating Systems
	SLAWindowHours int    // 48 or 336 (14 days)
}

// CalculateRealRisk works out a 0 to 100 risk score and the time allowed for the fix.
func CalculateRealRisk(in RealRiskInput) RealRiskResult {
	score := (in.CVSSScore / 10.0) * 45.0
	if in.InKEV {
		score += 22.0
	}
	score += math.Min(math.Max(in.EPSSScore, 0), 1.0) * 15.0
	if in.ArtexExploited {
		score += 10.0
	}
	if in.InternetFacing {
		score += 8.0
	}
	if in.EndOfLife {
		score += 8.0
	}
	switch strings.ToLower(in.Criticality) {
	case "critical":
		score += 5.0
	case "high":
		score += 2.0
	}
	if score > 100.0 {
		score = 100.0
	}
	score = math.Round(score*10) / 10

	tier := "low"
	switch {
	case score >= 82.0 || (in.InKEV && in.InternetFacing) || (in.ArtexExploited && in.InternetFacing):
		tier = "extreme"
	case score >= 62.0 || in.InKEV || in.ArtexExploited:
		tier = "high"
	case score >= 40.0:
		tier = "medium"
	}

	strategy := strategyApps
	if in.IsOS {
		strategy = strategyOS
	}

	// This deadline is Numbat's own rule: 48 hours when attackers are using the flaw or the risk is extreme, 14 days
	// otherwise. It is not the Essential Eight, whose timeframes depend on the maturity level and the kind of system.
	// The compliance package checks those separately.
	slaHours := 336
	if tier == "extreme" || in.InKEV || in.ArtexExploited || (in.InternetFacing && tier == "high") {
		slaHours = 48
	}

	return RealRiskResult{
		Score:          score,
		Tier:           tier,
		E8Strategy:     strategy,
		SLAWindowHours: slaHours,
	}
}

// EvaluateEstate assesses every device against the current advisories.
func (e *Engine) EvaluateEstate(ctx context.Context) (int, error) {
	idx, err := e.currentIndex(ctx)
	if err != nil {
		return 0, err
	}
	devices, err := e.store.ListDevices(ctx, false)
	if err != nil {
		return 0, err
	}
	total := 0
	for i := range devices {
		// One at a time, because everything installed on a large estate does not fit in memory comfortably.
		dev, err := e.store.GetDevice(ctx, devices[i].ID)
		if errors.Is(err, sql.ErrNoRows) {
			continue // removed since the list was made
		}
		if err != nil {
			return total, err
		}
		n, err := e.evaluate(ctx, dev, idx)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

// EvaluateDevice assesses one device.
func (e *Engine) EvaluateDevice(ctx context.Context, deviceID string) (int, error) {
	idx, err := e.currentIndex(ctx)
	if err != nil {
		return 0, err
	}
	dev, err := e.store.GetDevice(ctx, deviceID)
	if err != nil {
		return 0, err
	}
	return e.evaluate(ctx, dev, idx)
}

// product is one thing installed on an endpoint, with what decides how to fix it.
type product struct {
	name, installed, wingetID string
	isOS                      bool
	support                   protocol.SoftwareItem
	linux                     *linuxPackage // set for a package from a Linux distribution
}

// evaluate matches one device and saves the outcome. It returns the number of findings recorded.
func (e *Engine) evaluate(ctx context.Context, dev *store.Device, idx *index) (int, error) {
	now := time.Now().UTC()
	accepted, err := e.acceptedFor(ctx, dev.ID)
	if err != nil {
		return 0, err
	}
	existing, err := e.store.ListVulnFindings(ctx, dev.ID, "", "", false)
	if err != nil {
		return 0, err
	}
	// A finding keeps its first detection time for as long as it stays present, so a re-scan does not
	// restart the clock. One that was resolved and has come back starts a new one.
	firstSeen := make(map[string]time.Time, len(existing))
	for _, f := range existing {
		if f.Status != "resolved" {
			firstSeen[f.CVEID+"|"+f.SoftwareName] = f.FirstDetectedAt
		}
	}

	release := osinfo.Identify(dev.OSHost())
	var findings []store.VulnFinding
	record := func(hits []hit, p product) {
		if len(hits) == 0 {
			return
		}
		// A product that is gone has to be removed. One with a newer release has to be moved to it, and removing it would
		// take something away that people rely on.
		eol := p.support.EndOfLife && p.support.Support().ReplaceWith == ""
		for i := range hits {
			a := hits[i].adv
			hits[i].risk = CalculateRealRisk(RealRiskInput{
				CVSSScore: a.CVSSScore, InKEV: a.InKEV, EPSSScore: a.EPSSScore, ArtexExploited: a.ArtexExploited,
				InternetFacing: dev.InternetFacing, Criticality: dev.Criticality, IsOS: p.isOS, EndOfLife: p.support.EndOfLife || hits[i].fix == uninstallEOL,
			})
		}
		target, newerThan := highestFix(hits)
		updateTo := target
		if eol {
			updateTo, newerThan = uninstallEOL, ""
		}
		total := len(hits)
		keep, leftOut := chooseFindings(hits, func(cve string) bool {
			_, tracked := firstSeen[cve+"|"+p.name]
			return tracked || accepted.covers(cve, p.name)
		})
		for i, h := range keep {
			a := h.adv
			first := firstSeen[a.CVEID+"|"+p.name]
			if first.IsZero() {
				first = now
			}
			due := first.Add(time.Duration(h.risk.SLAWindowHours) * time.Hour)
			sla := "within_sla"
			if now.After(due) {
				sla = "overdue"
			} else if due.Sub(now) <= 24*time.Hour {
				sla = "due_soon"
			}
			status := "open"
			if accepted.covers(a.CVEID, p.name) {
				status = "accepted_risk"
			}
			winget := p.wingetID
			if winget == "" && p.linux == nil {
				winget = a.WingetID
			}
			f := store.VulnFinding{
				DeviceID: dev.ID, CVEID: a.CVEID, SoftwareName: p.name, InstalledVersion: p.installed, FixedVersion: h.fix, WingetID: winget,
				CVSSScore: a.CVSSScore, EPSSScore: a.EPSSScore, InKEV: a.InKEV, ArtexExploited: a.ArtexExploited, InternetExposed: dev.InternetFacing,
				RealRiskScore: h.risk.Score, RiskTier: h.risk.Tier, E8Strategy: h.risk.E8Strategy, SLAWindowHours: h.risk.SLAWindowHours,
				SLADueAt: due, SLAStatus: sla, Status: status, FirstDetectedAt: first, UpdatedAt: now,
				UpdateTo: updateTo, NewerThan: newerThan, RemediationHint: buildRemediationHint(h.fix, target, newerThan, p.name, winget, total, p.isOS, p.support),
			}
			if p.linux != nil {
				f.UpdateTo, f.NewerThan, f.RemediationHint = h.target, "", linuxHint(p.linux, &h, feeds.LinuxRelease(release.Key), total)
			}
			if h.fix == "" && h.last == "" {
				// The update deals with the rest, but nothing says it deals with this one.
				f.UpdateTo, f.NewerThan = "", ""
			}
			if i == 0 {
				f.AlsoFixed = leftOut
			}
			findings = append(findings, f)
		}
	}

	// Two copies of an app share a finding, and the one that is assessed last gives it its version. That has to be the copy
	// for the whole computer. Otherwise somebody's own copy could hide that the other one is still vulnerable.
	software := dev.Software
	own := func(sw protocol.SoftwareItem) bool { return sw.InstallSource == protocol.SourceOneUser }
	if slices.ContainsFunc(software, own) {
		software = slices.Clone(software)
		slices.SortStableFunc(software, func(a, b protocol.SoftwareItem) int {
			switch {
			case own(a) == own(b):
				return 0
			case own(a):
				return -1
			}
			return 1
		})
	}
	done := map[string]bool{}
	for _, sw := range software {
		known := sw.Name
		if distroPackage(&sw) {
			name, ok := vendorName(&sw)
			if !ok {
				continue
			}
			known = name
		}
		// Office lists itself once for each language.
		if name, language, ok := strings.Cut(sw.Name, " - "); ok && officeLanguage.MatchString(language) {
			if done[name+sw.Version] {
				continue
			}
			done[name+sw.Version] = true
		}
		sets, installed := idx.forSoftware(known, sw.Version, sw.WingetID)
		record(matchVersions(sets, installed, dev.OS), product{name: sw.Name, installed: installed, wingetID: sw.WingetID, support: sw})
	}
	unchecked := ""
	if name := feeds.LinuxRelease(release.Key); name != "" {
		packages, err := e.judgeLinux(ctx, idx, dev, name)
		if err != nil {
			return 0, err
		}
		if packages == nil && !e.sample {
			unchecked = store.UncheckedNoData
			// Losing the data is not the same as fixing what it found.
			for _, f := range existing {
				same := func(o store.VulnFinding) bool { return o.CVEID == f.CVEID && o.SoftwareName == f.SoftwareName }
				if f.Status != "resolved" && strings.Contains(f.InstalledVersion, "-") && !slices.ContainsFunc(findings, same) {
					findings = append(findings, f)
				}
			}
		}
		for _, p := range packages {
			record(p.hits, product{name: p.name, installed: p.version, isOS: p.name == linuxKernel, linux: p})
		}
		data, err := e.distro(ctx, idx, name)
		if err != nil {
			return 0, err
		}
		// What a server downloaded for a release is kept when it later gets data without that release in it.
		if age, known := e.FeedAge(ctx, now); packages != nil && known && now.Add(-age).Sub(data.asOf) > StaleAfter && !e.sample {
			unchecked = store.UncheckedOldData
		}
		// Old data does not know about the newest updates, so it cannot say that nothing is missing.
		if packages != nil && dev.Knows(protocol.SectionSoftware) && now.Sub(data.asOf) <= StaleAfter {
			waiting, critical := waitingUpdates(packages)
			if err := e.store.SetSystemUpdates(ctx, dev, waiting, critical); err != nil {
				return 0, err
			}
		}
	}
	if dev.OS == "linux" && feeds.LinuxRelease(release.Key) == "" || dev.OS != "linux" && len(idx.byProduct[release.Key]) == 0 {
		unchecked = store.UncheckedNotCovered
	}
	if e.sample || !dev.HasReported() {
		unchecked = ""
	}
	if err := e.store.SetUnchecked(ctx, dev, unchecked); err != nil {
		return 0, err
	}
	if release.Key != "" {
		installed := dev.OSBuild
		if dev.OS != "windows" {
			installed = dev.OSVersion
		}
		record(matchVersions([][]affected{idx.byProduct[release.Key]}, installed, dev.OS), product{name: release.Name, installed: installed, isOS: true})
	}
	return len(findings), e.store.SaveDeviceFindings(ctx, dev.ID, findings)
}

// officeLanguage is the end of the name of Office, such as "Microsoft 365 Apps for enterprise - en-us".
var officeLanguage = regexp.MustCompile(`^[a-z]{2,3}-[a-z]{2,4}(?:-[a-z]{2})?$`)

// acceptedRisks lists what people have accepted for a device: a CVE, and the software if it was only for that.
type acceptedRisks map[string]bool

func (a acceptedRisks) covers(cve, software string) bool {
	cve = strings.ToUpper(cve)
	return a[cve+"|"] || a[cve+"|"+strings.ToLower(software)]
}

func (e *Engine) acceptedFor(ctx context.Context, deviceID string) (acceptedRisks, error) {
	exceptions, err := e.store.ListVulnExceptions(ctx)
	if err != nil {
		return nil, err
	}
	accepted := acceptedRisks{}
	for _, ex := range exceptions {
		if !ex.Expired && (ex.DeviceID == "" || ex.DeviceID == deviceID) {
			accepted[strings.ToUpper(ex.CVEID)+"|"+strings.ToLower(ex.SoftwareName)] = true
		}
	}
	return accepted, nil
}

const (
	uninstallEOL = "UNINSTALL_EOL"
	strategyApps = "Patch Applications"
	strategyOS   = "Patch Operating Systems"
)

// day writes a date such as 2025-10-14 the way people say it.
func day(iso string) string {
	at, err := time.Parse(time.DateOnly, iso)
	if err != nil {
		return iso
	}
	return at.Format("2 January 2006")
}

func buildRemediationHint(fix, target, newerThan, product, wingetID string, total int, isOS bool, support protocol.SoftwareItem) string {
	if end := support.Support(); support.EndOfLife && end.ReplaceWith != "" {
		return fmt.Sprintf("Move to %s. The vendor stopped fixing flaws in this version of %s on %s, so an update may not deal with this one.", end.ReplaceWith, product, day(end.SupportEnded))
	}
	if support.EndOfLife || fix == uninstallEOL {
		return fmt.Sprintf("Remove %s. Its vendor no longer supports it. Auto-Heal can uninstall it.", product)
	}
	if target == "" && newerThan == "" {
		return fmt.Sprintf("No fixed version of %s has been published. Check the vendor's advice, or remove it.", product)
	}
	what := fmt.Sprintf("Update %s to %s or later", product, target)
	if newerThan != "" {
		what = fmt.Sprintf("Update %s to a version newer than %s", product, newerThan)
	}
	how := "."
	if p, _, ok := feeds.Identify(product, "", wingetID); ok && p.Update != "" {
		how = ". " + p.Update
	}
	switch {
	case isOS && strings.HasPrefix(product, "macOS"):
		how = " with Intune, or in System Settings, under Software Update."
	case isOS:
		how = " through Windows Update for Business, Intune or your usual update tool."
	case wingetID != "":
		how = " with Auto-Heal."
	}
	if total > 1 {
		how += fmt.Sprintf(" That fixes all %d vulnerabilities Numbat knows of in it.", total)
	}
	return what + how
}

// ComputeEstateHealth calculates the 6 Zero-Trust Estate Health Counters and SLA summary.
func (e *Engine) ComputeEstateHealth(ctx context.Context) (*EstateHealth, error) {
	devices, err := e.store.ListDevices(ctx, true)
	if err != nil {
		return nil, err
	}
	findings, err := e.store.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false)
	if err != nil {
		return nil, err
	}

	h := &EstateHealth{
		TotalDevices: len(devices),
		CalculatedAt: time.Now().UTC(),
	}

	devicesWithHighRisk := make(map[string]bool)
	vulnerableSWKeys, systemBehind := make(map[string]bool), make(map[string]bool)
	for _, f := range findings {
		h.OpenFindings += 1 + f.AlsoFixed
		if f.RiskTier == "extreme" {
			h.ExtremeFindings++
			devicesWithHighRisk[f.DeviceID] = true
		}
		if f.RiskTier == "high" {
			h.HighFindings++
			devicesWithHighRisk[f.DeviceID] = true
		}
		if f.InKEV || f.ArtexExploited {
			h.KEVFindings++
		}
		if f.ArtexExploited {
			h.ArtexFindings++
		}
		if f.SLAStatus == "overdue" {
			if f.SLAWindowHours <= 48 {
				h.Overdue48hSLA++
			} else {
				h.Overdue14dSLA++
			}
		} else if f.SLAStatus == "due_soon" {
			h.DueSoonSLA++
		}
		vulnerableSWKeys[f.DeviceID+"|"+strings.ToLower(f.SoftwareName)] = true
		vulnerableSWKeys[f.DeviceID+"|"+findingID(&f)] = true
		if f.E8Strategy == strategyOS {
			systemBehind[f.DeviceID] = true
		}
	}

	var (
		avHealthy  int
		avTotal    int
		osHealthy  int
		osTotal    int
		encHealthy int
		encTotal   int
		benchPass  int
		benchTotal int
		swPatched  int
		swTotal    int
	)
	for _, d := range devices {
		if d.AutoHealOptIn && d.AutoHealPermitted {
			h.AutoHealOptInDevices++
		}
		// Only what the endpoint could tell us counts, for or against.
		p := d.SecurityPosture
		if d.Knows(protocol.SectionAntivirus) {
			avTotal++
			if p.AVEnabled && p.AVRealtimeProtection && p.AVSignaturesUpToDate {
				avHealthy++
			}
		}
		// A Mac that has not looked for updates says that none are waiting. Its version says more.
		if d.Knows(protocol.SectionUpdates) || systemBehind[d.ID] {
			osTotal++
			if p.OSSupported && p.OSCriticalPending == 0 && !systemBehind[d.ID] {
				osHealthy++
			}
		}
		if d.Knows(protocol.SectionEncryption) {
			encTotal++
			if p.DiskEncrypted {
				encHealthy++
			}
		}
		for _, b := range d.Benchmarks {
			benchTotal++
			if b.Passed {
				benchPass++
			}
		}
		for _, sw := range d.Software {
			if d.Unchecked != "" && distroPackage(&sw) {
				continue
			}
			swTotal++
			if !sw.EndOfLife && !vulnerableSWKeys[d.ID+"|"+strings.ToLower(sw.Name)] && !slices.ContainsFunc(softwareIDs(&sw), func(id string) bool { return vulnerableSWKeys[d.ID+"|"+id] }) {
				swPatched++
			}
		}
	}

	reported := len(store.Reported(devices))
	for i := range devices {
		// Nothing says that an endpoint is fine when its system could not be checked.
		if d := &devices[i]; d.Unchecked != "" && d.HasReported() {
			h.Unchecked = append(h.Unchecked, d.Hostname)
			if !devicesWithHighRisk[d.ID] {
				reported--
			}
		}
	}
	vulnFreeDevices := reported - len(devicesWithHighRisk)
	counters := []HealthCounter{
		makeCounter("device_vulnerabilities", "Device Vulnerabilities", vulnFreeDevices, reported,
			fmt.Sprintf("%d extreme, %d high, %d KEV open findings", h.ExtremeFindings, h.HighFindings, h.KEVFindings),
			"Fix the vulnerabilities due within 48 hours first."),
		makeCounter("antivirus_status", "Antivirus Status", avHealthy, avTotal,
			fmt.Sprintf("%d of %d endpoints with active Defender real-time protection and current signatures", avHealthy, avTotal),
			"Re-enable real-time protection and tamper protection on non-compliant endpoints."),
		makeCounter("os_updates", "OS Updates", osHealthy, osTotal,
			fmt.Sprintf("%d of %d endpoints free of critical pending OS patches", osHealthy, osTotal),
			"Expedite critical OS cumulative updates on internet-facing servers."),
		makeCounter("device_encryption", "Device Encryption", encHealthy, encTotal,
			fmt.Sprintf("%d of %d endpoints encrypted via BitLocker, FileVault, or LUKS", encHealthy, encTotal),
			"Enforce BitLocker with Entra ID recovery key escrow on unencrypted laptops."),
		makeCounter("benchmarks_config", "Benchmarks & Config", benchPass, benchTotal,
			fmt.Sprintf("%d of %d CIS, Essential Eight, and ISM host controls passing", benchPass, benchTotal),
			"Remediate SMBv1, Office macros, Defender ASR, and persistent local admin drift."),
		makeCounter("software_patching", "Software Patching", swPatched, swTotal,
			fmt.Sprintf("%d of %d installed software packages up to date and supported", swPatched, swTotal),
			"Schedule Winget Auto-Heal ring rollouts and uninstall end-of-life software."),
	}

	h.Counters = counters
	sumPct, known := 0, 0
	for _, c := range counters {
		if c.Total > 0 { // what nobody could look at is neither good nor bad
			sumPct += c.ScorePct
			known++
		}
	}
	if known > 0 {
		h.OverallScorePct, h.ScoreKnown = sumPct/known, true
	}
	return h, nil
}

func makeCounter(key, label string, passing, total int, summary, hint string) HealthCounter {
	pct := 0
	if total > 0 {
		pct = int(math.Round((float64(passing) / float64(total)) * 100.0))
	}
	status := "healthy"
	if total == 0 {
		status = "unknown"
	} else if pct < 70 {
		status = "critical"
	} else if pct < 90 {
		status = "warning"
	}
	return HealthCounter{
		Key:        key,
		Label:      label,
		ScorePct:   pct,
		Status:     status,
		Passing:    passing,
		Total:      total,
		Summary:    summary,
		ActionHint: hint,
	}
}
