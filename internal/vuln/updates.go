package vuln

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/store"
)

// What it takes to fix a group of findings.
const (
	KindApplication     = "application"
	KindOperatingSystem = "operating_system"
	KindRemove          = "remove"  // the vendor no longer supports it
	KindNoFix           = "no_fix"  // no fixed version has been published
	KindRestart         = "restart" // the fixed version is installed, and the old one is still running
)

// Update is one job: bring some software up to the version that fixes everything known in it, on every
// endpoint that needs it. People install updates, not CVEs, so this is how the work is best planned.
type Update struct {
	Key      string `json:"key"`
	Software string `json:"software"`
	// InstalledName is the name endpoints report, which is what an uninstall has to match.
	InstalledName string `json:"installed_name"`
	Kind          string `json:"kind"`
	UpdateTo      string `json:"update_to,omitempty"`
	// NewerThan is set instead of UpdateTo when only the last affected version has been published.
	NewerThan string `json:"newer_than,omitempty"`
	WingetID  string `json:"winget_id,omitempty"`
	// CVEs is the most found on any one endpoint. Endpoints on different versions are missing different fixes.
	CVEs int `json:"cves"`
	// Exploited lists the CVEs that attackers are known to use, highest risk first.
	Exploited     []string         `json:"exploited"`
	RiskScore     float64          `json:"risk_score"`
	RiskTier      string           `json:"risk_tier"`
	Overdue       int              `json:"overdue"`     // endpoints past their deadline
	InProgress    int              `json:"in_progress"` // endpoints where Auto-Heal is under way
	DueAt         time.Time        `json:"due_at"`
	Endpoints     []UpdateEndpoint `json:"endpoints"`
	WorstCVE      string           `json:"worst_cve"`
	WorstCVETitle string           `json:"worst_cve_title"`
	// FixStatus is how far an Auto-Heal fix for it has got, when there is one.
	FixStatus string `json:"fix_status,omitempty"`
	// ByHand is why Auto-Heal cannot do it on the endpoint in question. It is only worked out for one endpoint.
	ByHand string `json:"by_hand,omitempty"`
}

// Instruction says what to do, in a sentence.
func (u Update) Instruction() string {
	switch {
	case u.Kind == KindRemove:
		return "Remove it. The vendor no longer supports it."
	case u.Kind == KindRestart:
		return "Restart the endpoint. The fixed version is installed, and the old one is still running."
	case u.Kind == KindNoFix:
		return "No fixed version has been published."
	case u.NewerThan != "":
		return "Update to a version newer than " + u.NewerThan + "."
	}
	return "Update to " + u.UpdateTo + " or later."
}

// UpdateEndpoint is an endpoint that needs the update.
type UpdateEndpoint struct {
	DeviceID       string    `json:"device_id"`
	Hostname       string    `json:"hostname"`
	Ring           string    `json:"ring"`
	Installed      string    `json:"installed"`
	CVEs           int       `json:"cves"`
	Exploited      int       `json:"exploited"`
	RiskScore      float64   `json:"risk_score"`
	RiskTier       string    `json:"risk_tier"`
	InternetFacing bool      `json:"internet_facing"`
	Overdue        bool      `json:"overdue"`
	InProgress     bool      `json:"in_progress"`
	DueAt          time.Time `json:"due_at"`
}

// Updates groups every unresolved finding into the updates that would fix them, most urgent first.
func (e *Engine) Updates(ctx context.Context) ([]Update, error) {
	findings, err := e.store.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false)
	if err != nil {
		return nil, err
	}
	return groupUpdates(findings), nil
}

// UpdatesFor groups what one endpoint needs.
func (e *Engine) UpdatesFor(ctx context.Context, deviceID string) ([]Update, error) {
	findings, err := e.store.ListVulnFindings(ctx, deviceID, "", store.StatusUnresolved, false)
	if err != nil {
		return nil, err
	}
	return groupUpdates(findings), nil
}

var tierRank = map[string]int{"extreme": 4, "high": 3, "medium": 2, "low": 1}

// compareRisk sorts the highest risk first. The tier comes before the score, because being known to be
// exploited can raise the tier of a finding with a lower score.
func compareRisk(tierA string, scoreA float64, tierB string, scoreB float64) int {
	return cmp.Or(cmp.Compare(tierRank[tierB], tierRank[tierA]), cmp.Compare(scoreB, scoreA))
}

// groupUpdates expects findings ordered by risk, highest first.
func groupUpdates(findings []store.VulnFinding) []Update {
	type group struct {
		Update
		endpoints map[string]*UpdateEndpoint
	}
	groups := map[string]*group{}
	var order []string
	for i := range findings {
		f := &findings[i]
		key, name := f.SoftwareName, f.SoftwareName
		// A distribution's own package keeps the name that apt or dnf knows it by.
		if p, _, ok := feeds.Identify(f.SoftwareName, f.InstalledVersion, f.WingetID); ok && !(f.DeviceOS == "linux" && strings.Contains(f.InstalledVersion, "-")) {
			key, name = p.Key, p.Name
		}
		kind := KindApplication
		switch {
		case f.UpdateTo == uninstallEOL:
			kind = KindRemove
		case f.RemediationHint == restartHint:
			kind = KindRestart
		case f.E8Strategy == strategyOS:
			kind = KindOperatingSystem
		case f.UpdateTo == "" && f.NewerThan == "":
			kind = KindNoFix
		}
		key = kind + ":" + strings.ToLower(key)
		if f.DeviceOS == "linux" {
			key += ":" + f.UpdateTo // each release of a distribution has its own fixed version
		}

		g := groups[key]
		if g == nil {
			g = &group{endpoints: map[string]*UpdateEndpoint{}, Update: Update{
				Key: key, Software: name, InstalledName: f.SoftwareName, Kind: kind, Exploited: []string{}, RiskScore: f.RealRiskScore, RiskTier: f.RiskTier,
				DueAt: f.SLADueAt, WorstCVE: f.CVEID, WorstCVETitle: f.Title,
			}}
			groups[key] = g
			order = append(order, key)
		}
		if g.WingetID == "" {
			g.WingetID = f.WingetID
		}
		if kind != KindRemove && f.UpdateTo != "" && (g.UpdateTo == "" || CompareVersions(f.UpdateTo, g.UpdateTo) > 0) {
			g.UpdateTo = f.UpdateTo
		}
		if kind != KindRemove && f.NewerThan != "" && (g.NewerThan == "" || CompareVersions(f.NewerThan, g.NewerThan) > 0) {
			g.NewerThan = f.NewerThan
		}
		if compareRisk(f.RiskTier, f.RealRiskScore, g.RiskTier, g.RiskScore) < 0 {
			g.RiskTier, g.RiskScore, g.WorstCVE, g.WorstCVETitle = f.RiskTier, f.RealRiskScore, f.CVEID, f.Title
		}
		exploited := f.InKEV || f.ArtexExploited
		if exploited && !slices.Contains(g.Exploited, f.CVEID) {
			g.Exploited = append(g.Exploited, f.CVEID)
		}

		ep := g.endpoints[f.DeviceID]
		if ep == nil {
			ep = &UpdateEndpoint{
				DeviceID: f.DeviceID, Hostname: f.Hostname, Ring: string(f.RolloutRing), Installed: f.InstalledVersion,
				RiskScore: f.RealRiskScore, RiskTier: f.RiskTier, InternetFacing: f.InternetExposed, DueAt: f.SLADueAt,
			}
			g.endpoints[f.DeviceID] = ep
		}
		if compareRisk(f.RiskTier, f.RealRiskScore, ep.RiskTier, ep.RiskScore) < 0 {
			ep.RiskTier, ep.RiskScore = f.RiskTier, f.RealRiskScore
		}
		ep.CVEs += 1 + f.AlsoFixed
		if exploited {
			ep.Exploited++
		}
		ep.Overdue = ep.Overdue || f.SLAStatus == "overdue"
		ep.InProgress = ep.InProgress || f.Status == "in_remediation"
		if f.SLADueAt.Before(ep.DueAt) {
			ep.DueAt = f.SLADueAt
		}
	}

	out := make([]Update, 0, len(order))
	for _, key := range order {
		g := groups[key]
		// Only one of the two can be the answer for every endpoint.
		if g.NewerThan != "" && g.UpdateTo != "" {
			if CompareVersions(g.NewerThan, g.UpdateTo) >= 0 {
				g.UpdateTo = ""
			} else {
				g.NewerThan = ""
			}
		}
		g.Endpoints = make([]UpdateEndpoint, 0, len(g.endpoints))
		for _, ep := range g.endpoints {
			g.CVEs = max(g.CVEs, ep.CVEs)
			if ep.Overdue {
				g.Overdue++
			}
			if ep.InProgress {
				g.InProgress++
			}
			if ep.DueAt.Before(g.DueAt) {
				g.DueAt = ep.DueAt
			}
			g.Endpoints = append(g.Endpoints, *ep)
		}
		slices.SortFunc(g.Endpoints, func(a, b UpdateEndpoint) int {
			return cmp.Or(compareRisk(a.RiskTier, a.RiskScore, b.RiskTier, b.RiskScore), a.DueAt.Compare(b.DueAt), cmp.Compare(a.Hostname, b.Hostname))
		})
		out = append(out, g.Update)
	}
	slices.SortStableFunc(out, func(a, b Update) int {
		return cmp.Or(compareRisk(a.RiskTier, a.RiskScore, b.RiskTier, b.RiskScore), cmp.Compare(len(b.Endpoints), len(a.Endpoints)), cmp.Compare(a.Software, b.Software))
	})
	return out
}
