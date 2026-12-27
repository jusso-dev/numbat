package attackpath

import (
	"sort"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
)

// HostExposureSummary ranks an asset acting as a multi-path pivot or bridge host across discovered attack chains.
type HostExposureSummary struct {
	Hostname           string   `json:"hostname"`
	DeviceID           string   `json:"device_id,omitempty"`
	OS                 string   `json:"os,omitempty"`
	InternetFacing     bool     `json:"internet_facing,omitempty"`
	TotalPaths         int      `json:"total_paths"`
	CriticalPaths      int      `json:"critical_paths"`
	MaxRiskScore       int      `json:"max_risk_score"`
	EntryVectors       []string `json:"entry_vectors"`
	CrownJewels        []string `json:"crown_jewels"`
	PathIDs            []string `json:"path_ids"`
	TopChokePointID    string   `json:"top_choke_point_id,omitempty"`
	TopChokePointTitle string   `json:"top_choke_point_title,omitempty"`
}

// BuildHostExposureLeaderboard ranks every endpoint or infrastructure host participating in active attack paths,
// identifying the highest-centrality pivot bridges and correlating managed devices for 1-click dossier export.
func BuildHostExposureLeaderboard(paths []DiscoveredPath, chokePoints []ChokePoint, devices []store.Device) []HostExposureSummary {
	if len(paths) == 0 {
		return []HostExposureSummary{}
	}

	devByHost := make(map[string]store.Device, len(devices))
	for _, d := range devices {
		if h := strings.ToLower(strings.TrimSpace(d.Hostname)); h != "" {
			devByHost[h] = d
		}
	}

	chokeByID := make(map[string]ChokePoint, len(chokePoints))
	for _, cp := range chokePoints {
		chokeByID[cp.ID] = cp
	}

	type acc struct {
		summary   HostExposureSummary
		vectors   map[string]bool
		jewels    map[string]bool
		pathSet   map[string]bool
		chokeHits map[string]int
	}
	byHost := map[string]*acc{}

	for _, p := range paths {
		for _, rawHost := range p.AffectedHosts {
			host := strings.TrimSpace(rawHost)
			if host == "" {
				continue
			}
			key := strings.ToLower(host)
			a, ok := byHost[key]
			if !ok {
				s := HostExposureSummary{
					Hostname: host,
				}
				if d, found := devByHost[key]; found {
					s.Hostname = d.Hostname
					s.DeviceID = d.ID
					s.OS = d.OS
					s.InternetFacing = d.InternetFacing
				}
				a = &acc{
					summary:   s,
					vectors:   map[string]bool{},
					jewels:    map[string]bool{},
					pathSet:   map[string]bool{},
					chokeHits: map[string]int{},
				}
				byHost[key] = a
			}
			if a.pathSet[p.ID] {
				continue
			}
			a.pathSet[p.ID] = true
			a.summary.TotalPaths++
			if p.Severity == "critical" {
				a.summary.CriticalPaths++
			}
			if p.RiskScore > a.summary.MaxRiskScore {
				a.summary.MaxRiskScore = p.RiskScore
			}
			if p.EntryVector != "" {
				a.vectors[p.EntryVector] = true
			}
			if p.CrownJewel != "" {
				a.jewels[p.CrownJewel] = true
			}
			for _, cpID := range p.ChokePointIDs {
				a.chokeHits[cpID]++
			}
		}
	}

	out := make([]HostExposureSummary, 0, len(byHost))
	for _, a := range byHost {
		a.summary.EntryVectors = sortedMapKeys(a.vectors)
		a.summary.CrownJewels = sortedMapKeys(a.jewels)
		a.summary.PathIDs = sortedMapKeys(a.pathSet)

		bestID := ""
		bestScore := -1
		for cpID, hits := range a.chokeHits {
			score := hits*100 + chokeByID[cpID].PathsBroken
			if score > bestScore || (score == bestScore && cpID < bestID) {
				bestScore = score
				bestID = cpID
			}
		}
		if bestID != "" {
			a.summary.TopChokePointID = bestID
			if cp, ok := chokeByID[bestID]; ok {
				a.summary.TopChokePointTitle = cp.Title
			}
		}
		out = append(out, a.summary)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].CriticalPaths != out[j].CriticalPaths {
			return out[i].CriticalPaths > out[j].CriticalPaths
		}
		if out[i].TotalPaths != out[j].TotalPaths {
			return out[i].TotalPaths > out[j].TotalPaths
		}
		if out[i].MaxRiskScore != out[j].MaxRiskScore {
			return out[i].MaxRiskScore > out[j].MaxRiskScore
		}
		return out[i].Hostname < out[j].Hostname
	})
	return out
}
