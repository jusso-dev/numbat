package attackpath

import (
	"math"
	"sort"
	"strings"
	"time"
)

// SimulationResult models the projected before-and-after impact of remediating a chosen
// set of attack-path choke points without mutating live estate state.
type SimulationResult struct {
	Before                     AnalysisSummary     `json:"before"`
	After                      AnalysisSummary     `json:"after"`
	SelectedChokePointIDs      []string            `json:"selected_choke_point_ids"`
	BrokenPathIDs              []string            `json:"broken_path_ids"`
	RemainingPathIDs           []string            `json:"remaining_path_ids"`
	PathsBrokenCount           int                 `json:"paths_broken_count"`
	ExposureReductionPoints    int                 `json:"exposure_reduction_points"`
	ExposureReductionPct       int                 `json:"exposure_reduction_pct"`
	CrownJewelsProtected       int                 `json:"crown_jewels_protected"`
	RecommendedAutoHealActions []RemediationAction `json:"recommended_auto_heal_actions"`
}

// Simulate computes the projected attack-path reduction if the specified choke points are remediated.
func Simulate(res *AnalysisResult, chokePointIDs []string) *SimulationResult {
	if res == nil {
		return &SimulationResult{}
	}

	selected := map[string]bool{}
	cleanIDs := make([]string, 0, len(chokePointIDs))
	for _, raw := range chokePointIDs {
		id := strings.TrimSpace(raw)
		if id != "" && !selected[id] {
			selected[id] = true
			cleanIDs = append(cleanIDs, id)
		}
	}
	sort.Strings(cleanIDs)

	brokenIDs := make([]string, 0)
	remainingPaths := make([]DiscoveredPath, 0, len(res.Paths))
	remainingIDs := make([]string, 0, len(res.Paths))

	for _, p := range res.Paths {
		if closedBy(&p, selected) {
			brokenIDs = append(brokenIDs, p.ID)
		} else {
			remainingPaths = append(remainingPaths, p)
			remainingIDs = append(remainingIDs, p.ID)
		}
	}

	// Recompute post-remediation graph and summary strictly from remaining active paths.
	nodeSet := map[string]bool{}
	edgeSet := map[string]bool{}
	entrySet := map[string]bool{}
	crownSet := map[string]bool{}
	remChokeSet := map[string]bool{}
	crit, high, med := 0, 0, 0

	for _, p := range remainingPaths {
		switch p.Severity {
		case "critical":
			crit++
		case "high":
			high++
		default:
			med++
		}
		for _, n := range p.Nodes {
			nodeSet[n.ID] = true
			if n.Type == NodeEntryPoint {
				entrySet[n.ID] = true
			}
			if n.Type == NodeCrownJewel {
				crownSet[n.ID] = true
			}
		}
		for _, e := range p.Edges {
			edgeSet[eKey(e)] = true
		}
		for _, cpID := range p.ChokePointIDs {
			remChokeSet[cpID] = true
		}
	}

	afterExposure := computeExposureScore(remainingPaths)

	after := AnalysisSummary{
		TotalPaths:             len(remainingPaths),
		CriticalPaths:          crit,
		HighPaths:              high,
		MediumPaths:            med,
		TotalNodes:             len(nodeSet),
		TotalEdges:             len(edgeSet),
		EntryPointsCount:       len(entrySet),
		CrownJewelsExposed:     len(crownSet),
		TopChokePointsCount:    len(remChokeSet),
		AggregateExposureScore: afterExposure,
		GeneratedAt:            time.Now().UTC(),
		LookedAt:               res.Summary.LookedAt,
	}

	reductionPts := res.Summary.AggregateExposureScore - after.AggregateExposureScore
	if reductionPts < 0 {
		reductionPts = 0
	}
	reductionPct := 0
	if res.Summary.AggregateExposureScore > 0 {
		reductionPct = int(math.Round((float64(reductionPts) / float64(res.Summary.AggregateExposureScore)) * 100.0))
	}
	crownProtected := res.Summary.CrownJewelsExposed - after.CrownJewelsExposed
	if crownProtected < 0 {
		crownProtected = 0
	}

	autoHealActions := make([]RemediationAction, 0)
	for _, cp := range res.ChokePoints {
		if selected[cp.ID] && cp.Remediation.AutoHealReady {
			autoHealActions = append(autoHealActions, cp.Remediation)
		}
	}

	return &SimulationResult{
		Before:                     res.Summary,
		After:                      after,
		SelectedChokePointIDs:      cleanIDs,
		BrokenPathIDs:              brokenIDs,
		RemainingPathIDs:           remainingIDs,
		PathsBrokenCount:           len(brokenIDs),
		ExposureReductionPoints:    reductionPts,
		ExposureReductionPct:       reductionPct,
		CrownJewelsProtected:       crownProtected,
		RecommendedAutoHealActions: autoHealActions,
	}
}
