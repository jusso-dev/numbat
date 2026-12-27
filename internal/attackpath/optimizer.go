package attackpath

import (
	"cmp"
	"math"
	"slices"
	"strings"
)

// OptimalStep is one fix in a plan that closes the most risk for the least work.
type OptimalStep struct {
	Order      int        `json:"order"`
	ChokePoint ChokePoint `json:"choke_point"`
	// NewlyBroken paths close with this fix. A fix that only works together with later ones closes none by itself.
	NewlyBrokenPathIDs     []string `json:"newly_broken_path_ids"`
	NewlyBrokenCount       int      `json:"newly_broken_count"`
	CumulativeBrokenCount  int      `json:"cumulative_broken_count"`
	RemainingPathsCount    int      `json:"remaining_paths_count"`
	ExposureScoreAfter     int      `json:"exposure_score_after"`
	CumulativeReductionPct int      `json:"cumulative_reduction_pct"`
}

// OptimalPlanResult is a sequence of fixes within a budget.
type OptimalPlanResult struct {
	Budget                int           `json:"budget"`
	AutoHealOnly          bool          `json:"auto_heal_only"`
	StartingExposureScore int           `json:"starting_exposure_score"`
	EndingExposureScore   int           `json:"ending_exposure_score"`
	TotalReductionPct     int           `json:"total_reduction_pct"`
	TotalPathsBroken      int           `json:"total_paths_broken"`
	RemainingPaths        int           `json:"remaining_paths"`
	SelectedChokePointIDs []string      `json:"selected_choke_point_ids"`
	Steps                 []OptimalStep `json:"steps"`
}

// closedBy reports whether a set of fixes breaks a path: any one that does it alone, or all of the ones it takes together.
func closedBy(p *DiscoveredPath, fixes map[string]bool) bool {
	if slices.ContainsFunc(p.ChokePointIDs, func(id string) bool { return fixes[id] }) {
		return true
	}
	return len(p.NeedsAll) > 0 && !slices.ContainsFunc(p.NeedsAll, func(id string) bool { return !fixes[id] })
}

// ComputeOptimalRemediationPlan picks fixes one at a time, always the one that closes the most remaining risk. Where a
// path takes several fixes together, it weighs them as a set, by what each one is worth.
func ComputeOptimalRemediationPlan(res *AnalysisResult, budget int, autoHealOnly bool) *OptimalPlanResult {
	if res == nil {
		return &OptimalPlanResult{}
	}
	if budget <= 0 || budget > 25 {
		budget = 5
	}

	offered := map[string]*ChokePoint{}
	for i := range res.ChokePoints {
		if cp := &res.ChokePoints[i]; !autoHealOnly || cp.Remediation.AutoHealReady {
			offered[cp.ID] = cp
		}
	}
	var options [][]string
	for id := range offered {
		options = append(options, []string{id})
	}
	for i := range res.Paths {
		if set := res.Paths[i].NeedsAll; len(set) > 1 && !slices.ContainsFunc(set, func(id string) bool { return offered[id] == nil }) {
			options = append(options, slices.Sorted(slices.Values(set)))
		}
	}
	slices.SortFunc(options, func(a, b []string) int {
		return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(strings.Join(a, " "), strings.Join(b, " ")))
	})
	options = slices.CompactFunc(options, slices.Equal)

	start := res.Summary.AggregateExposureScore
	plan := &OptimalPlanResult{Budget: budget, AutoHealOnly: autoHealOnly, StartingExposureScore: start, EndingExposureScore: start, SelectedChokePointIDs: []string{}, Steps: []OptimalStep{}}
	remaining := slices.Clone(res.Paths)
	chosen := map[string]bool{}
	closes := func(fixes []string) (closed []string, worth float64) {
		with := map[string]bool{}
		for id := range chosen {
			with[id] = true
		}
		for _, id := range fixes {
			with[id] = true
		}
		for i := range remaining {
			if p := &remaining[i]; closedBy(p, with) {
				closed = append(closed, p.ID)
				worth += float64(p.RiskScore)
				if p.Severity == "critical" {
					worth += 25 // close critical paths first
				}
			}
		}
		return closed, worth / float64(len(fixes))
	}

	for len(plan.Steps) < budget && len(remaining) > 0 {
		var best []string
		bestWorth := 0.0
		for _, option := range options {
			fixes := slices.DeleteFunc(slices.Clone(option), func(id string) bool { return chosen[id] })
			if len(fixes) == 0 || len(fixes) > budget-len(plan.Steps) {
				continue
			}
			if closed, worth := closes(fixes); len(closed) > 0 && worth > bestWorth {
				best, bestWorth = fixes, worth
			}
		}
		if best == nil {
			break
		}
		for _, id := range best {
			closed, _ := closes([]string{id})
			chosen[id] = true
			slices.Sort(closed)
			remaining = slices.DeleteFunc(remaining, func(p DiscoveredPath) bool { return slices.Contains(closed, p.ID) })
			plan.SelectedChokePointIDs = append(plan.SelectedChokePointIDs, id)
			plan.TotalPathsBroken += len(closed)
			after := computeExposureScore(remaining)
			if start > 0 {
				plan.TotalReductionPct = max(0, int(math.Round(float64(start-after)/float64(start)*100)))
			}
			plan.EndingExposureScore = after
			if closed == nil {
				closed = []string{}
			}
			plan.Steps = append(plan.Steps, OptimalStep{
				Order: len(plan.Steps) + 1, ChokePoint: *offered[id], NewlyBrokenPathIDs: closed, NewlyBrokenCount: len(closed),
				CumulativeBrokenCount: plan.TotalPathsBroken, RemainingPathsCount: len(remaining), ExposureScoreAfter: after, CumulativeReductionPct: plan.TotalReductionPct,
			})
		}
	}
	plan.RemainingPaths = len(remaining)
	return plan
}
