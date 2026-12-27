package compliance

import (
	"fmt"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/when"
)

// Outcomes for a maturity level.
const (
	LevelMet         = "met"
	LevelGap         = "gap"         // at least one requirement is known not to be met
	LevelUnconfirmed = "unconfirmed" // nothing is known to fail, but some requirements have no evidence
)

// maturityUnconfirmed is shown in place of a level Numbat cannot stand behind.
const maturityUnconfirmed = "Unconfirmed"

const (
	sourceLive     = "Live evidence"
	sourceAttested = "Attestation"
	sourceNone     = "Needs attestation"
)

// RequirementResult is one Essential Eight requirement with the evidence behind its status.
type RequirementResult struct {
	Control   string `json:"control"`
	FromLevel int    `json:"from_level"`
	ToLevel   int    `json:"to_level"`
	Statement string `json:"statement"`
	Status    Status `json:"status"`
	Evidence  string `json:"evidence"`
	Action    string `json:"action,omitempty"`
	Source    string `json:"source"`
	// Attestation is shown even when live evidence contradicts it, so an assessor sees both.
	Attestation *store.Attestation `json:"attestation,omitempty"`
}

// EssentialEightStrategyScore captures maturity level attainment for one strategy.
type EssentialEightStrategyScore struct {
	Code            string              `json:"code"` // P1..P8
	Name            string              `json:"name"`
	AchievedML      string              `json:"achieved_ml"` // ML0 to ML3, or Unconfirmed
	TargetML        string              `json:"target_ml"`
	ML1Met          bool                `json:"ml1_met"`
	ML2Met          bool                `json:"ml2_met"`
	ML3Met          bool                `json:"ml3_met"`
	Levels          [3]string           `json:"levels"` // LevelMet, LevelGap or LevelUnconfirmed for ML1 to ML3
	EvidenceSummary string              `json:"evidence_summary"`
	NextAction      string              `json:"next_action"`
	Requirements    []RequirementResult `json:"requirements"`
}

// assessEssentialEight assesses every requirement. A strategy reaches a level only when each requirement at
// that level is met, by live evidence or by a current attestation.
func assessEssentialEight(f *facts, attestations map[string]store.Attestation) ([]EssentialEightStrategyScore, string) {
	out := make([]EssentialEightStrategyScore, 0, len(essentialEight))
	for _, s := range essentialEight {
		results := make([]RequirementResult, 0, len(s.Requirements))
		for _, r := range s.Requirements {
			results = append(results, assessRequirement(f, r, attestations))
		}
		out = append(out, scoreStrategy(s, results))
	}
	return out, overallMaturity(out)
}

// nobodySays is the evidence for what Numbat cannot check, while nobody has said anything about it.
const nobodySays = "Numbat cannot check this. Someone who knows has to attest to it."

func assessRequirement(f *facts, r requirement, attestations map[string]store.Attestation) RequirementResult {
	res := RequirementResult{Control: r.Control, FromLevel: int(r.From), ToLevel: int(r.To), Statement: r.Statement}
	live := notAssessed(nobodySays)
	if r.check != nil {
		live = r.check(f)
	}
	res.Status, res.Evidence, res.Action, res.Source = live.Status, live.Evidence, live.Action, sourceLive
	if live.Status == StatusNotAssessed {
		res.Source = sourceNone
	}

	att, ok := attestations[r.Control]
	if !ok {
		return res
	}
	res.Attestation = &att
	who := fmt.Sprintf("%s on %s", att.AttestedBy, when.Date(att.CreatedAt))
	switch {
	case att.Expired(f.now):
		if live.Status == StatusNotAssessed {
			res.Evidence = fmt.Sprintf("The attestation by %s has expired.", who)
			res.Action = "Review the evidence and attest again."
		}
	case live.Status == StatusFail || live.Status == StatusPartial:
		if att.Outcome != store.AttestedNotMet {
			res.Evidence += fmt.Sprintf(" %s attested otherwise, but live evidence takes priority.", att.AttestedBy)
		}
	case att.Outcome == store.AttestedNotMet:
		res.Status, res.Source = StatusFail, sourceAttested
		res.Evidence = fmt.Sprintf("Recorded as not met by %s: %s", who, att.Statement)
	case live.Status == StatusNotAssessed:
		res.Status, res.Source = StatusPass, sourceAttested
		verb := "Attested"
		if att.Outcome == store.AttestedNotApplicable {
			verb = "Recorded as not applicable"
		}
		res.Evidence = fmt.Sprintf("%s by %s: %s", verb, who, att.Statement)
		res.Action = ""
	}
	return res
}

func scoreStrategy(s strategy, results []RequirementResult) EssentialEightStrategyScore {
	score := EssentialEightStrategyScore{Code: s.Code, Name: s.Name, TargetML: "ML2", Requirements: results}
	var firstGap, firstUnknown *RequirementResult
	pass, fail, unknown := 0, 0, 0
	for i := range results {
		r := &results[i]
		switch r.Status {
		case StatusPass:
			pass++
		case StatusNotAssessed:
			unknown++
			if firstUnknown == nil || r.FromLevel < firstUnknown.FromLevel {
				firstUnknown = r
			}
		default:
			fail++
			if firstGap == nil || r.FromLevel < firstGap.FromLevel {
				firstGap = r
			}
		}
	}

	for lvl := 1; lvl <= 3; lvl++ {
		state := LevelMet
		for i := range results {
			if results[i].FromLevel > lvl || results[i].ToLevel < lvl {
				continue
			}
			if st := results[i].Status; st == StatusFail || st == StatusPartial {
				state = LevelGap
				break
			} else if st == StatusNotAssessed {
				state = LevelUnconfirmed
			}
		}
		score.Levels[lvl-1] = state
	}
	score.ML1Met = score.Levels[0] == LevelMet
	score.ML2Met = score.ML1Met && score.Levels[1] == LevelMet
	score.ML3Met = score.ML2Met && score.Levels[2] == LevelMet
	switch {
	case score.ML3Met:
		score.AchievedML = "ML3"
	case score.ML2Met:
		score.AchievedML = "ML2"
	case score.ML1Met:
		score.AchievedML = "ML1"
	case score.Levels[0] == LevelGap:
		score.AchievedML = "ML0"
	default:
		score.AchievedML = maturityUnconfirmed
	}

	score.EvidenceSummary = fmt.Sprintf("%d met, %d not met, %d without evidence.", pass, fail, unknown)
	switch {
	case firstGap != nil:
		score.EvidenceSummary += " " + firstGap.Evidence
		score.NextAction = firstGap.Action
		if score.NextAction == "" {
			score.NextAction = "Close the gap in " + firstGap.Control + "."
		}
	case firstUnknown != nil:
		score.NextAction = fmt.Sprintf("Attest to %s, starting with %s: %s", plural(unknown, "requirement", "requirements"), firstUnknown.Control, firstUnknown.Statement)
	default:
		score.NextAction = "Keep evidence current and renew attestations before they expire."
	}
	return score
}

// overallMaturity is the lowest strategy, as ASD defines it. One strategy without enough evidence leaves
// the whole result unconfirmed, unless another is already known to be at level zero.
func overallMaturity(strategies []EssentialEightStrategyScore) string {
	lowest, unconfirmed := "ML3", false
	for _, s := range strategies {
		if s.AchievedML == maturityUnconfirmed {
			unconfirmed = true
		} else if s.AchievedML < lowest {
			lowest = s.AchievedML
		}
	}
	if unconfirmed && lowest != "ML0" {
		return maturityUnconfirmed
	}
	return lowest
}

// nextLevel is the level the organisation is working towards, and how many strategies already meet it.
func nextLevel(strategies []EssentialEightStrategyScore, overall string) (level, met int) {
	level = 1
	switch overall {
	case "ML1":
		level = 2
	case "ML2", "ML3":
		level = 3
	}
	for _, s := range strategies {
		if [...]bool{s.ML1Met, s.ML2Met, s.ML3Met}[level-1] {
			met++
		}
	}
	return level, met
}

func essentialEightFramework(strategies []EssentialEightStrategyScore, overall string) FrameworkScore {
	controls := make([]ControlEvidence, 0, len(strategies))
	for _, s := range strategies {
		status := StatusNotAssessed
		switch {
		case s.ML2Met:
			status = StatusPass
		case s.Levels[0] == LevelGap:
			status = StatusFail
		case s.ML1Met || s.Levels[1] == LevelGap:
			status = StatusPartial
		}
		controls = append(controls, ControlEvidence{
			ControlID: "E8-" + s.Code, Strategy: s.Name, TargetMaturity: s.TargetML, Status: status,
			Title:    fmt.Sprintf("%s (Achieved: %s / Target: %s)", s.Name, s.AchievedML, s.TargetML),
			Evidence: s.EvidenceSummary, Remediation: s.NextAction, Source: "Endpoints, Microsoft 365 and attestations",
		})
	}
	summary := fmt.Sprintf("Overall maturity across the 8 strategies: %s.", overall)
	if overall == maturityUnconfirmed {
		summary = "Overall maturity cannot be confirmed until every strategy has evidence or an attestation."
	}
	fw := scoreFramework("essential-eight", "ASD Essential Eight", "Australian Signals Directorate (ASD)", "November 2023 (ML1-ML3)", summary,
		"Numbat checks all 8 strategies", controls)
	level, met := nextLevel(strategies, overall)
	fw.Result = fmt.Sprintf("%d of %d strategies meet Level %d", met, len(strategies), level)
	return fw
}

// EssentialEightControls maps each control number to its statement, for validating attestations.
func EssentialEightControls() map[string]string {
	out := map[string]string{}
	for _, s := range essentialEight {
		for _, r := range s.Requirements {
			out[strings.ToUpper(r.Control)] = r.Statement
		}
	}
	return out
}

func currentAttestations(list []store.Attestation) map[string]store.Attestation {
	out := make(map[string]store.Attestation, len(list))
	for _, a := range list {
		if prev, ok := out[a.Control]; !ok || a.CreatedAt.After(prev.CreatedAt) {
			out[a.Control] = a
		}
	}
	return out
}

// MaxAttestationAge keeps attestations to a yearly review.
const MaxAttestationAge = 365 * 24 * time.Hour
