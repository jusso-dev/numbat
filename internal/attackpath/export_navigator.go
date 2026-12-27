package attackpath

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/jusso-dev/numbat/internal/mitre"
)

type navigatorLayer struct {
	Name          string               `json:"name"`
	Versions      navigatorVersions    `json:"versions"`
	Domain        string               `json:"domain"`
	Description   string               `json:"description"`
	Sorting       int                  `json:"sorting"`
	Layout        navigatorLayout      `json:"layout"`
	HideDisabled  bool                 `json:"hideDisabled"`
	Techniques    []navigatorTechnique `json:"techniques"`
	Gradient      navigatorGradient    `json:"gradient"`
	LegendItems   []navigatorLegend    `json:"legendItems"`
	ShowTacticRow bool                 `json:"showTacticRowBackground"`
}

type navigatorVersions struct {
	Attack    string `json:"attack"`
	Navigator string `json:"navigator"`
	Layer     string `json:"layer"`
}

type navigatorLayout struct {
	Layout              string `json:"layout"`
	AggregateFunction   string `json:"aggregateFunction"`
	ShowID              bool   `json:"showID"`
	ShowName            bool   `json:"showName"`
	ShowAggregateScores bool   `json:"showAggregateScores"`
}

type navigatorTechnique struct {
	TechniqueID string              `json:"techniqueID"`
	Score       int                 `json:"score"`
	Color       string              `json:"color,omitempty"`
	Comment     string              `json:"comment"`
	Enabled     bool                `json:"enabled"`
	Metadata    []navigatorMetadata `json:"metadata,omitempty"`
}

type navigatorMetadata struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type navigatorGradient struct {
	Colors   []string `json:"colors"`
	MinValue int      `json:"minValue"`
	MaxValue int      `json:"maxValue"`
}

type navigatorLegend struct {
	Label string `json:"label"`
	Color string `json:"color"`
}

// RenderATTACKNavigatorJSON produces a standards-compliant MITRE ATT&CK Navigator v4.5
// Enterprise layer JSON file ready to load directly into ATT&CK Navigator for SOC, IRAP,
// and purple-team threat coverage workshops.
func RenderATTACKNavigatorJSON(orgName string, res *AnalysisResult) ([]byte, error) {
	if res == nil {
		return nil, fmt.Errorf("analysis result is nil")
	}

	type techAcc struct {
		id      string
		maxRisk int
		count   int
		paths   map[string]bool
		hosts   map[string]bool
	}
	byTech := map[string]*techAcc{}

	for _, p := range res.Paths {
		for _, rawT := range p.MITRETechniques {
			tid := strings.ToUpper(strings.TrimSpace(rawT))
			if tid == "" {
				continue
			}
			acc, ok := byTech[tid]
			if !ok {
				acc = &techAcc{
					id:    tid,
					paths: map[string]bool{},
					hosts: map[string]bool{},
				}
				byTech[tid] = acc
			}
			if p.RiskScore > acc.maxRisk {
				acc.maxRisk = p.RiskScore
			}
			if !acc.paths[p.ID] {
				acc.paths[p.ID] = true
				acc.count++
			}
			for _, h := range p.AffectedHosts {
				acc.hosts[h] = true
			}
		}
	}

	techs := make([]navigatorTechnique, 0, len(byTech))
	for _, acc := range byTech {
		score := acc.maxRisk
		if score > 100 {
			score = 100
		}
		comment := countOf(acc.count, "attack path uses", "attack paths use") + " this"
		if hosts := sortedMapKeys(acc.hosts); len(hosts) > 0 {
			comment += ", through " + andList(firstN(hosts, 5))
		}

		techs = append(techs, navigatorTechnique{
			TechniqueID: acc.id,
			Score:       score,
			Comment:     comment + ".",
			Enabled:     true,
			Metadata: []navigatorMetadata{
				{Name: "Attack paths", Value: fmt.Sprintf("%d", acc.count)},
			},
		})
	}
	sort.Slice(techs, func(i, j int) bool {
		if techs[i].Score != techs[j].Score {
			return techs[i].Score > techs[j].Score
		}
		return techs[i].TechniqueID < techs[j].TechniqueID
	})

	layer := navigatorLayer{
		Name: fmt.Sprintf("Attack paths, %s", firstNonEmpty(orgName, "your organisation")),
		Versions: navigatorVersions{
			Attack:    mitre.Version,
			Navigator: "5.1.0",
			Layer:     "4.5",
		},
		Domain: "enterprise-attack",
		Description: fmt.Sprintf(
			"Live MITRE ATT&CK technique exposure discovered by Numbat (%d active paths, %d critical, Exposure Score %d/100).",
			res.Summary.TotalPaths, res.Summary.CriticalPaths, res.Summary.AggregateExposureScore,
		),
		Sorting: 3,
		Layout: navigatorLayout{
			Layout:              "side",
			AggregateFunction:   "max",
			ShowID:              true,
			ShowName:            true,
			ShowAggregateScores: true,
		},
		HideDisabled: false,
		Techniques:   techs,
		Gradient: navigatorGradient{
			Colors:   []string{"#fef3c7", "#f97316", "#dc2626"},
			MinValue: 40,
			MaxValue: 100,
		},
		LegendItems: []navigatorLegend{
			{Label: "Medium Exposure (40-69)", Color: "#fef3c7"},
			{Label: "High Exposure (70-84)", Color: "#f97316"},
			{Label: "Critical Active Chain (85-100)", Color: "#dc2626"},
		},
		ShowTacticRow: true,
	}
	return json.MarshalIndent(layer, "", "  ")
}
