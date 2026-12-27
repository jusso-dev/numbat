package attackpath

import (
	"encoding/json"
	"fmt"
	"strings"
)

// RenderSARIF exports discovered multi-hop Attack Paths in OASIS SARIF 2.1.0 format for native
// ingestion into Azure DevOps Advanced Security, GitHub Code Scanning and other pipelines.
func RenderSARIF(orgName string, res *AnalysisResult) ([]byte, error) {
	if res == nil {
		return nil, fmt.Errorf("attack path analysis result is nil")
	}
	org := firstNonEmpty(orgName, "your organisation")

	type sarifMsg struct {
		Text     string `json:"text,omitempty"`
		Markdown string `json:"markdown,omitempty"`
	}
	type sarifRule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription sarifMsg       `json:"shortDescription"`
		FullDescription  sarifMsg       `json:"fullDescription"`
		Help             sarifMsg       `json:"help"`
		Properties       map[string]any `json:"properties"`
	}
	type sarifResult struct {
		RuleID     string           `json:"ruleId"`
		Level      string           `json:"level"`
		Message    sarifMsg         `json:"message"`
		Locations  []map[string]any `json:"locations"`
		Properties map[string]any   `json:"properties"`
	}

	rules := make([]sarifRule, 0, len(res.Paths))
	results := make([]sarifResult, 0, len(res.Paths))
	seenRules := map[string]bool{}

	for _, p := range res.Paths {
		level := "note"
		secScore := "5.5"
		switch strings.ToLower(p.Severity) {
		case "critical":
			level = "error"
			secScore = fmt.Sprintf("%.1f", float64(p.RiskScore)/10.0)
			if p.RiskScore < 90 {
				secScore = "9.0"
			}
		case "high":
			level = "warning"
			secScore = fmt.Sprintf("%.1f", float64(p.RiskScore)/10.0)
			if p.RiskScore < 70 {
				secScore = "7.5"
			}
		}

		tags := []string{"security", "attack-path", p.EntryVector}
		tags = append(tags, p.MITRETechniques...)
		tags = append(tags, p.MITRETactics...)

		if !seenRules[p.ID] {
			seenRules[p.ID] = true
			var helpMD strings.Builder
			helpMD.WriteString(fmt.Sprintf("### %s\n\n", p.Title))
			helpMD.WriteString(fmt.Sprintf("- **What they reach**: %s\n", p.CrownJewel))
			helpMD.WriteString(fmt.Sprintf("- **What could happen**: %s\n\n", p.BusinessRisk))
			helpMD.WriteString("**How it could happen:**\n\n")
			for i, st := range p.Steps {
				fmt.Fprintf(&helpMD, "%d. %s\n", i+1, st)
			}
			if len(p.BreakTheChain) > 0 {
				helpMD.WriteString("\n**How to break it:**\n")
				for _, act := range p.BreakTheChain {
					helpMD.WriteString(fmt.Sprintf("- **%s** (%s): %s\n", act.Title, firstNonEmpty(act.E8Control, "Essential Eight"), act.Summary))
				}
			}

			rules = append(rules, sarifRule{
				ID:               p.ID,
				Name:             strings.ReplaceAll(p.ID, "-", "_"),
				ShortDescription: sarifMsg{Text: p.Title},
				FullDescription:  sarifMsg{Text: p.BusinessRisk},
				Help:             sarifMsg{Text: p.BusinessRisk, Markdown: helpMD.String()},
				Properties: map[string]any{
					"tags":              uniqueStrings(tags),
					"security-severity": secScore,
					"precision":         "high",
				},
			})
		}

		primaryAsset := "estate"
		if len(p.AffectedHosts) > 0 {
			primaryAsset = slug(p.AffectedHosts[0])
		}
		results = append(results, sarifResult{
			RuleID: p.ID,
			Level:  level,
			Message: sarifMsg{
				Text: fmt.Sprintf("[%s | Risk %d/100] %s (Crown Jewel: %s | MITRE: %s)",
					strings.ToUpper(p.Severity), p.RiskScore, p.Title, p.CrownJewel, strings.Join(p.MITRETechniques, ", ")),
			},
			Locations: []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{
							"uri": fmt.Sprintf("estate/%s", primaryAsset),
						},
					},
				},
			},
			Properties: map[string]any{
				"organisation":     org,
				"risk_score":       p.RiskScore,
				"severity":         p.Severity,
				"entry_vector":     p.EntryVector,
				"crown_jewel":      p.CrownJewel,
				"blast_radius":     p.BlastRadius,
				"affected_hosts":   p.AffectedHosts,
				"mitre_techniques": p.MITRETechniques,
				"mitre_tactics":    p.MITRETactics,
			},
		})
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":            "Numbat",
						"organization":    "Numbat",
						"semanticVersion": "1.0.0",
						"informationUri":  "https://github.com/jusso-dev/numbat",
						"rules":           rules,
					},
				},
				"results": results,
				"properties": map[string]any{
					"organisation":             org,
					"total_paths":              res.Summary.TotalPaths,
					"critical_paths":           res.Summary.CriticalPaths,
					"aggregate_exposure_score": res.Summary.AggregateExposureScore,
				},
			},
		},
	}

	return json.MarshalIndent(doc, "", "  ")
}
