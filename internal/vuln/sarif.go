package vuln

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
)

// SARIFLog implements OASIS SARIF 2.1.0 for importing Numbat vulnerability findings into
// Microsoft Defender for DevOps, GitHub Advanced Security, Azure DevOps, and SIEM tooling.
type SARIFLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []SARIFRun `json:"runs"`
}

// SARIFRun contains tool metadata and matched findings.
type SARIFRun struct {
	Tool    SARIFTool     `json:"tool"`
	Results []SARIFResult `json:"results"`
}

// SARIFTool identifies Numbat as the vulnerability scanner.
type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

// SARIFDriver describes Numbat and its matched CVE rule catalogue.
type SARIFDriver struct {
	Name           string      `json:"name"`
	Organization   string      `json:"organization"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []SARIFRule `json:"rules"`
}

// SARIFRule documents a single CVE advisory rule inside a SARIF 2.1.0 log.
type SARIFRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription SARIFMessage   `json:"shortDescription"`
	Help             SARIFMessage   `json:"help"`
	Properties       map[string]any `json:"properties,omitempty"`
}

// SARIFResult links a rule finding to an affected endpoint and software component.
type SARIFResult struct {
	RuleID     string          `json:"ruleId"`
	Level      string          `json:"level"` // error, warning, note
	Message    SARIFMessage    `json:"message"`
	Locations  []SARIFLocation `json:"locations"`
	Properties map[string]any  `json:"properties,omitempty"`
}

// SARIFMessage carries plain-text message content.
type SARIFMessage struct {
	Text string `json:"text"`
}

// SARIFLocation identifies the endpoint host and software artefact.
type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
	LogicalLocations []SARIFLogicalLoc     `json:"logicalLocations,omitempty"`
}

// SARIFPhysicalLocation identifies a logical endpoint/package URI in SARIF format.
type SARIFPhysicalLocation struct {
	ArtifactLocation struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
}

// SARIFLogicalLoc records endpoint hostname and rollout ring metadata.
type SARIFLogicalLoc struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

// BuildSARIFReport generates a standards-compliant SARIF 2.1.0 JSON report from vulnerability findings.
func BuildSARIFReport(orgName string, findings []store.VulnFinding) *SARIFLog {
	if strings.TrimSpace(orgName) == "" {
		orgName = store.DefaultOrganisationName
	}
	ruleMap := map[string]SARIFRule{}
	results := make([]SARIFResult, 0, len(findings))

	for _, f := range findings {
		if f.Status == "resolved" {
			continue
		}
		if _, ok := ruleMap[f.CVEID]; !ok {
			tags := []string{"security", f.E8Strategy}
			if f.InKEV {
				tags = append(tags, "CISA-KEV")
			}
			if f.ArtexExploited {
				tags = append(tags, "automated-attacks")
			}
			ruleMap[f.CVEID] = SARIFRule{
				ID:               f.CVEID,
				Name:             f.CVEID,
				ShortDescription: SARIFMessage{Text: firstNonEmptyStr(f.Title, f.CVEID+" in "+f.SoftwareName)},
				Help:             SARIFMessage{Text: f.RemediationHint},
				Properties: map[string]any{
					"security-severity": fmt.Sprintf("%.1f", f.CVSSScore),
					"tags":              tags,
					"epss":              f.EPSSScore,
					"in_kev":            f.InKEV,
					"artex_exploited":   f.ArtexExploited,
				},
			}
		}

		loc := SARIFLocation{
			LogicalLocations: []SARIFLogicalLoc{
				{
					Name:               f.Hostname,
					FullyQualifiedName: fmt.Sprintf("%s/%s@%s", f.Hostname, f.SoftwareName, f.InstalledVersion),
					Kind:               "endpoint",
				},
			},
		}
		loc.PhysicalLocation.ArtifactLocation.URI = fmt.Sprintf("endpoints/%s/%s", slugify(f.Hostname), slugify(f.SoftwareName))

		results = append(results, SARIFResult{
			RuleID: f.CVEID,
			Level:  sarifLevel(f.RiskTier),
			Message: SARIFMessage{
				Text: fmt.Sprintf("%s on %s (%s %s -> %s) | Real-Risk %.1f (%s) | Fix within %s. %s",
					f.CVEID, f.Hostname, f.SoftwareName, f.InstalledVersion, f.FixedVersion,
					f.RealRiskScore, strings.ToUpper(f.RiskTier), f.DeadlineText(), f.RemediationHint),
			},
			Locations: []SARIFLocation{loc},
			Properties: map[string]any{
				"device_id":        f.DeviceID,
				"hostname":         f.Hostname,
				"real_risk_score":  f.RealRiskScore,
				"risk_tier":        f.RiskTier,
				"sla_window_hours": f.SLAWindowHours,
				"sla_status":       f.SLAStatus,
				"workflow_status":  f.Status,
				"winget_id":        f.WingetID,
			},
		})
	}

	rules := make([]SARIFRule, 0, len(ruleMap))
	for _, r := range ruleMap {
		rules = append(rules, r)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	return &SARIFLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{
			{
				Tool: SARIFTool{
					Driver: SARIFDriver{
						Name:           "Numbat Sovereign Vulnerability Engine",
						Organization:   orgName,
						Version:        "1.0.0",
						InformationURI: "https://github.com/jusso-dev/numbat",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
}

// RenderVulnsCSV renders the vulnerability queue as RFC 4180 CSV for spreadsheets and governance evidence.
func RenderVulnsCSV(findings []store.VulnFinding) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	header := []string{
		"CVE ID", "Hostname", "OS", "Software", "Installed Version", "Fixed Version", "Winget ID",
		"CVSS", "EPSS", "CISA KEV", "Automated Attacks", "Internet Exposed", "Risk Score", "Risk",
		"Essential Eight Strategy", "Fix Within (h)", "Deadline Status", "Status", "What To Do",
	}
	if err := w.Write(header); err != nil {
		return nil, err
	}
	for _, f := range findings {
		row := []string{
			sanitizeVulnCSV(f.CVEID),
			sanitizeVulnCSV(f.Hostname),
			sanitizeVulnCSV(f.DeviceOS),
			sanitizeVulnCSV(f.SoftwareName),
			sanitizeVulnCSV(f.InstalledVersion),
			sanitizeVulnCSV(f.FixedVersion),
			sanitizeVulnCSV(f.WingetID),
			fmt.Sprintf("%.1f", f.CVSSScore),
			fmt.Sprintf("%.3f", f.EPSSScore),
			strconv.FormatBool(f.InKEV),
			strconv.FormatBool(f.ArtexExploited),
			strconv.FormatBool(f.InternetExposed),
			fmt.Sprintf("%.1f", f.RealRiskScore),
			sanitizeVulnCSV(f.RiskTier),
			sanitizeVulnCSV(f.E8Strategy),
			strconv.Itoa(f.SLAWindowHours),
			sanitizeVulnCSV(f.SLAStatus),
			sanitizeVulnCSV(f.Status),
			sanitizeVulnCSV(f.RemediationHint),
		}
		if err := w.Write(row); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func sanitizeVulnCSV(v string) string {
	trimmed := strings.TrimLeft(v, " \t\r")
	if len(trimmed) > 0 {
		switch trimmed[0] {
		case '=', '+', '-', '@':
			return "'" + v
		}
	}
	if len(v) > 0 && (v[0] == '\t' || v[0] == '\r') {
		return "'" + v
	}
	return v
}

func sarifLevel(riskTier string) string {
	switch strings.ToLower(riskTier) {
	case "extreme", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
