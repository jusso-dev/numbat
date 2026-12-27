package m365

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
)

// DefenderCorrelationItem compares Microsoft Defender for Endpoint TVM detections against
// Numbat's sovereign endpoint vulnerability matches to highlight convergence and blind spots.
type DefenderCorrelationItem struct {
	CVEID             string  `json:"cve_id"`
	Product           string  `json:"product"`
	Severity          string  `json:"severity"`
	CVSS              float64 `json:"cvss"`
	DefenderMachines  int     `json:"defender_machines"`
	NumbatHostsCount  int     `json:"numbat_hosts_count"`
	NumbatRealRisk    float64 `json:"numbat_real_risk"`
	AutoHealAvailable bool    `json:"auto_heal_available"`
	CorrelationStatus string  `json:"correlation_status"` // confirmed_both, defender_only, numbat_only
	ActionSummary     string  `json:"action_summary"`
}

// CorrelateDefenderWithNumbat cross-references Microsoft Defender for Endpoint vulnerability telemetry
// against Numbat's sovereign SQLite findings.
func CorrelateDefenderWithNumbat(snap *Snapshot, findings []store.VulnFinding) []DefenderCorrelationItem {
	type numbatAgg struct {
		cveID    string
		product  string
		severity string
		cvss     float64
		maxRisk  float64
		hosts    map[string]bool
		autoHeal bool
	}
	numbatByCVE := map[string]*numbatAgg{}
	for _, f := range findings {
		if f.Status != "open" && f.Status != "in_remediation" {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(f.CVEID))
		agg, ok := numbatByCVE[key]
		if !ok {
			agg = &numbatAgg{
				cveID:    key,
				product:  f.SoftwareName,
				severity: f.RiskTier,
				cvss:     f.CVSSScore,
				hosts:    map[string]bool{},
			}
			numbatByCVE[key] = agg
		}
		if f.RealRiskScore > agg.maxRisk {
			agg.maxRisk = f.RealRiskScore
		}
		if f.CVSSScore > agg.cvss {
			agg.cvss = f.CVSSScore
		}
		agg.hosts[f.DeviceID] = true
		if f.WingetID != "" || f.FixedVersion == "UNINSTALL_EOL" {
			agg.autoHeal = true
		}
	}

	out := make([]DefenderCorrelationItem, 0)
	seen := map[string]bool{}

	if snap != nil {
		for _, dv := range snap.Defender.Vulnerabilities {
			key := strings.ToUpper(strings.TrimSpace(dv.CVEID))
			seen[key] = true
			if agg, ok := numbatByCVE[key]; ok {
				action := "Both found it."
				out = append(out, DefenderCorrelationItem{
					CVEID:             key,
					Product:           cmp.Or(dv.Product, agg.product),
					Severity:          strings.ToLower(dv.Severity),
					CVSS:              dv.CVSS,
					DefenderMachines:  dv.ExposedMachines,
					NumbatHostsCount:  len(agg.hosts),
					NumbatRealRisk:    agg.maxRisk,
					AutoHealAvailable: agg.autoHeal,
					CorrelationStatus: "confirmed_both",
					ActionSummary:     action,
				})
			} else {
				out = append(out, DefenderCorrelationItem{
					CVEID:             key,
					Product:           dv.Product,
					Severity:          strings.ToLower(dv.Severity),
					CVSS:              dv.CVSS,
					DefenderMachines:  dv.ExposedMachines,
					NumbatHostsCount:  0,
					CorrelationStatus: "defender_only",
					ActionSummary:     "Only Defender found it. Check that those endpoints have the Numbat agent.",
				})
			}
		}
	}

	// Surface top Numbat-exclusive high/extreme CVEs (e.g. Linux, macOS, shadow-IT, or ARTEX zero-days missed by Defender TVM).
	numbatOnly := make([]*numbatAgg, 0)
	for key, agg := range numbatByCVE {
		if !seen[key] && agg.maxRisk >= 70 {
			numbatOnly = append(numbatOnly, agg)
		}
	}
	sort.Slice(numbatOnly, func(i, j int) bool {
		if numbatOnly[i].maxRisk != numbatOnly[j].maxRisk {
			return numbatOnly[i].maxRisk > numbatOnly[j].maxRisk
		}
		return numbatOnly[i].cveID < numbatOnly[j].cveID
	})
	for i, agg := range numbatOnly {
		if i >= 6 {
			break
		}
		out = append(out, DefenderCorrelationItem{
			CVEID:             agg.cveID,
			Product:           agg.product,
			Severity:          agg.severity,
			CVSS:              agg.cvss,
			DefenderMachines:  0,
			NumbatHostsCount:  len(agg.hosts),
			NumbatRealRisk:    agg.maxRisk,
			AutoHealAvailable: agg.autoHeal,
			CorrelationStatus: "numbat_only",
			ActionSummary:     "Only Numbat found it. Check that those endpoints are onboarded to Defender.",
		})
	}

	sort.Slice(out, func(i, j int) bool {
		rank := func(s string) int {
			switch s {
			case "confirmed_both":
				return 3
			case "numbat_only":
				return 2
			default:
				return 1
			}
		}
		if rank(out[i].CorrelationStatus) != rank(out[j].CorrelationStatus) {
			return rank(out[i].CorrelationStatus) > rank(out[j].CorrelationStatus)
		}
		if out[i].NumbatRealRisk != out[j].NumbatRealRisk {
			return out[i].NumbatRealRisk > out[j].NumbatRealRisk
		}
		return out[i].CVEID < out[j].CVEID
	})
	return out
}

// RenderDefenderCorrelationCSV serialises Defender TVM vs Numbat Sovereign CVE correlation
// rows into a formula-hardened RFC 4180 CSV spreadsheet for SOC & CISO coverage audits.
func RenderDefenderCorrelationCSV(items []DefenderCorrelationItem) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{
		"CVE ID",
		"Product",
		"Severity",
		"CVSS",
		"Found By",
		"Endpoints In Defender",
		"Endpoints In Numbat",
		"Numbat Risk Score",
		"Auto-Heal Can Fix It",
		"What To Do",
	}); err != nil {
		return nil, err
	}
	for _, it := range items {
		autoHeal := "No"
		if it.AutoHealAvailable {
			autoHeal = "Yes"
		}
		if err := w.Write([]string{
			sanitizeM365CSV(it.CVEID),
			sanitizeM365CSV(it.Product),
			sanitizeM365CSV(strings.ToUpper(it.Severity)),
			fmt.Sprintf("%.1f", it.CVSS),
			sanitizeM365CSV(it.CorrelationStatus),
			strconv.Itoa(it.DefenderMachines),
			strconv.Itoa(it.NumbatHostsCount),
			fmt.Sprintf("%.1f", it.NumbatRealRisk),
			autoHeal,
			sanitizeM365CSV(it.ActionSummary),
		}); err != nil {
			return nil, err
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func sanitizeM365CSV(v string) string {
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
