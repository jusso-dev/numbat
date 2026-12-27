package vuln

import (
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jusso-dev/numbat/internal/store"
)

// CycloneDXBOM implements a CycloneDX 1.5 JSON Software Bill of Materials (SBOM) with VEX/vulnerability linkage.
type CycloneDXBOM struct {
	BOMFormat       string                   `json:"bomFormat"`
	SpecVersion     string                   `json:"specVersion"`
	SerialNumber    string                   `json:"serialNumber"`
	Version         int                      `json:"version"`
	Metadata        CycloneDXMetadata        `json:"metadata"`
	Components      []CycloneDXComponent     `json:"components"`
	Vulnerabilities []CycloneDXVulnerability `json:"vulnerabilities,omitempty"`
}

// CycloneDXMetadata describes the sovereign Numbat generator and target scope.
type CycloneDXMetadata struct {
	Timestamp string             `json:"timestamp"`
	Tools     []CycloneDXTool    `json:"tools"`
	Component CycloneDXComponent `json:"component"`
}

// CycloneDXTool identifies Numbat as the SBOM producer.
type CycloneDXTool struct {
	Vendor  string `json:"vendor"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// CycloneDXProperty carries sovereign metadata such as Winget ID, EOL state, and fleet host counts.
type CycloneDXProperty struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CycloneDXComponent describes an operating system or installed application component.
type CycloneDXComponent struct {
	BOMRef     string              `json:"bom-ref,omitempty"`
	Type       string              `json:"type"` // platform, device, operating-system, application
	Name       string              `json:"name"`
	Version    string              `json:"version,omitempty"`
	Publisher  string              `json:"publisher,omitempty"`
	PURL       string              `json:"purl,omitempty"`
	CPE        string              `json:"cpe,omitempty"`
	Properties []CycloneDXProperty `json:"properties,omitempty"`
}

// CycloneDXVulnerability maps a matched CVE finding onto affected SBOM component refs.
type CycloneDXVulnerability struct {
	ID             string                   `json:"id"`
	Source         map[string]string        `json:"source,omitempty"`
	Ratings        []CycloneDXRating        `json:"ratings,omitempty"`
	Description    string                   `json:"description,omitempty"`
	Recommendation string                   `json:"recommendation,omitempty"`
	Properties     []CycloneDXProperty      `json:"properties,omitempty"`
	Affects        []CycloneDXAffectsTarget `json:"affects,omitempty"`
}

// CycloneDXRating holds CVSS or Numbat Real-Risk scoring details.
type CycloneDXRating struct {
	Score    float64 `json:"score"`
	Severity string  `json:"severity"`
	Method   string  `json:"method"`
}

// CycloneDXAffectsTarget links a vulnerability to a component bom-ref.
type CycloneDXAffectsTarget struct {
	Ref string `json:"ref"`
}

// FleetSoftwareEntry aggregates an installed application across all managed endpoints.
type FleetSoftwareEntry struct {
	Name           string   `json:"name"`
	Publisher      string   `json:"publisher"`
	WingetID       string   `json:"winget_id,omitempty"`
	Versions       []string `json:"versions"`
	DeviceCount    int      `json:"device_count"`
	Hostnames      []string `json:"hostnames"`
	DeviceIDs      []string `json:"device_ids"`
	InstallSources []string `json:"install_sources"`
	EndOfLife      bool     `json:"end_of_life"`
	// Unsupported lists the installed versions that the vendor no longer fixes. ReplaceWith is what to move to, and is
	// empty if the product itself is gone.
	Unsupported   []string `json:"unsupported_versions,omitempty"`
	SupportEnded  string   `json:"support_ended,omitempty"`
	ReplaceWith   string   `json:"replace_with,omitempty"`
	OpenVulnCount int      `json:"open_vuln_count"`
	// Unchecked is set when it came with a system that could not be checked for vulnerabilities.
	Unchecked       bool   `json:"unchecked,omitempty"`
	HighestRiskTier string `json:"highest_risk_tier"`
	FixedVersion    string `json:"fixed_version,omitempty"`
	TopCVEID        string `json:"top_cve_id,omitempty"`
	// FixStatus is how far an Auto-Heal fix for it has got, when there is one.
	FixStatus string `json:"fix_status,omitempty"`
}

// BuildCycloneDXSBOM constructs a standards-compliant CycloneDX 1.5 JSON SBOM for the fleet or a single device.
func BuildCycloneDXSBOM(orgName, scopeLabel string, devices []store.Device, findings []store.VulnFinding) *CycloneDXBOM {
	if strings.TrimSpace(orgName) == "" {
		orgName = "Sovereign Enterprise Estate"
	}
	if strings.TrimSpace(scopeLabel) == "" {
		scopeLabel = orgName + " Fleet"
	}
	scopeType := "platform"
	if len(devices) == 1 {
		scopeType = "device"
	}

	type compAcc struct {
		comp      CycloneDXComponent
		hostnames map[string]bool
	}
	compMap := map[string]*compAcc{}
	refsOf := map[string][]string{} // by softwareIDs

	for _, d := range devices {
		// Record OS component.
		osKey := strings.ToLower(strings.TrimSpace(d.OSName)) + "|" + strings.TrimSpace(d.OSVersion)
		osRef := fmt.Sprintf("os:%s@%s", slugify(d.OSName), d.OSVersion)
		if _, ok := compMap[osKey]; !ok {
			compMap[osKey] = &compAcc{
				comp: CycloneDXComponent{
					BOMRef:  osRef,
					Type:    "operating-system",
					Name:    d.OSName,
					Version: d.OSVersion,
					PURL:    fmt.Sprintf("pkg:generic/%s@%s", url.PathEscape(slugify(d.OSName)), url.PathEscape(d.OSVersion)),
				},
				hostnames: map[string]bool{},
			}
		}
		compMap[osKey].hostnames[d.Hostname] = true
		refsOf[strings.ToLower(d.OSName)+"|"+d.OSVersion] = []string{osRef}

		// Record installed software components.
		for _, sw := range d.Software {
			key := strings.ToLower(strings.TrimSpace(sw.Name)) + "|" + strings.TrimSpace(sw.Version)
			ref := fmt.Sprintf("app:%s@%s", slugify(sw.Name), sw.Version)
			if _, ok := compMap[key]; !ok {
				purl := sw.PURL
				if purl == "" {
					if sw.WingetID != "" {
						purl = fmt.Sprintf("pkg:winget/%s@%s", url.PathEscape(sw.WingetID), url.PathEscape(sw.Version))
					} else {
						purl = fmt.Sprintf("pkg:generic/%s@%s", url.PathEscape(slugify(sw.Name)), url.PathEscape(sw.Version))
					}
				}
				props := []CycloneDXProperty{
					{Name: "numbat:install_source", Value: sw.InstallSource},
				}
				if sw.WingetID != "" {
					props = append(props, CycloneDXProperty{Name: "numbat:winget_id", Value: sw.WingetID})
				}
				if sw.EndOfLife {
					props = append(props, CycloneDXProperty{Name: "numbat:end_of_life", Value: "true"})
				}
				compMap[key] = &compAcc{
					comp: CycloneDXComponent{
						BOMRef:     ref,
						Type:       "application",
						Name:       sw.Name,
						Version:    sw.Version,
						Publisher:  sw.Publisher,
						PURL:       purl,
						CPE:        sw.CPE,
						Properties: props,
					},
					hostnames: map[string]bool{},
				}
			}
			compMap[key].hostnames[d.Hostname] = true
			for _, id := range append(softwareIDs(&sw), key) {
				if !slices.Contains(refsOf[id], ref) {
					refsOf[id] = append(refsOf[id], ref)
				}
			}
		}
	}

	components := make([]CycloneDXComponent, 0, len(compMap))
	for _, acc := range compMap {
		hosts := sortedKeys(acc.hostnames)
		acc.comp.Properties = append(acc.comp.Properties,
			CycloneDXProperty{Name: "numbat:device_count", Value: fmt.Sprintf("%d", len(hosts))},
			CycloneDXProperty{Name: "numbat:hostnames", Value: strings.Join(hosts, ",")},
		)
		components = append(components, acc.comp)
	}
	sort.Slice(components, func(i, j int) bool {
		if components[i].Type != components[j].Type {
			return components[i].Type < components[j].Type
		}
		if components[i].Name != components[j].Name {
			return components[i].Name < components[j].Name
		}
		return components[i].Version < components[j].Version
	})

	// Group open findings by CVE ID and attach affected bom-refs.
	type vulnAcc struct {
		v    CycloneDXVulnerability
		refs map[string]bool
	}
	vulnMap := map[string]*vulnAcc{}
	for _, f := range findings {
		if f.Status == "resolved" {
			continue
		}
		acc, ok := vulnMap[f.CVEID]
		if !ok {
			props := []CycloneDXProperty{
				{Name: "numbat:e8_strategy", Value: f.E8Strategy},
				{Name: "numbat:sla_window_hours", Value: fmt.Sprintf("%d", f.SLAWindowHours)},
				{Name: "numbat:sla_status", Value: f.SLAStatus},
			}
			if f.InKEV {
				props = append(props, CycloneDXProperty{Name: "cisa:kev", Value: "true"})
			}
			if f.ArtexExploited {
				props = append(props, CycloneDXProperty{Name: "numbat:artex_exploited", Value: "true"})
			}
			acc = &vulnAcc{
				v: CycloneDXVulnerability{
					ID:     f.CVEID,
					Source: map[string]string{"name": "Numbat, from NVD, OSV and CISA KEV"},
					Ratings: []CycloneDXRating{
						{Score: f.CVSSScore, Severity: mapRiskTierToCDX(f.RiskTier), Method: "CVSSv31"},
						{Score: f.RealRiskScore, Severity: mapRiskTierToCDX(f.RiskTier), Method: "other"},
					},
					Description:    f.Title,
					Recommendation: f.RemediationHint,
					Properties:     props,
				},
				refs: map[string]bool{},
			}
			vulnMap[f.CVEID] = acc
		}
		for _, ref := range refsOf[findingID(&f)] {
			acc.refs[ref] = true
		}
	}

	vulns := make([]CycloneDXVulnerability, 0, len(vulnMap))
	for _, acc := range vulnMap {
		for _, ref := range sortedKeys(acc.refs) {
			acc.v.Affects = append(acc.v.Affects, CycloneDXAffectsTarget{Ref: ref})
		}
		vulns = append(vulns, acc.v)
	}
	sort.Slice(vulns, func(i, j int) bool {
		return vulns[i].ID < vulns[j].ID
	})

	return &CycloneDXBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.5",
		SerialNumber: "urn:uuid:" + uuid.NewString(),
		Version:      1,
		Metadata: CycloneDXMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []CycloneDXTool{
				{Vendor: "Numbat", Name: "Numbat Sovereign Vulnerability Platform", Version: "1.0.0"},
			},
			Component: CycloneDXComponent{
				Type: scopeType,
				Name: scopeLabel,
				Properties: []CycloneDXProperty{
					{Name: "numbat:organisation", Value: orgName},
					{Name: "numbat:device_count", Value: fmt.Sprintf("%d", len(devices))},
				},
			},
		},
		Components:      components,
		Vulnerabilities: vulns,
	}
}

// BuildFleetSoftwareCatalogue aggregates installed applications across all endpoints with vulnerability & EOL rollups.
func BuildFleetSoftwareCatalogue(devices []store.Device, findings []store.VulnFinding) []FleetSoftwareEntry {
	type acc struct {
		entry       FleetSoftwareEntry
		versions    map[string]bool
		hosts       map[string]bool
		devIDs      map[string]bool
		sources     map[string]bool
		unsupported map[string]bool
		topRisk     float64
	}
	byName, byID := map[string]*acc{}, map[string][]*acc{}

	for _, d := range devices {
		for _, sw := range d.Software {
			key := strings.ToLower(strings.TrimSpace(sw.Name))
			if key == "" {
				continue
			}
			a, ok := byName[key]
			if !ok {
				a = &acc{
					entry: FleetSoftwareEntry{
						Name:            sw.Name,
						Publisher:       sw.Publisher,
						WingetID:        sw.WingetID,
						HighestRiskTier: "clean",
					},
					versions: map[string]bool{},
					hosts:    map[string]bool{},
					devIDs:   map[string]bool{},
					sources:  map[string]bool{},

					unsupported: map[string]bool{},
				}
				byName[key] = a
			}
			if a.entry.Publisher == "" && sw.Publisher != "" {
				a.entry.Publisher = sw.Publisher
			}
			if a.entry.WingetID == "" && sw.WingetID != "" {
				a.entry.WingetID = sw.WingetID
			}
			if sw.EndOfLife {
				a.entry.EndOfLife = true
				a.unsupported[sw.Version] = true
				if end := sw.Support(); a.entry.SupportEnded == "" || end.SupportEnded < a.entry.SupportEnded {
					a.entry.SupportEnded, a.entry.ReplaceWith = end.SupportEnded, end.ReplaceWith
				}
			}
			if sw.Version != "" {
				a.versions[sw.Version] = true
			}
			a.hosts[d.Hostname] = true
			a.devIDs[d.ID] = true
			a.entry.Unchecked = a.entry.Unchecked || (d.Unchecked != "" && distroPackage(&sw))
			for _, id := range softwareIDs(&sw) {
				if id = d.ID + "|" + id; !slices.Contains(byID[id], a) {
					byID[id] = append(byID[id], a)
				}
			}
			if sw.InstallSource != "" {
				a.sources[sw.InstallSource] = true
			}
		}
	}

	for _, f := range findings {
		if f.Status != "open" && f.Status != "in_remediation" {
			continue
		}
		same := byID[f.DeviceID+"|"+findingID(&f)]
		if a := byName[strings.ToLower(strings.TrimSpace(f.SoftwareName))]; len(same) == 0 && a != nil {
			same = []*acc{a} // a version that Numbat worked out from the name
		}
		for _, a := range same {
			a.entry.OpenVulnCount += 1 + f.AlsoFixed
			if f.RealRiskScore > a.topRisk {
				a.topRisk = f.RealRiskScore
				a.entry.HighestRiskTier = f.RiskTier
				a.entry.TopCVEID = f.CVEID
				if f.FixedVersion != "" {
					a.entry.FixedVersion = f.FixedVersion
				}
			}
			if a.entry.WingetID == "" && f.WingetID != "" {
				a.entry.WingetID = f.WingetID
			}
		}
	}

	out := make([]FleetSoftwareEntry, 0, len(byName))
	for _, a := range byName {
		a.entry.Versions = sortedKeys(a.versions)
		a.entry.Hostnames = sortedKeys(a.hosts)
		a.entry.DeviceIDs = sortedKeys(a.devIDs)
		a.entry.InstallSources = sortedKeys(a.sources)
		a.entry.Unsupported = sortedKeys(a.unsupported)
		a.entry.DeviceCount = len(a.devIDs) // two endpoints can have the same name
		if a.entry.EndOfLife && a.entry.HighestRiskTier == "clean" {
			a.entry.HighestRiskTier = "high"
		}
		out = append(out, a.entry)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].EndOfLife != out[j].EndOfLife {
			return out[i].EndOfLife
		}
		if out[i].OpenVulnCount != out[j].OpenVulnCount {
			return out[i].OpenVulnCount > out[j].OpenVulnCount
		}
		if out[i].DeviceCount != out[j].DeviceCount {
			return out[i].DeviceCount > out[j].DeviceCount
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "component"
	}
	return out
}

func mapRiskTierToCDX(tier string) string {
	switch strings.ToLower(tier) {
	case "extreme":
		return "critical"
	case "high", "medium", "low":
		return strings.ToLower(tier)
	default:
		return "info"
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
