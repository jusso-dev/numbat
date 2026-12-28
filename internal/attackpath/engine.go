package attackpath

import (
	"cmp"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// NodeType classifies entities inside Numbat's directed Attack Path security graph.
type NodeType string

const (
	NodeEntryPoint    NodeType = "entry_point"
	NodeVulnerability NodeType = "vulnerability"
	NodeEndpoint      NodeType = "endpoint"
	NodeIdentity      NodeType = "identity"
	NodeNetwork       NodeType = "network"
	NodeCrownJewel    NodeType = "crown_jewel"
)

// GraphNode represents a vertex in an attack path (entry point, CVE, endpoint, identity, or crown jewel).
type GraphNode struct {
	ID       string         `json:"id"`
	Type     NodeType       `json:"type"`
	Label    string         `json:"label"`
	Sublabel string         `json:"sublabel,omitempty"`
	Severity string         `json:"severity"` // critical, high, medium, low, info
	Metadata map[string]any `json:"metadata,omitempty"`
}

// GraphEdge represents a directed MITRE ATT&CK exploitation or lateral movement transition.
type GraphEdge struct {
	From           string  `json:"from"`
	To             string  `json:"to"`
	TechniqueID    string  `json:"technique_id"`
	TechniqueName  string  `json:"technique_name"`
	Label          string  `json:"label"`
	Evidence       string  `json:"evidence"`
	Exploitability float64 `json:"exploitability"`
}

// RemediationAction describes an actionable control that breaks one or more attack paths,
// linking directly into Numbat Auto-Heal when endpoint remediation is supported.
type RemediationAction struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Kind           string `json:"kind"` // auto_heal_winget, auto_heal_benchmark, auto_heal_uninstall, m365_ca, perimeter_firewall, dns_email, os_patch, web_hardening
	AutoHealReady  bool   `json:"auto_heal_ready"`
	ActionType     string `json:"action_type,omitempty"`
	WingetID       string `json:"winget_id,omitempty"`
	PackageName    string `json:"package_name,omitempty"`
	TargetVersion  string `json:"target_version,omitempty"`
	BenchmarkFixID string `json:"benchmark_fix_id,omitempty"`
	CVEID          string `json:"cve_id,omitempty"`
	TargetDeviceID string `json:"target_device_id,omitempty"`
	TargetHostname string `json:"target_hostname,omitempty"`
	E8Control      string `json:"e8_control,omitempty"`
	Summary        string `json:"summary"`
	// CommandPreview is the exact command Auto-Heal would run. It is empty when somebody has to make the change.
	CommandPreview string `json:"command_preview,omitempty"`
	// Breaks is true if this fix is enough by itself. It is found by running the analysis again with the fix made.
	Breaks bool `json:"breaks"`

	change change // what the fix does to the estate
}

// DiscoveredPath represents a complete multi-hop attack chain from Entry Point to Crown Jewel.
type DiscoveredPath struct {
	ID              string              `json:"id"`
	Title           string              `json:"title"`
	Severity        string              `json:"severity"` // critical, high, medium
	RiskScore       int                 `json:"risk_score"`
	EntryVector     string              `json:"entry_vector"` // internet, webapp, email, lan, endpoint, cloud_identity
	CrownJewel      string              `json:"crown_jewel"`
	Likelihood      string              `json:"likelihood"`
	BusinessRisk    string              `json:"business_risk"`
	BlastRadius     int                 `json:"blast_radius"`
	MITRETactics    []string            `json:"mitre_tactics"`
	MITRETechniques []string            `json:"mitre_techniques"`
	AffectedHosts   []string            `json:"affected_hosts"`
	Nodes           []GraphNode         `json:"nodes"`
	Edges           []GraphEdge         `json:"edges"`
	Steps           []string            `json:"steps"`
	ChokePointIDs   []string            `json:"choke_point_ids"`
	BreakTheChain   []RemediationAction `json:"break_the_chain"`
	DefenderKQL     string              `json:"defender_kql"`
	// NeedsAll lists fixes that only break this path together, when no single one is enough.
	NeedsAll []string `json:"needs_all,omitempty"`

	devices []string // IDs of the endpoints on the path
}

// ChokePoint identifies a high-leverage vulnerability, misconfiguration, or exposure whose
// remediation severs multiple attack paths simultaneously.
type ChokePoint struct {
	ID               string `json:"id"`
	Title            string `json:"title"`
	Category         string `json:"category"`
	Severity         string `json:"severity"`
	PathsBroken      int    `json:"paths_broken"`
	RiskReductionPct int    `json:"risk_reduction_pct"`
	// NeededBy counts paths that take this fix and others together to break.
	NeededBy        int               `json:"needed_by,omitempty"`
	EffortLevel     string            `json:"effort_level,omitempty"` // low, medium, high
	QuickWin        bool              `json:"quick_win,omitempty"`
	AffectedPathIDs []string          `json:"affected_path_ids"`
	AffectedHosts   []string          `json:"affected_hosts"`
	Remediation     RemediationAction `json:"remediation"`
}

// AnalysisSummary aggregates estate-wide attack path exposure metrics.
type AnalysisSummary struct {
	TotalPaths             int       `json:"total_paths"`
	SuppressedPathsCount   int       `json:"suppressed_paths_count"`
	CriticalPaths          int       `json:"critical_paths"`
	HighPaths              int       `json:"high_paths"`
	MediumPaths            int       `json:"medium_paths"`
	TotalNodes             int       `json:"total_nodes"`
	TotalEdges             int       `json:"total_edges"`
	EntryPointsCount       int       `json:"entry_points_count"`
	CrownJewelsExposed     int       `json:"crown_jewels_exposed"`
	TopChokePointsCount    int       `json:"top_choke_points_count"`
	AggregateExposureScore int       `json:"aggregate_exposure_score"`
	GeneratedAt            time.Time `json:"generated_at"`
	// LookedAt says what there was to look at, such as "12 endpoints". No paths only means something if it is not empty.
	LookedAt []string `json:"looked_at"`
}

// lookedAt lists what an analysis is based on.
func (in *Input) lookedAt() []string {
	out := []string{}
	if n := len(store.Reported(in.Devices)); n > 0 {
		out = append(out, countOf(n, "endpoint", "endpoints"))
	}
	if in.M365.Covers(m365.AreaConditionalAccess) || in.M365.Covers(m365.AreaNamedLocations) || in.M365.Covers(m365.AreaSecurityDefaults) || in.M365.Covers(m365.AreaPrivilegedRoles) || in.M365.Covers(m365.AreaPIMPolicy) || in.M365.Covers(m365.AreaMFA) || in.M365.Covers(m365.AreaEntraPolicies) || in.M365.Covers(m365.AreaGroupSettings) || in.M365.Covers(m365.AreaTokenPolicies) || in.M365.Covers(m365.AreaIdleTimeout) || in.M365.Covers(m365.AreaAuthFlows) || in.M365.Covers(m365.AreaSharePoint) || in.M365.Covers(m365.AreaCrossTenant) || in.M365.Covers(m365.AreaCrossTenantPartners) || in.M365.Covers(m365.AreaIntune) || in.M365.Covers(m365.AreaIntuneSettings) || in.M365.Covers(m365.AreaIntuneEnrollment) || in.M365.Covers(m365.AreaDeviceRegistration) || in.M365.Covers(m365.AreaAppCredentials) || in.M365.Covers(m365.AreaOAuthGrants) || in.M365.Covers(m365.AreaRiskyUsers) || in.M365.Covers(m365.AreaRiskyWorkloads) || in.M365.Covers(m365.AreaSecurityIncidents) {
		out = append(out, "Microsoft 365")
	}
	for _, svc := range in.Cloud {
		if svc.Connected && svc.Snapshot != nil {
			out = append(out, firstNonEmpty(svc.Name, svc.Snapshot.Service, svc.ID))
		}
	}
	if len(in.Scans) > 0 {
		out = append(out, countOf(len(in.Scans), "scan", "scans"))
	}
	return out
}

// CrownJewelExposure aggregates all inbound attack paths converging on a high-value asset.
type CrownJewelExposure struct {
	Name          string   `json:"name"`
	TotalPaths    int      `json:"total_paths"`
	CriticalPaths int      `json:"critical_paths"`
	MaxRiskScore  int      `json:"max_risk_score"`
	EntryVectors  []string `json:"entry_vectors"`
	PathIDs       []string `json:"path_ids"`
}

// AnalysisResult bundles the discovered paths, choke points, crown-jewel rollups, unified graph, and summary metrics.
type AnalysisResult struct {
	Summary         AnalysisSummary       `json:"summary"`
	Paths           []DiscoveredPath      `json:"paths"`
	SuppressedPaths []DiscoveredPath      `json:"suppressed_paths,omitempty"`
	ChokePoints     []ChokePoint          `json:"choke_points"`
	CrownJewels     []CrownJewelExposure  `json:"crown_jewels"`
	HostExposures   []HostExposureSummary `json:"host_exposures,omitempty"`
	GraphNodes      []GraphNode           `json:"graph_nodes"`
	GraphEdges      []GraphEdge           `json:"graph_edges"`
}

// Input provides live telemetry, vulnerabilities, scans, and M365 posture for graph discovery.
type Input struct {
	OrganisationName  string
	Devices           []store.Device
	Findings          []store.VulnFinding
	Scans             []store.ScanRun
	M365              *m365.Snapshot
	Cloud             []cloud.Service
	SuppressedPathIDs []string
	Policy            *Policy

	// keepWeakPaths lists paths whose essential steps are possible, even if they would normally score too low
	// to show. It stops a fix from being credited with breaking a path that it only made less likely.
	keepWeakPaths bool

	// shared holds the addresses that belong to several endpoints, which happens when two sites number their networks the
	// same way. A scan of one says nothing about which of them it reached.
	shared map[string]bool
}

// isAt reports whether a scan of an address was a scan of this endpoint.
func (in *Input) isAt(dev *store.Device, address string) bool {
	return address != "" && (strings.EqualFold(address, dev.FQDN) || (address == dev.IPAddress && !in.shared[address]))
}

func sharedAddresses(devices []store.Device) map[string]bool {
	owner, shared := map[string]string{}, map[string]bool{}
	for i := range devices {
		d := &devices[i]
		// One computer that enrolled twice is still one computer.
		who := firstNonEmpty(d.Hardware.SerialNumber, d.ID)
		if first, seen := owner[d.IPAddress]; seen && first != who {
			shared[d.IPAddress] = true
		} else {
			owner[d.IPAddress] = who
		}
	}
	return shared
}

// newestScans keeps one scan of each target. An older one lists problems that may have been fixed since, and would
// give two paths the same ID.
func newestScans(runs []store.ScanRun) []store.ScanRun {
	at := map[string]int{}
	newest := make([]store.ScanRun, 0, len(runs))
	for _, run := range runs {
		key := run.ScanType + "|" + strings.ToLower(run.Target)
		if i, seen := at[key]; !seen {
			at[key] = len(newest)
			newest = append(newest, run)
		} else if run.CompletedAt.After(newest[i].CompletedAt) {
			newest[i] = run
		}
	}
	return newest
}

// Analyze constructs Numbat's live security graph across endpoints, CVEs, external/LAN/OWASP scans,
// and Microsoft 365/Entra ID posture, discovering concrete multi-hop attack paths and choke points.
func Analyze(in Input) *AnalysisResult {
	pol := NormalizePolicy(in.Policy)
	in.Devices = store.Reported(in.Devices) // nothing is known about the others yet
	in = applicable(in)
	in.Devices = distinctNames(in.Devices)
	in.shared = sharedAddresses(in.Devices)
	name := make(map[string]string, len(in.Devices))
	for i := range in.Devices {
		name[in.Devices[i].ID] = in.Devices[i].Hostname
	}
	in.Findings = slices.Clone(in.Findings)
	for i := range in.Findings {
		if f := &in.Findings[i]; name[f.DeviceID] != "" {
			f.Hostname = name[f.DeviceID]
		}
	}
	in.Scans = newestScans(in.Scans)
	paths := discover(in, pol)
	proofs := proveFixes(in, pol, paths)
	datePaths(paths, in.Devices)
	nameTechniques(paths)

	// Apply customer-defined Business Crown-Jewel & sensitivity asset tags to path scoring and metadata.
	applyBusinessCrownJewelWeighting(paths, in.Devices, pol.CrownJewelTagBonus)

	// Sort discovered attack paths highest RiskScore first, then ID for determinism.
	sort.Slice(paths, func(i, j int) bool {
		if paths[i].RiskScore != paths[j].RiskScore {
			return paths[i].RiskScore > paths[j].RiskScore
		}
		return paths[i].ID < paths[j].ID
	})

	// Separate active non-expired suppressed attack paths while keeping full visibility for auditors.
	supSet := map[string]bool{}
	for _, raw := range in.SuppressedPathIDs {
		if id := strings.TrimSpace(raw); id != "" {
			supSet[id] = true
		}
	}
	var suppressedPaths []DiscoveredPath
	if len(supSet) > 0 {
		activePaths := make([]DiscoveredPath, 0, len(paths))
		for _, p := range paths {
			if supSet[p.ID] {
				suppressedPaths = append(suppressedPaths, p)
			} else {
				activePaths = append(activePaths, p)
			}
		}
		paths = activePaths
	}
	res := buildAnalysisResult(paths, suppressedPaths, proofs)
	res.HostExposures = BuildHostExposureLeaderboard(res.Paths, res.ChokePoints, in.Devices)
	res.Summary.LookedAt = in.lookedAt()
	return res
}

// discover finds every attack path in the estate as it is described.
func discover(in Input, pol Policy) []DiscoveredPath {
	openByDevice := map[string][]store.VulnFinding{}
	for _, f := range in.Findings {
		if f.Status == "open" || f.Status == "in_remediation" {
			openByDevice[f.DeviceID] = append(openByDevice[f.DeviceID], f)
		}
	}
	for id := range openByDevice {
		sort.Slice(openByDevice[id], func(i, j int) bool {
			return openByDevice[id][i].RealRiskScore > openByDevice[id][j].RealRiskScore
		})
	}

	paths := make([]DiscoveredPath, 0)

	// 1. Internet-Facing Endpoints with KEV / ARTEX / Extreme CVEs -> Critical Host -> Data / Credential Pivot
	for _, dev := range in.Devices {
		if !dev.InternetFacing {
			continue
		}
		devVulns := openByDevice[dev.ID]
		var topVulns []store.VulnFinding
		for _, v := range devVulns {
			if wayIn(v) {
				topVulns = append(topVulns, v)
			}
		}
		if len(topVulns) == 0 {
			continue
		}
		// The path is as bad as its worst flaw, so that is the one to describe.
		slices.SortStableFunc(topVulns, func(a, b store.VulnFinding) int { return cmp.Compare(wayInScore(b), wayInScore(a)) })
		primary := topVulns[0]
		hostLabel := dev.Hostname
		if dev.FQDN != "" {
			hostLabel = fmt.Sprintf("%s (%s)", dev.Hostname, dev.FQDN)
		}

		// Check if any OWASP/external scan also flagged this host/FQDN.
		webReconEvidence := fmt.Sprintf("Internet-facing %s host %s reachable on %s", dev.OSName, dev.Hostname, dev.IPAddress)
		for _, run := range in.Scans {
			if run.ScanType != "owasp" && run.ScanType != "external" {
				continue
			}
			if !in.isAt(&dev, run.Target) {
				continue
			}
			if i := slices.IndexFunc(run.Findings, func(f store.ScanFinding) bool { return severityRank(f.Severity) >= severityRank("high") }); i >= 0 {
				webReconEvidence = fmt.Sprintf("%s (%s)", run.Findings[i].Title, run.Findings[i].Evidence)
			}
		}

		// Secondary pivot vulnerability or crown jewel target.
		crownLabel := "Passwords and data on " + dev.Hostname
		pivotEvidence := "From there they read the data and passwords stored on it, and try them on other systems."
		if len(topVulns) > 1 {
			sec := topVulns[1]
			pivotEvidence = fmt.Sprintf("From there they read the data and passwords stored on it. A flaw in %s (%s) can give them more control.", sec.SoftwareName, sec.CVEID)
		}

		used := primary.InKEV || primary.ArtexExploited
		sev, riskScore := "high", wayInScore(primary)
		if riskScore >= 85 {
			sev = "critical"
		}

		entryID := "entry:internet:" + slug(dev.Hostname)
		vulnID := "vuln:" + slug(dev.ID) + ":" + primary.CVEID
		hostID := "host:" + dev.ID
		crownID := "crown:data:" + slug(dev.Hostname)

		nodes := []GraphNode{
			{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: firstNonEmpty(dev.FQDN, dev.IPAddress), Severity: "critical"},
			{ID: vulnID, Type: NodeVulnerability, Label: primary.CVEID, Sublabel: fmt.Sprintf("%s %s (CVSS %.1f)", primary.SoftwareName, primary.InstalledVersion, primary.CVSSScore), Severity: sev},
			{ID: hostID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: dev.OSName, Severity: sev},
			{ID: crownID, Type: NodeCrownJewel, Label: crownLabel, Sublabel: "", Severity: "critical"},
		}
		edges := []GraphEdge{
			{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Discover exposed service", Evidence: webReconEvidence, Exploitability: 0.92},
			{From: vulnID, To: hostID, TechniqueID: "T1190", Label: fmt.Sprintf("Exploit %s", primary.CVEID), Evidence: fmt.Sprintf("Real-Risk %.1f | KEV=%v | ARTEX=%v | EPSS %.0f%%", primary.RealRiskScore, primary.InKEV, primary.ArtexExploited, primary.EPSSScore*100), Exploitability: 0.95},
			{From: hostID, To: crownID, TechniqueID: "T1005", Label: "Local escalation & exfiltration", Evidence: pivotEvidence, Exploitability: 0.85},
		}

		// Any of these is a way in, so all of the software has to be fixed.
		actions := []RemediationAction{}
		for _, v := range topVulns {
			act := remediationFromFinding(dev, v)
			if !slices.ContainsFunc(actions, func(a RemediationAction) bool { return a.ID == act.ID }) {
				actions = append(actions, act)
			}
		}
		likelihood := "The flaw can be used over the network without signing in, and the endpoint can be reached from the internet."
		if used {
			likelihood = "Attackers are known to use this flaw, and the endpoint can be reached from the internet."
		}
		does := "take over"
		if primary.CVSSVector != "" && !feeds.GivesControl(primary.CVSSVector) {
			does = "get into"
		}

		paths = append(paths, DiscoveredPath{
			devices:         []string{dev.ID},
			ID:              "AP-EXT-" + strings.ToUpper(slug(dev.Hostname)),
			Title:           fmt.Sprintf("Someone on the internet can %s %s through a flaw in %s", does, dev.Hostname, primary.SoftwareName),
			Severity:        sev,
			RiskScore:       riskScore,
			EntryVector:     "internet",
			CrownJewel:      crownLabel,
			Likelihood:      likelihood,
			BusinessRisk:    fmt.Sprintf("They could read or change anything on %s, and use the passwords stored on it to reach other systems.", dev.Hostname),
			BlastRadius:     1 + len(topVulns),
			MITRETactics:    []string{"Reconnaissance", "Initial Access", "Execution", "Collection"},
			MITRETechniques: []string{"T1595", "T1190", "T1005"},
			AffectedHosts:   []string{hostLabel},
			Nodes:           nodes,
			Edges:           edges,
			Steps: []string{
				fmt.Sprintf("%s can be reached from the internet.", hostLabel),
				fmt.Sprintf("%s %s has a known flaw, %s, that lets an attacker in.", primary.SoftwareName, primary.InstalledVersion, primary.CVEID),
				pivotEvidence,
			},
			BreakTheChain: actions,
			DefenderKQL:   "DeviceNetworkEvents\n| where Timestamp > ago(7d)\n| where " + onDevice(dev.Hostname) + "\n| where ActionType == \"InboundConnectionAccepted\"\n| summarize Connections=count(), First=min(Timestamp), Last=max(Timestamp) by DeviceName, LocalPort, RemoteIP, RemoteIPType, InitiatingProcessFileName",
		})
	}

	// 2. A phishing email -> code on an endpoint -> the session of an administrator who uses it -> the tenant
	dmarcWeak, weakDomain := detectWeakEmailAuth(in.Scans, in.M365)
	usedBy := map[string]string{}
	if in.M365.Covers(m365.AreaIntune) {
		for _, d := range in.M365.Intune.Devices {
			usedBy[strings.ToLower(d.ID)], usedBy[strings.ToLower(d.DeviceName)] = d.UserPrincipal, d.UserPrincipal
		}
	}
	standingAdmins := in.M365.StandingAdmins()
	for _, dev := range in.Devices {
		// Phishing-resistant MFA does not help once the session is stolen from the endpoint, so this is about roles that
		// are always on.
		if len(standingAdmins) == 0 {
			break
		}
		user := firstNonEmpty(usedBy[strings.ToLower(dev.IntuneDeviceID)], usedBy[strings.ToLower(dev.Hostname)])
		adminUses := slices.ContainsFunc(standingAdmins, func(a string) bool { return strings.EqualFold(a, user) })
		if user != "" && !adminUses {
			continue // Intune says who uses it, and they are not one of them
		}
		if user == "" && isServer(dev) {
			continue // nobody reads their email on a server
		}
		weakReasons := []string{}
		actions := []RemediationAction{}
		if dmarcWeak {
			weakReasons = append(weakReasons, fmt.Sprintf("%s does not reject fake email", weakDomain))
			actions = append(actions, RemediationAction{
				ID:        "dns-dmarc-reject-" + slug(weakDomain),
				Title:     fmt.Sprintf("Reject fake email from %s with DMARC", weakDomain),
				Kind:      "dns_email",
				E8Control: "ISM-1540",
				Summary:   fmt.Sprintf("Publish p=quarantine for _dmarc.%s and check the reports. When only fakes are caught, change it to p=reject.", weakDomain),
				change:    dmarcEnforced(weakDomain),
			})
		}
		macros := !dev.SecurityPosture.OfficeMacrosRestricted
		if macros {
			weakReasons = append(weakReasons, "Office macros from the internet can run")
			actions = append(actions, RemediationAction{
				ID:             "bench-restrict_office_macros",
				Title:          "Block Office macros from the internet",
				Kind:           "auto_heal_benchmark",
				AutoHealReady:  dev.OS == "windows",
				ActionType:     "benchmark_fix",
				BenchmarkFixID: "restrict_office_macros",
				TargetDeviceID: dev.ID,
				TargetHostname: dev.Hostname,
				E8Control:      "E8-P3 Configure MS Office Macro Settings",
				Summary:        "Sets the policy that stops macros in files from the internet, in Word, Excel and PowerPoint.",
			})
		}
		// Any of these could run the attacker's code when somebody opens a file or a page, so all of them have to be fixed.
		var opened *store.VulnFinding
		for _, f := range openByDevice[dev.ID] {
			if !opensFiles(f) {
				continue
			}
			if act := remediationFromFinding(dev, f); !slices.ContainsFunc(actions, func(a RemediationAction) bool { return a.ID == act.ID }) {
				actions = append(actions, act)
			}
			// One that attackers use says more than one that they do not.
			if opened == nil || (!opened.InKEV && !opened.ArtexExploited && (f.InKEV || f.ArtexExploited)) {
				opened = &f
			}
		}
		if opened != nil {
			weakReasons = append(weakReasons, fmt.Sprintf("%s has a known flaw", opened.SoftwareName))
		}
		actions = append(actions, RemediationAction{
			ID:        "m365-ca-phishing-resistant-admins",
			Title:     "Require phishing-resistant MFA for administrators, and make their roles time-limited",
			Kind:      "m365_ca",
			E8Control: "E8-P7 Multi-Factor Authentication",
			Summary:   "In Conditional Access, require passkeys, security keys or Windows Hello for Business for administrator roles. In Privileged Identity Management, make permanent Global Administrators eligible instead.",
			change:    protectAdmins,
		})

		// When nobody knows who uses it, one weakness is not enough to say that an administrator is at risk there.
		if (macros || opened != nil) && (len(weakReasons) >= 2 || adminUses || in.keepWeakPaths) {
			// It takes a click by an administrator who uses this endpoint. A flaw attackers already use makes it likelier.
			severity, riskScore := "high", 60+7*len(weakReasons)
			if adminUses {
				riskScore += 3
			}
			if opened != nil && (opened.InKEV || opened.ArtexExploited) {
				severity, riskScore = "critical", 78+5*len(weakReasons)
				if len(weakReasons) == 1 {
					severity = "high"
				}
			}
			spoofed := ""
			if dmarcWeak {
				spoofed = " that seems to come from " + weakDomain
			}
			entryID := "entry:email:" + slug(firstNonEmpty(weakDomain, "tenant-domain"))
			hostID := "host:" + dev.ID
			idNodeID := "identity:entra-global-admin"
			crownID := "crown:entra-tenant"

			nodes := []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A phishing email", Sublabel: firstNonEmpty(weakDomain, "Exchange Online"), Severity: "high"},
				{ID: hostID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: dev.OSName, Severity: "critical"},
				{ID: idNodeID, Type: NodeIdentity, Label: "Global Administrators", Sublabel: andList(firstN(standingAdmins, 2)), Severity: "critical"},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 and Entra ID", Sublabel: "", Severity: "critical"},
			}
			edges := []GraphEdge{
				{From: entryID, To: hostID, TechniqueID: "T1566", Label: "Deliver weaponised email", Evidence: fmt.Sprintf("Endpoint lacks macro/browser hardening (%s)", strings.Join(weakReasons, "; ")), Exploitability: 0.88},
				{From: hostID, To: idNodeID, TechniqueID: "T1550.001", Label: "Extract Entra session token", Evidence: stealAdminSession(standingAdmins, user), Exploitability: 0.86},
				{From: idNodeID, To: crownID, TechniqueID: "T1078", Label: "Escalate to Tenant Control", Evidence: permanentAdmins(len(standingAdmins)) + ".", Exploitability: 0.90},
			}

			paths = append(paths, DiscoveredPath{
				devices:         []string{dev.ID},
				ID:              "AP-ID-" + strings.ToUpper(slug(dev.Hostname)),
				Title:           fmt.Sprintf("A phishing email to someone using %s could lead to control of Microsoft 365", dev.Hostname),
				Severity:        severity,
				RiskScore:       riskScore,
				EntryVector:     "email",
				CrownJewel:      "Microsoft 365 and Entra ID",
				Likelihood:      capitalise(andList(weakReasons)) + ".",
				BusinessRisk:    "With an administrator's session, an attacker controls email, files and every managed device.",
				BlastRadius:     len(in.Devices) + 1,
				MITRETactics:    []string{"Initial Access", "Execution", "Credential Access", "Privilege Escalation"},
				MITRETechniques: []string{"T1566", "T1550.001", "T1078"},
				AffectedHosts:   []string{dev.Hostname, firstNonEmpty(weakDomain, "Entra ID Tenant")},
				Nodes:           nodes,
				Edges:           edges,
				Steps: []string{
					fmt.Sprintf("An attacker sends a convincing email%s.", spoofed),
					fmt.Sprintf("It runs their code on %s.", dev.Hostname),
					stealAdminSession(standingAdmins, user),
				},
				BreakTheChain: actions,
				DefenderKQL:   scriptsFromFiles(&dev),
			})
		}
	}

	// 3. Services that answer from the internet -> the machine behind them -> other machines
	seenExternal := map[string]bool{}
	for _, run := range in.Scans {
		if run.ScanType != "external" || seenExternal[run.Target] {
			continue
		}
		seenExternal[run.Target] = true
		var open []store.ScanFinding
		for _, sf := range run.Findings {
			if sf.Category == "port" && riskyFromInternet[sf.Port] > 0 {
				open = append(open, sf)
			}
		}
		if len(open) == 0 {
			continue
		}
		slices.SortStableFunc(open, func(a, b store.ScanFinding) int {
			if letsAnybodyIn(a) != letsAnybodyIn(b) {
				return map[bool]int{true: -1, false: 1}[letsAnybodyIn(a)]
			}
			return cmp.Or(cmp.Compare(riskyFromInternet[b.Port], riskyFromInternet[a.Port]), cmp.Compare(a.Port, b.Port))
		})
		lead := open[0]

		// Nothing here shows which machines the target can reach, so these are only the ones that would hold out least.
		weakest := []string{}
		for _, d := range in.Devices {
			if !d.SecurityPosture.SMBv1Disabled || !d.SecurityPosture.FirewallEnabled || !d.SecurityPosture.AVRealtimeProtection {
				weakest = append(weakest, d.Hostname)
			}
		}
		slices.Sort(weakest)

		severity, riskScore := "high", 80
		if riskyFromInternet[lead.Port] == noPassword {
			severity, riskScore = "critical", 92
		}
		names, likely := []string{}, []string{}
		actions := []RemediationAction{}
		for _, sf := range open {
			names = append(names, serviceName(sf.Port))
			likely = append(likely, fmt.Sprintf("%d", sf.Port))
			actions = append(actions, RemediationAction{
				ID: fmt.Sprintf("perimeter-close-port-%d-%s", sf.Port, slug(run.Target)),
				change: scanFixed("external", func(r *store.ScanRun, f *store.ScanFinding) bool {
					return r.Target == run.Target && f.Category == "port" && f.Port == sf.Port
				}),
				Title:     fmt.Sprintf("Close port %d (%s) on %s to the internet", sf.Port, serviceName(sf.Port), run.Target),
				Kind:      "perimeter_firewall",
				E8Control: "ISM-1181",
				Summary:   sf.Remediation,
			})
		}
		getIn := "An attacker guesses, buys or steals a password for it, or uses a flaw in it."
		if riskyFromInternet[lead.Port] == noPassword {
			getIn = fmt.Sprintf("%s often has no password. If this one does not, the attacker is in straight away.", serviceName(lead.Port))
		}
		if letsAnybodyIn(lead) {
			getIn = fmt.Sprintf("%s has no password, so the attacker is in straight away.", serviceName(lead.Port))
		}
		spread := "From there they try other machines on the same network."
		if len(weakest) > 0 {
			spread = fmt.Sprintf("From there they try other machines. If it can reach %s, that one would hold out least.", weakest[0])
		}
		entryID := "entry:port:" + slug(run.Target)
		edgeID := "perimeter:" + slug(run.Target)
		crownID := "crown:corp-subnet"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-NET-" + strings.ToUpper(slug(run.Target)),
			Title:           fmt.Sprintf("%s on %s %s open to the internet", andList(names), run.Target, isOrAre(len(names))),
			Severity:        severity,
			RiskScore:       riskScore,
			EntryVector:     "internet",
			CrownJewel:      "Internal servers and workstations",
			Likelihood:      fmt.Sprintf("%s from the internet: %s.", countOf(len(open), "port answers", "ports answer"), andList(likely)),
			BusinessRisk:    "Ransomware groups often start with a service like this, then spread to other machines.",
			BlastRadius:     2,
			MITRETactics:    []string{"Initial Access", "Lateral Movement", "Impact"},
			MITRETechniques: []string{"T1133", "T1021.002", "T1486"},
			AffectedHosts:   []string{run.Target},
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: run.Target, Severity: severity},
				{ID: edgeID, Type: NodeEndpoint, Label: run.Target, Sublabel: andList(names), Severity: severity},
				{ID: crownID, Type: NodeCrownJewel, Label: "Internal servers and workstations", Sublabel: "", Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: edgeID, TechniqueID: "T1133", Label: "Connect from outside", Evidence: lead.Evidence, Exploitability: 0.85},
				{From: edgeID, To: crownID, TechniqueID: "T1021.002", Label: "Spread to other machines", Evidence: spread, Exploitability: 0.6},
			},
			Steps: []string{
				fmt.Sprintf("A scan from outside found %s open on %s.", andList(names), run.Target),
				getIn,
				spread,
			},
			BreakTheChain: actions,
			DefenderKQL:   fmt.Sprintf("DeviceNetworkEvents\n| where Timestamp > ago(7d) and LocalPort in (%s)\n| where ActionType == \"InboundConnectionAccepted\" and RemoteIPType == \"Public\"\n| summarize Connections=count(), RemoteIPs=make_set(RemoteIP, 10) by DeviceName, LocalPort", strings.Join(likely, ", ")),
		})
	}

	// 4. OWASP Web App Exposures (Exposed .env / .git / Swagger / CORS Reflection / Cleartext HTTP) -> API Credential / Session Hijack
	seenOWASPTargets := map[string]bool{}
	for _, run := range in.Scans {
		if run.ScanType != "owasp" || seenOWASPTargets[run.Target] {
			continue
		}
		var highFindings []store.ScanFinding
		for _, sf := range run.Findings {
			sev := strings.ToLower(sf.Severity)
			if sev == "critical" || sev == "high" {
				highFindings = append(highFindings, sf)
			}
		}
		if len(highFindings) == 0 {
			continue
		}
		sort.SliceStable(highFindings, func(i, j int) bool {
			return severityRank(highFindings[i].Severity) > severityRank(highFindings[j].Severity)
		})
		seenOWASPTargets[run.Target] = true
		lead := highFindings[0]
		sev := "high"
		score := 78
		if strings.EqualFold(lead.Severity, "critical") {
			sev = "critical"
			score = 92
		}

		entryID := "entry:webapp:" + slug(run.Target)
		vulnID := "webapp:finding:" + slug(run.Target)
		crownID := "crown:api-secrets:" + slug(run.Target)

		nodes := []GraphNode{
			{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: run.Target, Severity: sev},
			{ID: vulnID, Type: NodeVulnerability, Label: lead.Title, Sublabel: countOf(len(highFindings), "weakness found", "weaknesses found"), Severity: sev},
			{ID: crownID, Type: NodeCrownJewel, Label: "Passwords and sessions", Sublabel: run.Target, Severity: sev},
		}
		edges := []GraphEdge{
			{From: entryID, To: vulnID, TechniqueID: "T1190", Label: "Probe web endpoint", Evidence: lead.Evidence, Exploitability: 0.86},
			{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Harvest secrets or sessions", Evidence: lead.Description, Exploitability: 0.80},
		}
		actions := make([]RemediationAction, 0, len(highFindings))
		for idx, hf := range highFindings {
			actID := fmt.Sprintf("owasp-fix-%s-%d", slug(run.Target), idx)
			if idx == 0 {
				actID = "web-harden-" + slug(run.Target)
			}
			actions = append(actions, RemediationAction{
				ID: actID,
				change: scanFixed("owasp", func(r *store.ScanRun, f *store.ScanFinding) bool {
					return r.Target == run.Target && f.Title == hf.Title
				}),
				Title:     fmt.Sprintf("Fix this on %s: %s", run.Target, strings.TrimSuffix(hf.Title, ".")),
				Kind:      "web_hardening",
				E8Control: "ISM-0971",
				Summary:   hf.Remediation,
			})
		}

		paths = append(paths, DiscoveredPath{
			ID:              "AP-WEB-" + strings.ToUpper(slug(run.Target)),
			Title:           fmt.Sprintf("Weaknesses in %s could expose passwords or sessions", run.Target),
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "webapp",
			CrownJewel:      "Passwords and sessions of " + run.Target,
			Likelihood:      fmt.Sprintf("A web scan found %s.", countOf(len(highFindings), "weakness", "weaknesses")),
			BusinessRisk:    "An attacker could read data that is meant to be private, or act as someone who is signed in.",
			BlastRadius:     len(highFindings),
			MITRETactics:    []string{"Reconnaissance", "Initial Access", "Credential Access"},
			MITRETechniques: []string{"T1190", "T1552", "T1539"},
			AffectedHosts:   []string{run.Target},
			Nodes:           nodes,
			Edges:           edges,
			Steps: []string{
				fmt.Sprintf("A web scan found: %s.", strings.TrimSuffix(lead.Title, ".")),
				fmt.Sprintf("What it saw: %s", lead.Evidence),
				"An attacker uses it to collect passwords or keys, or to act as a signed-in user.",
			},
			BreakTheChain: actions,
			DefenderKQL:   fmt.Sprintf("AppServiceHTTPLogs\n| where TimeGenerated > ago(7d) and CsHost =~ %q\n| where CsUriStem has_any (\"/.env\", \"/.git\", \"swagger\", \"actuator\")\n| project TimeGenerated, CIp, CsMethod, CsUriStem, ScStatus", siteName(run.Target)),
		})
	}

	// 5. Real-time protection off -> malware runs, and firewall off -> every service is in reach
	for _, dev := range in.Devices {
		important := dev.InternetFacing || dev.Criticality == "critical" || dev.Criticality == "high"
		hostID, crownID := "host:"+dev.ID, "crown:corp-subnet"
		if !dev.SecurityPosture.AVRealtimeProtection {
			severity, riskScore := "medium", 60
			if important {
				severity, riskScore = "high", 76
			}
			entryID := "entry:endpoint:" + dev.ID
			paths = append(paths, DiscoveredPath{
				devices:         []string{dev.ID},
				ID:              "AP-CTRL-" + strings.ToUpper(slug(dev.Hostname)),
				Title:           fmt.Sprintf("Malware could run unnoticed on %s", dev.Hostname),
				Severity:        severity,
				RiskScore:       riskScore,
				EntryVector:     "endpoint",
				CrownJewel:      "The internal network",
				Likelihood:      "Antivirus real-time protection is off.",
				BusinessRisk:    fmt.Sprintf("Common malware could run on %s and attack other machines from it.", dev.Hostname),
				BlastRadius:     2,
				MITRETactics:    []string{"Lateral Movement"},
				MITRETechniques: []string{"T1685", "T1021"},
				AffectedHosts:   []string{dev.Hostname},
				Nodes: []GraphNode{
					{ID: entryID, Type: NodeEntryPoint, Label: "A malicious file or link", Sublabel: dev.Hostname, Severity: severity},
					{ID: hostID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: "Real-time protection is off", Severity: severity},
					{ID: crownID, Type: NodeCrownJewel, Label: "The internal network", Sublabel: "", Severity: "high"},
				},
				Edges: []GraphEdge{
					{From: entryID, To: hostID, TechniqueID: "T1685", Label: "Run without being scanned", Evidence: "Real-time protection is off.", Exploitability: 0.84},
					{From: hostID, To: crownID, TechniqueID: "T1021", Label: "Attack other machines", Evidence: fmt.Sprintf("%s on %s.", capitalise(countOf(flaws(openByDevice[dev.ID]), "known vulnerability", "known vulnerabilities")), dev.Hostname), Exploitability: 0.76},
				},
				Steps: []string{
					"Someone opens a malicious file or link.",
					fmt.Sprintf("On %s, real-time protection is off, so it is not checked when it runs.", dev.Hostname),
					"The attacker uses the endpoint to reach others on the network.",
				},
				BreakTheChain: []RemediationAction{turnOnAntivirus(dev)},
				DefenderKQL:   failedSettings(dev, "antivirus"),
			})
		}
		if dev.SecurityPosture.FirewallEnabled {
			continue
		}
		severity, riskScore := "medium", 55
		if important {
			severity, riskScore = "high", 70
		}
		open := []string{}
		for _, l := range dev.SecurityPosture.ListeningPorts {
			if name := serviceName(l.Port); listensToAll(l) && !strings.HasPrefix(name, "Port ") && !slices.Contains(open, name) {
				open = append(open, name)
			}
		}
		connects := "An attacker on the same network can connect to every service on it."
		if len(open) > 0 {
			connects = fmt.Sprintf("An attacker on the same network can connect to every service on it, such as %s.", andList(firstN(open, 3)))
		}
		entryID := "entry:lan:" + dev.ID
		paths = append(paths, DiscoveredPath{
			devices:         []string{dev.ID},
			ID:              "AP-FIREWALL-" + strings.ToUpper(slug(dev.Hostname)),
			Title:           fmt.Sprintf("Other machines can reach every service on %s", dev.Hostname),
			Severity:        severity,
			RiskScore:       riskScore,
			EntryVector:     "lan",
			CrownJewel:      "Full control of " + dev.Hostname,
			Likelihood:      "The firewall is not fully on.",
			BusinessRisk:    fmt.Sprintf("Malware on one machine could spread to %s without anybody opening anything.", dev.Hostname),
			BlastRadius:     2,
			MITRETactics:    []string{"Discovery", "Lateral Movement"},
			MITRETechniques: []string{"T1046", "T1021"},
			AffectedHosts:   []string{dev.Hostname},
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Any machine on the network", Sublabel: "", Severity: severity},
				{ID: hostID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: "The firewall is not fully on", Severity: severity},
				{ID: "crown:control:" + dev.ID, Type: NodeCrownJewel, Label: "Full control", Sublabel: "", Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: hostID, TechniqueID: "T1046", Label: "Connect to its services", Evidence: connects, Exploitability: 0.8},
				{From: hostID, To: "crown:control:" + dev.ID, TechniqueID: "T1021", Label: "Sign in or use a flaw", Evidence: fmt.Sprintf("%s on %s.", capitalise(countOf(flaws(openByDevice[dev.ID]), "known vulnerability", "known vulnerabilities")), dev.Hostname), Exploitability: 0.7},
			},
			Steps: []string{
				fmt.Sprintf("On %s, the firewall is not fully on.", dev.Hostname),
				connects,
				"They get in with a stolen password, or a flaw in one of those services.",
			},
			BreakTheChain: []RemediationAction{turnOnFirewall(dev)},
			DefenderKQL:   failedSettings(dev, "firewall"),
		})
	}

	// 9. Cloud / Entra ID Identity Attack Path: AiTM Phishing / Weak MFA -> Standing Tier-0 Global Admins -> Tenant Takeover
	if in.M365 != nil {
		standing, weakAdmins := in.M365.StandingAdmins(), in.M365.WithoutStrongMFA()
		// If Conditional Access could not be read, administrators who are registered for weaker methods are the
		// best evidence there is.
		if in.M365.PhishingResistantAdminGap() || (!in.M365.Covers(m365.AreaConditionalAccess) && in.M365.EntraMFA.AdminsWithoutPRMFACount > 0) {
			targetLabel := firstNonEmpty(andList(firstN(standing, 2)), "Turned on when needed")
			weakLabel := firstNonEmpty(andList(firstN(weakAdmins, 2)), "an administrator")

			// The policy is what stops phishing for certain. Without it, habits decide how likely this is.
			severity, riskScore := "critical", 94
			title := "Phishing one administrator would give an attacker control of Microsoft 365"
			likely := []string{"No policy makes administrators use phishing-resistant MFA."}
			if out := in.M365.ConditionalAccess.AdminMFA.LeavesOut; len(out) > 0 {
				likely[0] = "A policy makes administrators use phishing-resistant MFA, but it leaves out " + m365.AndList(out) + "."
			}
			last := "When the administrator next turns the role on, the attacker has it too."
			if len(weakAdmins) > 0 {
				likely = append(likely, withoutStrongMFA(len(weakAdmins))+".")
			}
			if len(standing) > 0 {
				likely = append(likely, permanentAdmins(len(standing))+".")
				last = fmt.Sprintf("The role is always on for %s, so they control the tenant straight away.", targetLabel)
			}
			switch {
			case len(standing) > 0 && (len(weakAdmins) > 0 || !in.M365.Covers(m365.AreaMFA)):
			case len(standing) > 0 || len(weakAdmins) > 0:
				severity, riskScore = "high", 80
			default:
				severity, riskScore, title = "medium", 55, "Nothing makes administrators of Microsoft 365 use phishing-resistant MFA"
			}

			entryID := "entry:cloud:aitm-phish"
			idNodeID := "identity:entra-global-admin"
			crownID := "crown:entra-tenant"

			paths = append(paths, DiscoveredPath{
				ID:              "AP-CLOUD-ENTRA-TIER0",
				Title:           title,
				Severity:        severity,
				RiskScore:       riskScore,
				EntryVector:     "cloud_identity",
				CrownJewel:      "Microsoft 365 and Entra ID",
				Likelihood:      strings.Join(likely, " "),
				BusinessRisk:    "They could read all email and files, change security settings, and run scripts on every managed device.",
				BlastRadius:     maxInt(in.M365.Intune.TotalDevices+in.M365.EntraMFA.TotalUsers, 10),
				MITRETactics:    []string{"Initial Access", "Credential Access", "Privilege Escalation", "Impact"},
				MITRETechniques: []string{"T1566.002", "T1111", "T1098"},
				AffectedHosts:   uniqueStrings(append([]string{firstNonEmpty(in.M365.PrimaryDomain, "Entra ID Tenant")}, weakAdmins...)),
				Nodes: []GraphNode{
					{ID: entryID, Type: NodeEntryPoint, Label: "A fake sign-in page", Sublabel: "Phishing", Severity: severity},
					{ID: idNodeID, Type: NodeIdentity, Label: "Global Administrators", Sublabel: targetLabel, Severity: severity},
					{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 and Entra ID", Sublabel: "", Severity: "critical"},
				},
				Edges: []GraphEdge{
					{From: entryID, To: idNodeID, TechniqueID: "T1111", Label: "Capture session cookie", Evidence: fmt.Sprintf("Admins without FIDO2/WHfB: %s; CA PhishingResistantAdmins=%v", weakLabel, in.M365.ConditionalAccess.PhishingResistantAdmins), Exploitability: 0.91},
					{From: idNodeID, To: crownID, TechniqueID: "T1098", Label: "Control Entra, Intune & Azure", Evidence: fmt.Sprintf("Standing non-break-glass Tier-0 roles: %s", targetLabel), Exploitability: 0.94},
				},
				Steps: []string{
					fmt.Sprintf("An attacker sends %s a link to a fake Microsoft sign-in page.", weakLabel),
					"The page passes the password and MFA code to Microsoft, and keeps the session. Only passkeys and similar methods stop this.",
					last,
				},
				BreakTheChain: []RemediationAction{
					{
						ID:        "m365-ca-phishing-resistant-admins",
						change:    protectAdmins,
						Title:     "Require phishing-resistant MFA for administrators, and make their roles time-limited",
						Kind:      "m365_ca",
						E8Control: "E8-P7 Multi-Factor Authentication",
						Summary:   "In Conditional Access, require passkeys, security keys or Windows Hello for Business for administrator roles. In Privileged Identity Management, make permanent Global Administrators eligible instead.",
					},
				},
				DefenderKQL: adminSignIns(uniqueStrings(append(slices.Clone(weakAdmins), standing...))),
			})
		}

		// 10. Cloud / Intune Compliance Gap: Non-Compliant / Unencrypted Devices -> Unprotected SharePoint & Exchange Data
		if in.M365.Intune.NonCompliantCount > 0 && in.M365.CompliantDeviceGap() {
			nonCompHosts := []string{}
			for _, d := range in.M365.Intune.Devices {
				if d.BreaksRules() {
					nonCompHosts = append(nonCompHosts, d.DeviceName)
				}
			}
			entryID := "entry:cloud:noncompliant-device"
			gateID := "identity:ca-missing-compliance"
			crownID := "crown:m365-sharepoint-exchange"

			actions := []RemediationAction{
				{
					ID:        "m365-ca-compliant-device",
					change:    requireCompliantDevices,
					Title:     "Require compliant devices with Conditional Access",
					Kind:      "m365_ca",
					E8Control: "ISM-0459 / CIS-M365",
					Summary:   "Add a Conditional Access policy that requires a compliant device for Office 365. Start in report-only mode to see who it would block, then turn it on.",
				},
			}
			paths = append(paths, DiscoveredPath{
				ID:              "AP-CLOUD-INTUNE-BYOD",
				Title:           fmt.Sprintf("%s that break your Intune rules can still open Microsoft 365", countOf(in.M365.Intune.NonCompliantCount, "device", "devices")),
				Severity:        "high",
				RiskScore:       72,
				EntryVector:     "cloud_identity",
				CrownJewel:      "Email and files in Microsoft 365",
				Likelihood:      deviceGap(in.M365),
				BusinessRisk:    "Company files can be copied to devices that are unencrypted or out of date, and lost with them.",
				BlastRadius:     maxInt(in.M365.Intune.NonCompliantCount, 1),
				MITRETactics:    []string{"Initial Access", "Collection", "Exfiltration"},
				MITRETechniques: []string{"T1078.004", "T1530"},
				AffectedHosts:   uniqueStrings(append(nonCompHosts, firstNonEmpty(in.M365.PrimaryDomain, "Microsoft 365"))),
				Nodes: []GraphNode{
					{ID: entryID, Type: NodeEntryPoint, Label: "Devices that break your rules", Sublabel: strings.Join(nonCompHosts, ", "), Severity: "high"},
					{ID: gateID, Type: NodeIdentity, Label: "Conditional Access", Sublabel: "Does not require a compliant device", Severity: "high"},
					{ID: crownID, Type: NodeCrownJewel, Label: "Email and files in Microsoft 365", Sublabel: in.M365.PrimaryDomain, Severity: "critical"},
				},
				Edges: []GraphEdge{
					{From: entryID, To: gateID, TechniqueID: "T1078.004", Label: "Authenticate without device check", Evidence: fmt.Sprintf("Intune reports %d non-compliant device(s): %s", in.M365.Intune.NonCompliantCount, strings.Join(nonCompHosts, ", ")), Exploitability: 0.86},
					{From: gateID, To: crownID, TechniqueID: "T1530", Label: "Sync corporate email & files", Evidence: "Conditional Access does not require an Intune compliant or Hybrid Entra Joined device.", Exploitability: 0.84},
				},
				Steps: []string{
					fmt.Sprintf("Intune marks these devices as not compliant: %s.", firstNonEmpty(strings.Join(nonCompHosts, ", "), countOf(in.M365.Intune.NonCompliantCount, "device", "devices"))),
					"Conditional Access lets them in anyway.",
					"Email and files are copied to them.",
				},
				BreakTheChain: actions,
				DefenderKQL:   "SigninLogs\n| where TimeGenerated > ago(7d)\n| where DeviceDetail.isCompliant != true and ResultType == \"0\"\n| where AppDisplayName has_any (\"Exchange\", \"SharePoint\", \"Office\")\n| summarize SignIns=count() by UserPrincipalName, AppDisplayName, tostring(DeviceDetail.displayName)",
			})
		}
	}

	// 11. The same account is an administrator of several endpoints, so stealing it from one opens the others.
	// LAPS does not help here. It gives the built-in local account a different password on each endpoint.
	adminHosts := map[string][]store.Device{}
	if pol.IncludeLAPSReusePaths {
		for _, dev := range in.Devices {
			seenOnDev := map[string]bool{}
			if dev.SecurityPosture.CredentialGuard {
				continue // it keeps domain passwords and tickets where even an administrator cannot read them
			}
			for _, rawAdmin := range dev.LocalAdmins {
				adm := strings.TrimSpace(rawAdmin)
				lc := strings.ToLower(adm)
				if adm == "" || everywhereByDefault(lc) || seenOnDev[lc] || (dev.OS == "linux" && slices.Contains(cloudAccounts, lc)) {
					continue
				}
				seenOnDev[lc] = true
				adminHosts[adm] = append(adminHosts[adm], dev)
			}
		}
	}
	sharedAdmins := make([]string, 0, len(adminHosts))
	for adm, devs := range adminHosts {
		if len(devs) >= 2 {
			sharedAdmins = append(sharedAdmins, adm)
		}
	}
	sort.Strings(sharedAdmins)

	for _, adm := range sharedAdmins {
		devs := adminHosts[adm]
		// Order weakest-posture / highest-risk host first as beachhead, highest-value target second.
		sort.Slice(devs, func(i, j int) bool {
			scoreHost := func(d store.Device) int {
				sc := len(openByDevice[d.ID]) * 10
				if !d.SecurityPosture.OfficeMacrosRestricted {
					sc += 20
				}
				if d.InternetFacing {
					sc += 30
				}
				return sc
			}
			si, sj := scoreHost(devs[i]), scoreHost(devs[j])
			if si != sj {
				return si > sj
			}
			return devs[i].Hostname < devs[j].Hostname
		})
		src := devs[0]
		dst := devs[1]
		hostNames, devIDs := make([]string, 0, len(devs)), make([]string, 0, len(devs))
		for _, d := range devs {
			hostNames, devIDs = append(hostNames, d.Hostname), append(devIDs, d.ID)
		}

		admSlug := slug(adm)
		srcNodeID := "entry:shared-admin:" + slug(src.Hostname)
		credNodeID := "identity:shared-admin:" + admSlug
		dstNodeID := "host:" + slug(dst.Hostname)
		crownNodeID := "crown:lateral-fleet:" + admSlug

		actions := []RemediationAction{
			{
				ID:             "remove-shared-admin-" + admSlug,
				Title:          fmt.Sprintf("Remove %s from the administrators of %d endpoints", adm, len(devs)),
				Kind:           "os_hardening",
				TargetDeviceID: src.ID,
				TargetHostname: src.Hostname,
				E8Control:      "E8-P5 Restrict Administrative Privileges",
				Summary:        fmt.Sprintf("Remove %s from the administrators of %s%s. Give support staff separate accounts for each tier, or time-limited access.", adm, strings.Join(hostNames, ", "), withPolicy(devs)),
				change:         withoutAdmins(func(_ *store.Device, account string) bool { return strings.EqualFold(strings.TrimSpace(account), adm) }),
			},
		}
		riskScore := 72
		severity := "high"
		if len(devs) >= 3 || slices.ContainsFunc(devs, func(d store.Device) bool { return d.InternetFacing }) {
			riskScore = 80
		}

		steal, reuse, spread := movesBetween(src.OS, dst.OS)
		paths = append(paths, DiscoveredPath{
			devices:         devIDs,
			ID:              "AP-SHARED-ADMIN-" + strings.ToUpper(admSlug),
			Title:           fmt.Sprintf("One account, %s, opens %d endpoints", adm, len(devs)),
			Severity:        severity,
			RiskScore:       riskScore,
			EntryVector:     "endpoint",
			CrownJewel:      andList(hostNames),
			Likelihood:      fmt.Sprintf("%s is a local administrator of %s.", adm, andList(hostNames)),
			BusinessRisk:    fmt.Sprintf("An attacker who gets into %s could go on to %s as an administrator.", src.Hostname, dst.Hostname),
			BlastRadius:     len(devs),
			MITRETactics:    []string{"Credential Access", "Lateral Movement", "Privilege Escalation"},
			MITRETechniques: []string{steal, "T1078.003", reuse, spread},
			AffectedHosts:   hostNames,
			Nodes: []GraphNode{
				{ID: srcNodeID, Type: NodeEntryPoint, Label: src.Hostname, Sublabel: countOf(flaws(openByDevice[src.ID]), "known vulnerability", "known vulnerabilities"), Severity: severity},
				{ID: credNodeID, Type: NodeIdentity, Label: adm, Sublabel: fmt.Sprintf("Administrator of %d endpoints", len(devs)), Severity: "critical"},
				{ID: dstNodeID, Type: NodeEndpoint, Label: dst.Hostname, Sublabel: dst.OSName, Severity: "high"},
				{ID: crownNodeID, Type: NodeCrownJewel, Label: andList(hostNames), Sublabel: "", Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: srcNodeID, To: credNodeID, TechniqueID: steal, Label: "Take its password or key", Evidence: fmt.Sprintf("%s is an administrator of %s", adm, src.Hostname), Exploitability: 0.88},
				{From: credNodeID, To: dstNodeID, TechniqueID: reuse, Label: "Sign in with it", Evidence: fmt.Sprintf("%s is ALSO a local administrator on %s", adm, dst.Hostname), Exploitability: 0.90},
				{From: dstNodeID, To: crownNodeID, TechniqueID: spread, Label: "Run commands on the others", Evidence: fmt.Sprintf("Blast radius spans %d endpoints sharing %s", len(devs), adm), Exploitability: 0.85},
			},
			Steps: []string{
				fmt.Sprintf("An attacker gets into %s, which has %s.", src.Hostname, countOf(flaws(openByDevice[src.ID]), "known vulnerability", "known vulnerabilities")),
				fmt.Sprintf("They take the password, key or session of %s from it.", adm),
				fmt.Sprintf("They use it to sign in to %s as an administrator.", dst.Hostname),
			},
			BreakTheChain: actions,
			DefenderKQL: fmt.Sprintf(
				"DeviceLogonEvents\n| where Timestamp > ago(7d)\n| where ActionType == \"LogonSuccess\" and LogonType in (\"Network\", \"RemoteInteractive\")\n| where %s or %s\n| where AccountName =~ %q\n| summarize TargetHosts=dcount(DeviceName), Hosts=make_set(DeviceName) by AccountName, RemoteIP",
				onDevice(src.Hostname), onDevice(dst.Hostname), adm[strings.LastIndex(adm, `\`)+1:], // without its domain
			),
		})
	}

	// 12. End-of-Life Unpatched Runtime Exploitation & Missing Defender ASR / Application Control
	// Detects endpoints running End-of-Life (EOL) software where degraded ASR or missing application control
	// allows weaponised client files to achieve persistent execution without vendor security patches.
	sortedDevices := make([]store.Device, len(in.Devices))
	copy(sortedDevices, in.Devices)
	sort.Slice(sortedDevices, func(i, j int) bool { return sortedDevices[i].Hostname < sortedDevices[j].Hostname })
	for _, dev := range sortedDevices {
		if !pol.IncludeEOLPaths {
			break
		}
		var eol []protocol.SoftwareItem
		for _, sw := range dev.Software {
			if sw.EndOfLife && !slices.ContainsFunc(eol, func(o protocol.SoftwareItem) bool { return strings.EqualFold(o.Name, sw.Name) }) {
				eol = append(eol, sw)
			}
		}
		if len(eol) == 0 {
			continue
		}
		slices.SortFunc(eol, func(a, b protocol.SoftwareItem) int { return cmp.Compare(a.Name, b.Name) })
		names, eolItems := []string{}, []string{}
		for _, sw := range eol {
			names, eolItems = append(names, sw.Name), append(eolItems, strings.TrimSpace(sw.Name+" "+sw.Version))
		}
		// These settings only exist on Windows. Elsewhere, nothing Numbat knows of would block the next step.
		degradedControls := dev.OS != "windows" || !dev.SecurityPosture.ASREnabled || dev.SecurityPosture.ASRRulesCount < 8 || !dev.SecurityPosture.ControlledFolderAccess
		if !degradedControls && !in.keepWeakPaths {
			continue
		}
		hostSlug := slug(dev.Hostname)
		entryID := "entry:eol:" + hostSlug
		vulnID := "vuln:eol:" + hostSlug
		hostNodeID := "host:" + dev.ID
		crownID := "crown:eol-persistence:" + hostSlug

		actions := []RemediationAction{}
		for _, sw := range eol {
			if end := sw.Support(); end.ReplaceWith != "" {
				actions = append(actions, RemediationAction{
					ID: "replace-" + slug(sw.Name), Kind: "os_patch", E8Control: "E8-P2 / E8-P4 EOL Removal", TargetDeviceID: dev.ID, TargetHostname: dev.Hostname,
					Title:   fmt.Sprintf("Move from %s to %s", sw.Name, end.ReplaceWith),
					Summary: fmt.Sprintf("Support for %s %s ended on %s. Test what depends on it, move to the newer release, then remove this one.", sw.Name, sw.Version, end.SupportEnded),
					change:  uninstalled(sw.Name),
				})
				continue
			}
			actions = append(actions, RemediationAction{
				ID:             "uninstall-" + slug(sw.Name),
				change:         uninstalled(sw.Name),
				Title:          "Uninstall " + sw.Name,
				Kind:           "auto_heal_uninstall",
				AutoHealReady:  dev.OS == "windows",
				ActionType:     "app_uninstall",
				PackageName:    sw.Name,
				TargetDeviceID: dev.ID,
				TargetHostname: dev.Hostname,
				E8Control:      "E8-P2 / E8-P4 EOL Removal",
				Summary:        fmt.Sprintf("Removes %s %s, which no longer gets security fixes.", sw.Name, sw.Version),
			})
		}
		if dev.OS == "windows" && (!dev.SecurityPosture.ASREnabled || dev.SecurityPosture.ASRRulesCount < 8) {
			actions = append(actions, RemediationAction{
				ID:             "bench-enable_defender_asr",
				Title:          fmt.Sprintf("Turn on attack surface reduction rules on %s", dev.Hostname),
				Kind:           "auto_heal_benchmark",
				AutoHealReady:  dev.OS == "windows",
				ActionType:     "benchmark_fix",
				BenchmarkFixID: "enable_defender_asr",
				TargetDeviceID: dev.ID,
				TargetHostname: dev.Hostname,
				E8Control:      "E8-P4 User Application Hardening",
				Summary:        "Turns on the Defender rules that stop documents and scripts from starting other programs or reading passwords from memory.",
			})
		}

		next := "There is no fix to install, and the settings that would block the next step are not all on."
		runs, stays := "T1685", "T1547.001"
		runsBecause := fmt.Sprintf("ASREnabled=%v, ASRRulesCount=%d, ControlledFolderAccess=%v", dev.SecurityPosture.ASREnabled, dev.SecurityPosture.ASRRulesCount, dev.SecurityPosture.ControlledFolderAccess)
		if dev.OS != "windows" {
			next = "There is no fix to install."
			runs, stays, runsBecause = "T1059", "T1543", "Nothing that Numbat checks would stop it."
		}
		riskScore := 58
		severity := "medium"
		if dev.Criticality == "critical" || (dev.OS == "windows" && !dev.SecurityPosture.ASREnabled) {
			riskScore = 74
			severity = "high"
		}

		vector, entryLabel, prize, gets := "endpoint", "A malicious file or page", "Files and signed-in sessions", "T1203"
		start, risk := "Someone opens a malicious file or page that uses a flaw in %s.", "Any flaw found in it stays open. Opening a malicious file could give an attacker the user's files and signed-in sessions."
		if isServer(dev) {
			vector, entryLabel, prize, gets = "lan", "Someone who can reach the server", "Files and stored passwords", "T1210"
			start, risk = "An attacker uses a flaw in %s that was found after support ended.", "Any flaw found in it stays open. If other machines can use it, an attacker on one of them could get in."
		}
		paths = append(paths, DiscoveredPath{
			devices:         []string{dev.ID},
			ID:              "AP-EOL-" + strings.ToUpper(hostSlug),
			Title:           fmt.Sprintf("%s on %s no longer %s security fixes", andList(names), dev.Hostname, getsOrGet(len(names))),
			Severity:        severity,
			RiskScore:       riskScore,
			EntryVector:     vector,
			CrownJewel:      prize + " on " + dev.Hostname,
			Likelihood:      fmt.Sprintf("Nobody fixes flaws in %s any more.", andList(eolItems)),
			BusinessRisk:    risk,
			BlastRadius:     maxInt(2, len(dev.LocalAdmins)),
			MITRETactics:    []string{"Execution", "Persistence"},
			MITRETechniques: []string{gets, runs, stays},
			AffectedHosts:   []string{dev.Hostname},
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: entryLabel, Sublabel: "", Severity: severity},
				{ID: vulnID, Type: NodeVulnerability, Label: andList(eolItems), Sublabel: "No more security fixes", Severity: "critical"},
				{ID: hostNodeID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: dev.OSName, Severity: severity},
				{ID: crownID, Type: NodeCrownJewel, Label: prize, Sublabel: "", Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: gets, Label: "Use a flaw that will never be fixed", Evidence: fmt.Sprintf("Installed End-of-Life software: %s", strings.Join(eolItems, ", ")), Exploitability: 0.90},
				{From: vulnID, To: hostNodeID, TechniqueID: runs, Label: "Run the attacker's program", Evidence: runsBecause, Exploitability: 0.87},
				{From: hostNodeID, To: crownID, TechniqueID: stays, Label: "Stay after a restart, and take files and sessions", Evidence: fmt.Sprintf("Endpoint criticality=%s with %d local administrator(s)", dev.Criticality, len(dev.LocalAdmins)), Exploitability: 0.84},
			},
			Steps: []string{
				fmt.Sprintf(start, names[0]),
				next,
				fmt.Sprintf("The attacker stays on %s, and takes %s.", dev.Hostname, strings.ToLower(prize)),
			},
			BreakTheChain: actions,
			DefenderKQL:   scriptsFrom(&dev, names),
		})
	}

	// 13. Entra ID Over-Permissioned Enterprise App / Service Principal Static Secret Takeover (MFA Bypass)
	// Detects Service Principals holding Tier-0 Microsoft Graph permissions authenticated with static client secrets.
	if pol.IncludeSPNPaths && in.M365.Covers(m365.AreaAppCredentials) {
		for _, sp := range in.M365.ServicePrincipals {
			if !sp.Tier0Escalation || sp.CredentialType != "client_secret" {
				continue
			}
			spSlug := slug(sp.DisplayName)
			entryID := "entry:spn-secret:" + spSlug
			spNodeID := "identity:spn:" + spSlug
			permNodeID := "vuln:spn-perm:" + spSlug
			crownID := "crown:entra-tenant"

			permsText := andList(sp.HighPrivilegePermissions)
			actions := []RemediationAction{
				{
					ID: "spn-workload-identity-" + spSlug,
					change: tenant(func(t *m365.Snapshot) {
						t.ServicePrincipals = slices.Clone(t.ServicePrincipals)
						for i := range t.ServicePrincipals {
							if app := &t.ServicePrincipals[i]; app.AppID == sp.AppID {
								app.Tier0Escalation, app.CredentialType = false, "managed_identity"
							}
						}
					}),
					Title:         fmt.Sprintf("Replace the secret of %s, and reduce what it can do", sp.DisplayName),
					Kind:          "m365_ca",
					AutoHealReady: false,
					E8Control:     "E8-P5 / ISM-1508",
					Summary:       fmt.Sprintf("Use a managed identity or workload identity federation instead of a secret, then delete the secret. Remove %s unless the app cannot work without it. Its application ID is %s.", permsText, sp.AppID),
				},
			}

			paths = append(paths, DiscoveredPath{
				ID:              "AP-CLOUD-SPN-" + strings.ToUpper(spSlug),
				Title:           fmt.Sprintf("A leaked secret for the app %s would give an attacker control of Microsoft 365", sp.DisplayName),
				Severity:        "critical",
				RiskScore:       90,
				EntryVector:     "cloud_identity",
				CrownJewel:      "Microsoft 365 and Entra ID",
				Likelihood:      fmt.Sprintf("Its secret is %s old. MFA and Conditional Access do not protect it.", countOf(sp.SecretAgeDays, "day", "days")),
				BusinessRisk:    fmt.Sprintf("The app can make itself a Global Administrator, because it has %s.", permsText),
				BlastRadius:     maxInt(5, len(in.Devices)+2),
				MITRETactics:    []string{"Credential Access", "Persistence", "Privilege Escalation"},
				MITRETechniques: []string{"T1528", "T1098.001", "T1078.004"},
				AffectedHosts:   []string{"Entra ID (" + in.M365.PrimaryDomain + ")"},
				Nodes: []GraphNode{
					{ID: entryID, Type: NodeEntryPoint, Label: "A leaked secret", Sublabel: countOf(sp.SecretAgeDays, "day", "days") + " old", Severity: "critical"},
					{ID: spNodeID, Type: NodeIdentity, Label: sp.DisplayName, Sublabel: "An app, so MFA does not apply", Severity: "critical"},
					{ID: permNodeID, Type: NodeVulnerability, Label: "Its permissions", Sublabel: permsText, Severity: "critical"},
					{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 and Entra ID", Sublabel: in.M365.PrimaryDomain, Severity: "critical"},
				},
				Edges: []GraphEdge{
					{From: entryID, To: spNodeID, TechniqueID: "T1528", Label: "Authenticate via static OAuth2 client_secret", Evidence: sp.RiskSummary, Exploitability: 0.93},
					{From: spNodeID, To: permNodeID, TechniqueID: "T1098.001", Label: "Invoke privileged Graph Directory APIs", Evidence: fmt.Sprintf("Granted application permissions: %s", permsText), Exploitability: 0.96},
					{From: permNodeID, To: crownID, TechniqueID: "T1078.004", Label: "Promote attacker principal to Global Administrator", Evidence: "Non-interactive service principal tokens bypass standard user MFA Conditional Access.", Exploitability: 0.95},
				},
				Steps: []string{
					fmt.Sprintf("An attacker finds the secret of %s, for example in source code, a build log or an engineer's laptop.", sp.DisplayName),
					"They sign in as the app. Nobody is asked for MFA.",
					fmt.Sprintf("They use %s to make themselves a Global Administrator.", permsText),
				},
				BreakTheChain: actions,
				DefenderKQL: fmt.Sprintf(
					"AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has_any (\"Add app role assignment to service principal\", \"Add member to role\", \"Certificates and secrets management\")\n| where tostring(InitiatedBy) has %q or tostring(TargetResources) has %q\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources",
					sp.DisplayName, sp.AppID,
				),
			})
		}
	}

	// 14. Internet-Facing / Critical Host Overdue Critical OS Security Patches (Essential Eight: patch operating systems)
	for _, dev := range sortedDevices {
		if !pol.IncludeOSPatchSLAPaths {
			break
		}
		if dev.SecurityPosture.OSCriticalPending <= 0 {
			continue
		}
		if !dev.InternetFacing && dev.Criticality != "critical" {
			continue
		}
		// Path 1 already covers this device through one of the flaws those updates fix.
		if dev.InternetFacing && slices.ContainsFunc(openByDevice[dev.ID], func(f store.VulnFinding) bool { return isOSFlaw(f) && wayIn(f) }) {
			continue
		}
		target := "Target unpatched OS network stack"
		if dev.OS == "linux" {
			// Each missing Linux update is known by name, and most are for tools and libraries that nobody can reach.
			if dev.InternetFacing || !slices.ContainsFunc(openByDevice[dev.ID], wayIn) {
				continue
			}
			target = "Attack a service that is missing an update"
		}
		hostSlug := slug(dev.Hostname)
		entryID := "entry:os-patch:" + hostSlug
		vulnID := "vuln:os-patch:" + hostSlug
		hostNodeID := "host:" + dev.ID
		crownID := "crown:os-kernel:" + hostSlug

		entryVector := "endpoint"
		entryLabel := "Someone inside the network"
		riskScore := 74
		severity := "high"
		if dev.InternetFacing {
			entryVector = "internet"
			entryLabel = "The internet"
			riskScore = 78
		}

		actions := []RemediationAction{
			{
				ID:             "os-patch-" + hostSlug,
				change:         onOne(dev.ID, func(d *store.Device) { d.SecurityPosture.OSCriticalPending = 0 }),
				Title:          fmt.Sprintf("Install the critical updates on %s", dev.Hostname),
				Kind:           "os_patch",
				AutoHealReady:  false,
				TargetDeviceID: dev.ID,
				TargetHostname: dev.Hostname,
				E8Control:      "E8-P6 Patch Operating Systems",
				Summary:        fmt.Sprintf("%s on %s (build %s). Use %s.", capitalise(countOf(dev.SecurityPosture.OSCriticalPending, "critical update is missing", "critical updates are missing")), dev.OSName, dev.OSBuild, updateTool(dev.OS)),
			},
		}

		paths = append(paths, DiscoveredPath{
			devices:         []string{dev.ID},
			ID:              "AP-OS-PATCH-SLA-" + strings.ToUpper(hostSlug),
			Title:           osPatchTitle(dev),
			Severity:        severity,
			RiskScore:       riskScore,
			EntryVector:     entryVector,
			CrownJewel:      "Full control of " + dev.Hostname,
			Likelihood:      capitalise(countOf(dev.SecurityPosture.OSCriticalPending, "critical update is", "critical updates are")) + " missing.",
			BusinessRisk:    osPatchRisk(dev),
			BlastRadius:     maxInt(2, len(dev.LocalAdmins)+1),
			MITRETactics:    []string{"Initial Access", "Privilege Escalation", "Credential Access"},
			MITRETechniques: []string{"T1210", "T1068", "T1003"},
			AffectedHosts:   []string{dev.Hostname},
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: entryLabel, Sublabel: firstNonEmpty(dev.FQDN, dev.IPAddress), Severity: severity},
				{ID: vulnID, Type: NodeVulnerability, Label: countOf(dev.SecurityPosture.OSCriticalPending, "critical update missing", "critical updates missing"), Sublabel: fmt.Sprintf("%s %s (build %s)", dev.OSName, dev.OSVersion, dev.OSBuild), Severity: "critical"},
				{ID: hostNodeID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: dev.OSName, Severity: severity},
				{ID: crownID, Type: NodeCrownJewel, Label: "Full control", Sublabel: "", Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1210", Label: target, Evidence: fmt.Sprintf("OSCriticalPending=%d, OSPatchesPending=%d, OSLastPatchedAt=%s", dev.SecurityPosture.OSCriticalPending, dev.SecurityPosture.OSPatchesPending, dev.SecurityPosture.OSLastPatchedAt), Exploitability: 0.89},
				{From: vulnID, To: hostNodeID, TechniqueID: "T1068", Label: "Escalate directly to SYSTEM / root", Evidence: fmt.Sprintf("Host %s running unpatched build %s", dev.Hostname, dev.OSBuild), Exploitability: 0.88},
				{From: hostNodeID, To: crownID, TechniqueID: "T1003", Label: "Take the passwords and keys stored on it", Evidence: fmt.Sprintf("Criticality=%s; %d local administrator(s)", dev.Criticality, len(dev.LocalAdmins)), Exploitability: 0.86},
			},
			Steps: []string{
				fmt.Sprintf("%s runs %s (build %s) and is missing %s.", dev.Hostname, dev.OSName, dev.OSBuild, countOf(dev.SecurityPosture.OSCriticalPending, "critical update", "critical updates")),
				"An attacker uses one of the flaws those updates fix to take full control.",
				"They take the passwords and certificates stored on it, and use them on other systems.",
			},
			BreakTheChain: actions,
			DefenderKQL: fmt.Sprintf(
				"DeviceTvmSoftwareVulnerabilities\n| where %s\n| where VulnerabilitySeverityLevel == \"Critical\"\n| summarize CriticalCVEs=dcount(CveId), SampleCVEs=make_set(CveId, 10) by DeviceName, OSPlatform, OSVersion",
				onDevice(dev.Hostname),
			),
		})
	}

	// 15. Perimeter TLS / Certificate Degradation & Missing Web Security Headers -> Session Hijack
	// Correlates external TLS certificate/protocol weaknesses with missing CSP/HSTS headers on public portals.
	if pol.IncludeTLSWebPaths {
		seenTLSTarget := map[string]bool{}
		for _, run := range in.Scans {
			if run.ScanType != "external" {
				continue
			}
			targetKey := strings.ToLower(strings.TrimSpace(run.Target))
			if targetKey == "" || seenTLSTarget[targetKey] {
				continue
			}
			var tlsWeak []store.ScanFinding
			var hdrWeak []store.ScanFinding
			hasHighTLS := false
			for _, sf := range run.Findings {
				sev := strings.ToLower(sf.Severity)
				if sf.Category == "tls" && (sev == "critical" || sev == "high" || sev == "medium") {
					tlsWeak = append(tlsWeak, sf)
					if sev == "critical" || sev == "high" {
						hasHighTLS = true
					}
				}
				if sf.Category == "header" && (sev == "critical" || sev == "high" || sev == "medium") {
					hdrWeak = append(hdrWeak, sf)
				}
			}
			if !hasHighTLS && !(len(tlsWeak) > 0 && len(hdrWeak) > 0) {
				continue
			}
			seenTLSTarget[targetKey] = true

			// Match backing managed endpoint by FQDN or IP so Crown-Jewel business tags flow into the path.
			var backingDev *store.Device
			for i := range in.Devices {
				d := &in.Devices[i]
				if in.isAt(d, run.Target) {
					backingDev = d
					break
				}
			}

			tSlug := slug(run.Target)
			entryID := "entry:tls-web:" + tSlug
			tlsNodeID := "vuln:tls-header:" + tSlug
			svcNodeID := "network:portal:" + tSlug
			crownID := "crown:web-sessions:" + tSlug

			affectedHosts := []string{run.Target}
			backingLabel := run.Target
			if backingDev != nil {
				affectedHosts = append(affectedHosts, backingDev.Hostname)
				backingLabel = fmt.Sprintf("%s (%s)", run.Target, backingDev.Hostname)
				svcNodeID = "host:" + backingDev.ID
			}

			issueTitles := make([]string, 0, len(tlsWeak)+len(hdrWeak))
			for _, f := range tlsWeak {
				issueTitles = append(issueTitles, f.Title)
			}
			for _, f := range hdrWeak {
				issueTitles = append(issueTitles, f.Title)
			}

			riskScore := 55
			severity := "medium"
			if hasHighTLS {
				riskScore = 70
				severity = "high"
			}

			paths = append(paths, DiscoveredPath{
				ID:              "AP-TLS-WEB-" + strings.ToUpper(tSlug),
				Title:           fmt.Sprintf("Weak web security on %s could let an attacker act as a signed-in user", run.Target),
				Severity:        severity,
				RiskScore:       riskScore,
				EntryVector:     "internet",
				CrownJewel:      "Sessions of people signed in to " + run.Target,
				Likelihood:      fmt.Sprintf("A scan found %s with its certificate or encryption, and %s missing.", countOf(len(tlsWeak), "problem", "problems"), countOf(len(hdrWeak), "security header is", "security headers are")),
				BusinessRisk:    "An attacker on the same network as a user, or with a malicious page, could take over their session.",
				BlastRadius:     maxInt(2, len(affectedHosts)+1),
				MITRETactics:    []string{"Credential Access", "Initial Access", "Collection"},
				MITRETechniques: []string{"T1557", "T1189", "T1539"},
				AffectedHosts:   uniqueStrings(affectedHosts),
				Nodes: []GraphNode{
					{ID: entryID, Type: NodeEntryPoint, Label: "A shared network or malicious page", Sublabel: "", Severity: severity},
					{ID: tlsNodeID, Type: NodeVulnerability, Label: countOf(len(tlsWeak)+len(hdrWeak), "weakness", "weaknesses"), Sublabel: strings.Join(firstN(issueTitles, 2), "; "), Severity: severity},
					{ID: svcNodeID, Type: NodeNetwork, Label: backingLabel, Sublabel: "Public website", Severity: severity},
					{ID: crownID, Type: NodeCrownJewel, Label: "Sessions of signed-in people", Sublabel: "", Severity: "critical"},
				},
				Edges: []GraphEdge{
					{From: entryID, To: tlsNodeID, TechniqueID: "T1557", Label: "Exploit weak TLS or expiring cert", Evidence: strings.Join(firstN(issueTitles, 3), " | "), Exploitability: 0.78},
					{From: tlsNodeID, To: svcNodeID, TechniqueID: "T1189", Label: "Inject script without strict CSP/HSTS", Evidence: fmt.Sprintf("Target %s missing defensive HTTP headers (%d finding(s))", run.Target, len(hdrWeak)), Exploitability: 0.80},
					{From: svcNodeID, To: crownID, TechniqueID: "T1539", Label: "Replay hijacked portal session token", Evidence: fmt.Sprintf("Authenticated portal sessions on %s exposed to cookie theft", run.Target), Exploitability: 0.82},
				},
				Steps: []string{
					fmt.Sprintf("A scan of %s found: %s.", run.Target, strings.Join(firstN(issueTitles, 3), "; ")),
					"An attacker intercepts the connection, or runs a script in the user's browser.",
					fmt.Sprintf("They copy the user's session, and use %s as that person.", run.Target),
				},
				BreakTheChain: []RemediationAction{
					{
						ID: "tls-harden-" + tSlug,
						change: scanFixed("external", func(r *store.ScanRun, f *store.ScanFinding) bool {
							return r.Target == run.Target && (f.Category == "tls" || f.Category == "header")
						}),
						Title:     fmt.Sprintf("Fix the certificate and security headers on %s", run.Target),
						Kind:      "perimeter_firewall",
						E8Control: "ISM-1139 / ISM-1424 / OWASP A02",
						Summary:   "Renew the certificate automatically, allow only TLS 1.2 and 1.3, and send the Strict-Transport-Security and Content-Security-Policy headers.",
					},
				},
				DefenderKQL: fmt.Sprintf(
					// Front Door and Application Gateway name the same things differently.
					"AzureDiagnostics\n| where TimeGenerated > ago(7d)\n| where Category in~ (\"FrontDoorAccessLog\", \"ApplicationGatewayAccessLog\")\n"+
						"| extend Site = coalesce(column_ifexists(\"hostName_s\", \"\"), column_ifexists(\"host_s\", \"\")), Protocol = coalesce(column_ifexists(\"securityProtocol_s\", \"\"), column_ifexists(\"sslProtocol_s\", \"\")), Client = coalesce(column_ifexists(\"clientIp_s\", \"\"), column_ifexists(\"clientIP_s\", \"\"))\n"+
						"| where Site =~ %q\n| summarize Requests=count() by Site, Protocol, Client",
					siteName(run.Target),
				),
			})
		}
	}

	// 16. Hardware Root-of-Trust Weakness (Disabled Secure Boot / Missing TPM 2.0) & Stale Critical Agent Blind Spot
	if pol.IncludeHardwareStalePaths {
		var newestHeartbeat time.Time
		for _, dev := range sortedDevices {
			if dev.LastSeenAt.After(newestHeartbeat) {
				newestHeartbeat = dev.LastSeenAt
			}
		}
		if newestHeartbeat.IsZero() {
			newestHeartbeat = time.Now().UTC()
		}

		for _, dev := range sortedDevices {
			isHighImpact := dev.Criticality == "critical" || dev.Criticality == "high" || dev.InternetFacing
			if !isHighImpact {
				continue
			}
			hostSlug := slug(dev.Hostname)

			// 16a. Disabled UEFI Secure Boot or missing/legacy TPM 1.2 hardware attestation
			tpmLower := strings.ToLower(strings.TrimSpace(dev.Hardware.TPMVersion))
			weakTPM := tpmLower == "" || tpmLower == "none" || strings.HasPrefix(tpmLower, "1.")
			if !dev.Hardware.SecureBoot || weakTPM {
				reasons := []string{}
				if !dev.Hardware.SecureBoot {
					reasons = append(reasons, "Secure Boot is off")
				}
				if weakTPM {
					reasons = append(reasons, "there is no TPM 2.0")
				}
				reasonText := strings.Join(reasons, " and ")
				entryID := "entry:hw-trust:" + hostSlug
				vulnID := "vuln:hw-trust:" + hostSlug
				hostNodeID := "host:" + dev.ID
				crownID := "crown:preos-persistence:" + hostSlug

				riskScore := 50
				severity := "medium"
				if dev.Criticality == "critical" || !dev.SecurityPosture.DiskEncrypted {
					riskScore = 58
					severity = "medium"
				}

				paths = append(paths, DiscoveredPath{
					devices:         []string{dev.ID},
					ID:              "AP-HW-TRUST-" + strings.ToUpper(hostSlug),
					Title:           fmt.Sprintf("Malware could hide beneath the operating system on %s", dev.Hostname),
					Severity:        severity,
					RiskScore:       riskScore,
					EntryVector:     "endpoint",
					CrownJewel:      "Start-up and encryption keys of " + dev.Hostname,
					Likelihood:      capitalise(reasonText) + ".",
					BusinessRisk:    "Someone with administrator access or the device in hand could install malware that starts before the operating system, and survives reinstalling it.",
					BlastRadius:     maxInt(2, len(dev.LocalAdmins)+1),
					MITRETactics:    []string{"Persistence", "Credential Access"},
					MITRETechniques: []string{"T1542.003", "T1685", "T1003"},
					AffectedHosts:   []string{dev.Hostname},
					Nodes: []GraphNode{
						{ID: entryID, Type: NodeEntryPoint, Label: "An administrator, or a stolen device", Sublabel: "", Severity: severity},
						{ID: vulnID, Type: NodeVulnerability, Label: capitalise(reasonText), Sublabel: "", Severity: severity},
						{ID: hostNodeID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: dev.Hardware.Model, Severity: severity},
						{ID: crownID, Type: NodeCrownJewel, Label: "Start-up and encryption keys", Sublabel: "", Severity: "critical"},
					},
					Edges: []GraphEdge{
						{From: entryID, To: vulnID, TechniqueID: "T1542.003", Label: "Modify UEFI bootloader without Secure Boot validation", Evidence: fmt.Sprintf("Host %s reports SecureBoot=%v, TPMVersion=%q", dev.Hostname, dev.Hardware.SecureBoot, dev.Hardware.TPMVersion), Exploitability: 0.78},
						{From: vulnID, To: hostNodeID, TechniqueID: "T1685", Label: "Load unsigned kernel driver prior to Defender EDR", Evidence: fmt.Sprintf("Criticality=%s; DiskEncrypted=%v", dev.Criticality, dev.SecurityPosture.DiskEncrypted), Exploitability: 0.82},
						{From: hostNodeID, To: crownID, TechniqueID: "T1003", Label: "Bypass Virtualisation-Based Security & extract cached secrets", Evidence: fmt.Sprintf("Hardware root-of-trust missing on %s (%s)", dev.Hostname, dev.OSName), Exploitability: 0.80},
					},
					Steps: []string{
						fmt.Sprintf("On %s (%s), %s.", dev.Hostname, dev.Hardware.Model, reasonText),
						"Someone with administrator access, or the device in hand, changes what it starts from.",
						"Their code runs before security tools do, and stays after a reinstall.",
					},
					BreakTheChain: []RemediationAction{
						{
							ID:             "hw-root-trust-" + hostSlug,
							change:         onOne(dev.ID, func(d *store.Device) { d.Hardware.SecureBoot, d.Hardware.TPMVersion = true, "2.0" }),
							Title:          fmt.Sprintf("Turn on Secure Boot and the TPM on %s", dev.Hostname),
							Kind:           "os_hardening",
							AutoHealReady:  false,
							TargetDeviceID: dev.ID,
							TargetHostname: dev.Hostname,
							E8Control:      "ISM-1745 / Intune Device Health Attestation",
							Summary:        "Turn both on in the firmware settings. Have the BitLocker recovery key ready first, because Windows may ask for it.",
						},
					},
					DefenderKQL: failedSettings(dev, "Secure Boot", "BitLocker", "firmware"),
				})
			}

			// 16b. Stale Dormant Critical Agent Telemetry Blind Spot (> 24 hours since last heartbeat)
			if !dev.LastSeenAt.IsZero() && newestHeartbeat.Sub(dev.LastSeenAt) > 24*time.Hour {
				staleHours := int(newestHeartbeat.Sub(dev.LastSeenAt).Hours())
				entryID := "entry:stale-agent:" + hostSlug
				vulnID := "vuln:stale-agent:" + hostSlug
				hostNodeID := "host:" + dev.ID
				crownID := "crown:telemetry-blindspot:" + hostSlug

				riskScore := 52
				severity := "medium"
				if dev.InternetFacing || dev.Criticality == "critical" {
					riskScore = 68
					severity = "high"
				}

				paths = append(paths, DiscoveredPath{
					devices:         []string{dev.ID},
					ID:              "AP-STALE-AGENT-" + strings.ToUpper(hostSlug),
					Title:           fmt.Sprintf("Numbat has not heard from %s for %s", dev.Hostname, silence(staleHours)),
					Severity:        severity,
					RiskScore:       riskScore,
					EntryVector:     "endpoint",
					CrownJewel:      "Whatever has happened on " + dev.Hostname + " since",
					Likelihood:      fmt.Sprintf("It last reported on %s.", when.Date(dev.LastSeenAt)),
					BusinessRisk:    "New vulnerabilities and changes on it go unseen. It may be switched off, or someone may have stopped the agent.",
					BlastRadius:     maxInt(2, len(dev.LocalAdmins)+1),
					MITRETactics:    []string{"Discovery", "Collection"},
					MITRETechniques: []string{"T1685", "T1070", "T1005"},
					AffectedHosts:   []string{dev.Hostname},
					Nodes: []GraphNode{
						{ID: entryID, Type: NodeEntryPoint, Label: "Someone stops the agent", Sublabel: "", Severity: severity},
						{ID: vulnID, Type: NodeVulnerability, Label: "No reports for " + silence(staleHours), Sublabel: "", Severity: severity},
						{ID: hostNodeID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: dev.OSName, Severity: severity},
						{ID: crownID, Type: NodeCrownJewel, Label: "Whatever has happened since", Sublabel: "", Severity: "critical"},
					},
					Edges: []GraphEdge{
						{From: entryID, To: vulnID, TechniqueID: "T1685", Label: "Stop telemetry agent or sever egress", Evidence: fmt.Sprintf("Last verified heartbeat on %s was %d hours behind fleet baseline", dev.Hostname, staleHours), Exploitability: 0.85},
						{From: vulnID, To: hostNodeID, TechniqueID: "T1070", Label: "Operate unobserved on high-value host", Evidence: fmt.Sprintf("Host criticality=%s, internet_facing=%v", dev.Criticality, dev.InternetFacing), Exploitability: 0.82},
						{From: hostNodeID, To: crownID, TechniqueID: "T1005", Label: "Stage & exfiltrate sensitive records unalerted", Evidence: fmt.Sprintf("Vulnerability & benchmark posture on %s unverified for %d hours", dev.Hostname, staleHours), Exploitability: 0.80},
					},
					Steps: []string{
						fmt.Sprintf("%s last reported on %s.", dev.Hostname, when.Time(dev.LastSeenAt)),
						"If someone stopped the agent, it was to avoid being seen.",
						"Whatever they do on it next goes unnoticed.",
					},
					BreakTheChain: []RemediationAction{
						{
							ID:             "agent-restore-" + hostSlug,
							change:         onOne(dev.ID, func(d *store.Device) { d.LastSeenAt = newestHeartbeat }),
							Title:          fmt.Sprintf("Get the agent on %s reporting again", dev.Hostname),
							Kind:           "agent_health",
							AutoHealReady:  false,
							TargetDeviceID: dev.ID,
							TargetHostname: dev.Hostname,
							E8Control:      "ISM-1702 / Patch scanning coverage",
							Summary:        "Find out whether it is switched off. If it is on, run the agent with --self-check, and look for who stopped it. If it is gone, remove it from Numbat.",
						},
					},
					DefenderKQL: fmt.Sprintf(
						"DeviceInfo\n| where %s\n| summarize LastSeen=max(Timestamp), SensorStates=make_set(SensorHealthState) by DeviceName, OSPlatform",
						onDevice(dev.Hostname),
					),
				})
			}
		}
	}

	// 17. Exposed Database / Unauthenticated Admin Daemon Bound to All Interfaces -> Lateral Data Store Compromise
	if pol.IncludeLANDBPaths {
		for _, dev := range sortedDevices {
			exposedLabels, exposedNames := []string{}, []string{}
			exposedPorts := []int{}
			highestCriticalPort := false
			noPasswordOn := []string{}
			for _, svc := range dev.SecurityPosture.ListeningPorts {
				svcName, isRisky := riskyServicePorts[svc.Port]
				if !isRisky {
					continue
				}
				// Listening is not the same as being reachable: a firewall that is on may refuse everybody. So this needs a
				// firewall that is known to be off, or a scan that got through.
				if !listensToAll(svc) || (dev.SecurityPosture.FirewallEnabled && !in.scanReached(&dev, svc.Port)) || slices.Contains(exposedPorts, svc.Port) {
					continue
				}
				exposedLabels = append(exposedLabels, fmt.Sprintf("%s (port %d)", svcName, svc.Port))
				exposedNames = append(exposedNames, svcName)
				exposedPorts = append(exposedPorts, svc.Port)
				if in.scanGotIn(&dev, svc.Port) {
					noPasswordOn = append(noPasswordOn, svcName)
				}
				if svc.Port == 2375 || svc.Port == 6379 || svc.Port == 23 || len(noPasswordOn) > 0 {
					highestCriticalPort = true
				}
			}
			if len(exposedLabels) == 0 {
				continue
			}

			hostSlug := slug(dev.Hostname)
			entryID := "entry:lan-db:" + hostSlug
			vulnID := "vuln:lan-db:" + hostSlug
			hostNodeID := "host:" + dev.ID
			crownID := "crown:datastore:" + hostSlug

			entryVector := "lan"
			entryLabel := "Any machine on the network"
			riskScore := 60
			severity := "medium"
			if dev.InternetFacing || dev.Criticality == "critical" || highestCriticalPort {
				riskScore = 78
				severity = "high"
				if dev.InternetFacing {
					entryVector = "internet"
					entryLabel = "The internet"
				}
			}

			howKnown := "a scan got through to it"
			if !dev.SecurityPosture.FirewallEnabled {
				howKnown = "the firewall is not fully on"
			}
			portStrs := make([]string, 0, len(exposedPorts))
			for _, pNum := range exposedPorts {
				portStrs = append(portStrs, fmt.Sprintf("%d", pNum))
			}

			getIn, risk := "They sign in with a guessed or stolen password, and copy or change the records.", "An attacker with a foothold on any machine could guess or reuse a password, and copy the data."
			if len(noPasswordOn) > 0 {
				getIn = fmt.Sprintf("%s has no password, so they are in straight away.", andList(noPasswordOn))
				risk = "An attacker with a foothold on any machine could copy or change the data, without a password."
			}
			paths = append(paths, DiscoveredPath{
				devices:         []string{dev.ID},
				ID:              "AP-LAN-DB-" + strings.ToUpper(hostSlug),
				Title:           fmt.Sprintf("Any machine on the network can connect to %s on %s", exposedNames[0], dev.Hostname),
				Severity:        severity,
				RiskScore:       riskScore,
				EntryVector:     entryVector,
				CrownJewel:      "Records on " + dev.Hostname,
				Likelihood:      fmt.Sprintf("%s accepts connections from other machines, and %s.", andList(exposedLabels), howKnown),
				BusinessRisk:    risk,
				BlastRadius:     maxInt(3, len(dev.LocalAdmins)+2),
				MITRETactics:    []string{"Lateral Movement", "Credential Access", "Collection"},
				MITRETechniques: []string{"T1210", "T1110", "T1005"},
				AffectedHosts:   []string{dev.Hostname},
				Nodes: []GraphNode{
					{ID: entryID, Type: NodeEntryPoint, Label: entryLabel, Sublabel: "", Severity: severity},
					{ID: vulnID, Type: NodeVulnerability, Label: andList(exposedNames), Sublabel: "Accepts connections from any machine", Severity: severity},
					{ID: hostNodeID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: dev.OSName, Severity: severity},
					{ID: crownID, Type: NodeCrownJewel, Label: "Its records", Sublabel: "", Severity: "critical"},
				},
				Edges: []GraphEdge{
					{From: entryID, To: vulnID, TechniqueID: "T1210", Label: "Reach all-interfaces socket across flat VLAN", Evidence: fmt.Sprintf("Agent verified listening socket(s): %s", strings.Join(exposedLabels, ", ")), Exploitability: 0.86},
					{From: vulnID, To: hostNodeID, TechniqueID: "T1110", Label: "Authenticate with harvested app config credentials", Evidence: fmt.Sprintf("Host %s (criticality=%s, internet_facing=%v)", dev.Hostname, dev.Criticality, dev.InternetFacing), Exploitability: 0.84},
					{From: hostNodeID, To: crownID, TechniqueID: "T1005", Label: "Dump database tables & service secrets", Evidence: fmt.Sprintf("Direct network reachability to %s", strings.Join(exposedLabels, ", ")), Exploitability: 0.88},
				},
				Steps: []string{
					"An attacker gets into any machine on the network.",
					fmt.Sprintf("They find that %s on %s accepts connections from it.", andList(exposedNames), dev.Hostname),
					getIn,
				},
				BreakTheChain: []RemediationAction{
					{
						ID: "bind-loopback-" + hostSlug,
						change: inOrder(onOne(dev.ID, func(d *store.Device) {
							p := &d.SecurityPosture
							p.ListeningPorts = slices.DeleteFunc(slices.Clone(p.ListeningPorts), func(l protocol.ListeningService) bool {
								return riskyServicePorts[l.Port] != ""
							})
						}), scanFixed("lan", func(_ *store.ScanRun, f *store.ScanFinding) bool {
							return f.Host == dev.IPAddress && riskyServicePorts[f.Port] != ""
						})),
						Title:          fmt.Sprintf("Limit who can connect to %s on %s", exposedNames[0], dev.Hostname),
						Kind:           "network_segmentation",
						AutoHealReady:  false,
						TargetDeviceID: dev.ID,
						TargetHostname: dev.Hostname,
						E8Control:      "ISM-1270 / ISM-1416 Network Segmentation",
						Summary:        fmt.Sprintf("Make %s listen only on 127.0.0.1 if nothing else needs it. Otherwise, use the firewall to allow only the servers that do.", andList(exposedLabels)),
					},
				},
				DefenderKQL: fmt.Sprintf(
					"DeviceNetworkEvents\n| where Timestamp > ago(7d)\n| where %s\n| where LocalPort in (%s) and ActionType == \"InboundConnectionAccepted\"\n| summarize Connections=count() by DeviceName, LocalPort, RemoteIP, InitiatingProcessFileName",
					onDevice(dev.Hostname), strings.Join(portStrs, ", "),
				),
			})
		}
	}

	// 18. Standing Daily-User / Service-Account Local Admin Sprawl (ASD Essential Eight P5 Violation)
	if pol.IncludeAdminSprawlPaths {
		for _, dev := range sortedDevices {
			riskyPrincipals := []string{}
			for _, acct := range dev.LocalAdmins {
				lower := strings.ToLower(strings.TrimSpace(acct))
				if lower == "" {
					continue
				}
				if strings.Contains(lower, "domain users") ||
					strings.Contains(lower, "authenticated users") ||
					strings.Contains(lower, "everyone") ||
					strings.Contains(lower, "executive") ||
					strings.Contains(lower, "-svc") ||
					strings.Contains(lower, "svc_") ||
					strings.Contains(lower, "svc-") {
					riskyPrincipals = append(riskyPrincipals, acct)
				}
			}
			excessiveCount := len(dev.LocalAdmins) >= 4
			if len(riskyPrincipals) == 0 && !excessiveCount {
				continue
			}
			if !excessiveCount && dev.Criticality != "critical" && dev.Criticality != "high" && !dev.InternetFacing {
				continue
			}

			hostSlug := slug(dev.Hostname)
			entryID := "entry:admin-sprawl:" + hostSlug
			vulnID := "vuln:admin-sprawl:" + hostSlug
			hostNodeID := "host:" + dev.ID
			crownID := "crown:host-privs:" + hostSlug

			triggerDesc := fmt.Sprintf("%d accounts are administrators", len(dev.LocalAdmins))
			rights := triggerDesc + "."
			if len(riskyPrincipals) > 0 {
				triggerDesc = fmt.Sprintf("%s %s administrator rights", andList(riskyPrincipals), hasOrHave(len(riskyPrincipals)))
				rights = "Administrator rights belong to " + andList(riskyPrincipals) + "."
			}

			riskScore := 58
			severity := "medium"
			if dev.Criticality == "critical" || dev.InternetFacing || excessiveCount {
				riskScore = 72
				severity = "high"
			}

			paths = append(paths, DiscoveredPath{
				devices:         []string{dev.ID},
				ID:              "AP-ADMIN-SPRAWL-" + strings.ToUpper(hostSlug),
				Title:           fmt.Sprintf("Tricking one user of %s gives an attacker administrator rights", dev.Hostname),
				Severity:        severity,
				RiskScore:       riskScore,
				EntryVector:     "endpoint",
				CrownJewel:      "Full control of " + dev.Hostname,
				Likelihood:      rights,
				BusinessRisk:    "Malware these accounts run can turn off security tools and take other passwords.",
				BlastRadius:     maxInt(2, len(dev.LocalAdmins)+1),
				MITRETactics:    []string{"Privilege Escalation", "Credential Access"},
				MITRETechniques: []string{"T1078.003", "T1003", "T1548"},
				AffectedHosts:   []string{dev.Hostname},
				Nodes: []GraphNode{
					{ID: entryID, Type: NodeEntryPoint, Label: "A malicious link, or a stolen password", Sublabel: "", Severity: severity},
					{ID: vulnID, Type: NodeVulnerability, Label: countOf(len(dev.LocalAdmins), "administrator", "administrators"), Sublabel: strings.Join(dev.LocalAdmins, ", "), Severity: severity},
					{ID: hostNodeID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: dev.OSName, Severity: severity},
					{ID: crownID, Type: NodeCrownJewel, Label: "Full control", Sublabel: "", Severity: "critical"},
				},
				Edges: []GraphEdge{
					{From: entryID, To: vulnID, TechniqueID: "T1078.003", Label: "Inherit standing local administrator token", Evidence: fmt.Sprintf("LocalAdmins on %s: %s", dev.Hostname, strings.Join(dev.LocalAdmins, ", ")), Exploitability: 0.92},
					{From: vulnID, To: hostNodeID, TechniqueID: "T1548", Label: "Elevate without separate kernel exploit", Evidence: fmt.Sprintf("Trigger: %s", triggerDesc), Exploitability: 0.90},
					{From: hostNodeID, To: crownID, TechniqueID: "T1003", Label: "Take stored passwords, and turn off security tools", Evidence: fmt.Sprintf("Host %s (%s) grants unrestricted local admin rights", dev.Hostname, dev.Criticality), Exploitability: 0.88},
				},
				Steps: []string{
					fmt.Sprintf("On %s, %s.", dev.Hostname, triggerDesc),
					"Someone using one of those accounts opens a malicious link or file, or its password is stolen.",
					"The attacker has administrator rights straight away. They turn off security tools and take other passwords.",
				},
				BreakTheChain: []RemediationAction{
					{
						ID: "strip-local-admins-" + hostSlug,
						change: withoutAdmins(func(d *store.Device, account string) bool {
							name := strings.ToLower(strings.TrimSpace(account))
							return d.ID == dev.ID && name != "root" && !strings.HasSuffix(name, "administrator")
						}),
						Title:          fmt.Sprintf("Remove everyday and service accounts from the administrators of %s", dev.Hostname),
						Kind:           "os_hardening",
						AutoHealReady:  false,
						TargetDeviceID: dev.ID,
						TargetHostname: dev.Hostname,
						E8Control:      "E8-P5 Restrict Administrative Privileges / ISM-1508",
						Summary:        fmt.Sprintf("On %s, %s. %s", dev.Hostname, triggerDesc, fewerAdmins(dev.OS)),
					},
				},
				DefenderKQL: fmt.Sprintf(
					"union isfuzzy=true DeviceEvents, DeviceProcessEvents\n| where Timestamp > ago(14d)\n| where %s\n| where ActionType in (\"UserAccountAddedToLocalGroup\", \"UserAccountModified\") or ProcessCommandLine has_any (\"sudo\", \"usermod\", \"visudo\")\n| project Timestamp, DeviceName, ActionType, AccountName, InitiatingProcessAccountName",
					onDevice(dev.Hostname),
				),
			})
		}
	}

	// 19. Unmanaged Shadow-IT LAN Asset Exposing Remote Admin or Legacy Services Without Enrolled Agent
	if pol.IncludeShadowLANPaths {
		managedIPs := map[string]bool{}
		for _, dev := range sortedDevices {
			if ip := strings.TrimSpace(dev.IPAddress); ip != "" {
				managedIPs[ip] = true
			}
		}
		seenShadowHost := map[string]bool{}
		for _, run := range in.Scans {
			if run.ScanType != "lan" {
				continue
			}
			for _, sf := range worstFirst(run.Findings) {
				host := strings.TrimSpace(sf.Host)
				if host == "" || managedIPs[host] || seenShadowHost[host] {
					continue
				}
				sev := strings.ToLower(strings.TrimSpace(sf.Severity))
				_, isRiskyPort := riskyServicePorts[sf.Port]
				isRiskyPort = isRiskyPort || sf.Port == 445 || sf.Port == 3389 || sf.Port == 22 || sf.Port == 5985 || sf.Port == 23 || sf.Port == 80 || sf.Port == 8080 || sf.Port == 1433 || sf.Port == 3306 || sf.Port == 5432
				if !isRiskyPort && sev != "critical" && sev != "high" {
					continue
				}
				seenShadowHost[host] = true

				hostSlug := slug(host)
				entryID := "entry:shadow-lan:" + hostSlug
				vulnID := "vuln:shadow-lan:" + hostSlug
				netNodeID := "network:shadow:" + hostSlug
				crownID := "crown:lan-pivot:" + hostSlug

				riskScore := 55
				severity := "medium"
				if sev == "critical" || sev == "high" || sf.Port == 445 || sf.Port == 3389 || sf.Port == 23 {
					riskScore = 72
					severity = "high"
				}

				paths = append(paths, DiscoveredPath{
					ID:              "AP-SHADOW-LAN-" + strings.ToUpper(hostSlug),
					Title:           fmt.Sprintf("An unknown machine, %s, is open to the rest of the network", host),
					Severity:        severity,
					RiskScore:       riskScore,
					EntryVector:     "lan",
					CrownJewel:      "Other machines on " + run.Target,
					Likelihood:      fmt.Sprintf("No Numbat agent reports from this address, and port %d is open.", sf.Port),
					BusinessRisk:    "If nobody is updating or watching it, an attacker could use it as a base to reach others.",
					BlastRadius:     maxInt(3, len(sortedDevices)/2),
					MITRETactics:    []string{"Discovery", "Lateral Movement", "Persistence"},
					MITRETechniques: []string{"T1046", "T1210", "T1078"},
					AffectedHosts:   []string{host},
					Nodes: []GraphNode{
						{ID: entryID, Type: NodeEntryPoint, Label: "Any machine on the network", Sublabel: run.Target, Severity: severity},
						{ID: vulnID, Type: NodeVulnerability, Label: sf.Title, Sublabel: fmt.Sprintf("Port %d", sf.Port), Severity: severity},
						{ID: netNodeID, Type: NodeNetwork, Label: host, Sublabel: "No Numbat agent", Severity: severity},
						{ID: crownID, Type: NodeCrownJewel, Label: "Other machines", Sublabel: run.Target, Severity: "critical"},
					},
					Edges: []GraphEdge{
						{From: entryID, To: vulnID, TechniqueID: "T1046", Label: "Discover unmonitored LAN host", Evidence: firstNonEmpty(sf.Evidence, sf.Description), Exploitability: 0.90},
						{From: vulnID, To: netNodeID, TechniqueID: "T1210", Label: fmt.Sprintf("Exploit exposed port %d without EDR visibility", sf.Port), Evidence: sf.Description, Exploitability: 0.85},
						{From: netNodeID, To: crownID, TechniqueID: "T1078", Label: "Stage lateral relay & credential harvesting off-EDR", Evidence: fmt.Sprintf("Host %s not enrolled in Numbat", host), Exploitability: 0.84},
					},
					Steps: []string{
						fmt.Sprintf("A network scan found %s on %s. %s.", host, run.Target, strings.TrimSuffix(sf.Title, ".")),
						"An attacker inside the network finds it too. If nobody updates it, they get in.",
						"They use it to reach other machines, with no agent there to notice.",
					},
					BreakTheChain: []RemediationAction{
						{
							ID: "isolate-shadow-" + hostSlug,
							change: scanFixed("lan", func(_ *store.ScanRun, f *store.ScanFinding) bool {
								return strings.TrimSpace(f.Host) == host
							}),
							Title:     fmt.Sprintf("Manage %s, or move it to a separate network", host),
							Kind:      "network_segmentation",
							E8Control: "ISM-0336 / ISM-1416 Asset Inventory & Micro-Segmentation",
							Summary:   fmt.Sprintf("Find out whose it is. If it can run the Numbat agent, enrol it. If not, for example a printer, move it to a separate network and block port %d.", sf.Port),
						},
					},
					DefenderKQL: fmt.Sprintf(
						"DeviceNetworkEvents\n| where Timestamp > ago(14d)\n| where RemoteIP == %q\n| summarize Connections=count(), SourceHosts=make_set(DeviceName, 10) by RemoteIP, RemotePort",
						host,
					),
				})
			}
		}
	}

	// 20. Microsoft Intune MDM Compliance Illusion Drift & Unblocked Non-Compliant Access -> Entra CA Bypass
	if pol.IncludeIntuneDriftPaths && in.M365.Covers(m365.AreaIntune) {
		correlations := m365.CorrelateIntuneWithAgents(in.M365, sortedDevices)
		for _, corr := range correlations {
			// A device that Intune already marks as not compliant is part of path 10. One with no Numbat agent is a gap in
			// what Numbat can see, not a way in, so the Microsoft 365 page lists it instead.
			if corr.CorrelationStatus != "encryption_drift" {
				continue
			}
			hostSlug := slug(corr.DeviceName)
			entryID := "entry:intune-drift:" + hostSlug
			vulnID := "vuln:intune-drift:" + hostSlug
			hostNodeID := "identity:intune:" + hostSlug
			if corr.NumbatDeviceID != "" {
				hostNodeID = "host:" + corr.NumbatDeviceID
			}
			crownID := "crown:entra-ca-trust:" + hostSlug

			riskScore, severity := 70, "high"
			title := fmt.Sprintf("Intune thinks %s is encrypted, but it is not", corr.DeviceName)
			vulnLabel := "Not encrypted"
			drift := "Intune says it is encrypted, and the agent on it says it is not"

			paths = append(paths, DiscoveredPath{
				devices:         []string{corr.NumbatDeviceID},
				ID:              "AP-INTUNE-DRIFT-" + strings.ToUpper(hostSlug),
				Title:           title,
				Severity:        severity,
				RiskScore:       riskScore,
				EntryVector:     "cloud_identity",
				CrownJewel:      "Email and files in Microsoft 365",
				Likelihood:      drift + ".",
				BusinessRisk:    "Email and files can be opened on a device that does not meet your rules.",
				BlastRadius:     3,
				MITRETactics:    []string{"Initial Access", "Collection"},
				MITRETechniques: []string{"T1685", "T1550.004", "T1005"},
				AffectedHosts:   []string{corr.DeviceName},
				Nodes: []GraphNode{
					{ID: entryID, Type: NodeEntryPoint, Label: "Intune", Sublabel: "Says: " + corr.IntuneCompliance, Severity: severity},
					{ID: vulnID, Type: NodeVulnerability, Label: vulnLabel, Sublabel: "", Severity: severity},
					{ID: hostNodeID, Type: NodeEndpoint, Label: corr.DeviceName, Sublabel: corr.OS, Severity: severity},
					{ID: crownID, Type: NodeCrownJewel, Label: "Email and files in Microsoft 365", Sublabel: "", Severity: "critical"},
				},
				Edges: []GraphEdge{
					{From: entryID, To: vulnID, TechniqueID: "T1685", Label: "Exploit lag between Intune cache and live host state", Evidence: fmt.Sprintf("IntuneCompliance=%s, CorrelationStatus=%s", corr.IntuneCompliance, corr.CorrelationStatus), Exploitability: 0.85},
					{From: vulnID, To: hostNodeID, TechniqueID: "T1550.004", Label: "Present compliant-device claim to Entra ID", Evidence: corr.RecommendedAction, Exploitability: 0.84},
					{From: hostNodeID, To: crownID, TechniqueID: "T1005", Label: "Access Exchange, SharePoint & OneDrive without verified encryption", Evidence: fmt.Sprintf("Endpoint %s retains corporate app access despite telemetry drift", corr.DeviceName), Exploitability: 0.82},
				},
				Steps: []string{
					fmt.Sprintf("%s.", drift),
					"Conditional Access goes by what Intune says, so the device can open Microsoft 365.",
					fmt.Sprintf("Email and files are copied to %s.", corr.DeviceName),
				},
				BreakTheChain: []RemediationAction{
					{
						ID: "reconcile-intune-" + hostSlug,
						change: tenant(func(t *m365.Snapshot) {
							t.Intune.Devices = slices.DeleteFunc(slices.Clone(t.Intune.Devices), func(d m365.IntuneDeviceRecord) bool {
								return strings.EqualFold(d.DeviceName, corr.DeviceName)
							})
						}),
						Title:          fmt.Sprintf("Bring %s into line with your Intune rules", corr.DeviceName),
						Kind:           "m365_ca",
						AutoHealReady:  false,
						TargetDeviceID: corr.NumbatDeviceID,
						TargetHostname: corr.DeviceName,
						E8Control:      "Intune compliance",
						Summary:        corr.RecommendedAction,
					},
				},
				DefenderKQL: fmt.Sprintf(
					"SigninLogs\n| where TimeGenerated > ago(7d)\n| where tostring(DeviceDetail.displayName) =~ %q\n| project TimeGenerated, UserPrincipalName, AppDisplayName, DeviceCompliant=DeviceDetail.isCompliant, ConditionalAccessStatus",
					corr.DeviceName,
				),
			})
		}
	}

	// 21. Microsoft Entra ID AiTM Phishing & SMS/Unregistered MFA -> Session Cookie Hijack (No Compliant Device CA)
	if pol.IncludeAitMMFAPaths && in.M365.Covers(m365.AreaMFA) {
		unregisteredUsers := make([]string, 0)
		weakMFAUsers := make([]string, 0)
		for _, u := range in.M365.EntraMFA.Users {
			if !u.IsMFARegistered {
				unregisteredUsers = append(unregisteredUsers, u.UserPrincipalName)
			} else if !u.IsPhishingResistant {
				weakMFAUsers = append(weakMFAUsers, u.UserPrincipalName)
			}
		}
		weakCount := in.M365.EntraMFA.LegacySMSVoiceOnlyCount + len(unregisteredUsers)
		if (weakCount > 0 || in.M365.LegacyAuthGap()) && in.M365.CompliantDeviceGap() {
			entryID := "entry:aitm-phish-proxy"
			vulnID := "vuln:entra-weak-mfa-aitm"
			idNodeID := "identity:entra-sms-cohort"
			crownID := "crown:m365-official-data"

			sampleAccounts := append([]string{}, unregisteredUsers...)
			sampleAccounts = append(sampleAccounts, weakMFAUsers...)
			if len(sampleAccounts) > 3 {
				sampleAccounts = sampleAccounts[:3]
			}
			sampleLabel := strings.Join(sampleAccounts, ", ")
			if sampleLabel == "" {
				sampleLabel = fmt.Sprintf("%d SMS/voice MFA user(s)", in.M365.EntraMFA.LegacySMSVoiceOnlyCount)
			}
			riskScore := 80
			severity := "high"
			if in.M365.LegacyAuthGap() {
				riskScore, severity = 88, "critical"
			}

			phishTitle := fmt.Sprintf("Phishing could take over %s with weak or missing MFA", countOf(weakCount, "account", "accounts"))
			if weakCount == 0 {
				phishTitle = "Old sign-in methods let an attacker skip MFA"
			}

			paths = append(paths, DiscoveredPath{
				ID:              "AP-ENTRA-AITM-SESSION-HIJACK",
				Title:           phishTitle,
				Severity:        severity,
				RiskScore:       riskScore,
				EntryVector:     "cloud_identity",
				CrownJewel:      "Email and files in Microsoft 365",
				Likelihood:      fmt.Sprintf("%s by text message or call, and %s no MFA at all.", countOf(in.M365.EntraMFA.LegacySMSVoiceOnlyCount, "account gets its MFA codes", "accounts get their MFA codes"), countOf(len(unregisteredUsers), "has", "have")),
				BusinessRisk:    "An attacker could read their email and files from any device, because Conditional Access does not require a managed one.",
				BlastRadius:     maxInt(5, in.M365.EntraMFA.TotalUsers/4),
				MITRETactics:    []string{"Initial Access", "Credential Access", "Lateral Movement", "Collection"},
				MITRETechniques: []string{"T1566.002", "T1111", "T1539", "T1114.002"},
				AffectedHosts:   []string{firstNonEmpty(in.M365.PrimaryDomain, "Entra ID Tenant")},
				Nodes: []GraphNode{
					{ID: entryID, Type: NodeEntryPoint, Label: "A fake sign-in page", Sublabel: "Phishing", Severity: "critical"},
					{ID: vulnID, Type: NodeVulnerability, Label: "Weak or missing MFA", Sublabel: countOf(weakCount, "account", "accounts"), Severity: "critical"},
					{ID: idNodeID, Type: NodeIdentity, Label: "The accounts", Sublabel: sampleLabel, Severity: "high"},
					{ID: crownID, Type: NodeCrownJewel, Label: "Email and files in Microsoft 365", Sublabel: "", Severity: "critical"},
				},
				Edges: []GraphEdge{
					{From: entryID, To: vulnID, TechniqueID: "T1566.002", Label: "Lure staff to Entra sign-in reverse proxy", Evidence: fmt.Sprintf("Target domain %s", in.M365.PrimaryDomain), Exploitability: 0.92},
					{From: vulnID, To: idNodeID, TechniqueID: "T1111", Label: "Capture credentials and replay SMS/push MFA token", Evidence: fmt.Sprintf("LegacySMSVoiceOnly=%d, Unregistered=%d", in.M365.EntraMFA.LegacySMSVoiceOnlyCount, len(unregisteredUsers)), Exploitability: 0.90},
					{From: idNodeID, To: crownID, TechniqueID: "T1539", Label: "Replay session cookie from unmanaged attacker host", Evidence: "Conditional Access Require Compliant Device policy is not enforced", Exploitability: 0.89},
				},
				Steps: []string{
					fmt.Sprintf("An attacker sends people a link to a fake Microsoft sign-in page. The easiest targets include %s.", sampleLabel),
					"The page passes on the password and any code, and keeps the session.",
					"They open the person's email and files from their own computer.",
				},
				BreakTheChain: []RemediationAction{
					{
						ID:             "m365-ca-compliant-device",
						change:         requireCompliantDevices,
						Title:          "Require compliant devices with Conditional Access",
						Kind:           "m365_ca",
						AutoHealReady:  false,
						TargetHostname: firstNonEmpty(in.M365.PrimaryDomain, "entra-tenant"),
						E8Control:      "E8-P7 Phishing-Resistant MFA / ISM-1872",
						Summary:        "Add a Conditional Access policy that requires a compliant device for Office 365. Start in report-only mode to see who it would block, then turn it on.",
					},
				},
				DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\"\n| where tostring(DeviceDetail.isCompliant) != \"true\"\n| where AuthenticationRequirement == \"singleFactorAuthentication\" or AuthenticationDetails has_any (\"Text message\", \"Phone call\")\n| summarize SignIns=count(), Apps=make_set(AppDisplayName, 5), IPs=make_set(IPAddress, 5) by UserPrincipalName",
			})
		}
	}

	// 22. Windows Anti-Ransomware Blind Spot (Controlled Folder Access Disabled + Low ASR + Unblocked Macros / Stale AV)
	if pol.IncludeRansomwareBlindSpotPaths {
		for _, dev := range sortedDevices {
			if dev.OS != "windows" {
				continue
			}
			sp := dev.SecurityPosture
			weakRansomwareDef := !sp.ControlledFolderAccess && sp.ASRRulesCount < 5
			trigger := !sp.OfficeMacrosRestricted || !sp.AVSignaturesUpToDate || !sp.AVRealtimeProtection
			if !weakRansomwareDef || (!trigger && !in.keepWeakPaths) {
				continue
			}
			hostSlug := slug(dev.Hostname)
			entryID := "entry:ransomware-lure:" + hostSlug
			vulnID := "vuln:ransomware-cfa:" + hostSlug
			hostNodeID := "host:" + dev.ID
			crownID := "crown:ransomware-files:" + hostSlug

			riskScore := 72
			severity := "high"
			if dev.Criticality != "critical" && dev.Criticality != "high" {
				riskScore, severity = 58, "medium"
			}
			var gaps []string
			gaps = append(gaps, "controlled folder access is off", fmt.Sprintf("%s on", countOf(sp.ASRRulesCount, "attack surface reduction rule is", "attack surface reduction rules are")))
			if !sp.OfficeMacrosRestricted {
				gaps = append(gaps, "Office macros from the internet can run")
			}
			if !sp.AVSignaturesUpToDate {
				gaps = append(gaps, "antivirus definitions are out of date")
			}

			actions := []RemediationAction{
				{
					ID:             "bench-enable_controlled_folder_access",
					Title:          fmt.Sprintf("Turn on controlled folder access on %s", dev.Hostname),
					Kind:           "auto_heal_benchmark",
					AutoHealReady:  true,
					ActionType:     "benchmark_fix",
					BenchmarkFixID: "enable_controlled_folder_access",
					TargetDeviceID: dev.ID,
					TargetHostname: dev.Hostname,
					E8Control:      "E8-P4 User Application Hardening (Anti-Ransomware)",
					Summary:        "Stops programs that Defender does not trust from changing files in protected folders.",
				},
				{
					ID:             "bench-enable_defender_asr",
					Title:          fmt.Sprintf("Turn on attack surface reduction rules on %s", dev.Hostname),
					Kind:           "auto_heal_benchmark",
					AutoHealReady:  true,
					ActionType:     "benchmark_fix",
					BenchmarkFixID: "enable_defender_asr",
					TargetDeviceID: dev.ID,
					TargetHostname: dev.Hostname,
					E8Control:      "E8-P4 User Application Hardening",
					Summary:        "Turns on the Defender rules that stop documents and scripts from starting other programs or reading passwords from memory.",
				},
			}
			if !sp.OfficeMacrosRestricted {
				actions = append(actions, RemediationAction{
					ID:             "bench-restrict_office_macros",
					Title:          "Block Office macros from the internet",
					Kind:           "auto_heal_benchmark",
					AutoHealReady:  true,
					ActionType:     "benchmark_fix",
					BenchmarkFixID: "restrict_office_macros",
					TargetDeviceID: dev.ID,
					TargetHostname: dev.Hostname,
					E8Control:      "E8-P3 Configure Microsoft Office Macro Settings",
					Summary:        "Sets the policy that stops macros in files from the internet, in Word, Excel and PowerPoint.",
				})
			}

			paths = append(paths, DiscoveredPath{
				devices:         []string{dev.ID},
				ID:              "AP-RANSOMWARE-CFA-" + strings.ToUpper(hostSlug),
				Title:           fmt.Sprintf("Ransomware on %s could encrypt its files, and those synced from OneDrive", dev.Hostname),
				Severity:        severity,
				RiskScore:       riskScore,
				EntryVector:     "endpoint",
				CrownJewel:      "Files on " + dev.Hostname + " and in its synced folders",
				Likelihood:      capitalise(andList(gaps)) + ".",
				BusinessRisk:    "People lose their work until it is restored from a backup, and synced copies are encrypted too.",
				BlastRadius:     3,
				MITRETactics:    []string{"Initial Access", "Execution", "Impact"},
				MITRETechniques: []string{"T1566.001", "T1204.002", "T1685", "T1486"},
				AffectedHosts:   []string{dev.Hostname},
				Nodes: []GraphNode{
					{ID: entryID, Type: NodeEntryPoint, Label: "A malicious document or download", Sublabel: "", Severity: severity},
					{ID: vulnID, Type: NodeVulnerability, Label: "Nothing stops it", Sublabel: andList(gaps), Severity: severity},
					{ID: hostNodeID, Type: NodeEndpoint, Label: dev.Hostname, Sublabel: dev.OSName, Severity: severity},
					{ID: crownID, Type: NodeCrownJewel, Label: "Its files, and synced copies", Sublabel: "", Severity: "critical"},
				},
				Edges: []GraphEdge{
					{From: entryID, To: vulnID, TechniqueID: "T1566.001", Label: "Deliver weaponised macro or script payload", Evidence: strings.Join(gaps, "; "), Exploitability: 0.87},
					{From: vulnID, To: hostNodeID, TechniqueID: "T1685", Label: "Execute unblocked ransomware binary in user space", Evidence: fmt.Sprintf("ControlledFolderAccess=%v, ASRRules=%d", sp.ControlledFolderAccess, sp.ASRRulesCount), Exploitability: 0.86},
					{From: hostNodeID, To: crownID, TechniqueID: "T1486", Label: "Encrypt local profiles and synced OneDrive / SharePoint folders", Evidence: fmt.Sprintf("Host %s lacks protected folder enforcement", dev.Hostname), Exploitability: 0.85},
				},
				Steps: []string{
					"Someone opens a malicious document or download.",
					fmt.Sprintf("On %s, %s, so nothing stops it.", dev.Hostname, andList(gaps)),
					"It encrypts the files on the endpoint. OneDrive then syncs the damage.",
				},
				BreakTheChain: actions,
				DefenderKQL: fmt.Sprintf(
					"DeviceEvents\n| where Timestamp > ago(7d)\n| where %s\n| where ActionType startswith \"Asr\" or ActionType startswith \"ControlledFolderAccess\"\n| summarize Events=count() by DeviceName, ActionType, FileName",
					onDevice(dev.Hostname),
				),
			})
		}
	}

	paths = append(paths, discoverCloudPaths(in)...)
	paths = append(paths, discoverM365PosturePaths(in)...)

	return paths
}

func buildAnalysisResult(paths []DiscoveredPath, suppressed []DiscoveredPath, proofs map[string]*proof) *AnalysisResult {
	// Compute Choke Points (highest-leverage fixes across all paths) & Unified Graph.
	totalRisk := 0
	for _, p := range paths {
		totalRisk += p.RiskScore
	}

	type cpAcc struct {
		cp    ChokePoint
		paths map[string]bool
		hosts map[string]bool
		risk  int
	}
	cpMap := map[string]*cpAcc{}
	nodeMap := map[string]GraphNode{}
	edgeSet := map[string]GraphEdge{}
	entrySet := map[string]bool{}
	crownSet := map[string]bool{}

	for i := range paths {
		p := &paths[i]
		for _, n := range p.Nodes {
			nodeMap[n.ID] = n
			if n.Type == NodeEntryPoint {
				entrySet[n.ID] = true
			}
			if n.Type == NodeCrownJewel {
				crownSet[n.ID] = true
			}
		}
		for _, e := range p.Edges {
			edgeSet[e.From+"->"+e.To+":"+e.TechniqueID] = e
		}
		for j := range p.BreakTheChain {
			p.BreakTheChain[j].CommandPreview = commandFor(p.BreakTheChain[j])
			act := p.BreakTheChain[j]
			if !act.Breaks && !slices.Contains(p.NeedsAll, act.ID) {
				continue // it helps, but the path is still there afterwards
			}
			if act.Breaks {
				p.ChokePointIDs = append(p.ChokePointIDs, act.ID)
			}
			acc, ok := cpMap[act.ID]
			if !ok {
				acc = &cpAcc{
					cp: ChokePoint{
						ID:          act.ID,
						Title:       estateTitle(act, proofs[act.ID].hosts),
						Category:    act.Kind,
						Severity:    p.Severity,
						Remediation: act,
					},
					paths: map[string]bool{},
					hosts: map[string]bool{},
				}
				cpMap[act.ID] = acc
			}
			if act.Breaks && !acc.paths[p.ID] {
				acc.paths[p.ID] = true
				acc.risk += p.RiskScore
				if severityRank(p.Severity) > severityRank(acc.cp.Severity) {
					acc.cp.Severity = p.Severity
				}
			}
			if !act.Breaks {
				acc.cp.NeededBy++
			}
			for _, h := range p.AffectedHosts {
				acc.hosts[h] = true
			}
		}
	}

	chokePoints := make([]ChokePoint, 0, len(cpMap))
	for _, acc := range cpMap {
		acc.cp.PathsBroken = len(acc.paths)
		acc.cp.AffectedPathIDs = sortedMapKeys(acc.paths)
		acc.cp.AffectedHosts = sortedMapKeys(acc.hosts)
		if totalRisk > 0 {
			acc.cp.RiskReductionPct = int(math.Round((float64(acc.risk) / float64(totalRisk)) * 100.0))
		}
		ClassifyChokePointEffort(&acc.cp)
		chokePoints = append(chokePoints, acc.cp)
	}
	// The best fix closes the most serious paths, so two high paths do not outrank a critical one.
	weight := map[string]int{"critical": 5, "high": 2, "medium": 1}
	worth := map[string]int{}
	for i := range paths {
		for _, a := range paths[i].BreakTheChain {
			if a.Breaks {
				worth[a.ID] += weight[paths[i].Severity]
			}
		}
	}
	slices.SortFunc(chokePoints, func(a, b ChokePoint) int {
		return cmp.Or(cmp.Compare(worth[b.ID], worth[a.ID]), cmp.Compare(b.PathsBroken, a.PathsBroken), cmp.Compare(b.NeededBy, a.NeededBy),
			cmp.Compare(b.RiskReductionPct, a.RiskReductionPct), cmp.Compare(a.ID, b.ID))
	})

	critCount, highCount, medCount := 0, 0, 0
	for _, p := range paths {
		switch p.Severity {
		case "critical":
			critCount++
		case "high":
			highCount++
		default:
			medCount++
		}
	}
	aggExposure := computeExposureScore(paths)

	allNodes := make([]GraphNode, 0, len(nodeMap))
	for _, n := range nodeMap {
		allNodes = append(allNodes, n)
	}
	sort.Slice(allNodes, func(i, j int) bool { return allNodes[i].ID < allNodes[j].ID })

	allEdges := make([]GraphEdge, 0, len(edgeSet))
	for _, e := range edgeSet {
		allEdges = append(allEdges, e)
	}
	sort.Slice(allEdges, func(i, j int) bool { return (eKey(allEdges[i]) < eKey(allEdges[j])) })

	// Group inbound paths by Crown Jewel so defenders can isolate high-value target convergence.
	type cjAcc struct {
		name     string
		total    int
		critical int
		maxRisk  int
		vectors  map[string]bool
		pathIDs  []string
	}
	cjMap := map[string]*cjAcc{}
	for _, p := range paths {
		cjName := firstNonEmpty(p.CrownJewel, "Critical Asset")
		acc, ok := cjMap[cjName]
		if !ok {
			acc = &cjAcc{name: cjName, vectors: map[string]bool{}}
			cjMap[cjName] = acc
		}
		acc.total++
		if p.Severity == "critical" {
			acc.critical++
		}
		if p.RiskScore > acc.maxRisk {
			acc.maxRisk = p.RiskScore
		}
		if p.EntryVector != "" {
			acc.vectors[p.EntryVector] = true
		}
		acc.pathIDs = append(acc.pathIDs, p.ID)
	}
	crownJewels := make([]CrownJewelExposure, 0, len(cjMap))
	for _, acc := range cjMap {
		crownJewels = append(crownJewels, CrownJewelExposure{
			Name:          acc.name,
			TotalPaths:    acc.total,
			CriticalPaths: acc.critical,
			MaxRiskScore:  acc.maxRisk,
			EntryVectors:  sortedMapKeys(acc.vectors),
			PathIDs:       acc.pathIDs,
		})
	}
	sort.Slice(crownJewels, func(i, j int) bool {
		if crownJewels[i].CriticalPaths != crownJewels[j].CriticalPaths {
			return crownJewels[i].CriticalPaths > crownJewels[j].CriticalPaths
		}
		if crownJewels[i].TotalPaths != crownJewels[j].TotalPaths {
			return crownJewels[i].TotalPaths > crownJewels[j].TotalPaths
		}
		if crownJewels[i].MaxRiskScore != crownJewels[j].MaxRiskScore {
			return crownJewels[i].MaxRiskScore > crownJewels[j].MaxRiskScore
		}
		return crownJewels[i].Name < crownJewels[j].Name
	})

	return &AnalysisResult{
		Summary: AnalysisSummary{
			TotalPaths:             len(paths),
			SuppressedPathsCount:   len(suppressed),
			CriticalPaths:          critCount,
			HighPaths:              highCount,
			MediumPaths:            medCount,
			TotalNodes:             len(allNodes),
			TotalEdges:             len(allEdges),
			EntryPointsCount:       len(entrySet),
			CrownJewelsExposed:     len(crownSet),
			TopChokePointsCount:    len(chokePoints),
			AggregateExposureScore: aggExposure,
			GeneratedAt:            time.Now().UTC(),
		},
		Paths:           paths,
		SuppressedPaths: suppressed,
		ChokePoints:     chokePoints,
		CrownJewels:     crownJewels,
		HostExposures:   BuildHostExposureLeaderboard(paths, chokePoints, nil),
		GraphNodes:      allNodes,
		GraphEdges:      allEdges,
	}
}

// RenderMarkdownBrief produces a crisp, pen-test style Australian English Attack Path Executive Brief.
func RenderMarkdownBrief(orgName string, res *AnalysisResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s: attack paths\n\n", firstNonEmpty(orgName, "Numbat"))
	fmt.Fprintf(&b, "- **Made on:** %s\n", when.Time(res.Summary.GeneratedAt))
	fmt.Fprintf(&b, "- **Attack paths:** %d (%d critical, %d high, %d medium)\n\n",
		res.Summary.TotalPaths, res.Summary.CriticalPaths, res.Summary.HighPaths, res.Summary.MediumPaths)
	if len(res.Summary.LookedAt) == 0 {
		b.WriteString("Numbat had nothing to look at: no endpoint had reported, Microsoft 365 was not connected, and nothing had been scanned. So this does not say that there are no paths.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Numbat looked at %s. What it cannot see is not in this document.\n\n", andList(res.Summary.LookedAt))

	b.WriteString("## Fixes that break the most paths\n\n")
	for i, cp := range res.ChokePoints {
		if i >= 6 {
			break
		}
		fmt.Fprintf(&b, "%d. **%s** (%s): %s\n", i+1, cp.Title, effect(cp), cp.Remediation.Summary)
	}

	b.WriteString("\n## Attack paths\n\n")
	for _, p := range res.Paths {
		fmt.Fprintf(&b, "### %s\n\n", p.Title)
		fmt.Fprintf(&b, "%s. %s %s\n\n", capitalise(p.Severity), p.Likelihood, p.BusinessRisk)
		for i, s := range p.Steps {
			fmt.Fprintf(&b, "%d. %s\n", i+1, s)
		}
		b.WriteString("\nHow to break it:\n\n")
		for _, act := range p.BreakTheChain {
			fmt.Fprintf(&b, "- **%s**: %s\n", act.Title, act.Summary)
		}
		fmt.Fprintf(&b, "\nATT&CK techniques: %s. Path: %s\n", strings.Join(p.MITRETechniques, ", "), p.ID)
		b.WriteString("\n")
	}
	if len(res.SuppressedPaths) > 0 {
		b.WriteString("## Accepted for now\n\n")
		for _, sp := range res.SuppressedPaths {
			fmt.Fprintf(&b, "- %s (%s, %s)\n", sp.Title, sp.Severity, sp.ID)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// desktopApps are only at risk when somebody opens or visits something. Being on the internet does not let
// an attacker reach them.
var desktopApps = map[string]bool{
	"microsoft_edge": true, "google_chrome": true, "firefox": true, "firefox_esr": true, "thunderbird": true, "acrobat": true, "foxit_reader": true,
	"libreoffice": true, "zoom": true, "7zip": true, "winrar": true, "vlc": true, "notepadpp": true, "gimp": true, "keepass": true, "keepassxc": true,
	"putty": true, "winscp": true, "filezilla": true, "wireshark": true, "curl": true, "git": true, "vscode": true, "docker_desktop": true, "cisco_secure_client": true,
	feeds.Office365: true, "office_ltsc_2021": true, "office_ltsc_2024": true, "office_mac": true,
}

// wayIn reports whether a flaw is a likely way into a device that can be reached from the internet. It has to work over
// the network, without an account and without anybody at the keyboard. It also has to be one that attackers use, or one
// that hands over the whole system and is severe or likely to be used.
func wayIn(f store.VulnFinding) bool {
	if desktopApp(f) || (f.DeviceOS == "linux" && !linuxService(f)) {
		return false
	}
	used := f.InKEV || f.ArtexExploited
	switch feeds.ReachOf(f.CVSSVector) {
	case feeds.ReachNetwork:
		return used || (feeds.GivesControl(f.CVSSVector) && (f.CVSSScore >= 9 || f.EPSSScore >= 0.1))
	case feeds.ReachUnknown:
		return used || f.RiskTier == "extreme"
	}
	return false
}

// scriptsFromFiles finds an email, a document or a web page that started a script on one computer.
func scriptsFromFiles(dev *store.Device) string {
	if dev.OS != "windows" {
		return scripts(dev, `InitiatingProcessFileName in~ ("Mail", "Microsoft Outlook", "Microsoft Word", "Microsoft Excel", "Microsoft PowerPoint", "Google Chrome", "Safari", "Firefox")`)
	}
	return scripts(dev, `InitiatingProcessFileName in~ ("outlook.exe", "olk.exe", "winword.exe", "excel.exe", "powerpnt.exe", "chrome.exe", "msedge.exe", "firefox.exe")`)
}

// tooCommon are words in the name of an app that do not tell it from others.
var tooCommon = []string{"adobe", "apache", "client", "desktop", "development", "edition", "enterprise", "foundation", "google", "home", "kit", "microsoft", "mozilla", "oracle", "player", "plus", "professional", "runtime", "server", "standard", "update", "version", "windows"}

// scriptsFrom finds a script that one of these apps started.
func scriptsFrom(dev *store.Device, apps []string) string {
	var words []string
	for _, app := range apps {
		for _, w := range strings.FieldsFunc(strings.ToLower(app), func(r rune) bool { return r < 'a' || r > 'z' }) {
			if w == "office" { // its programs are called something else
				words = append(words, "winword", "excel", "powerpnt", "outlook")
			} else if len(w) > 2 && !slices.Contains(tooCommon, w) {
				words = append(words, w)
			}
		}
	}
	if len(words) == 0 {
		return scripts(dev, "")
	}
	return scripts(dev, fmt.Sprintf("InitiatingProcessFileName matches regex %q", "(?i)"+strings.Join(uniqueStrings(words), "|")))
}

// scripts finds scripts and commands that ran on one computer, and what started them.
func scripts(dev *store.Device, startedBy string) string {
	runs := `"powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe"`
	if dev.OS != "windows" {
		runs = `"osascript", "bash", "dash", "zsh", "sh", "python3", "perl", "curl", "wget"`
	}
	if startedBy != "" {
		startedBy = "\n| where " + startedBy
	}
	return "DeviceProcessEvents\n| where Timestamp > ago(7d)\n| where " + onDevice(dev.Hostname) + startedBy + "\n| where FileName in~ (" + runs + ")\n| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine"
}

// adminSignIns finds sign-ins of administrators that somebody else could have made: risky ones, and ones from a device that
// nobody manages.
func adminSignIns(admins []string) string {
	who := ""
	if len(admins) > 0 {
		quoted := make([]string, len(admins))
		for i, a := range admins {
			quoted[i] = fmt.Sprintf("%q", a)
		}
		who = "\n| where UserPrincipalName in~ (" + strings.Join(quoted, ", ") + ")"
	}
	return "SigninLogs\n| where TimeGenerated > ago(7d) and ResultType == \"0\"" + who + "\n| where RiskLevelDuringSignIn in (\"high\", \"medium\") or tostring(DeviceDetail.isCompliant) != \"true\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, RiskLevelDuringSignIn, Device=tostring(DeviceDetail.displayName)"
}

// opensFiles reports whether a flaw could run an attacker's code when somebody opens a file or a page with that app.
func opensFiles(f store.VulnFinding) bool {
	if f.FixedVersion == "UNINSTALL_EOL" || f.UpdateTo == "UNINSTALL_EOL" {
		return true
	}
	if reach := feeds.ReachOf(f.CVSSVector); reach == feeds.ReachSignIn {
		return false
	}
	return desktopApp(f) && (f.InKEV || f.ArtexExploited || f.RiskTier == "extreme" || f.RiskTier == "high")
}

func isOSFlaw(f store.VulnFinding) bool { return f.E8Strategy == "Patch Operating Systems" }

// linuxServices are the Linux packages that answer the network themselves.
var linuxServices = regexp.MustCompile(`^(openssh|nginx|apache2|httpd|haproxy|squid|varnish|postgresql|mysql|mariadb|redis|valkey|memcached|tomcat|bind9?|dnsmasq|unbound|postfix|exim4?|dovecot|samba|vsftpd|proftpd|openvpn|strongswan|libreswan|cups|rsync|php|nodejs|salt|zabbix|grafana|cockpit)([-.0-9].*)?$`)

// notServices are libraries, tools and the kernel. A flaw in one of those only matters through whatever uses it, which
// nothing here shows.
var notServices = regexp.MustCompile(`^(lib.*|linux.*|.*-libs?|glibc|openssl|gnutls.*|nss|nspr|zlib|xz.*|bzip2|expat|curl|wget|git|vim|tar|cpio|unzip|sudo|polkit.*|policykit.*|util-linux|systemd|bash|dash|coreutils|binutils|gcc.*|perl.*|python.*|ruby.*|golang.*|rust.*|java.*|openjdk.*|dotnet.*|webkit.*|firefox.*|chromium.*|thunderbird.*|ffmpeg|gstreamer.*|imagemagick|graphicsmagick|ghostscript|poppler|freetype|pango.*|cairo|qt.*|gtk.*|gdk-pixbuf.*|clamav|file|less|screen|tmux|sqlite3?|ncurses|pcre.*|icu|krb5|apt|dpkg|dnf|yum|rpm|snapd|flatpak|intel-microcode|microcode.*)$`)

// linuxService reports whether a flaw in a Linux package can be reached over the network. For one that nobody attacks, the
// package has to be a known service. One that is used in attacks counts unless the package is known not to be a service.
func linuxService(f store.VulnFinding) bool {
	if _, _, known := feeds.Identify(f.SoftwareName, f.InstalledVersion, f.WingetID); known && !strings.Contains(f.InstalledVersion, "-") {
		return true // the vendor's own version, so not a package from the distribution
	}
	name := strings.ToLower(f.SoftwareName)
	return linuxServices.MatchString(name) || ((f.InKEV || f.ArtexExploited) && !notServices.MatchString(name))
}

// wayInScore puts a flaw that attackers use above one that they do not, however severe.
func wayInScore(f store.VulnFinding) int {
	score := max(80, min(100, int(math.Round(f.RealRiskScore))))
	switch {
	case f.ArtexExploited:
		return max(96, score)
	case f.InKEV:
		return max(90, score)
	}
	return min(89, score)
}

func desktopApp(f store.VulnFinding) bool {
	p, _, known := feeds.Identify(f.SoftwareName, f.InstalledVersion, f.WingetID)
	return known && desktopApps[p.Key]
}

// remediationFromFinding returns the update that fixes a finding, and everything else known in the same software.
func remediationFromFinding(dev store.Device, f store.VulnFinding) RemediationAction {
	to := f.UpdateTo + " or later"
	switch {
	case f.NewerThan != "":
		to = "a version newer than " + f.NewerThan
	case f.UpdateTo == "" && f.FixedVersion != "":
		to = f.FixedVersion + " or later"
	}
	act := RemediationAction{
		PackageName: f.SoftwareName, CVEID: f.CVEID, TargetDeviceID: dev.ID, TargetHostname: dev.Hostname, E8Control: f.E8Strategy, Summary: fixes(f),
		change: updated(func(o *store.VulnFinding) bool { return hasFix(o) && strings.EqualFold(o.SoftwareName, f.SoftwareName) }),
	}
	if f.NewerThan == "" {
		act.TargetVersion = firstNonEmpty(f.UpdateTo, f.FixedVersion)
	}
	switch {
	case !hasFix(&f):
		act.ID, act.Kind = "unfixed-"+slug(f.SoftwareName), "os_hardening"
		act.Title = fmt.Sprintf("Remove %s from %s, or limit who can connect to it", f.SoftwareName, dev.Hostname)
		act.Summary = fmt.Sprintf("No fixed version has been published for %s. Check the vendor's advice. Until there is a fix, remove it if you can, or use a firewall to allow only the people and systems that need it.", f.CVEID)
		act.change = uninstalled(f.SoftwareName)
	case f.FixedVersion == "UNINSTALL_EOL" || f.UpdateTo == "UNINSTALL_EOL":
		act.ID, act.Title, act.Kind = "uninstall-"+slug(f.SoftwareName), "Remove "+f.SoftwareName, "auto_heal_uninstall"
		act.AutoHealReady, act.ActionType, act.TargetVersion = dev.OS == "windows", "app_uninstall", ""
		act.change = uninstalled(f.SoftwareName)
	case f.WingetID != "":
		act.ID, act.Kind = "winget-"+slug(f.WingetID), "auto_heal_winget"
		act.Title = fmt.Sprintf("Update %s to %s", f.SoftwareName, to)
		act.AutoHealReady, act.ActionType, act.WingetID = dev.OS == "windows", "winget_upgrade", f.WingetID
		act.change = updated(func(o *store.VulnFinding) bool { return hasFix(o) && strings.EqualFold(o.WingetID, f.WingetID) })
	default:
		act.ID, act.Kind = "update-"+slug(f.SoftwareName), "os_patch"
		act.Title = fmt.Sprintf("Update %s to %s", f.SoftwareName, to)
	}
	if isOSFlaw(f) {
		// The version that fixes this has every earlier update in it.
		update := act.change
		act.change = func(m *Input) []string {
			hosts := update(m)
			editDevices(m, func(d *store.Device) bool {
				if !slices.Contains(hosts, d.Hostname) {
					return false
				}
				d.SecurityPosture.OSCriticalPending = 0
				return true
			})
			return hosts
		}
	}
	return act
}

// hasFix reports whether updating the software deals with a flaw.
func hasFix(f *store.VulnFinding) bool {
	return f.UpdateTo != "" || f.NewerThan != "" || f.FixedVersion != ""
}

func detectWeakEmailAuth(scans []store.ScanRun, snap *m365.Snapshot) (bool, string) {
	for _, run := range scans {
		if run.ScanType != "external" {
			continue
		}
		for _, sf := range run.Findings {
			// DMARC is what makes other mail servers refuse a fake. A weak SPF record does not matter while it is enforced.
			if sf.Category == "dns_email" && strings.Contains(strings.ToLower(sf.Title), "dmarc") {
				return true, firstNonEmpty(sf.Host, run.Target)
			}
		}
	}
	if snap.Covers(m365.AreaEmailAuth) {
		for _, d := range snap.ExchangeEmail.Domains {
			if d.DMARCStatus != m365.DMARCEnforced {
				return true, d.Domain
			}
		}
	}
	return false, ""
}

func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	if out == "" {
		return "item"
	}
	return out
}

func severityRank(s string) int {
	switch strings.ToLower(s) {
	case "critical":
		return 3
	case "high":
		return 2
	case "medium":
		return 1
	default:
		return 0
	}
}

func sortedMapKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniqueStrings(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		if strings.TrimSpace(s) != "" {
			m[s] = true
		}
	}
	return sortedMapKeys(m)
}

func firstN(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func eKey(e GraphEdge) string {
	return e.From + "|" + e.To + "|" + e.TechniqueID
}

// computeExposureScore maps active attack paths to a smooth monotonic 0-99 hazard index
// so every remediated path visibly reduces estate exposure without saturating early at 100.
func computeExposureScore(paths []DiscoveredPath) int {
	if len(paths) == 0 {
		return 0
	}
	hazard := 0.0
	for _, p := range paths {
		switch p.Severity {
		case "critical":
			hazard += 32.0
		case "high":
			hazard += 16.0
		default:
			hazard += 8.0
		}
	}
	score := int(math.Round(100.0 * (1.0 - math.Exp(-hazard/220.0))))
	if score < 1 {
		score = 1
	}
	if score > 99 {
		score = 99
	}
	return score
}

func applyBusinessCrownJewelWeighting(paths []DiscoveredPath, devices []store.Device, crownBonus int) {
	byHost := make(map[string]store.Device, len(devices))
	for _, d := range devices {
		byHost[strings.ToUpper(strings.TrimSpace(d.Hostname))] = d
	}
	sensitiveSet := map[string]bool{
		"official-sensitive": true,
		"protected":          true,
		"finance":            true,
		"payroll":            true,
		"executive":          true,
		"tier-0":             true,
		"tier-0-adjacent":    true,
		"pci":                true,
		"pii":                true,
	}
	for i := range paths {
		p := &paths[i]
		tagSet := map[string]bool{}
		crownLabels := []string{}
		hasSensitive := false
		for _, h := range p.AffectedHosts {
			dev, ok := byHost[strings.ToUpper(strings.TrimSpace(h))]
			if !ok {
				continue
			}
			for _, raw := range dev.Tags {
				t := strings.ToLower(strings.TrimSpace(raw))
				if t == "" {
					continue
				}
				tagSet[t] = true
				if strings.HasPrefix(t, "crown-jewel:") {
					label := strings.TrimSpace(strings.TrimPrefix(t, "crown-jewel:"))
					if label != "" {
						crownLabels = append(crownLabels, label)
					}
				} else if sensitiveSet[t] {
					hasSensitive = true
				}
			}
		}
		if len(tagSet) == 0 {
			continue
		}
		allTags := sortedMapKeys(tagSet)
		bonus := 0
		if len(crownLabels) > 0 {
			bonus = crownBonus
		} else if hasSensitive && crownBonus > 0 {
			bonus = maxInt(1, crownBonus/2)
		}
		if bonus > 0 {
			p.RiskScore += bonus
			if p.RiskScore > 99 {
				p.RiskScore = 99
			}
			// A tag can raise medium to high. Critical is kept for what an outsider could do now.
			if p.Severity != "critical" {
				p.RiskScore = min(p.RiskScore, 84)
				if p.RiskScore >= 65 {
					p.Severity = "high"
				}
			}
		}
		sort.Strings(crownLabels)
		if len(crownLabels) > 0 {
			p.BusinessRisk = strings.TrimSpace(p.BusinessRisk) + fmt.Sprintf(" You tagged it as important: %s.", strings.Join(crownLabels, ", "))
		} else if hasSensitive {
			p.BusinessRisk = strings.TrimSpace(p.BusinessRisk) + fmt.Sprintf(" You tagged it: %s.", strings.Join(allTags, ", "))
		}
		for ni := range p.Nodes {
			if p.Nodes[ni].Type == NodeEndpoint || p.Nodes[ni].Type == NodeCrownJewel {
				if p.Nodes[ni].Metadata == nil {
					p.Nodes[ni].Metadata = map[string]any{}
				}
				p.Nodes[ni].Metadata["business_tags"] = allTags
				if p.Nodes[ni].Type == NodeCrownJewel && len(crownLabels) > 0 {
					p.Nodes[ni].Metadata["business_crown_jewel"] = crownLabels[0]
				}
			}
		}
	}
}
