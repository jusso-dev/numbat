package compliance

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

// FrameworkScore is what Numbat found when it checked its part of one framework. There is no percentage on purpose:
// Numbat checks a handful of controls in most frameworks, and a percentage would read as a score for the whole thing.
type FrameworkScore struct {
	FrameworkID string            `json:"framework_id"`
	Name        string            `json:"name"`
	Publisher   string            `json:"publisher"`
	Version     string            `json:"version"`
	Result      string            `json:"result"`   // such as "3 of 8 checks pass"
	Coverage    string            `json:"coverage"` // how much of the framework those checks are
	Passing     int               `json:"passing"`
	Partial     int               `json:"partial"`
	Failing     int               `json:"failing"`
	NotAssessed int               `json:"not_assessed"`
	Total       int               `json:"total"`
	Summary     string            `json:"summary"`
	Controls    []ControlEvidence `json:"controls"`
}

// ControlEvidence maps live endpoint, CVE, scanner, and M365 telemetry to a specific control requirement.
type ControlEvidence struct {
	ControlID      string `json:"control_id"`
	Strategy       string `json:"strategy,omitempty"`
	Title          string `json:"title"`
	TargetMaturity string `json:"target_maturity,omitempty"`
	Status         Status `json:"status"`
	Evidence       string `json:"evidence"`
	Remediation    string `json:"remediation"`
	Source         string `json:"source"`
}

// PostureSummary bundles all 6 compliance frameworks, Essential Eight ML1-ML3 matrix, and attack paths.
type PostureSummary struct {
	OrganisationName        string                        `json:"organisation_name"`
	GeneratedAt             time.Time                     `json:"generated_at"`
	EssentialEightOverallML string                        `json:"essential_eight_overall_ml"`
	EssentialEightMatrix    []EssentialEightStrategyScore `json:"essential_eight_matrix"`
	Frameworks              []FrameworkScore              `json:"frameworks"`
	AttackPathSummary       *attackpath.AnalysisSummary   `json:"attack_path_summary,omitempty"`
	TopChokePoints          []attackpath.ChokePoint       `json:"top_choke_points,omitempty"`
	// WindowsEndpoints is how many there are for Auto-Heal to change.
	WindowsEndpoints int `json:"windows_endpoints"`
	// domains is what Numbat found in each domain of ASD Essentials.
	domains  map[string]DomainEvidence
	unplaced []ScopedEndpoint // endpoints in no domain
}

// Engine evaluates live estate state against ASD Essential Eight, Australian ISM, CIS, ISO 27001, NIST CSF, and Cyber Essentials.
type Engine struct {
	store *store.Store
	vuln  *vuln.Engine
	m365  *m365.Connector
	audit *audit.Logger
	cloud *cloud.Connector
}

// SetCloud adds the settings of cloud services to reports.
func (e *Engine) SetCloud(c *cloud.Connector) { e.cloud = c }

// NewEngine creates a compliance and risk-narrative Engine.
func NewEngine(st *store.Store, ve *vuln.Engine, mc *m365.Connector, al *audit.Logger) *Engine {
	return &Engine{
		store: st,
		vuln:  ve,
		m365:  mc,
		audit: al,
	}
}

// Evaluate builds a complete, live evidence-backed compliance assessment and attack-path report.
func (e *Engine) Evaluate(ctx context.Context) (*PostureSummary, error) {
	posture, _, _, err := e.evaluate(ctx)
	return posture, err
}

// evaluate also returns what the assessment is made from, so a report does not have to work it out again.
func (e *Engine) evaluate(ctx context.Context) (*PostureSummary, *attackpath.AnalysisResult, *vuln.EstateHealth, error) {
	orgName, ok, _ := e.store.GetSetting(ctx, "organisation_name")
	if !ok || orgName == "" {
		orgName = store.DefaultOrganisationName
	}

	devices, err := e.store.ListDevices(ctx, true)
	if err != nil {
		return nil, nil, nil, err
	}
	devices = store.Reported(devices) // a control cannot be judged on an endpoint that has not said anything
	vulns, err := e.store.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false)
	if err != nil {
		return nil, nil, nil, err
	}
	health, err := e.vuln.ComputeEstateHealth(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	scans, err := e.store.LatestScanRuns(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	m365Snap, err := e.m365.Latest(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	cloudServices, err := e.cloud.Connected(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	auditVerify, err := e.audit.Status(ctx)
	if err != nil {
		return nil, nil, nil, err
	}

	attestations, err := e.store.ListAttestations(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	accepted, err := e.store.ListVulnFindings(ctx, "", "", "accepted_risk", false)
	if err != nil {
		return nil, nil, nil, err
	}
	f, err := e.gatherFacts(ctx, devices, append(accepted, vulns...), scans, health, m365Snap, cloudServices, auditVerify)
	if err != nil {
		return nil, nil, nil, err
	}
	e8Matrix, e8OverallML := assessEssentialEight(f, currentAttestations(attestations))
	frameworks := append([]FrameworkScore{essentialEightFramework(e8Matrix, e8OverallML), ismFramework(f, e8Matrix)}, otherFrameworks(f)...)

	suppressions, err := e.store.ListAttackPathSuppressions(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	activeSuppressed := make([]string, 0, len(suppressions))
	for _, sup := range suppressions {
		if !sup.Expired {
			activeSuppressed = append(activeSuppressed, sup.PathID)
		}
	}
	pol := e.loadAttackPathPolicy(ctx)
	apAnalysis := attackpath.Analyze(attackpath.Input{
		OrganisationName:  orgName,
		Devices:           devices,
		Findings:          vulns,
		Scans:             scans,
		M365:              m365Snap,
		Cloud:             cloudServices,
		SuppressedPathIDs: activeSuppressed,
		Policy:            &pol,
	})
	topChoke := apAnalysis.ChokePoints
	if len(topChoke) > 5 {
		topChoke = topChoke[:5]
	}

	windows := 0
	for i := range devices {
		if devices[i].OS == "windows" {
			windows++
		}
	}
	summaryCopy := apAnalysis.Summary
	return &PostureSummary{
		OrganisationName:        orgName,
		GeneratedAt:             time.Now().UTC(),
		EssentialEightOverallML: e8OverallML,
		EssentialEightMatrix:    e8Matrix,
		Frameworks:              frameworks,
		AttackPathSummary:       &summaryCopy,
		TopChokePoints:          topChoke,
		WindowsEndpoints:        windows,
		domains:                 domainEvidence(f),
		unplaced:                scoped(f, func(d *device) bool { return len(d.Domains) == 0 && !d.DomainsChosen }),
	}, apAnalysis, health, nil
}

// EvaluateAttackPaths runs the live sovereign Attack Path Discovery Graph over current estate telemetry.
func (e *Engine) EvaluateAttackPaths(ctx context.Context) (*attackpath.AnalysisResult, error) {
	orgName, ok, _ := e.store.GetSetting(ctx, "organisation_name")
	if !ok || orgName == "" {
		orgName = store.DefaultOrganisationName
	}
	devices, err := e.store.ListDevices(ctx, true)
	if err != nil {
		return nil, err
	}
	vulns, err := e.store.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false)
	if err != nil {
		return nil, err
	}
	scans, err := e.store.LatestScanRuns(ctx)
	if err != nil {
		return nil, err
	}
	m365Snap, err := e.m365.Latest(ctx)
	if err != nil {
		return nil, err
	}
	cloudServices, err := e.cloud.Connected(ctx)
	if err != nil {
		return nil, err
	}
	suppressions, err := e.store.ListAttackPathSuppressions(ctx)
	if err != nil {
		return nil, err
	}
	activeSuppressed := make([]string, 0, len(suppressions))
	for _, sup := range suppressions {
		if !sup.Expired {
			activeSuppressed = append(activeSuppressed, sup.PathID)
		}
	}
	pol := e.loadAttackPathPolicy(ctx)
	return attackpath.Analyze(attackpath.Input{
		OrganisationName:  orgName,
		Devices:           devices,
		Findings:          vulns,
		Scans:             scans,
		M365:              m365Snap,
		Cloud:             cloudServices,
		SuppressedPathIDs: activeSuppressed,
		Policy:            &pol,
	}), nil
}

func (e *Engine) loadAttackPathPolicy(ctx context.Context) attackpath.Policy {
	raw, ok, err := e.store.GetSetting(ctx, "attack_path_policy_json")
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return attackpath.DefaultPolicy()
	}
	pol := attackpath.DefaultPolicy()
	if err := json.Unmarshal([]byte(raw), &pol); err != nil {
		return attackpath.DefaultPolicy()
	}
	return attackpath.NormalizePolicy(&pol)
}
