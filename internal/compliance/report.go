package compliance

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

// ReportOptions customises Numbat's Ultimate Cyber Report output.
type ReportOptions struct {
	Title               string   `json:"title"`
	Audience            string   `json:"audience"` // board, technical
	Frameworks          []string `json:"frameworks,omitempty"`
	IncludeAttackPaths  bool     `json:"include_attack_paths"`
	IncludeDeviceMatrix bool     `json:"include_device_matrix"`
	IncludeVulnQueue    bool     `json:"include_vuln_queue"`
	IncludeM365         bool     `json:"include_m365"`
	IncludeCloud        bool     `json:"include_cloud"`
	IncludeAuditProof   bool     `json:"include_audit_proof"`
}

// ReportBundle holds everything a report shows. The HTML, CSV and JSON versions are all made from it.
type ReportBundle struct {
	Title            string    `json:"title"`
	Audience         string    `json:"audience"` // board or technical
	OrganisationName string    `json:"organisation_name"`
	DeploymentRegion string    `json:"deployment_region"`
	GeneratedAt      time.Time `json:"generated_at"`
	GeneratedBy      string    `json:"generated_by"`
	// Summary says where things stand, and Limits what the report could not take into account.
	Summary               []string                      `json:"summary"`
	Limits                []string                      `json:"limits"`
	EstateHealth          *vuln.EstateHealth            `json:"estate_health"`
	Compliance            *PostureSummary               `json:"compliance"`
	Essentials            *EssentialsView               `json:"asd_essentials,omitempty"` // once something has been assessed
	Fixes                 *attackpath.OptimalPlanResult `json:"fixes,omitempty"`
	AttackPaths           []attackpath.DiscoveredPath   `json:"attack_paths,omitempty"`
	AttackPathAssignments []store.AttackPathAssignment  `json:"attack_path_assignments,omitempty"`
	Updates               []vuln.Update                 `json:"updates,omitempty"`
	Vulnerabilities       []store.VulnFinding           `json:"vulnerabilities,omitempty"`
	Devices               []store.Device                `json:"devices,omitempty"`
	M365                  *m365.Snapshot                `json:"m365,omitempty"`
	Cloud                 []cloud.Service               `json:"cloud,omitempty"`
	AuditVerification     *audit.VerificationResult     `json:"audit_verification,omitempty"`
}

// BuildReport gathers the evidence for a report. If any part cannot be read it fails, because a report that
// silently left something out would be worse than none.
func (e *Engine) BuildReport(ctx context.Context, generatedBy string, opts ReportOptions) (*ReportBundle, error) {
	if opts.Title == "" {
		opts.Title = "Cyber security report"
	}
	if opts.Audience == "" {
		opts.Audience = "board"
	}
	orgName, _, _ := e.store.GetSetting(ctx, "organisation_name")
	if orgName == "" {
		orgName = store.DefaultOrganisationName
	}
	region, _, _ := e.store.GetSetting(ctx, "deployment_region")
	if region == "" {
		region = "Not recorded"
	}

	posture, analysis, health, err := e.evaluate(ctx)
	if err != nil {
		return nil, err
	}

	essentials, err := e.Essentials(ctx, posture)
	if err != nil {
		return nil, fmt.Errorf("asd essentials: %w", err)
	}
	if !essentials.Started() || len(opts.Frameworks) > 0 && !slices.Contains(opts.Frameworks, essentialsID) {
		essentials = nil
	}

	// Filter frameworks if caller selected specific frameworks.
	if len(opts.Frameworks) > 0 {
		wanted := map[string]bool{}
		for _, id := range opts.Frameworks {
			wanted[strings.ToLower(strings.TrimSpace(id))] = true
		}
		filtered := make([]FrameworkScore, 0, len(posture.Frameworks))
		for _, fw := range posture.Frameworks {
			if wanted[strings.ToLower(fw.FrameworkID)] {
				filtered = append(filtered, fw)
			}
		}
		if len(filtered) > 0 || wanted[essentialsID] {
			posture.Frameworks = filtered
		}
	}
	bundle := &ReportBundle{
		Title:            opts.Title,
		Audience:         opts.Audience,
		OrganisationName: orgName,
		DeploymentRegion: region,
		GeneratedAt:      time.Now().UTC(),
		GeneratedBy:      generatedBy,
		EstateHealth:     health,
		Compliance:       posture,
		Essentials:       essentials,
	}

	if opts.IncludeAttackPaths {
		bundle.AttackPaths = analysis.Paths
		bundle.Fixes = attackpath.ComputeOptimalRemediationPlan(analysis, 5, false)
		if bundle.AttackPathAssignments, err = e.store.ListAttackPathAssignments(ctx); err != nil {
			return nil, fmt.Errorf("attack path owners: %w", err)
		}
	}
	devices, err := e.store.ListDevices(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("endpoints: %w", err)
	}
	if opts.IncludeDeviceMatrix {
		bundle.Devices = devices
	}
	if opts.IncludeVulnQueue {
		if bundle.Updates, err = e.vuln.Updates(ctx); err != nil {
			return nil, fmt.Errorf("updates: %w", err)
		}
		if bundle.Vulnerabilities, err = e.store.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false); err != nil {
			return nil, fmt.Errorf("vulnerabilities: %w", err)
		}
	}
	snap, err := e.m365.Latest(ctx)
	if err != nil {
		return nil, fmt.Errorf("microsoft 365: %w", err)
	}
	if opts.IncludeM365 {
		bundle.M365 = snap
	}
	services, err := e.cloud.Connected(ctx)
	if err != nil {
		return nil, fmt.Errorf("cloud settings: %w", err)
	}
	if opts.IncludeCloud {
		bundle.Cloud = services
	}
	if opts.IncludeAuditProof {
		if bundle.AuditVerification, err = e.audit.VerifyChain(ctx); err != nil {
			return nil, fmt.Errorf("audit log: %w", err)
		}
	}
	history, err := e.store.ListPostureSnapshots(ctx, 60)
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	bundle.Summary = bundle.summarise(history)
	bundle.Limits = e.limits(ctx, bundle, devices, snap, services)
	return bundle, nil
}

// RenderReportCSV exports compliance controls and open vulnerabilities as assessor-ready CSV.
func RenderReportCSV(bundle *ReportBundle) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"section", "framework_or_cve", "control_or_host", "status_or_tier", "score_or_sla", "title", "evidence_or_software", "remediation"})

	if bundle.Compliance != nil {
		for _, fw := range bundle.Compliance.Frameworks {
			for _, c := range fw.Controls {
				_ = w.Write([]string{
					"compliance",
					sanitizeComplianceCSV(fw.Name),
					sanitizeComplianceCSV(c.ControlID),
					sanitizeComplianceCSV(string(c.Status)),
					"",
					sanitizeComplianceCSV(c.Title),
					sanitizeComplianceCSV(c.Evidence),
					sanitizeComplianceCSV(c.Remediation),
				})
			}
		}
	}
	for _, v := range bundle.Vulnerabilities {
		_ = w.Write([]string{
			"vulnerability",
			sanitizeComplianceCSV(v.CVEID),
			sanitizeComplianceCSV(v.Hostname),
			sanitizeComplianceCSV(v.RiskTier),
			fmt.Sprintf("Risk %.1f | Fix within %s", v.RealRiskScore, v.DeadlineText()),
			sanitizeComplianceCSV(v.Title),
			sanitizeComplianceCSV(fmt.Sprintf("%s %s -> %s", v.SoftwareName, v.InstalledVersion, v.FixedVersion)),
			sanitizeComplianceCSV(v.RemediationHint),
		})
	}
	for _, s := range bundle.Cloud {
		for _, f := range s.Snapshot.With(cloud.Fail, cloud.NotKnown, cloud.Pass) {
			title := f.Title
			if f.Status == cloud.Fail {
				title = f.Problem
			}
			_ = w.Write([]string{"cloud_setting", sanitizeComplianceCSV(s.Name), f.ID, f.Status, f.Severity, sanitizeComplianceCSV(title), sanitizeComplianceCSV(strings.TrimSpace(f.Found + " " + f.Names(20))), sanitizeComplianceCSV(f.Fix)})
		}
	}
	for _, a := range bundle.AttackPathAssignments {
		slaState := "on_track"
		if a.Overdue {
			slaState = "overdue"
		}
		_ = w.Write([]string{
			"attack_path_assignment",
			sanitizeComplianceCSV(a.PathID),
			sanitizeComplianceCSV(a.OwnerEmail),
			sanitizeComplianceCSV(a.Status),
			fmt.Sprintf("Due %s (%s)", a.DueAt.UTC().Format("2006-01-02"), slaState),
			"Assigned attack-path remediation owner",
			sanitizeComplianceCSV(a.Notes),
			"Complete assigned choke-point remediation and verify path closure",
		})
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

// RenderReportJSON exports everything in the report as JSON.
func RenderReportJSON(bundle *ReportBundle) ([]byte, error) {
	return json.MarshalIndent(bundle, "", "  ")
}

// RenderFrameworkCSV exports one or all compliance frameworks as an assessor-ready RFC 4180 CSV matrix.
func RenderFrameworkCSV(posture *PostureSummary, frameworkID, statusFilter string) ([]byte, string, error) {
	if posture == nil {
		return nil, "", fmt.Errorf("compliance posture required")
	}
	fwFilter := strings.ToLower(strings.TrimSpace(frameworkID))
	stFilter := strings.ToLower(strings.TrimSpace(statusFilter))

	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"organisation", "framework_id", "framework_name", "version", "control_id", "status", "title", "evidence", "remediation", "source"})

	matchedName := "all-frameworks"
	for _, fw := range posture.Frameworks {
		if fwFilter != "" && fwFilter != "all" && !strings.EqualFold(fw.FrameworkID, fwFilter) {
			continue
		}
		if fwFilter != "" && fwFilter != "all" {
			matchedName = strings.ToLower(fw.FrameworkID)
		}
		for _, c := range fw.Controls {
			if stFilter != "" && stFilter != "all" && !strings.EqualFold(string(c.Status), stFilter) {
				continue
			}
			_ = w.Write([]string{
				sanitizeComplianceCSV(posture.OrganisationName),
				fw.FrameworkID,
				sanitizeComplianceCSV(fw.Name),
				fw.Version,
				c.ControlID,
				string(c.Status),
				sanitizeComplianceCSV(c.Title),
				sanitizeComplianceCSV(c.Evidence),
				sanitizeComplianceCSV(c.Remediation),
				sanitizeComplianceCSV(c.Source),
			})
		}
	}
	w.Flush()
	return buf.Bytes(), matchedName, w.Error()
}

// RenderCloudCSV lists every setting that was checked, with a row for each resource that is wrong or may be.
func RenderCloudCSV(services []cloud.Service) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"service", "read_at", "check", "area", "severity", "result", "should_be", "found", "resource", "where", "note", "fix"})
	for _, s := range services {
		if s.Snapshot == nil {
			_ = w.Write([]string{s.Name, "", "", "", "", "not read", "", sanitizeComplianceCSV(s.Problem), "", "", "", ""})
			continue
		}
		for _, f := range s.Snapshot.With(cloud.Fail, cloud.NotKnown, cloud.Pass, cloud.Nothing) {
			row := func(r cloud.Resource) {
				_ = w.Write([]string{s.Name, s.Snapshot.SyncedAt.UTC().Format(time.RFC3339), f.ID, f.Area, f.Severity, f.Status, sanitizeComplianceCSV(f.Title), sanitizeComplianceCSV(f.Found),
					sanitizeComplianceCSV(r.Name), sanitizeComplianceCSV(r.Where), sanitizeComplianceCSV(r.Note), sanitizeComplianceCSV(f.Fix)})
			}
			all := slices.Concat(f.Wrong, f.Unsure)
			for _, r := range all {
				row(r)
			}
			if len(all) == 0 {
				row(cloud.Resource{})
			}
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

func sanitizeComplianceCSV(v string) string {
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
