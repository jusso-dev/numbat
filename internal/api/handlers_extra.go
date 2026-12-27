package api

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/endpoint"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/intune"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/scanner"
	"github.com/jusso-dev/numbat/internal/scheduler"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// --- Sovereign Feed Air-Gap Bundle & Auto-Heal Policy Handlers ---

func (s *Server) handleFleetSoftware(w http.ResponseWriter, r *http.Request) {
	devices, err := s.deps.Store.ListDevices(r.Context(), true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	findings, err := s.deps.Store.ListVulnFindings(r.Context(), "", "", "", false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	items := vuln.BuildFleetSoftwareCatalogue(devices, findings)
	jobs, err := s.deps.Store.ListHealJobs(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "fixes could not be listed")
		return
	}
	eolCount, vulnCount := 0, 0
	for i, it := range items {
		items[i].FixStatus = fixUnderWay(jobs, "", it.EndOfLife && it.ReplaceWith == "", it.WingetID, it.Name)
		if it.EndOfLife {
			eolCount++
		}
		if it.OpenVulnCount > 0 {
			vulnCount++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":               items,
		"total_packages":      len(items),
		"eol_packages":        eolCount,
		"vulnerable_packages": vulnCount,
	})
}

func (s *Server) handleExportFleetSBOM(w http.ResponseWriter, r *http.Request) {
	devices, err := s.deps.Store.ListDevices(r.Context(), true)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	findings, err := s.deps.Store.ListVulnFindings(r.Context(), "", "", "", false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	orgName, _, _ := s.deps.Store.GetSetting(r.Context(), "organisation_name")
	bom := vuln.BuildCycloneDXSBOM(orgName, orgName+" endpoints", devices, findings)
	s.sendSBOM(w, r, "numbat-software.cdx.json", "sbom.fleet.exported", map[string]any{"components": len(bom.Components)}, bom)
}

func (s *Server) sendSBOM(w http.ResponseWriter, r *http.Request, filename, action string, details map[string]any, bom *vuln.CycloneDXBOM) {
	raw, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the software list could not be made")
		return
	}
	s.sendExport(w, r, filename, "application/vnd.cyclonedx+json; charset=utf-8", action, details, raw)
}

func (s *Server) handleExportDeviceSBOM(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	dev, err := s.deps.Store.GetDevice(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	findings, _ := s.deps.Store.ListVulnFindings(r.Context(), id, "", "", false)
	orgName, _, _ := s.deps.Store.GetSetting(r.Context(), "organisation_name")
	bom := vuln.BuildCycloneDXSBOM(orgName, dev.Hostname, []store.Device{*dev}, findings)
	s.sendSBOM(w, r, "numbat-"+fileSafe(dev.Hostname)+"-software.cdx.json", "sbom.device.exported",
		map[string]any{"device_id": dev.ID, "hostname": dev.Hostname, "components": len(bom.Components)}, bom)
}

func (s *Server) handleExportFeedBundle(w http.ResponseWriter, r *http.Request) {
	bundle, err := s.deps.Vuln.ExportFeedBundle(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="numbat-cve-bundle.json"`)
	writeJSON(w, http.StatusOK, bundle)
}

func (s *Server) handleExportVulns(w http.ResponseWriter, r *http.Request) {
	filter, err := s.findingFilter(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "attack paths could not be worked out")
		return
	}
	findings, _, err := s.deps.Store.FindVulnFindings(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the vulnerabilities could not be read")
		return
	}
	details := map[string]any{"filter": r.URL.RawQuery, "vulnerabilities": len(findings)}
	switch r.URL.Query().Get("format") {
	case "csv":
		raw, err := vuln.RenderVulnsCSV(findings)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "the file could not be made")
			return
		}
		s.sendExport(w, r, "numbat-vulnerabilities.csv", "text/csv; charset=utf-8", "vuln.export.downloaded", details, raw)
	case "sarif", "":
		orgName, _, _ := s.deps.Store.GetSetting(r.Context(), "organisation_name")
		raw, err := json.MarshalIndent(vuln.BuildSARIFReport(orgName, findings), "", "  ")
		if err != nil {
			writeError(w, http.StatusInternalServerError, "the file could not be made")
			return
		}
		s.sendExport(w, r, "numbat-vulnerabilities.sarif.json", "application/sarif+json; charset=utf-8", "vuln.export.downloaded", details, raw)
	default:
		writeError(w, http.StatusBadRequest, "format must be csv or sarif")
	}
}

func (s *Server) handleListVulnExceptions(w http.ResponseWriter, r *http.Request) {
	items, err := s.deps.Store.ListVulnExceptions(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"exceptions": items})
}

func (s *Server) handleCreateVulnException(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var body struct {
		CVEID               string `json:"cve_id"`
		DeviceID            string `json:"device_id"`
		SoftwareName        string `json:"software_name"`
		Reason              string `json:"reason"`
		CompensatingControl string `json:"compensating_control"`
		TTLDays             int    `json:"ttl_days"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid vulnerability exception payload")
		return
	}
	const longest = 180
	switch {
	case strings.TrimSpace(body.CVEID) == "":
		writeError(w, http.StatusBadRequest, "say which CVE")
		return
	case len(strings.TrimSpace(body.Reason)) < 10:
		writeError(w, http.StatusBadRequest, "say why, in at least 10 characters")
		return
	case body.TTLDays < 1 || body.TTLDays > longest:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("a risk can be accepted for 1 to %d days", longest))
		return
	}
	ex := &store.VulnException{
		CVEID:               strings.ToUpper(strings.TrimSpace(body.CVEID)),
		DeviceID:            strings.TrimSpace(body.DeviceID),
		SoftwareName:        strings.TrimSpace(body.SoftwareName),
		Reason:              strings.TrimSpace(body.Reason),
		CompensatingControl: strings.TrimSpace(body.CompensatingControl),
		ApprovedBy:          p.Email,
		ExpiresAt:           time.Now().UTC().Add(time.Duration(body.TTLDays) * 24 * time.Hour),
	}
	covered, err := s.deps.Store.CreateVulnException(r.Context(), ex)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the decision could not be saved")
		return
	}
	if covered == 0 {
		writeError(w, http.StatusBadRequest, "there is no open "+ex.CVEID+" there to accept")
		return
	}
	s.recordAccess(r, "vuln.exception.created", "vuln_exception", ex.ID, map[string]any{
		"cve_id": ex.CVEID, "device_id": ex.DeviceID, "software_name": ex.SoftwareName, "reason": ex.Reason,
		"compensating_control": ex.CompensatingControl, "expires_at": ex.ExpiresAt.Format(time.RFC3339), "covers": covered,
	})
	writeJSON(w, http.StatusCreated, map[string]any{"exception": ex})
}

func (s *Server) handleDeleteVulnException(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ex, err := s.deps.Store.GetVulnException(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "vulnerability exception not found")
		return
	}
	if err := s.deps.Store.DeleteVulnException(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "vulnerability exception not found")
		return
	}
	s.recordAccess(r, "vuln.exception.deleted", "vuln_exception", id, map[string]any{"cve_id": ex.CVEID, "device_id": ex.DeviceID})
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

func (s *Server) handleImportFeedBundle(w http.ResponseWriter, r *http.Request) {
	var bundle vuln.SovereignFeedBundle
	if err := decodeJSON(r, &bundle); err != nil {
		writeError(w, http.StatusBadRequest, "invalid sovereign CVE feed bundle JSON")
		return
	}
	imported, matched, known, err := s.deps.Vuln.ImportFeedBundle(r.Context(), &bundle)
	if err != nil && imported == 0 {
		writeRefusal(w, err)
		return
	}
	if imported == 0 {
		writeError(w, http.StatusConflict, "nothing was imported: "+inTheData(known))
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "vuln.feeds.airgap_imported",
		ResourceType: "cve_feed",
		ResourceID:   bundle.Source,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details:      map[string]any{"imported_advisories": imported, "matched_findings": matched, "left_out": len(known)},
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the advisories were saved, but the endpoints could not be checked for them: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"imported_advisories": imported,
		"matched_findings":    matched,
		"left_out":            append([]string{}, known...),
	})
}

// inTheData says why somebody cannot write an advisory for these.
func inTheData(cves []string) string {
	which, bad := cves[0]+" is", "it is"
	if n := len(cves); n > 1 {
		which, bad = fmt.Sprintf("%s and %d more are", cves[0], n-1), "they are"
	}
	return fmt.Sprintf("%s in the vulnerability data already, and that decides how bad %s. If you do not agree, accept the risk instead. For something of your own, use your own number, such as ORG-2026-001", which, bad)
}

func (s *Server) handleCreateCustomAdvisory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)
	var body struct {
		CVEID           string  `json:"cve_id"`
		Title           string  `json:"title"`
		Description     string  `json:"description"`
		ProductKey      string  `json:"product_key"`
		AffectedProduct string  `json:"affected_product"`
		VersionLT       string  `json:"version_lt"`
		FixedVersion    string  `json:"fixed_version"`
		WingetID        string  `json:"winget_id"`
		OSFamily        string  `json:"os_family"`
		CVSSScore       float64 `json:"cvss_score"`
		EPSSScore       float64 `json:"epss_score"`
		InKEV           bool    `json:"in_kev"`
		ArtexExploited  bool    `json:"artex_exploited"`
		ArtexContext    string  `json:"artex_context"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid custom advisory payload")
		return
	}
	cveID := strings.ToUpper(strings.TrimSpace(body.CVEID))
	title := strings.TrimSpace(body.Title)
	affected := strings.TrimSpace(body.AffectedProduct)
	productKey := strings.ToLower(strings.TrimSpace(body.ProductKey))
	if productKey == "" {
		productKey = strings.ToLower(affected)
	}
	if cveID == "" || title == "" || productKey == "" {
		writeError(w, http.StatusBadRequest, "cve_id, title, and affected_product (or product_key) are required")
		return
	}
	if affected == "" {
		affected = productKey
	}
	cvss := body.CVSSScore
	if cvss < 0 {
		cvss = 0
	}
	if cvss > 10 {
		cvss = 10
	}
	severity := "low"
	switch {
	case cvss >= 9.0:
		severity = "critical"
	case cvss >= 7.0:
		severity = "high"
	case cvss >= 4.0:
		severity = "medium"
	}
	now := time.Now().UTC()
	adv := store.CVEAdvisory{
		CVEID:           cveID,
		Title:           title,
		Description:     strings.TrimSpace(body.Description),
		ProductKey:      productKey,
		AffectedProduct: affected,
		VersionLT:       strings.TrimSpace(body.VersionLT),
		FixedVersion:    strings.TrimSpace(body.FixedVersion),
		WingetID:        strings.TrimSpace(body.WingetID),
		OSFamily:        strings.TrimSpace(body.OSFamily),
		CVSSScore:       cvss,
		Severity:        severity,
		InKEV:           body.InKEV,
		EPSSScore:       body.EPSSScore,
		ArtexExploited:  body.ArtexExploited,
		ArtexContext:    strings.TrimSpace(body.ArtexContext),
		Source:          "sovereign_custom",
		PublishedAt:     now.Format("2006-01-02"),
		References:      []string{},
		UpdatedAt:       now,
	}
	switch known, err := s.deps.Store.SaveOwnAdvisories(ctx, adv); {
	case err != nil:
		writeRefusal(w, err)
		return
	case len(known) > 0:
		writeError(w, http.StatusConflict, inTheData(known))
		return
	}
	matched, evalErr := s.deps.Vuln.EvaluateEstate(ctx)
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "vuln.advisory.created",
		ResourceType: "cve_advisory",
		ResourceID:   adv.CVEID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"cve_id":           adv.CVEID,
			"product_key":      adv.ProductKey,
			"version_lt":       adv.VersionLT,
			"cvss_score":       adv.CVSSScore,
			"in_kev":           adv.InKEV,
			"matched_findings": matched,
		},
	})
	if evalErr != nil {
		writeError(w, http.StatusInternalServerError, "the advisory was saved, but the endpoints could not be checked for it: "+evalErr.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"advisory":         adv,
		"matched_findings": matched,
	})
}

func (s *Server) handleListHealPolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := s.deps.Store.ListHealPolicies(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": policies})
}

func (s *Server) handleSaveHealPolicy(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var pol store.HealPolicy
	if err := decodeJSON(r, &pol); err != nil {
		writeError(w, http.StatusBadRequest, "invalid Auto-Heal policy payload")
		return
	}
	pol.Name = strings.TrimSpace(pol.Name)
	if pol.Name == "" {
		writeError(w, http.StatusBadRequest, "give the saved fix a name")
		return
	}
	if err := s.deps.Heal.CheckSavedFix(r.Context(), &pol); err != nil {
		writeRefusal(w, err)
		return
	}
	if pol.ID == "" {
		pol.ID = uuid.NewString()
	}
	pol.CreatedBy = p.Email
	if err := s.deps.Store.UpsertHealPolicy(r.Context(), pol); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAccess(r, "heal.policy.saved", "heal_policy", pol.ID, map[string]any{"name": pol.Name, "action_type": pol.ActionType})
	writeJSON(w, http.StatusOK, map[string]any{"policy": pol})
}

func (s *Server) handleDeleteHealPolicy(w http.ResponseWriter, r *http.Request) {
	pol, err := s.deps.Store.GetHealPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "that saved fix no longer exists")
		return
	}
	if err := s.deps.Store.DeleteHealPolicy(r.Context(), pol.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAccess(r, "heal.policy.deleted", "heal_policy", pol.ID, map[string]any{"name": pol.Name})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": pol.ID})
}

func (s *Server) handleRunHealPolicy(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var body struct {
		DryRun bool `json:"dry_run"`
	}
	_ = decodeJSON(r, &body)
	if !body.DryRun && !auth.HasPermission(p.Role, auth.PermHealRequest) {
		writeError(w, http.StatusForbidden, "only an operator or admin can ask for a fix; you can save it as a plan")
		return
	}
	pol, err := s.deps.Store.GetHealPolicy(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "heal policy not found")
		return
	}
	job, err := s.deps.Heal.CreateJob(r.Context(), p, heal.CreateJobInput{
		Title:                    pol.Name,
		ActionType:               pol.ActionType,
		PackageID:                pol.PackageID,
		PackageName:              pol.PackageName,
		TargetVersion:            pol.TargetVersion,
		PinVersion:               pol.PinVersion,
		BenchmarkFixID:           pol.BenchmarkFixID,
		TargetRings:              pol.TargetRings,
		DryRun:                   body.DryRun,
		MaintenanceWindowID:      pol.MaintenanceWindowID,
		RespectMaintenanceWindow: true,
		FailureThresholdPct:      pol.FailureThresholdPct,
	})
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"job": job, "policy": pol})
}

// --- Auto-Heal Handlers ---

func (s *Server) handleHealCatalogues(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"winget_packages":        heal.WingetCatalogue(),
		"benchmark_fixes":        heal.BenchmarkFixCatalogue(),
		"signing_public_key_b64": s.deps.Heal.SigningPublicKeyBase64(),
		"winget_ecosystem_note":  "Supports all 7,000+ validated Microsoft Winget package identifiers alongside curated enterprise packages.",
	})
}

func (s *Server) handleListHealJobs(w http.ResponseWriter, r *http.Request) {
	jobs, err := s.deps.Store.ListHealJobs(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.deps.Heal.DescribeDispatch(r.Context(), jobs)
	writeJSON(w, http.StatusOK, map[string]any{
		"jobs":                  jobs,
		"simulation_enabled":    s.deps.Auth.LocalDemoEnabled(),
		"self_approval_allowed": s.deps.Heal.SelfApprovalAllowed(),
	})
}

func (s *Server) handleCreateHealJob(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var in heal.CreateJobInput
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid Auto-Heal job payload")
		return
	}
	if !in.DryRun && !auth.HasPermission(p.Role, auth.PermHealRequest) {
		writeError(w, http.StatusForbidden, "only an operator or admin can ask for a fix; you can save it as a plan")
		return
	}
	job, err := s.deps.Heal.CreateJob(r.Context(), p, in)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"job": job})
}

func (s *Server) handlePreflightHealJob(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in heal.CreateJobInput
	if err := decodeJSON(r, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid Auto-Heal preflight payload")
		return
	}
	rep, err := s.deps.Heal.Preflight(ctx, in)
	if err != nil {
		writeRefusal(w, err)
		return
	}

	// Enrich preflight with live open CVE closure estimate and projected Attack-Path impact.
	eligibleSet := make(map[string]bool, len(rep.Devices))
	for _, d := range rep.Devices {
		if d.Eligible {
			eligibleSet[d.DeviceID] = true
		}
	}
	if findings, err := s.deps.Store.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false); err == nil {
		cveSet := map[string]bool{}
		for _, f := range findings {
			if !eligibleSet[f.DeviceID] {
				continue
			}
			matchesCVE := in.CVEID != "" && strings.EqualFold(f.CVEID, in.CVEID)
			matchesWinget := in.PackageID != "" && strings.EqualFold(f.WingetID, in.PackageID)
			matchesName := in.PackageName != "" && strings.Contains(strings.ToLower(f.SoftwareName), strings.ToLower(in.PackageName))
			if matchesCVE || matchesWinget || matchesName {
				rep.EstimatedCVEsClosed++
				cveSet[f.CVEID] = true
			}
		}
		if len(cveSet) > 0 {
			cves := make([]string, 0, len(cveSet))
			for id := range cveSet {
				cves = append(cves, id)
			}
			sort.Strings(cves)
			rep.AffectedCVEIDs = cves
		}
	}

	if analysis, err := s.analysis(ctx); err == nil && analysis != nil {
		matchedChokeIDs := make([]string, 0)
		pkgNameLower := strings.ToLower(strings.TrimSpace(in.PackageName))
		for _, cp := range analysis.ChokePoints {
			rem := cp.Remediation
			if rem.TargetDeviceID != "" && !eligibleSet[rem.TargetDeviceID] {
				continue
			}
			match := false
			switch in.ActionType {
			case protocol.ActionBenchmarkFix:
				match = in.BenchmarkFixID != "" && strings.EqualFold(rem.BenchmarkFixID, in.BenchmarkFixID)
			case protocol.ActionWingetUpgrade:
				match = (in.PackageID != "" && strings.EqualFold(rem.WingetID, in.PackageID)) ||
					(in.CVEID != "" && strings.EqualFold(rem.CVEID, in.CVEID)) ||
					(pkgNameLower != "" && strings.Contains(strings.ToLower(rem.PackageName), pkgNameLower))
			case protocol.ActionAppUninstall:
				match = (in.PackageID != "" && strings.EqualFold(rem.WingetID, in.PackageID)) ||
					(pkgNameLower != "" && (strings.Contains(strings.ToLower(rem.PackageName), pkgNameLower) || strings.Contains(strings.ToLower(cp.Title), pkgNameLower)))
			}
			if match {
				matchedChokeIDs = append(matchedChokeIDs, cp.ID)
			}
		}
		if len(matchedChokeIDs) > 0 {
			sim := attackpath.Simulate(analysis, matchedChokeIDs)
			rep.AttackPathsBrokenCount = sim.PathsBrokenCount
			rep.BrokenAttackPathIDs = sim.BrokenPathIDs
			rep.ExposureReductionPct = sim.ExposureReductionPct
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{"preflight": rep})
}

func (s *Server) handleExportHealJobEvidence(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "job id is required")
		return
	}
	job, err := s.deps.Store.GetHealJob(ctx, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "auto-heal job not found")
		return
	}
	orgName, _, _ := s.deps.Store.GetSetting(ctx, "organisation_name")
	md := heal.RenderChangeRecord(orgName, s.deps.Heal.SigningPublicKeyBase64(), job, time.Now())
	s.sendExport(w, r, "numbat-change-record-"+job.ID+".md", "text/markdown; charset=utf-8", "heal.job.record_exported",
		map[string]any{"job_id": job.ID, "title": job.Title}, []byte(md))
}

func (s *Server) handleApproveHealJob(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var body struct {
		Reason             string `json:"reason"`
		ChangeTicketID     string `json:"change_ticket_id"`
		ForceOutsideWindow bool   `json:"force_outside_window"`
		SelfApproval       bool   `json:"self_approval"`
		Fingerprint        string `json:"fingerprint"`
	}
	if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid approval payload")
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if ticket := strings.TrimSpace(body.ChangeTicketID); ticket != "" {
		if reason == "" {
			reason = "Change ticket " + ticket
		} else {
			reason = fmt.Sprintf("Change ticket %s. %s", ticket, reason)
		}
	}
	job, err := s.deps.Heal.ApproveJob(r.Context(), p, r.PathValue("id"), heal.ApprovalInput{
		Reason:        reason,
		OutsideWindow: body.ForceOutsideWindow,
		SelfApproval:  body.SelfApproval,
		Fingerprint:   body.Fingerprint,
	})
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *Server) handleRejectHealJob(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var body struct {
		Reason string `json:"reason"`
	}
	_ = decodeJSON(r, &body)
	job, err := s.deps.Heal.RejectJob(r.Context(), p, r.PathValue("id"), body.Reason)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *Server) handleCancelHealJob(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var body struct {
		Reason string `json:"reason"`
	}
	_ = decodeJSON(r, &body)
	job, err := s.deps.Heal.CancelJob(r.Context(), p, r.PathValue("id"), body.Reason)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *Server) handlePauseHealJob(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var body struct {
		Reason string `json:"reason"`
	}
	_ = decodeJSON(r, &body)
	job, err := s.deps.Heal.PauseJob(r.Context(), p, r.PathValue("id"), body.Reason)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *Server) handleResumeHealJob(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	job, err := s.deps.Heal.ResumeJob(r.Context(), p, r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *Server) handleRetryFailedHealTasks(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	job, retried, err := s.deps.Heal.RetryFailedTasks(r.Context(), p, r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job":           job,
		"retried_count": retried,
	})
}

func (s *Server) handlePromoteHealRing(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	job, err := s.deps.Heal.PromoteRing(r.Context(), p, r.PathValue("id"))
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

func (s *Server) handlePromoteWithoutProof(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var body struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid request")
		return
	}
	job, err := s.deps.Heal.PromoteWithoutProof(r.Context(), p, r.PathValue("id"), body.Reason)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": job})
}

// handleSimulateHealRing plays the part of the seeded demo endpoints. It only exists in demo mode, and it
// goes through the same dispatch, result and verification steps a real agent does.
func (s *Server) handleSimulateHealRing(w http.ResponseWriter, r *http.Request) {
	if !s.deps.Auth.LocalDemoEnabled() {
		writeError(w, http.StatusForbidden, "this only works on sample endpoints")
		return
	}
	var body struct {
		InjectFailure bool `json:"inject_failure"`
	}
	if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid simulation payload")
		return
	}
	ctx := r.Context()
	job, err := s.deps.Store.GetHealJob(ctx, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "heal job not found")
		return
	}

	// Collect tasks the way the agents would. Real agents in the ring are left to run their own.
	collected := map[string]bool{}
	for _, t := range job.Tasks {
		if t.Ring != job.CurrentRing || t.Status != "queued" {
			continue
		}
		if real, err := s.deps.Store.HasEnrolledAgent(ctx, t.DeviceID); err != nil || real {
			continue
		}
		manifests, err := s.deps.Heal.PollSignedTasksForDevice(ctx, t.DeviceID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, m := range manifests {
			if m.JobID == job.ID {
				collected[m.TaskID] = true
			}
		}
	}

	var createdTickets []store.PSATicket
	processed := 0
	for _, t := range job.Tasks {
		if !collected[t.ID] {
			continue
		}
		processed++
		res := protocol.TaskResultRequest{
			ProtocolVersion: protocol.ProtocolVersion,
			TaskID:          t.ID,
			JobID:           job.ID,
			DeviceID:        t.DeviceID,
			Status:          protocol.TaskResultSucceeded,
			Output:          "Sample endpoint: finished without errors.",
		}
		if body.InjectFailure && processed == 1 {
			res.Status, res.ExitCode, res.Output = protocol.TaskResultFailed, 1603, ""
			res.ErrorMessage = "Sample failure: the installer stopped with exit code 1603."
		}
		_, tickets, err := s.deps.Heal.RecordTaskResult(ctx, res)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		createdTickets = append(createdTickets, tickets...)
		if res.Status == protocol.TaskResultSucceeded {
			if err := s.deps.Heal.SimulateEndpointChange(ctx, job, t.DeviceID); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if err := s.reassessDevice(ctx, t.DeviceID); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}
	if processed == 0 {
		msg := "no sample endpoint in this group has anything left to do"
		jobs := []store.HealJob{*job}
		s.deps.Heal.DescribeDispatch(ctx, jobs)
		if jobs[0].DispatchHold != "" {
			msg = "nothing to run yet: " + jobs[0].DispatchHold
		}
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	if job, err = s.deps.Store.GetHealJob(ctx, job.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job":         job,
		"processed":   processed,
		"psa_tickets": createdTickets,
	})
}

// reassessDevice re-evaluates vulnerabilities from stored inventory, then settles any fixes waiting for proof.
func (s *Server) reassessDevice(ctx context.Context, deviceID string) error {
	if _, err := s.deps.Vuln.EvaluateDevice(ctx, deviceID); err != nil {
		return err
	}
	return s.deps.Heal.VerifyRemediations(ctx, deviceID)
}

func (s *Server) handleListMaintenanceWindows(w http.ResponseWriter, r *http.Request) {
	windows, err := s.deps.Store.ListMaintenanceWindows(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC()
	enriched := make([]map[string]any, 0, len(windows))
	for i := range windows {
		mw := windows[i]
		activeNow := mw.Enabled && heal.IsWithinMaintenanceWindow(&mw, now)
		nextOpenStr := ""
		if mw.Enabled && !activeNow {
			if nextAt, ok := heal.NextWindowOpensAt(&mw, now); ok {
				nextOpenStr = nextAt.Format(time.RFC3339)
			}
		}
		enriched = append(enriched, map[string]any{
			"id":             mw.ID,
			"name":           mw.Name,
			"timezone":       mw.Timezone,
			"days":           mw.Days,
			"start_hour":     mw.StartHour,
			"end_hour":       mw.EndHour,
			"enabled":        mw.Enabled,
			"active_now":     activeNow,
			"next_open_at":   nextOpenStr,
			"local_time_now": heal.LocalTimeFormatted(&mw, now),
			"created_at":     mw.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"windows": enriched})
}

func (s *Server) handleSaveMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	var mw store.MaintenanceWindow
	if err := decodeJSON(r, &mw); err != nil {
		writeError(w, http.StatusBadRequest, "invalid maintenance window payload")
		return
	}
	if err := heal.CheckMaintenanceWindow(&mw); err != nil {
		writeRefusal(w, err)
		return
	}
	if mw.ID == "" {
		mw.ID = uuid.NewString()
	}
	if err := s.deps.Store.UpsertMaintenanceWindow(r.Context(), mw); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAccess(r, "heal.maintenance_window.saved", "maintenance_window", mw.ID, map[string]any{
		"name": mw.Name, "timezone": mw.Timezone, "days": mw.Days, "start_hour": mw.StartHour, "end_hour": mw.EndHour, "enabled": mw.Enabled,
	})
	writeJSON(w, http.StatusOK, map[string]any{"window": mw})
}

func (s *Server) handleDeleteMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	mw, err := s.deps.Store.GetMaintenanceWindow(r.Context(), r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "that maintenance window no longer exists")
		return
	}
	why, err := s.deps.Heal.WindowInUse(r.Context(), mw.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if why != "" {
		writeError(w, http.StatusConflict, why)
		return
	}
	if err := s.deps.Store.DeleteMaintenanceWindow(r.Context(), mw.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.recordAccess(r, "heal.maintenance_window.deleted", "maintenance_window", mw.ID, map[string]any{"name": mw.Name})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": mw.ID})
}

// --- Scanner Handlers ---

// handleListScans returns the newest scan of each target, with what changed since the one before.
func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	runs, err := s.deps.Store.ListScanRuns(r.Context(), r.URL.Query().Get("type"))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the scans could not be read")
		return
	}
	devices, err := s.deps.Store.ListDevices(r.Context(), false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the endpoints could not be read")
		return
	}
	type view struct {
		store.ScanRun
		Machines []scanner.LANMachine `json:"machines,omitempty"`
		Diff     *scanner.ScanDiff    `json:"diff,omitempty"`
		Earlier  int                  `json:"earlier"` // how many scans of it there were before this one
	}
	views := []*view{}
	byTarget := map[string]*view{}
	for i := range runs { // newest first
		run := &runs[i]
		key := run.ScanType + "|" + strings.ToLower(run.Target)
		v := byTarget[key]
		if v == nil {
			v = &view{ScanRun: *run}
			if run.ScanType == "lan" {
				v.Machines = scanner.Machines(run, devices)
			}
			byTarget[key] = v
			views = append(views, v)
			continue
		}
		if v.Earlier == 0 {
			v.Diff = scanner.ComputeScanDiff(&v.ScanRun, run)
		}
		v.Earlier++
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": views})
}

// handleForgetScans removes every scan of a target, for something that has been turned off or was never yours.
func (s *Server) handleForgetScans(w http.ResponseWriter, r *http.Request) {
	kind, target := r.URL.Query().Get("type"), r.URL.Query().Get("target")
	n, err := s.deps.Store.DeleteScanRuns(r.Context(), kind, target)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the scans could not be removed")
		return
	}
	if n == 0 {
		writeError(w, http.StatusNotFound, "there are no scans of that target")
		return
	}
	s.recordAccess(r, "scan.target.removed", "scan_run", target, map[string]any{"scan_type": kind, "scans": n})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": n})
}

func (s *Server) handleListScanSchedules(w http.ResponseWriter, r *http.Request) {
	schedules, err := s.deps.Store.ListScanSchedules(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"schedules": schedules})
}

func (s *Server) handleSaveScanSchedule(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var sc store.ScanSchedule
	if err := decodeJSON(r, &sc); err != nil {
		writeError(w, http.StatusBadRequest, "invalid scan schedule payload")
		return
	}
	target, err := scanner.CleanTarget(sc.ScanType, sc.Target)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	sc.Target, sc.Name = target, cmp.Or(strings.TrimSpace(sc.Name), target)
	if sc.IntervalHours < 1 || sc.IntervalHours > 24*31 {
		writeError(w, http.StatusBadRequest, "a scan can repeat from once an hour to once a month")
		return
	}
	if sc.ID == "" {
		sc.ID = uuid.NewString()
	}
	sc.CreatedBy = p.Email
	if err := s.deps.Store.UpsertScanSchedule(r.Context(), sc); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "scan.schedule.saved",
		ResourceType: "scan_schedule",
		ResourceID:   sc.ID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details:      map[string]any{"name": sc.Name, "scan_type": sc.ScanType, "target": sc.Target, "interval_hours": sc.IntervalHours},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"schedule": sc})
}

func (s *Server) handleDeleteScanSchedule(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Store.DeleteScanSchedule(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "scan schedule not found")
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "scan.schedule.deleted",
		ResourceType: "scan_schedule",
		ResourceID:   id,
		Outcome:      "success",
		IPAddress:    clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

func (s *Server) handleRunScanScheduleNow(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, err := s.deps.Store.GetScanSchedule(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "scan schedule not found")
		return
	}
	runner := &scheduler.Runner{
		Store:  s.deps.Store,
		Audit:  s.deps.Audit,
		Notify: s.alertDispatcher(),
	}
	run, diff, err := runner.ExecuteScanSchedule(r.Context(), *sc, time.Now().UTC())
	if err != nil {
		writeRefusal(w, err)
		return
	}
	updated, _ := s.deps.Store.GetScanSchedule(r.Context(), id)
	writeJSON(w, http.StatusCreated, map[string]any{
		"scan":     run,
		"diff":     diff,
		"schedule": updated,
	})
}

func (s *Server) handleRunExternalScan(w http.ResponseWriter, r *http.Request) {
	s.runScan(w, r, "external")
}
func (s *Server) handleRunLANScan(w http.ResponseWriter, r *http.Request)   { s.runScan(w, r, "lan") }
func (s *Server) handleRunOWASPScan(w http.ResponseWriter, r *http.Request) { s.runScan(w, r, "owasp") }

func (s *Server) runScan(w http.ResponseWriter, r *http.Request, kind string) {
	var body struct {
		Target     string `json:"target"`
		TargetCIDR string `json:"target_cidr"`
		TargetURL  string `json:"target_url"`
		SkipDNS    bool   `json:"skip_dns"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid scan request")
		return
	}
	run, diff, err := scanner.Perform(r.Context(), s.deps.Store, scanner.Request{
		Kind: kind, Target: cmp.Or(body.Target, body.TargetCIDR, body.TargetURL), SkipDNS: body.SkipDNS,
	})
	if err != nil {
		writeRefusal(w, err)
		return
	}
	s.auditScan(r, "scan."+kind+".completed", run)
	writeJSON(w, http.StatusCreated, map[string]any{"scan": run, "diff": diff})
}

func (s *Server) handleUploadCollectorScan(w http.ResponseWriter, r *http.Request) {
	var upload protocol.CollectorScanUpload
	if err := decodeJSON(r, &upload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid collector scan upload")
		return
	}
	target, err := scanner.CleanTarget(upload.ScanType, upload.Target)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	upload.Target = target
	now := time.Now().UTC()
	if upload.CompletedAt.IsZero() || upload.CompletedAt.After(now) {
		upload.CompletedAt = now // a clock that runs fast would hide every later scan
	}
	run := &store.ScanRun{
		ID:            uuid.NewString(),
		ScanType:      upload.ScanType,
		Target:        upload.Target,
		CollectorName: upload.CollectorName,
		Status:        "completed",
		StartedAt:     upload.StartedAt,
		CompletedAt:   upload.CompletedAt,
		Summary:       upload.Summary,
	}
	for _, f := range upload.Findings {
		if !slices.Contains([]string{"critical", "high", "medium", "low", "info"}, f.Severity) {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("%q is not a severity", f.Severity))
			return
		}
		run.Findings = append(run.Findings, store.ScanFinding{
			ID:          uuid.NewString(),
			Severity:    f.Severity,
			Category:    f.Category,
			Title:       f.Title,
			Description: f.Description,
			Evidence:    f.Evidence,
			Remediation: f.Remediation,
			Host:        f.Host,
			Port:        f.Port,
			Protocol:    f.Protocol,
			Metadata:    f.Metadata,
		})
	}
	if _, err := scanner.Save(r.Context(), s.deps.Store, run); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.auditScan(r, "scan.collector.uploaded", run)
	writeJSON(w, http.StatusCreated, map[string]any{"scan": run})
}

func (s *Server) auditScan(r *http.Request, action string, run *store.ScanRun) {
	p, _ := auth.PrincipalFromContext(r.Context())
	if p == nil {
		return
	}
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       action,
		ResourceType: "scan_run",
		ResourceID:   run.ID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"scan_type": run.ScanType,
			"target":    run.Target,
			"findings":  len(run.Findings),
		},
	})
}

// --- M365, Compliance & Ultimate Cyber Report Handlers ---

func (s *Server) handleGetM365(w http.ResponseWriter, r *http.Request) {
	snap, err := s.deps.M365.Latest(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	devices, _ := s.deps.Store.ListDevices(r.Context(), false)
	findings, _ := s.deps.Store.ListVulnFindings(r.Context(), "", "", store.StatusUnresolved, false)
	corr := m365.CorrelateIntuneWithAgents(snap, devices)
	defCorr := m365.CorrelateDefenderWithNumbat(snap, findings)
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "checks-csv") {
		raw, err := compliance.RenderM365ChecksCSV(snap)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		s.recordAccess(r, "m365.export_checks_csv", "m365", "", map[string]any{})
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="numbat-m365-checks.csv"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "defender-csv") {
		raw, err := m365.RenderDefenderCorrelationCSV(defCorr)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if p, ok := auth.PrincipalFromContext(r.Context()); ok {
			_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
				ActorID:      p.ID,
				ActorEmail:   p.Email,
				ActorRole:    string(p.Role),
				Action:       "m365.defender_correlation.exported",
				ResourceType: "m365_snapshot",
				ResourceID:   "numbat-defender-comparison.csv",
				Outcome:      "success",
				IPAddress:    clientIP(r),
				Details:      map[string]any{"rows": len(defCorr)},
			})
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="numbat-defender-comparison.csv"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"connector":            s.deps.M365.Status(),
		"snapshot":             snap,
		"intune_correlation":   corr,
		"defender_correlation": defCorr,
	})
}

func (s *Server) handleGetM365CATemplates(w http.ResponseWriter, r *http.Request) {
	snap, err := s.deps.M365.Latest(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	templates := m365.BuildConditionalAccessTemplates(snap)
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "ps1") {
		orgName, _, _ := s.deps.Store.GetSetting(r.Context(), "organisation_name")
		if snap != nil && strings.TrimSpace(snap.TenantName) != "" {
			orgName = snap.TenantName
		}
		script := m365.RenderConditionalAccessDeployPS1(orgName, templates)
		if p, ok := auth.PrincipalFromContext(r.Context()); ok {
			_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
				ActorID:      p.ID,
				ActorEmail:   p.Email,
				ActorRole:    string(p.Role),
				Action:       "m365.ca_script.exported",
				ResourceType: "m365_conditional_access",
				ResourceID:   "Deploy-NumbatCABaseline.ps1",
				Outcome:      "success",
				IPAddress:    clientIP(r),
				Details:      map[string]any{"templates": len(templates), "mode": "report_only"},
			})
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="Deploy-NumbatCABaseline.ps1"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(script))
		return
	}
	breakGlassCount := 0
	if snap != nil {
		for _, a := range snap.PrivilegedIdentity.Assignments {
			if a.IsBreakGlass {
				breakGlassCount++
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"templates":            templates,
		"break_glass_accounts": breakGlassCount,
	})
}

func (s *Server) handleSyncM365(w http.ResponseWriter, r *http.Request) {
	snap, err := s.deps.M365.Sync(r.Context())
	if errors.Is(err, m365.ErrNotConfigured) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		if p, ok := auth.PrincipalFromContext(r.Context()); ok {
			_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
				ActorID: p.ID, ActorEmail: p.Email, ActorRole: string(p.Role),
				Action: "m365.posture.synced", ResourceType: "m365_snapshot", Outcome: "failure",
				IPAddress: clientIP(r), Details: map[string]any{"error": err.Error()},
			})
		}
		writeError(w, http.StatusBadGateway, "Microsoft 365 sync failed, so the last good snapshot was kept: "+err.Error())
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "m365.posture.synced",
		ResourceType: "m365_snapshot",
		ResourceID:   snap.TenantID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details:      map[string]any{"mode": snap.Mode, "secure_score_pct": snap.SecureScorePct, "coverage": snap.Coverage},
	})
	devices, _ := s.deps.Store.ListDevices(r.Context(), false)
	findings, _ := s.deps.Store.ListVulnFindings(r.Context(), "", "", store.StatusUnresolved, false)
	corr := m365.CorrelateIntuneWithAgents(snap, devices)
	defCorr := m365.CorrelateDefenderWithNumbat(snap, findings)
	writeJSON(w, http.StatusOK, map[string]any{
		"connector":            s.deps.M365.Status(),
		"snapshot":             snap,
		"intune_correlation":   corr,
		"defender_correlation": defCorr,
	})
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(openAPISpec)
}

func (s *Server) handleGetCompliance(w http.ResponseWriter, r *http.Request) {
	posture, err := s.posture(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, posture)
}

func (s *Server) handleGetKQLPack(w http.ResponseWriter, r *http.Request) {
	queries, err := s.deps.Compliance.BuildKQLHuntingPack(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "kql") {
		orgName, _, _ := s.deps.Store.GetSetting(r.Context(), "organisation_name")
		kqlText := compliance.RenderKQLPackText(orgName, queries)
		if p, ok := auth.PrincipalFromContext(r.Context()); ok {
			_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
				ActorID:      p.ID,
				ActorEmail:   p.Email,
				ActorRole:    string(p.Role),
				Action:       "compliance.kql.exported",
				ResourceType: "kql_hunting_pack",
				ResourceID:   "numbat-hunting-queries.kql",
				Outcome:      "success",
				IPAddress:    clientIP(r),
				Details:      map[string]any{"queries": len(queries)},
			})
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="numbat-hunting-queries.kql"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(kqlText))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"queries": queries})
}

func (s *Server) handleExportComplianceCSV(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)
	framework := strings.TrimSpace(r.URL.Query().Get("framework"))
	status := strings.TrimSpace(r.URL.Query().Get("status"))

	posture, err := s.posture(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	csvBytes, matchedSlug, err := s.complianceCSV(ctx, posture, framework, status)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "compliance.csv.exported",
		ResourceType: "compliance_framework",
		ResourceID:   matchedSlug,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"framework": matchedSlug,
			"status":    status,
		},
	})

	filename := fmt.Sprintf("numbat-compliance-%s.csv", matchedSlug)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(csvBytes)
}

// --- Intune Deployment & Enrolment Tokens ---

func (s *Server) handleListEnrolmentTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.deps.Store.ListEnrolmentTokens(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

func (s *Server) handleCreateEnrolmentToken(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	var body struct {
		Name          string               `json:"name"`
		DefaultRing   protocol.RolloutRing `json:"default_ring"`
		AllowAutoHeal bool                 `json:"allow_auto_heal"`
		TTLDays       int                  `json:"ttl_days"`
		MaxUses       int                  `json:"max_uses"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid enrolment token payload")
		return
	}
	if body.MaxUses < 0 {
		writeError(w, http.StatusBadRequest, "say how many endpoints may join, or leave it empty for no limit")
		return
	}
	if body.Name == "" {
		body.Name = "Intune Deployment Token"
	}
	if body.DefaultRing != "" && !body.DefaultRing.Valid() {
		writeError(w, http.StatusBadRequest, "ring must be canary, pilot or broad")
		return
	}
	if body.TTLDays <= 0 || body.TTLDays > 365 {
		body.TTLDays = 30
	}
	tok, plaintext, err := s.deps.Store.CreateLimitedEnrolmentToken(
		r.Context(), body.Name, body.DefaultRing, body.AllowAutoHeal,
		time.Duration(body.TTLDays)*24*time.Hour, body.MaxUses, p.Email,
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "intune.enrolment_token.created",
		ResourceType: "enrolment_token",
		ResourceID:   tok.ID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details:      map[string]any{"name": tok.Name, "ring": tok.DefaultRing, "allow_auto_heal": tok.AllowAutoHeal, "max_uses": tok.MaxUses, "expires_at": tok.ExpiresAt.Format(time.RFC3339)},
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":           tok,
		"plaintext_token": plaintext,
	})
}

func (s *Server) handleRevokeEnrolmentToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Store.RevokeEnrolmentToken(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "enrolment token not found")
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "intune.enrolment_token.revoked",
		ResourceType: "enrolment_token",
		ResourceID:   id,
		Outcome:      "success",
		IPAddress:    clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "revoked": true})
}

func (s *Server) handleDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	dev, err := s.deps.Store.GetDevice(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	if err := s.deps.Store.DeleteDevice(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "device.decommissioned",
		ResourceType: "device",
		ResourceID:   id,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details:      map[string]any{"hostname": dev.Hostname, "os": dev.OS},
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id, "hostname": dev.Hostname})
}

// handleJoinOlderRecords folds the earlier records of a computer that enrolled again into this one. Which records those
// are is worked out here, so a request cannot name one that does not match.
func (s *Server) handleJoinOlderRecords(w http.ResponseWriter, r *http.Request) {
	ctx, id := r.Context(), r.PathValue("id")
	dev, err := s.deps.Store.GetDevice(ctx, id)
	if err != nil {
		writeError(w, http.StatusNotFound, "that endpoint is not here")
		return
	}
	all, err := s.deps.Store.ListDevices(ctx, false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the other endpoints could not be read")
		return
	}
	older := endpoint.EnrolledBefore(dev, all)
	if len(older) == 0 {
		writeError(w, http.StatusConflict, "there is no older record of this endpoint")
		return
	}
	p, _ := auth.PrincipalFromContext(ctx)
	// The one that reported last goes last, so what it says wins.
	for _, o := range slices.Backward(older) {
		if err := s.deps.Store.JoinDevices(ctx, id, o.ID); err != nil {
			writeError(w, http.StatusInternalServerError, "the records could not be joined")
			return
		}
		_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
			ActorID: p.ID, ActorEmail: p.Email, ActorRole: string(p.Role), Action: "device.records.joined",
			ResourceType: "device", ResourceID: id, Outcome: "success", IPAddress: clientIP(r),
			Details: map[string]any{"hostname": dev.Hostname, "older_record": o.ID, "older_hostname": o.Hostname, "older_last_seen": o.LastSeenAt.UTC().Format(time.RFC3339), "serial_number": dev.Hardware.SerialNumber},
		})
	}
	if _, err := s.deps.Vuln.EvaluateDevice(ctx, id); err != nil { // works the deadlines out again
		writeError(w, http.StatusInternalServerError, "the records were joined, but its vulnerabilities could not be checked again")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"joined": len(older)})
}

func (s *Server) handleListProactiveRemediations(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"packs": intune.GenerateProactiveRemediations(),
	})
}

// --- Audit Trail & Settings ---

// auditFilter reads which entries to include. The list and the export use the same one, so an export holds exactly
// what was on the screen.
func auditFilter(r *http.Request) (audit.Filter, error) {
	q := r.URL.Query()
	get := func(name string) string { return strings.TrimSpace(q.Get(name)) }
	f := audit.Filter{
		Action:       get("action"),
		ActorEmail:   get("actor_email"),
		ResourceType: get("resource_type"),
		Outcome:      get("outcome"),
		Search:       get("search"),
		Kind:         get("kind"),
		Problems:     get("problems") == "true",
	}
	if f.Kind != "" && !slices.Contains(audit.Kinds(), f.Kind) {
		return f, fmt.Errorf("kind must be one of %s", strings.Join(audit.Kinds(), ", "))
	}
	for name, at := range map[string]*time.Time{"from": &f.From, "to": &f.To} {
		if get(name) == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, get(name))
		if err != nil {
			return f, fmt.Errorf("%s must be a time such as 2026-12-26T00:00:00Z", name)
		}
		*at = t
	}
	return f, nil
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	filter, err := auditFilter(r)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	filter.Limit, _ = strconv.Atoi(r.URL.Query().Get("limit"))
	filter.Offset, _ = strconv.Atoi(r.URL.Query().Get("offset"))
	entries, total, err := s.deps.Audit.List(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the audit log could not be read")
		return
	}
	type view struct {
		audit.Entry
		Said    string `json:"said"`
		By      string `json:"by"`
		Problem bool   `json:"problem"`
	}
	views := make([]view, len(entries))
	for i := range entries {
		views[i] = view{entries[i], entries[i].Said(), entries[i].By(), entries[i].Problem()}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": views, "total": total})
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request) {
	res, err := s.deps.Audit.VerifyChain(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleExportAudit streams every matching entry. An export that silently stopped part way would be worse
// than none, so there is no limit, and a failure part way through breaks the connection.
func (s *Server) handleExportAudit(w http.ResponseWriter, r *http.Request) {
	filter, err := auditFilter(r)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	switch format {
	case "ndjson", "":
		format = "jsonl"
	case "certificate", "cert", "md":
		vr, err := s.deps.Audit.VerifyChain(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "the audit log could not be checked")
			return
		}
		summary, err := s.deps.Audit.Summarise(r.Context(), filter)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "the audit log could not be read")
			return
		}
		orgName, _, _ := s.deps.Store.GetSetting(r.Context(), "organisation_name")
		s.sendExport(w, r, "numbat-audit-integrity.md", "text/markdown; charset=utf-8", "audit.exported", map[string]any{"format": "integrity report"},
			audit.RenderIntegrityCertificate(orgName, vr, summary))
		return
	}
	contentType, ok := audit.Formats[format]
	if !ok {
		writeError(w, http.StatusBadRequest, "format must be csv, cef, jsonl or certificate")
		return
	}
	// The checksum is not known until the end, so only the request is recorded.
	s.recordAccess(r, "audit.exported", "audit_log", "numbat-audit-log."+format, map[string]any{"format": format, "filter": r.URL.RawQuery})
	// A large log takes longer to send than the server's usual limit for a response.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Minute))
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="numbat-audit-log.%s"`, format))
	if err := s.deps.Audit.Export(r.Context(), w, format, filter); err != nil {
		log.Printf("audit export stopped early: %v", err)
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	org, _, _ := s.deps.Store.GetSetting(r.Context(), "organisation_name")
	region, _, _ := s.deps.Store.GetSetting(r.Context(), "deployment_region")
	feedSync, _, _ := s.deps.Store.GetSetting(r.Context(), "cve_feed_last_sync")
	feedMode, _, _ := s.deps.Store.GetSetting(r.Context(), "cve_feed_mode")
	prevKey, _, _ := s.deps.Store.GetSetting(r.Context(), "previous_signing_public_key_b64")
	rotatedAt, _, _ := s.deps.Store.GetSetting(r.Context(), "signing_key_rotated_at")
	connections, err := s.connections(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "connections could not be listed")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"organisation_name":               org,
		"deployment_region":               region,
		"connections":                     connections,
		"cve_feed_last_sync":              feedSync,
		"cve_feed_mode":                   feedMode,
		"signing_public_key_b64":          s.deps.Heal.SigningPublicKeyBase64(),
		"previous_signing_public_key_b64": prevKey,
		"signing_key_rotated_at":          rotatedAt,
		"auth":                            s.deps.Auth.ConfigSummary(),
		"m365":                            s.deps.M365.Status(),
	})
}

func (s *Server) handleRotateSigningKey(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	newPub, prevPub, err := s.deps.Heal.RotateSigningKey(r.Context(), p)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"signing_public_key_b64":          newPub,
		"previous_signing_public_key_b64": prevPub,
		"rotated_at":                      time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handlePreviewAlertPayload(w http.ResponseWriter, r *http.Request) {
	provider := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("provider")))
	if provider != "teams" && provider != "webhook" {
		provider = "teams"
	}
	eventType := strings.TrimSpace(r.URL.Query().Get("event_type"))
	if eventType == "" {
		eventType = "attack_path.critical_discovered"
	}
	org, _, _ := s.deps.Store.GetSetting(r.Context(), "organisation_name")
	ev := notify.SampleEvent(eventType, org)
	payload := notify.FormatPayload(provider, ev)
	raw, _ := json.Marshal(payload)
	// Always use a non-secret synthetic preview key so real tenant HMAC secrets are never exposed.
	sampleSig := notify.SignPayload([]byte("example-tenant-webhook-secret"), raw)
	writeJSON(w, http.StatusOK, map[string]any{
		"provider":                   provider,
		"event_type":                 ev.EventType,
		"content_type":               "application/json",
		"signature_header":           "X-Numbat-Signature-256",
		"sample_signature_demo_only": sampleSig,
		"payload":                    payload,
	})
}

// --- Open-Protocol Endpoint Agent Handlers ---

func (s *Server) handleAgentEnrol(w http.ResponseWriter, r *http.Request) {
	var req protocol.EnrolRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid enrolment payload")
		return
	}
	tok, err := s.deps.Store.ValidateEnrolmentToken(r.Context(), req.EnrolmentToken)
	if err != nil {
		if s.refusals.first("enrol " + clientIP(r)) {
			_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
				ActorID: "unknown", ActorEmail: "unknown endpoint", ActorRole: "agent", Action: "agent.enrol_refused", ResourceType: "enrolment_token", Outcome: "denied",
				Details: map[string]any{"says_it_is": clipName(req.Hostname), "reason": err.Error()},
			})
		}
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	}

	agentToken, err := store.GenerateToken("nbt_agt")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Canary endpoints decide whether a fix goes further, so whoever made the token says which group it is for.
	ring := tok.DefaultRing
	if !ring.Valid() {
		if ring = req.RequestedRing; !ring.Valid() {
			writeError(w, http.StatusBadRequest, "ring must be canary, pilot or broad")
			return
		}
	}
	deviceID := "dev-" + uuid.NewString()
	dev := &store.Device{
		ID:                deviceID,
		Hostname:          req.Hostname,
		OS:                req.OS,
		OSName:            req.OS,
		OSVersion:         req.OSVersion,
		Arch:              req.Arch,
		RolloutRing:       ring,
		AutoHealOptIn:     req.AutoHealOptIn,
		AutoHealPermitted: tok.AllowAutoHeal,
		AgentVersion:      req.AgentVersion,
		Hardware:          protocol.HardwareInfo{SerialNumber: req.SerialNumber},
		LocalAdmins:       []string{},
		Benchmarks:        []protocol.BenchmarkCheck{},
	}
	if err := s.deps.Store.UpsertDevice(r.Context(), dev, store.HashSecret(agentToken)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      deviceID,
		ActorEmail:   "agent@" + req.Hostname,
		ActorRole:    "agent",
		Action:       "agent.enrolled",
		ResourceType: "device",
		ResourceID:   deviceID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"os":                  req.OS,
			"ring":                ring,
			"auto_heal_opt_in":    req.AutoHealOptIn,
			"auto_heal_permitted": tok.AllowAutoHeal,
		},
	})

	writeJSON(w, http.StatusCreated, protocol.EnrolResponse{
		ProtocolVersion:     protocol.ProtocolVersion,
		DeviceID:            deviceID,
		AgentToken:          agentToken,
		SigningPublicKeyB64: s.deps.Heal.SigningPublicKeyBase64(),
		PollIntervalSeconds: 300,
		AssignedRing:        ring,
		AutoHealPermitted:   tok.AllowAutoHeal,
	})
}

// clipName shortens what a stranger says its name is.
func clipName(s string) string {
	if r := []rune(s); len(r) > 64 {
		return string(r[:64]) + "…"
	}
	return s
}

// agentRequest finds the endpoint that sent a request. When it returns false, the answer has been sent.
func (s *Server) agentRequest(w http.ResponseWriter, r *http.Request) (*store.Device, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		writeError(w, http.StatusUnauthorized, "missing agent bearer token")
		return nil, false
	}
	dev, err := s.deps.Store.AuthenticateAgent(r.Context(), strings.TrimSpace(token))
	if errors.Is(err, store.ErrUnknownAgent) {
		writeError(w, http.StatusUnauthorized, err.Error())
		return nil, false
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "the endpoint could not be looked up; try again")
		return nil, false
	}
	return dev, true
}

// handleAgentEnrolment tells an agent whether its credential still works, without recording a check-in.
func (s *Server) handleAgentEnrolment(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.agentRequest(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, protocol.EnrolmentStatus{
		DeviceID:            dev.ID,
		SigningPublicKeyB64: s.deps.Heal.SigningPublicKeyBase64(),
		KeyEndorsements:     s.deps.Heal.KeyEndorsements(r.Context()),
	})
}

func (s *Server) handleAgentHeartbeat(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.agentRequest(w, r)
	if !ok {
		return
	}
	var req protocol.HeartbeatRequest
	_ = decodeJSON(r, &req)
	_ = s.deps.Store.RecordHeartbeat(r.Context(), dev.ID, req.AgentVersion, req.AutoHealOptIn)
	rotatedAt, _, _ := s.deps.Store.GetSetting(r.Context(), "signing_key_rotated_at")
	writeJSON(w, http.StatusOK, protocol.HeartbeatResponse{
		Status:              "ok",
		PendingTasks:        s.deps.Heal.PendingTaskCount(r.Context(), dev.ID),
		SigningPublicKeyB64: s.deps.Heal.SigningPublicKeyBase64(),
		KeyRotatedAt:        rotatedAt,
		KeyEndorsements:     s.deps.Heal.KeyEndorsements(r.Context()),
	})
}

func (s *Server) handleAgentTelemetry(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.agentRequest(w, r)
	if !ok {
		return
	}
	var snap protocol.TelemetrySnapshot
	if err := decodeJSON(r, &snap); err != nil {
		writeError(w, http.StatusBadRequest, "invalid telemetry snapshot")
		return
	}
	applySnapshot(dev, &snap, time.Now().UTC())
	if err := s.deps.Store.UpsertDevice(r.Context(), dev, ""); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	matched, err := s.deps.Vuln.EvaluateDevice(r.Context(), dev.ID)
	if err == nil {
		err = s.deps.Heal.VerifyRemediations(r.Context(), dev.ID)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "inventory was saved but could not be assessed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ingested",
		"device_id":        dev.ID,
		"matched_findings": matched,
	})
}

func (s *Server) handleAgentPollTasks(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.agentRequest(w, r)
	if !ok {
		return
	}
	tasks, err := s.deps.Heal.PollSignedTasksForDevice(r.Context(), dev.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks})
}

func (s *Server) handleAgentTaskResult(w http.ResponseWriter, r *http.Request) {
	dev, ok := s.agentRequest(w, r)
	if !ok {
		return
	}
	var req protocol.TaskResultRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid task result payload")
		return
	}
	req.TaskID = r.PathValue("id")
	req.DeviceID = dev.ID
	job, tickets, err := s.deps.Heal.RecordTaskResult(r.Context(), req)
	if errors.Is(err, heal.ErrResultRefused) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "task result could not be saved")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"job_status":  job.Status,
		"psa_tickets": len(tickets),
	})
}
