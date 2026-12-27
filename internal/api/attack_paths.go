package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/scanner"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func (s *Server) loadAttackPathPolicy(ctx context.Context) attackpath.Policy {
	raw, ok, err := s.deps.Store.GetSetting(ctx, "attack_path_policy_json")
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return attackpath.DefaultPolicy()
	}
	pol := attackpath.DefaultPolicy()
	if err := json.Unmarshal([]byte(raw), &pol); err != nil {
		return attackpath.DefaultPolicy()
	}
	return attackpath.NormalizePolicy(&pol)
}

func (s *Server) computeAttackPathAnalysis(ctx context.Context) (*attackpath.AnalysisResult, error) {
	orgName, _, _ := s.deps.Store.GetSetting(ctx, "organisation_name")
	devices, err := s.deps.Store.ListDevices(ctx, true)
	if err != nil {
		return nil, err
	}
	findings, err := s.deps.Store.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false)
	if err != nil {
		return nil, err
	}
	scans, err := s.deps.Store.LatestScanRuns(ctx)
	if err != nil {
		return nil, err
	}
	m365Snap, _ := s.deps.M365.Latest(ctx)
	cloudServices, err := s.deps.Cloud.Connected(ctx)
	if err != nil {
		return nil, err
	}
	suppressions, _ := s.deps.Store.ListAttackPathSuppressions(ctx)
	activeSuppressed := make([]string, 0, len(suppressions))
	for _, sup := range suppressions {
		if !sup.Expired {
			activeSuppressed = append(activeSuppressed, sup.PathID)
		}
	}
	pol := s.loadAttackPathPolicy(ctx)

	return attackpath.Analyze(attackpath.Input{
		OrganisationName:  orgName,
		Devices:           devices,
		Findings:          findings,
		Scans:             scans,
		M365:              m365Snap,
		Cloud:             cloudServices,
		SuppressedPathIDs: activeSuppressed,
		Policy:            &pol,
	}), nil
}

// handleAttackPathHosts says how many paths go through each host and each CVE, for pages that only need that.
func (s *Server) handleAttackPathHosts(w http.ResponseWriter, r *http.Request) {
	analysis, err := s.analysis(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "attack paths could not be worked out")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": analysis.HostExposures, "cves": analysis.CVEPaths()})
}

// pageLimit reads ?limit=, keeping it between 1 and most.
func pageLimit(r *http.Request, usual, most int) int {
	n, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil || n < 1 {
		return usual
	}
	return min(n, most)
}

func (s *Server) handleGetAttackPaths(w http.ResponseWriter, r *http.Request) {
	analysis, err := s.analysis(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	history, _ := s.deps.Store.ListAttackPathScans(r.Context(), 10)
	profiles, _ := s.deps.Store.ListAttackPathProfiles(r.Context())
	suppressions, _ := s.deps.Store.ListAttackPathSuppressions(r.Context())
	assignments, _ := s.deps.Store.ListAttackPathAssignments(r.Context())
	pol := s.loadAttackPathPolicy(r.Context())
	assigned := make(map[string]bool, len(assignments))
	for _, a := range assignments {
		assigned[a.PathID] = true // whoever has work to do has to be able to see it
	}
	view, matched := analysis.View(r.URL.Query().Get("q"), pageLimit(r, 200, 1000), assigned)
	writeJSON(w, http.StatusOK, map[string]any{
		"analysis":     view,
		"matched":      matched,
		"history":      history,
		"profiles":     profiles,
		"suppressions": suppressions,
		"assignments":  assignments,
		"policy":       pol,
	})
}

func (s *Server) handleExportAttackPathRunbook(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	pathID := strings.TrimSpace(r.PathValue("pathId"))
	if pathID == "" {
		writeError(w, http.StatusBadRequest, "pathId is required")
		return
	}
	analysis, err := s.analysis(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var matched *attackpath.DiscoveredPath
	for i := range analysis.Paths {
		if strings.EqualFold(analysis.Paths[i].ID, pathID) {
			matched = &analysis.Paths[i]
			break
		}
	}
	if matched == nil {
		for i := range analysis.SuppressedPaths {
			if strings.EqualFold(analysis.SuppressedPaths[i].ID, pathID) {
				matched = &analysis.SuppressedPaths[i]
				break
			}
		}
	}
	if matched == nil {
		writeError(w, http.StatusNotFound, "attack path not found")
		return
	}
	orgName, _, _ := s.deps.Store.GetSetting(ctx, "organisation_name")
	assignments, _ := s.deps.Store.ListAttackPathAssignments(ctx)
	var asgn *store.AttackPathAssignment
	for i := range assignments {
		if strings.EqualFold(assignments[i].PathID, matched.ID) {
			asgn = &assignments[i]
			break
		}
	}
	md := attackpath.RenderRunbook(orgName, matched, asgn)
	p, _ := auth.PrincipalFromContext(ctx)
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.runbook.exported",
		ResourceType: "attack_path",
		ResourceID:   matched.ID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
	})
	safeFile := strings.ToLower(strings.Map(func(ch rune) rune {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' {
			return ch
		}
		return '-'
	}, matched.ID))
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"numbat-runbook-%s.md\"", safeFile))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(md))
}

func (s *Server) handleScanAttackPaths(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)

	var body struct {
		ExternalTarget  string `json:"external_target"`
		LANCIDR         string `json:"lan_cidr"`
		OWASPURL        string `json:"owasp_url"`
		SkipDNS         bool   `json:"skip_dns"`
		ReEvaluateVulns *bool  `json:"re_evaluate_vulns"`
		SyncM365        bool   `json:"sync_m365"`
	}
	_ = decodeJSON(r, &body)

	targets := []string{"estate_endpoints", "cve_kev_artex_graph"}
	scanWarnings := []string{}
	scansExecuted := 0

	// 1. Scans that were asked for as part of this
	for _, scan := range []scanner.Request{
		{Kind: "external", Target: strings.TrimSpace(body.ExternalTarget), SkipDNS: body.SkipDNS},
		{Kind: "lan", Target: strings.TrimSpace(body.LANCIDR)},
		{Kind: "owasp", Target: strings.TrimSpace(body.OWASPURL)},
	} {
		if scan.Target == "" {
			continue
		}
		targets = append(targets, scan.Kind+":"+scan.Target)
		if _, _, err := scanner.Perform(ctx, s.deps.Store, scan); err != nil {
			scanWarnings = append(scanWarnings, fmt.Sprintf("%s was not scanned: %v", scan.Target, err))
			continue
		}
		scansExecuted++
	}

	// 4. Re-evaluate endpoint vulnerabilities against sovereign CVE/KEV/EPSS/ARTEX cache
	if body.ReEvaluateVulns == nil || *body.ReEvaluateVulns {
		_, _ = s.deps.Vuln.EvaluateEstate(ctx)
	}

	// 5. Optional Microsoft 365 / Entra ID posture refresh
	if p, _ := auth.PrincipalFromContext(ctx); body.SyncM365 && !auth.HasPermission(p.Role, auth.PermM365Sync) {
		targets = append(targets, "m365_entra_graph (you cannot read Microsoft 365 again)")
	} else if body.SyncM365 {
		if _, err := s.deps.M365.Sync(ctx); err != nil {
			targets = append(targets, "m365_entra_graph (failed)")
		} else {
			targets = append(targets, "m365_entra_graph")
		}
	}

	// Load prior scan to compute Attack Path diff (new vs broken chains).
	prevHistory, _ := s.deps.Store.ListAttackPathScans(ctx, 1)
	prevIDs := map[string]bool{}
	if len(prevHistory) > 0 {
		for _, id := range prevHistory[0].PathIDs {
			prevIDs[id] = true
		}
	}

	analysis, err := s.analysis(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	currentIDs := make([]string, 0, len(analysis.Paths))
	curMap := map[string]bool{}
	newPaths := []string{}
	newCriticalCount := 0
	for _, ap := range analysis.Paths {
		currentIDs = append(currentIDs, ap.ID)
		curMap[ap.ID] = true
		if len(prevHistory) > 0 && !prevIDs[ap.ID] {
			newPaths = append(newPaths, ap.ID)
			if ap.Severity == "critical" {
				newCriticalCount++
			}
		}
	}
	brokenPaths := []string{}
	for id := range prevIDs {
		if !curMap[id] {
			brokenPaths = append(brokenPaths, id)
		}
	}

	rec := &store.AttackPathScanRecord{
		TriggeredBy:      p.Email,
		Targets:          targets,
		TotalPaths:       analysis.Summary.TotalPaths,
		CriticalPaths:    analysis.Summary.CriticalPaths,
		HighPaths:        analysis.Summary.HighPaths,
		ChokePointsCount: analysis.Summary.TopChokePointsCount,
		ExposureScore:    analysis.Summary.AggregateExposureScore,
		PathIDs:          currentIDs,
		CreatedAt:        time.Now().UTC(),
	}
	_ = s.deps.Store.SaveAttackPathScan(ctx, rec)

	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.scan.completed",
		ResourceType: "attack_path_scan",
		ResourceID:   rec.ID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"targets":        targets,
			"scans_executed": scansExecuted,
			"total_paths":    analysis.Summary.TotalPaths,
			"critical_paths": analysis.Summary.CriticalPaths,
			"exposure_score": analysis.Summary.AggregateExposureScore,
			"new_paths":      len(newPaths),
			"broken_paths":   len(brokenPaths),
		},
	})

	if newCriticalCount > 0 {
		_, _ = s.alertDispatcher().Dispatch(ctx, notify.NewCriticalPaths(newCriticalCount, analysis.Summary.CriticalPaths, analysis.Summary.TotalPaths, "a check that "+p.Email+" ran"))
	}

	history, _ := s.deps.Store.ListAttackPathScans(ctx, 10)
	writeJSON(w, http.StatusCreated, map[string]any{
		"scan_record":    rec,
		"analysis":       analysis,
		"history":        history,
		"scans_executed": scansExecuted,
		"warnings":       scanWarnings,
		"diff": map[string]any{
			"new_path_ids":    newPaths,
			"broken_path_ids": brokenPaths,
		},
	})
}

func (s *Server) handleExportAttackPaths(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "markdown"
	}
	analysis, err := s.analysis(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	orgName, _, _ := s.deps.Store.GetSetting(ctx, "organisation_name")
	p, _ := auth.PrincipalFromContext(ctx)
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.exported",
		ResourceType: "attack_paths",
		ResourceID:   format,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details:      map[string]any{"format": format, "total_paths": analysis.Summary.TotalPaths},
	})

	switch format {
	case "json":
		raw, _ := json.MarshalIndent(analysis, "", "  ")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="numbat-attack-paths.json"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	case "html", "board":
		htmlDoc, err := attackpath.RenderBrief(orgName, analysis)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "the summary could not be made")
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="numbat-attack-paths-summary.html"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(htmlDoc))
		return
	case "navigator", "mitre":
		raw, err := attackpath.RenderATTACKNavigatorJSON(orgName, analysis)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="numbat-attack-navigator.json"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	case "sarif":
		raw, err := attackpath.RenderSARIF(orgName, analysis)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="numbat-attack-paths.sarif.json"`)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(raw)
		return
	}

	md := attackpath.RenderMarkdownBrief(orgName, analysis)
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="numbat-attack-paths.md"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(md))
}

func (s *Server) handleSimulateAttackPaths(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ChokePointIDs []string `json:"choke_point_ids"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid simulation payload")
		return
	}
	analysis, err := s.analysis(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sim := attackpath.Simulate(analysis, body.ChokePointIDs)
	writeJSON(w, http.StatusOK, map[string]any{
		"simulation": sim,
	})
}

func (s *Server) handleListAttackPathProfiles(w http.ResponseWriter, r *http.Request) {
	profiles, err := s.deps.Store.ListAttackPathProfiles(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": profiles})
}

func (s *Server) handleSaveAttackPathProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)
	var body struct {
		ID               string `json:"id"`
		Name             string `json:"name"`
		Description      string `json:"description"`
		ExternalTarget   string `json:"external_target"`
		LANCIDR          string `json:"lan_cidr"`
		OWASPURL         string `json:"owasp_url"`
		SkipDNS          bool   `json:"skip_dns"`
		SyncM365         bool   `json:"sync_m365"`
		AutoRun          bool   `json:"auto_run"`
		IntervalHours    int    `json:"interval_hours"`
		MaxExposureScore int    `json:"max_exposure_score"`
		MaxCriticalPaths int    `json:"max_critical_paths"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid attack path profile payload")
		return
	}
	if body.SyncM365 && !auth.HasPermission(p.Role, auth.PermM365Sync) {
		writeError(w, http.StatusForbidden, "your role cannot read Microsoft 365 again, so a scan that does cannot be saved")
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeError(w, http.StatusBadRequest, "profile name is required")
		return
	}
	interval := body.IntervalHours
	if interval <= 0 {
		interval = 24
	}
	maxExp := body.MaxExposureScore
	if maxExp < 0 {
		maxExp = 0
	} else if maxExp > 100 {
		maxExp = 100
	}
	maxCrit := body.MaxCriticalPaths
	if maxCrit < 0 {
		maxCrit = 0
	}
	prof := &store.AttackPathProfile{
		ID:               strings.TrimSpace(body.ID),
		Name:             strings.TrimSpace(body.Name),
		Description:      strings.TrimSpace(body.Description),
		ExternalTarget:   strings.TrimSpace(body.ExternalTarget),
		LANCIDR:          strings.TrimSpace(body.LANCIDR),
		OWASPURL:         strings.TrimSpace(body.OWASPURL),
		SkipDNS:          body.SkipDNS,
		SyncM365:         body.SyncM365,
		AutoRun:          body.AutoRun,
		IntervalHours:    interval,
		MaxExposureScore: maxExp,
		MaxCriticalPaths: maxCrit,
		CreatedBy:        p.Email,
		CreatedAt:        time.Now().UTC(),
	}
	if err := s.deps.Store.UpsertAttackPathProfile(ctx, prof); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.profile.saved",
		ResourceType: "attack_path_profile",
		ResourceID:   prof.ID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"name":               prof.Name,
			"max_exposure_score": prof.MaxExposureScore,
			"max_critical_paths": prof.MaxCriticalPaths,
		},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"profile": prof})
}

func (s *Server) handleDeleteAttackPathProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.deps.Store.DeleteAttackPathProfile(r.Context(), id); err != nil {
		writeError(w, http.StatusNotFound, "attack path profile not found")
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.profile.deleted",
		ResourceType: "attack_path_profile",
		ResourceID:   id,
		Outcome:      "success",
		IPAddress:    clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handleListAttackPathSuppressions(w http.ResponseWriter, r *http.Request) {
	sups, err := s.deps.Store.ListAttackPathSuppressions(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"suppressions": sups})
}

func (s *Server) handleCreateAttackPathSuppression(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)
	var body struct {
		PathID              string `json:"path_id"`
		PathTitle           string `json:"path_title"`
		Reason              string `json:"reason"`
		CompensatingControl string `json:"compensating_control"`
		TTLDays             int    `json:"ttl_days"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid attack path suppression payload")
		return
	}
	body.PathID = strings.TrimSpace(body.PathID)
	body.Reason = strings.TrimSpace(body.Reason)
	if body.PathID == "" || body.Reason == "" {
		writeError(w, http.StatusBadRequest, "path_id and reason are required")
		return
	}
	if body.TTLDays <= 0 || body.TTLDays > 365 {
		body.TTLDays = 30
	}
	sup := &store.AttackPathSuppression{
		PathID:              body.PathID,
		PathTitle:           strings.TrimSpace(body.PathTitle),
		Reason:              body.Reason,
		CompensatingControl: strings.TrimSpace(body.CompensatingControl),
		ApprovedBy:          p.Email,
		ExpiresAt:           time.Now().UTC().Add(time.Duration(body.TTLDays) * 24 * time.Hour),
		CreatedAt:           time.Now().UTC(),
	}
	if err := s.deps.Store.CreateAttackPathSuppression(ctx, sup); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.suppression.created",
		ResourceType: "attack_path_suppression",
		ResourceID:   sup.ID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"path_id":              sup.PathID,
			"reason":               sup.Reason,
			"compensating_control": sup.CompensatingControl,
			"expires_at":           sup.ExpiresAt.Format(time.RFC3339),
		},
	})
	writeJSON(w, http.StatusCreated, map[string]any{"suppression": sup})
}

func (s *Server) handleDeleteAttackPathSuppression(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if err := s.deps.Store.DeleteAttackPathSuppression(ctx, id); err != nil {
		writeError(w, http.StatusNotFound, "attack path suppression not found")
		return
	}
	p, _ := auth.PrincipalFromContext(ctx)
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.suppression.deleted",
		ResourceType: "attack_path_suppression",
		ResourceID:   id,
		Outcome:      "success",
		IPAddress:    clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}

func (s *Server) handlePlanAttackPathRemediations(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)

	var body struct {
		ChokePointIDs []string `json:"choke_point_ids"`
		DryRun        *bool    `json:"dry_run"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid remediation plan payload")
		return
	}
	if len(body.ChokePointIDs) == 0 {
		writeError(w, http.StatusBadRequest, "select at least one choke point to stage remediations")
		return
	}
	dryRun := true
	if body.DryRun != nil {
		dryRun = *body.DryRun
	}
	if !dryRun && !auth.HasPermission(p.Role, auth.PermHealRequest) {
		writeError(w, http.StatusForbidden, "role lacks permission to request live approval-gated Auto-Heal jobs")
		return
	}

	analysis, err := s.analysis(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	wanted := map[string]bool{}
	for _, id := range body.ChokePointIDs {
		wanted[strings.TrimSpace(id)] = true
	}

	createdJobs := make([]*store.HealJob, 0)
	manualActions := make([]attackpath.RemediationAction, 0)
	warnings := make([]string, 0)

	for _, cp := range analysis.ChokePoints {
		if !wanted[cp.ID] {
			continue
		}
		rem := cp.Remediation
		if !rem.AutoHealReady {
			manualActions = append(manualActions, rem)
			continue
		}
		in := heal.CreateJobInput{
			Title:                    rem.Title,
			ActionType:               protocol.HealActionType(rem.ActionType),
			PackageID:                rem.WingetID,
			PackageName:              rem.PackageName,
			TargetVersion:            rem.TargetVersion,
			BenchmarkFixID:           rem.BenchmarkFixID,
			CVEID:                    rem.CVEID,
			TargetRings:              []protocol.RolloutRing{protocol.RingCanary, protocol.RingPilot, protocol.RingBroad},
			DryRun:                   dryRun,
			RespectMaintenanceWindow: true,
			FailureThresholdPct:      25,
		}
		if rem.TargetDeviceID != "" {
			in.DeviceIDs = []string{rem.TargetDeviceID}
		}
		job, err := s.deps.Heal.CreateJob(ctx, p, in)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", rem.Title, err))
			continue
		}
		createdJobs = append(createdJobs, job)
	}

	sim := attackpath.Simulate(analysis, body.ChokePointIDs)
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.batch_plan.created",
		ResourceType: "attack_path_remediation_plan",
		ResourceID:   fmt.Sprintf("batch-%d", len(createdJobs)),
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"choke_point_ids": body.ChokePointIDs,
			"dry_run":         dryRun,
			"created_jobs":    len(createdJobs),
			"manual_actions":  len(manualActions),
			"paths_broken":    sim.PathsBrokenCount,
		},
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"created_jobs":   createdJobs,
		"manual_actions": manualActions,
		"warnings":       warnings,
		"simulation":     sim,
		"dry_run":        dryRun,
	})
}

func (s *Server) handleOptimizeAttackPaths(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Budget       int  `json:"budget"`
		AutoHealOnly bool `json:"auto_heal_only"`
	}
	_ = decodeJSON(r, &body)
	if body.Budget <= 0 || body.Budget > 25 {
		body.Budget = 5
	}
	analysis, err := s.analysis(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	plan := attackpath.ComputeOptimalRemediationPlan(analysis, body.Budget, body.AutoHealOnly)
	sim := attackpath.Simulate(analysis, plan.SelectedChokePointIDs)
	writeJSON(w, http.StatusOK, map[string]any{
		"plan":       plan,
		"simulation": sim,
	})
}

func (s *Server) handleExportCABPack(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)
	var body struct {
		ChokePointIDs []string `json:"choke_point_ids"`
	}
	if err := decodeJSON(r, &body); err != nil || len(body.ChokePointIDs) == 0 {
		writeError(w, http.StatusBadRequest, "select at least one choke point to generate a CAB Change Pack")
		return
	}
	analysis, err := s.analysis(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sim := attackpath.Simulate(analysis, body.ChokePointIDs)
	orgName, _, _ := s.deps.Store.GetSetting(ctx, "organisation_name")
	md := attackpath.RenderChangeRequest(orgName, p.Email, analysis, sim)

	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.cab_pack.exported",
		ResourceType: "cab_change_pack",
		ResourceID:   fmt.Sprintf("chokes-%d", len(body.ChokePointIDs)),
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"choke_point_ids": body.ChokePointIDs,
			"paths_broken":    sim.PathsBrokenCount,
		},
	})

	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="numbat-change-request.md"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(md))
}

func (s *Server) handleExportWorkItemsCSV(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)
	var body struct {
		ChokePointIDs []string `json:"choke_point_ids"`
		Target        string   `json:"target"` // ado or jira
	}
	if err := decodeJSON(r, &body); err != nil || len(body.ChokePointIDs) == 0 {
		writeError(w, http.StatusBadRequest, "choose at least one fix")
		return
	}
	target := strings.ToLower(strings.TrimSpace(body.Target))
	if target == "" {
		target = strings.ToLower(strings.TrimSpace(r.URL.Query().Get("target")))
	}
	if target != "jira" {
		target = "ado"
	}

	analysis, err := s.analysis(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sim := attackpath.Simulate(analysis, body.ChokePointIDs)
	csvBytes, err := attackpath.RenderWorkItemsCSV(target, analysis, sim)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.work_items.exported",
		ResourceType: "attack_path_work_items",
		ResourceID:   target,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"target":         target,
			"choke_points":   len(body.ChokePointIDs),
			"paths_broken":   sim.PathsBrokenCount,
			"exposure_delta": sim.ExposureReductionPoints,
		},
	})

	filename := fmt.Sprintf("numbat-attack-path-work-items-%s.csv", target)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(csvBytes)
}

func (s *Server) handleUpsertAttackPathAssignment(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)
	var body struct {
		PathID     string `json:"path_id"`
		OwnerEmail string `json:"owner_email"`
		Status     string `json:"status"`
		SLADays    int    `json:"sla_days"`
		Notes      string `json:"notes"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid assignment payload")
		return
	}
	body.PathID = strings.TrimSpace(body.PathID)
	body.OwnerEmail = strings.TrimSpace(body.OwnerEmail)
	if body.PathID == "" || body.OwnerEmail == "" {
		writeError(w, http.StatusBadRequest, "path_id and owner_email are required")
		return
	}
	switch body.Status {
	case "", "open", "investigating", "remediating", "verified":
		if body.Status == "" {
			body.Status = "investigating"
		}
	default:
		writeError(w, http.StatusBadRequest, "status must be open, investigating, remediating, or verified")
		return
	}
	if body.SLADays <= 0 || body.SLADays > 365 {
		body.SLADays = 2
	}
	a := &store.AttackPathAssignment{
		PathID:     body.PathID,
		OwnerEmail: body.OwnerEmail,
		Status:     body.Status,
		DueAt:      time.Now().UTC().Add(time.Duration(body.SLADays) * 24 * time.Hour),
		Notes:      strings.TrimSpace(body.Notes),
		UpdatedBy:  p.Email,
	}
	if err := s.deps.Store.UpsertAttackPathAssignment(ctx, a); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.assignment.updated",
		ResourceType: "attack_path_assignment",
		ResourceID:   a.PathID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"owner_email": a.OwnerEmail,
			"status":      a.Status,
			"due_at":      a.DueAt.Format(time.RFC3339),
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{"assignment": a})
}

func (s *Server) handleBulkUpsertAttackPathAssignments(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)
	var body struct {
		PathIDs    []string `json:"path_ids"`
		OwnerEmail string   `json:"owner_email"`
		Status     string   `json:"status"`
		SLADays    int      `json:"sla_days"`
		Notes      string   `json:"notes"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid bulk assignment payload")
		return
	}
	body.OwnerEmail = strings.TrimSpace(body.OwnerEmail)
	if len(body.PathIDs) == 0 || body.OwnerEmail == "" {
		writeError(w, http.StatusBadRequest, "path_ids and owner_email are required")
		return
	}
	if len(body.PathIDs) > 100 {
		writeError(w, http.StatusBadRequest, "bulk assignment is limited to 100 attack paths per request")
		return
	}
	switch body.Status {
	case "", "open", "investigating", "remediating", "verified":
		if body.Status == "" {
			body.Status = "remediating"
		}
	default:
		writeError(w, http.StatusBadRequest, "status must be open, investigating, remediating, or verified")
		return
	}
	if body.SLADays <= 0 || body.SLADays > 365 {
		body.SLADays = 2
	}
	dueAt := time.Now().UTC().Add(time.Duration(body.SLADays) * 24 * time.Hour)
	notes := strings.TrimSpace(body.Notes)
	seen := make(map[string]bool, len(body.PathIDs))
	saved := make([]store.AttackPathAssignment, 0, len(body.PathIDs))
	for _, rawID := range body.PathIDs {
		pid := strings.TrimSpace(rawID)
		if pid == "" || seen[pid] {
			continue
		}
		seen[pid] = true
		a := &store.AttackPathAssignment{
			PathID:     pid,
			OwnerEmail: body.OwnerEmail,
			Status:     body.Status,
			DueAt:      dueAt,
			Notes:      notes,
			UpdatedBy:  p.Email,
		}
		if err := s.deps.Store.UpsertAttackPathAssignment(ctx, a); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		saved = append(saved, *a)
	}
	if len(saved) == 0 {
		writeError(w, http.StatusBadRequest, "at least one valid path_id is required")
		return
	}
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.assignments.bulk_updated",
		ResourceType: "attack_path_assignment",
		ResourceID:   fmt.Sprintf("bulk:%d", len(saved)),
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"updated_count": len(saved),
			"owner_email":   body.OwnerEmail,
			"status":        body.Status,
			"sla_days":      body.SLADays,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"updated_count": len(saved),
		"assignments":   saved,
	})
}

func (s *Server) handleDeleteAttackPathAssignment(w http.ResponseWriter, r *http.Request) {
	pathID := strings.TrimSpace(r.PathValue("pathId"))
	if err := s.deps.Store.DeleteAttackPathAssignment(r.Context(), pathID); err != nil {
		writeError(w, http.StatusNotFound, "attack path assignment not found")
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.assignment.cleared",
		ResourceType: "attack_path_assignment",
		ResourceID:   pathID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": pathID})
}

func (s *Server) handleGetAttackPathPolicy(w http.ResponseWriter, r *http.Request) {
	pol := s.loadAttackPathPolicy(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"policy": pol})
}

func (s *Server) handleUpdateAttackPathPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, _ := auth.PrincipalFromContext(ctx)
	body := attackpath.DefaultPolicy()
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid attack path policy payload")
		return
	}
	pol := attackpath.NormalizePolicy(&body)
	raw, _ := json.Marshal(pol)
	if err := s.deps.Store.SetSetting(ctx, "attack_path_policy_json", string(raw)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "attack_paths.policy.updated",
		ResourceType: "attack_path_policy",
		ResourceID:   "tenant-default",
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"include_laps_reuse_paths":           pol.IncludeLAPSReusePaths,
			"include_eol_paths":                  pol.IncludeEOLPaths,
			"include_spn_paths":                  pol.IncludeSPNPaths,
			"include_os_patch_sla_paths":         pol.IncludeOSPatchSLAPaths,
			"include_tls_web_paths":              pol.IncludeTLSWebPaths,
			"include_hardware_stale_paths":       pol.IncludeHardwareStalePaths,
			"include_lan_db_paths":               pol.IncludeLANDBPaths,
			"include_admin_sprawl_paths":         pol.IncludeAdminSprawlPaths,
			"include_shadow_lan_paths":           pol.IncludeShadowLANPaths,
			"include_intune_drift_paths":         pol.IncludeIntuneDriftPaths,
			"include_aitm_mfa_paths":             pol.IncludeAitMMFAPaths,
			"include_ransomware_blindspot_paths": pol.IncludeRansomwareBlindSpotPaths,
			"crown_jewel_tag_bonus":              pol.CrownJewelTagBonus,
			"min_risk_alert_threshold":           pol.MinRiskAlertThreshold,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{"policy": pol})
}
