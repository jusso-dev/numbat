package attackpath

import (
	"bytes"
	"context"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func TestAnalyzeDiscoversMultiVectorAttackPathsChokePointsAndMarkdownBrief(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatalf("seed demo: %v", err)
	}
	ve := vuln.NewEngine(st)
	if _, err := ve.LoadBundledFeeds(ctx); err != nil {
		t.Fatalf("load feeds: %v", err)
	}
	if _, err := ve.EvaluateEstate(ctx); err != nil {
		t.Fatalf("evaluate estate: %v", err)
	}
	mc := m365.NewDemoConnector(st)
	snap, err := mc.Sync(ctx)
	if err != nil {
		t.Fatalf("sync m365: %v", err)
	}

	devices, _ := st.ListDevices(ctx, true)
	findings, _ := st.ListVulnFindings(ctx, "", "", "", false)
	scans, _ := st.ListScanRuns(ctx, "")

	res := Analyze(Input{
		OrganisationName: "Southern Cross Civic Services",
		Devices:          devices,
		Findings:         findings,
		Scans:            scans,
		M365:             snap,
	})

	if res.Summary.TotalPaths < 5 {
		t.Fatalf("expected >= 5 dynamically discovered attack paths on demo estate, got %d", res.Summary.TotalPaths)
	}
	if res.Summary.CriticalPaths < 2 {
		t.Fatalf("expected >= 2 critical attack paths, got %d", res.Summary.CriticalPaths)
	}
	if len(res.ChokePoints) < 3 {
		t.Fatalf("expected >= 3 ranked choke points, got %d", len(res.ChokePoints))
	}
	if res.Summary.TotalNodes < 8 || res.Summary.TotalEdges < 6 {
		t.Fatalf("expected rich security graph, got nodes=%d edges=%d", res.Summary.TotalNodes, res.Summary.TotalEdges)
	}

	// Verify multiple entry vectors are discovered (internet, email, webapp, endpoint, lan).
	vectors := map[string]bool{}
	for _, p := range res.Paths {
		vectors[p.EntryVector] = true
		if len(p.Nodes) < 2 || len(p.Edges) < 1 || len(p.BreakTheChain) < 1 {
			t.Fatalf("path %s missing graph or remediation data: %+v", p.ID, p)
		}
		if strings.TrimSpace(p.DefenderKQL) == "" {
			t.Fatalf("path %s missing per-path Defender KQL hunt", p.ID)
		}
	}
	for _, want := range []string{"internet", "email", "webapp", "endpoint", "lan", "cloud_identity"} {
		if !vectors[want] {
			t.Errorf("expected attack path vector %q to be discovered; saw %+v", want, vectors)
		}
	}
	foundByID := map[string]bool{}
	for _, p := range res.Paths {
		foundByID[p.ID] = true
	}
	for _, reqID := range []string{"AP-LAN-DB-CBR-APP-LNX01", "AP-CLOUD-ENTRA-TIER0", "AP-CLOUD-INTUNE-BYOD"} {
		if !foundByID[reqID] {
			t.Errorf("expected attack path %s to be discovered", reqID)
		}
	}

	md := RenderMarkdownBrief("Southern Cross Civic Services", res)
	if !strings.Contains(md, "## Fixes that break the most paths") || !strings.Contains(md, "How to break it:") || !strings.Contains(md, "ATT&CK techniques: T") || strings.Contains(md, "\u2014") {
		t.Fatalf("unexpected Markdown attack path brief:\n%s", md)
	}
	foundEntraConvergence := false
	for _, cj := range res.CrownJewels {
		if cj.Name == "Microsoft 365 and Entra ID" && cj.TotalPaths >= 2 && cj.CriticalPaths >= 2 {
			foundEntraConvergence = true
			break
		}
	}
	if !foundEntraConvergence {
		t.Fatalf("expected Microsoft 365 & Entra ID Tenant crown jewel convergence >= 2 critical paths, got %+v", res.CrownJewels)
	}

	// Verify What-If remediation simulation for top 2 choke points.
	topTwo := []string{res.ChokePoints[0].ID, res.ChokePoints[1].ID}
	sim := Simulate(res, topTwo)
	if sim.PathsBrokenCount < 2 {
		t.Fatalf("expected >= 2 broken paths from top 2 choke points, got %+v", sim)
	}
	if sim.After.TotalPaths >= sim.Before.TotalPaths {
		t.Fatalf("expected After.TotalPaths (%d) < Before.TotalPaths (%d)", sim.After.TotalPaths, sim.Before.TotalPaths)
	}
	if sim.After.AggregateExposureScore >= sim.Before.AggregateExposureScore {
		t.Fatalf("expected exposure score to drop after simulation: before=%d after=%d", sim.Before.AggregateExposureScore, sim.After.AggregateExposureScore)
	}

	// Simulating all choke points should sever every attack path and drop exposure to 0.
	allCPs := make([]string, 0, len(res.ChokePoints))
	for _, cp := range res.ChokePoints {
		allCPs = append(allCPs, cp.ID)
	}
	fullSim := Simulate(res, allCPs)
	if fullSim.After.TotalPaths != 0 || fullSim.After.AggregateExposureScore != 0 {
		t.Fatalf("expected full remediation simulation to clear all paths, got %+v", fullSim.After)
	}

	// Verify time-bound path suppression excludes suppressed path IDs while keeping them visible for auditors.
	suppressedID := res.Paths[0].ID
	supRes := Analyze(Input{
		OrganisationName:  "Southern Cross Civic Services",
		Devices:           devices,
		Findings:          findings,
		Scans:             scans,
		M365:              snap,
		SuppressedPathIDs: []string{suppressedID},
	})
	if supRes.Summary.TotalPaths != res.Summary.TotalPaths-1 {
		t.Fatalf("expected suppressed analysis to have %d active paths, got %d", res.Summary.TotalPaths-1, supRes.Summary.TotalPaths)
	}
	if supRes.Summary.SuppressedPathsCount != 1 || len(supRes.SuppressedPaths) != 1 || supRes.SuppressedPaths[0].ID != suppressedID {
		t.Fatalf("expected 1 suppressed path (%s), got count=%d items=%+v", suppressedID, supRes.Summary.SuppressedPathsCount, supRes.SuppressedPaths)
	}
	supMD := RenderMarkdownBrief("Southern Cross Civic Services", supRes)
	if !strings.Contains(supMD, "## Accepted for now") || !strings.Contains(supMD, suppressedID) {
		t.Fatalf("expected Markdown brief to list suppressed path %s for auditor transparency", suppressedID)
	}

	// Verify Greedy Weighted Set-Cover Remediation Optimiser monotonically cuts exposure without wasting steps.
	opt := ComputeOptimalRemediationPlan(res, 5, false)
	if len(opt.Steps) == 0 || opt.TotalPathsBroken < 5 || opt.EndingExposureScore >= opt.StartingExposureScore {
		t.Fatalf("unexpected optimal remediation plan: %+v", opt)
	}
	for i, st := range opt.Steps {
		if st.NewlyBrokenCount == 0 && i == len(opt.Steps)-1 {
			t.Fatalf("step %d broke 0 new paths (redundant fix selected)", i+1)
		}
		if i > 0 && st.ExposureScoreAfter > opt.Steps[i-1].ExposureScoreAfter {
			t.Fatalf("exposure score increased at step %d: %d > %d", i+1, st.ExposureScoreAfter, opt.Steps[i-1].ExposureScoreAfter)
		}
	}

	optAuto := ComputeOptimalRemediationPlan(res, 5, true)
	if len(optAuto.Steps) == 0 {
		t.Fatal("expected >= 1 Auto-Heal-only optimal remediation step")
	}
	for _, st := range optAuto.Steps {
		if !st.ChokePoint.Remediation.AutoHealReady {
			t.Fatalf("autoHealOnly plan included non-Auto-Heal choke point: %s", st.ChokePoint.ID)
		}
	}

	// Verify Vector 11: Shared Local Administrator Reuse lateral movement chain discovered across SYD-EXEC-LT04 & CBR-FIN-LT01.
	foundLAPS := false
	for _, p := range res.Paths {
		if strings.HasPrefix(p.ID, "AP-SHARED-ADMIN-") {
			foundLAPS = true
			if len(p.AffectedHosts) < 2 {
				t.Fatalf("expected >= 2 affected hosts on LAPS reuse path, got %+v", p.AffectedHosts)
			}
		}
	}
	if !foundLAPS {
		t.Fatal("expected Vector 11 AP-SHARED-ADMIN-* lateral movement path to be discovered on seeded estate")
	}

	// Verify Vector 12: End-of-Life software persistence + degraded Defender ASR discovered on SYD-EXEC-LT04.
	foundEOL := false
	for _, p := range res.Paths {
		if p.ID == "AP-EOL-SYD-EXEC-LT04" {
			foundEOL = true
			if len(p.BreakTheChain) < 2 {
				t.Fatalf("expected dual choke-point remediations (EOL uninstall + Defender ASR) on %s, got %+v", p.ID, p.BreakTheChain)
			}
		}
	}
	if !foundEOL {
		t.Fatal("expected Vector 12 AP-EOL-SYD-EXEC-LT04 End-of-Life + missing ASR path to be discovered on seeded estate")
	}

	// Verify Vector 13 (Entra Service Principal secret takeover).
	foundSPN := false
	for _, p := range res.Paths {
		if strings.HasPrefix(p.ID, "AP-CLOUD-SPN-") {
			foundSPN = true
		}
	}
	if !foundSPN {
		t.Fatal("expected Vector 13 AP-CLOUD-SPN-* Entra Service Principal static secret path to be discovered")
	}

	// Verify MITRE ATT&CK Navigator v4.5 Enterprise layer JSON export.
	navBytes, err := RenderATTACKNavigatorJSON("Southern Cross Civic Services", res)
	if err != nil {
		t.Fatalf("RenderATTACKNavigatorJSON failed: %v", err)
	}
	navStr := string(navBytes)
	if !strings.Contains(navStr, `"domain": "enterprise-attack"`) || !strings.Contains(navStr, `"layer": "4.5"`) || !strings.Contains(navStr, `"techniqueID": "T1190"`) {
		t.Fatalf("unexpected ATT&CK Navigator layer JSON:\n%s", navStr)
	}
	if strings.Contains(navStr, "\u2014") {
		t.Fatal("ATT&CK Navigator layer JSON must never contain em dashes")
	}

	// Verify customer-defined Crown-Jewel business tags dynamically boost attack path risk weighting.
	baseDevices := make([]store.Device, len(devices))
	copy(baseDevices, devices)
	for i := range baseDevices {
		baseDevices[i].Tags = nil
	}
	untaggedRes := Analyze(Input{
		OrganisationName: "Southern Cross Civic Services",
		Devices:          baseDevices,
		Findings:         findings,
		Scans:            scans,
		M365:             snap,
	})
	taggedDevices := make([]store.Device, len(baseDevices))
	copy(taggedDevices, baseDevices)
	for i := range taggedDevices {
		if taggedDevices[i].Hostname == "MEL-OPS-WS09" {
			taggedDevices[i].Tags = []string{"crown-jewel:scada-dispatch", "official-sensitive"}
		}
	}
	taggedRes := Analyze(Input{
		OrganisationName: "Southern Cross Civic Services",
		Devices:          taggedDevices,
		Findings:         findings,
		Scans:            scans,
		M365:             snap,
	})
	var untaggedScore, taggedScore int
	var taggedContextFound bool
	for _, p := range untaggedRes.Paths {
		for _, h := range p.AffectedHosts {
			if h == "MEL-OPS-WS09" {
				untaggedScore = p.RiskScore
				break
			}
		}
	}
	for _, p := range taggedRes.Paths {
		for _, h := range p.AffectedHosts {
			if h == "MEL-OPS-WS09" {
				taggedScore = p.RiskScore
				if strings.Contains(p.BusinessRisk, "scada-dispatch") {
					taggedContextFound = true
				}
				break
			}
		}
	}
	if taggedScore <= untaggedScore || !taggedContextFound {
		t.Fatalf("expected crown-jewel tag to raise MEL-OPS-WS09 path risk (%d -> %d) and annotate business context (found=%v)", untaggedScore, taggedScore, taggedContextFound)
	}

	// Verify Vectors 15-20 are discovered by default on demo estate.
	foundTLSWeb := false
	foundHWTrust := false
	foundLANDB := false
	foundAdminSprawl := false
	foundShadowLAN := false
	for _, p := range res.Paths {
		if strings.HasPrefix(p.ID, "AP-TLS-WEB-") {
			foundTLSWeb = true
		}
		if strings.HasPrefix(p.ID, "AP-HW-TRUST-") {
			foundHWTrust = true
		}
		if strings.HasPrefix(p.ID, "AP-LAN-DB-") {
			foundLANDB = true
		}
		if strings.HasPrefix(p.ID, "AP-ADMIN-SPRAWL-") {
			foundAdminSprawl = true
		}
		if strings.HasPrefix(p.ID, "AP-SHADOW-LAN-") {
			foundShadowLAN = true
		}
	}
	if !foundTLSWeb {
		t.Fatal("expected Vector 15 (AP-TLS-WEB-*) perimeter TLS & web header hijack path to be discovered on demo estate")
	}
	if !foundHWTrust {
		t.Fatal("expected Vector 16 (AP-HW-TRUST-*) hardware root-of-trust path to be discovered on SYD-EXEC-LT04")
	}
	if !foundLANDB {
		t.Fatal("expected Vector 17 (AP-LAN-DB-*) exposed all-interfaces PostgreSQL socket path to be discovered on CBR-APP-LNX01")
	}
	if !foundAdminSprawl {
		t.Fatal("expected Vector 18 (AP-ADMIN-SPRAWL-*) standing local admin sprawl path to be discovered on demo estate")
	}
	if !foundShadowLAN {
		t.Fatal("expected Vector 19 (AP-SHADOW-LAN-*) unmanaged Shadow-IT LAN asset path to be discovered on demo estate")
	}

	// Verify Vector 16b (Stale Critical Agent Telemetry Blind Spot > 24h) triggers deterministically.
	staleDevices := make([]store.Device, len(devices))
	copy(staleDevices, devices)
	staleDevices[0].LastSeenAt = staleDevices[0].LastSeenAt.Add(-48 * time.Hour)
	staleRes := Analyze(Input{
		OrganisationName: "Southern Cross Civic Services",
		Devices:          staleDevices,
		Findings:         findings,
		Scans:            scans,
		M365:             snap,
	})
	foundStale := false
	for _, p := range staleRes.Paths {
		if strings.HasPrefix(p.ID, "AP-STALE-AGENT-") {
			foundStale = true
			break
		}
	}
	if !foundStale {
		t.Fatal("expected Vector 16b (AP-STALE-AGENT-*) stale critical agent blind spot path when heartbeat lags > 24h")
	}

	// Verify Attack Path Policy toggles cleanly gate optional detectors (Vectors 11-22).
	foundAitM := false
	foundRansomwareCFA := false
	for _, p := range res.Paths {
		if p.ID == "AP-ENTRA-AITM-SESSION-HIJACK" {
			foundAitM = true
		}
		if strings.HasPrefix(p.ID, "AP-RANSOMWARE-CFA-") {
			foundRansomwareCFA = true
		}
	}
	if !foundAitM {
		t.Fatal("expected Vector 21 (AP-ENTRA-AITM-SESSION-HIJACK) AiTM session hijack path on demo estate")
	}
	if !foundRansomwareCFA {
		t.Fatal("expected Vector 22 (AP-RANSOMWARE-CFA-*) anti-ransomware blind spot path on demo estate")
	}

	tunedPolicy := &Policy{
		IncludeLAPSReusePaths:           false,
		IncludeEOLPaths:                 false,
		IncludeSPNPaths:                 false,
		IncludeOSPatchSLAPaths:          false,
		IncludeTLSWebPaths:              false,
		IncludeHardwareStalePaths:       false,
		IncludeLANDBPaths:               false,
		IncludeAdminSprawlPaths:         false,
		IncludeShadowLANPaths:           false,
		IncludeIntuneDriftPaths:         false,
		IncludeAitMMFAPaths:             false,
		IncludeRansomwareBlindSpotPaths: false,
		CrownJewelTagBonus:              0,
		MinRiskAlertThreshold:           90,
	}
	tunedRes := Analyze(Input{
		OrganisationName: "Southern Cross Civic Services",
		Devices:          staleDevices,
		Findings:         findings,
		Scans:            scans,
		M365:             snap,
		Policy:           tunedPolicy,
	})
	for _, p := range tunedRes.Paths {
		if strings.HasPrefix(p.ID, "AP-EOL-") || strings.HasPrefix(p.ID, "AP-SHARED-ADMIN-") || strings.HasPrefix(p.ID, "AP-CLOUD-SPN-") || strings.HasPrefix(p.ID, "AP-OS-PATCH-SLA-") || strings.HasPrefix(p.ID, "AP-TLS-WEB-") || strings.HasPrefix(p.ID, "AP-HW-TRUST-") || strings.HasPrefix(p.ID, "AP-STALE-AGENT-") || strings.HasPrefix(p.ID, "AP-LAN-DB-") || strings.HasPrefix(p.ID, "AP-ADMIN-SPRAWL-") || strings.HasPrefix(p.ID, "AP-SHADOW-LAN-") || strings.HasPrefix(p.ID, "AP-INTUNE-DRIFT-") || strings.HasPrefix(p.ID, "AP-ENTRA-AITM-") || strings.HasPrefix(p.ID, "AP-RANSOMWARE-CFA-") {
			t.Fatalf("expected disabled policy vector path %s to be omitted", p.ID)
		}
	}
	if tunedRes.Summary.TotalPaths >= res.Summary.TotalPaths {
		t.Fatalf("expected tuned policy to yield fewer paths (%d < %d)", tunedRes.Summary.TotalPaths, res.Summary.TotalPaths)
	}

	// Verify Azure DevOps Boards and Jira CSV work-item backlog exports.
	optPlan := ComputeOptimalRemediationPlan(res, 3, false)
	optSim := Simulate(res, optPlan.SelectedChokePointIDs)
	adoCSV, err := RenderWorkItemsCSV("ado", res, optSim)
	if err != nil {
		t.Fatalf("RenderWorkItemsCSV ado: %v", err)
	}
	if strings.Contains(string(adoCSV), "\u2014") {
		t.Fatal("Azure DevOps work items CSV must not contain em dashes")
	}
	adoRows, err := csv.NewReader(bytes.NewReader(adoCSV)).ReadAll()
	if err != nil || len(adoRows) < 2 || adoRows[0][0] != "Work Item Type" {
		t.Fatalf("unexpected Azure DevOps CSV rows (err=%v): %+v", err, adoRows)
	}
	jiraCSV, err := RenderWorkItemsCSV("jira", res, optSim)
	if err != nil {
		t.Fatalf("RenderWorkItemsCSV jira: %v", err)
	}
	jiraRows, err := csv.NewReader(bytes.NewReader(jiraCSV)).ReadAll()
	if err != nil || len(jiraRows) < 2 || jiraRows[0][0] != "Summary" {
		t.Fatalf("unexpected Jira CSV rows (err=%v): %+v", err, jiraRows)
	}
}
