package attackpath

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAttackPathEdgeCaseResilienceAndEmptyEstateExporters(t *testing.T) {
	// 1. Completely empty estate (zero devices, zero findings, zero scans, nil M365) must never panic.
	empty := Analyze(Input{OrganisationName: "Sovereign Empty Tenant"})
	if empty == nil || empty.Summary.TotalPaths != 0 || empty.Summary.AggregateExposureScore != 0 {
		t.Fatalf("expected clean zero-path analysis on empty estate, got %+v", empty)
	}

	// 2. Policy with all optional Vectors 11-20 disabled must run cleanly without panics.
	allOff := Policy{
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
		MinRiskAlertThreshold:           99,
	}
	resAllOff := Analyze(Input{
		OrganisationName: "Hardened Agency",
		Policy:           &allOff,
	})
	if resAllOff == nil || resAllOff.Summary.TotalPaths != 0 {
		t.Fatalf("expected zero paths when estate empty and vectors disabled, got %+v", resAllOff)
	}

	// 3. Simulate, Optimizer, BlastRadius, and ReachabilityMatrix boundary checks.
	simNil := Simulate(nil, []string{"unknown-choke"})
	if simNil == nil || simNil.PathsBrokenCount != 0 {
		t.Fatalf("expected nil-safe Simulate result, got %+v", simNil)
	}
	simEmpty := Simulate(empty, []string{"non-existent-id"})
	if simEmpty == nil || simEmpty.PathsBrokenCount != 0 || simEmpty.After.AggregateExposureScore != 0 {
		t.Fatalf("expected clean Simulate on empty estate, got %+v", simEmpty)
	}

	optZero := ComputeOptimalRemediationPlan(empty, 0, true)
	if optZero == nil || len(optZero.Steps) != 0 || optZero.EndingExposureScore != 0 {
		t.Fatalf("expected clean Optimizer with budget 0, got %+v", optZero)
	}

	// 4. Every exporter must succeed cleanly on an empty estate with zero em dashes.
	md := RenderMarkdownBrief("Sovereign Empty Tenant", empty)
	if md == "" || strings.Contains(md, "\u2014") {
		t.Fatalf("invalid empty markdown brief")
	}
	html, err := RenderBrief("Sovereign Empty Tenant", empty)
	if err != nil || !strings.Contains(html, "had nothing to look at") || strings.Contains(html, "\u2014") {
		t.Fatalf("invalid empty executive HTML")
	}
	navJSON, err := RenderATTACKNavigatorJSON("Sovereign Empty Tenant", empty)
	if err != nil || !json.Valid(navJSON) {
		t.Fatalf("invalid empty ATT&CK Navigator JSON: err=%v", err)
	}
	sarifJSON, err := RenderSARIF("Sovereign Empty Tenant", empty)
	if err != nil || !json.Valid(sarifJSON) || !strings.Contains(string(sarifJSON), `"2.1.0"`) {
		t.Fatalf("invalid empty SARIF 2.1.0 JSON: err=%v", err)
	}
	cab := RenderChangeRequest("Sovereign Empty Tenant", "admin@agency.gov.au", empty, simEmpty)
	if !strings.Contains(cab, "None were chosen.") || strings.Contains(cab, "\u2014") {
		t.Fatalf("invalid empty CAB change pack")
	}
	for _, target := range []string{"ado", "jira"} {
		csvBytes, err := RenderWorkItemsCSV(target, empty, simEmpty)
		if err != nil || len(csvBytes) == 0 {
			t.Fatalf("RenderWorkItemsCSV(%s) failed on empty estate: err=%v", target, err)
		}
	}
}
