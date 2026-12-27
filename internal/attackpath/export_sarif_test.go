package attackpath

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func TestRenderSARIFExportsValidOASIS210AttackPaths(t *testing.T) {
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
	_, _ = ve.LoadBundledFeeds(ctx)
	_, _ = ve.EvaluateEstate(ctx)
	mc := m365.NewDemoConnector(st)
	snap, _ := mc.Latest(ctx)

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

	raw, err := RenderSARIF("Southern Cross Civic Services", res)
	if err != nil {
		t.Fatalf("RenderSARIF: %v", err)
	}
	if strings.Contains(string(raw), "\u2014") {
		t.Fatal("SARIF attack path export must not contain em dashes")
	}

	var parsed struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []any  `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID string `json:"ruleId"`
				Level  string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal SARIF: %v", err)
	}
	if parsed.Version != "2.1.0" || len(parsed.Runs) != 1 {
		t.Fatalf("unexpected SARIF version/runs: %+v", parsed)
	}
	if len(parsed.Runs[0].Results) != len(res.Paths) || len(parsed.Runs[0].Tool.Driver.Rules) != len(res.Paths) {
		t.Fatalf("expected %d SARIF rules/results, got rules=%d results=%d",
			len(res.Paths), len(parsed.Runs[0].Tool.Driver.Rules), len(parsed.Runs[0].Results))
	}
}
