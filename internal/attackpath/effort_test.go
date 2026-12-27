package attackpath

import (
	"context"
	"testing"

	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func TestClassifyChokePointEffortAndQuickWins(t *testing.T) {
	wingetCP := ChokePoint{
		ID:               "winget-google-chrome",
		PathsBroken:      1,
		RiskReductionPct: 4,
		Remediation:      RemediationAction{Kind: "auto_heal_winget", AutoHealReady: true},
	}
	ClassifyChokePointEffort(&wingetCP)
	if wingetCP.EffortLevel != "low" || !wingetCP.QuickWin {
		t.Fatalf("expected auto-heal winget to be low effort QuickWin, got %+v", wingetCP)
	}

	smbv1CP := ChokePoint{
		ID:               "bench-disable_smbv1",
		PathsBroken:      2,
		RiskReductionPct: 7,
		Remediation:      RemediationAction{Kind: "auto_heal_benchmark", AutoHealReady: true, BenchmarkFixID: "disable_smbv1"},
	}
	ClassifyChokePointEffort(&smbv1CP)
	if smbv1CP.EffortLevel != "medium" || !smbv1CP.QuickWin {
		t.Fatalf("expected multi-path SMBv1 Auto-Heal fix to be medium effort QuickWin, got %+v", smbv1CP)
	}

	bitlockerCP := ChokePoint{
		ID:               "bench-enable_bitlocker",
		PathsBroken:      3,
		RiskReductionPct: 11,
		Remediation:      RemediationAction{Kind: "auto_heal_benchmark", AutoHealReady: true, BenchmarkFixID: "enable_bitlocker"},
	}
	ClassifyChokePointEffort(&bitlockerCP)
	if bitlockerCP.EffortLevel != "high" || bitlockerCP.QuickWin {
		t.Fatalf("expected BitLocker encryption rollout to be high effort (not QuickWin), got %+v", bitlockerCP)
	}

	firewallCP := ChokePoint{
		ID:               "perimeter-nsg",
		PathsBroken:      2,
		RiskReductionPct: 8,
		Remediation:      RemediationAction{Kind: "perimeter_firewall"},
	}
	ClassifyChokePointEffort(&firewallCP)
	if firewallCP.EffortLevel != "high" || firewallCP.QuickWin {
		t.Fatalf("expected perimeter firewall change to be high effort, got %+v", firewallCP)
	}

	dmarcCP := ChokePoint{
		ID:               "dns-dmarc",
		PathsBroken:      1,
		RiskReductionPct: 4,
		Remediation:      RemediationAction{Kind: "dns_email"},
	}
	ClassifyChokePointEffort(&dmarcCP)
	if dmarcCP.EffortLevel != "low" || !dmarcCP.QuickWin {
		t.Fatalf("expected DNS DMARC record to be low effort QuickWin, got %+v", dmarcCP)
	}
}

func TestAnalyzePopulatesEffortLevelAndQuickWinsOnDemoEstate(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	_, _ = st.SeedDemoEstate(ctx)
	ve := vuln.NewEngine(st)
	_, _ = ve.LoadBundledFeeds(ctx)
	_, _ = ve.EvaluateEstate(ctx)
	mc := m365.NewDemoConnector(st)
	snap, _ := mc.Sync(ctx)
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
	if len(res.ChokePoints) == 0 {
		t.Fatal("expected choke points")
	}
	quickWins := 0
	for _, cp := range res.ChokePoints {
		if cp.EffortLevel != "low" && cp.EffortLevel != "medium" && cp.EffortLevel != "high" {
			t.Fatalf("choke point %s has invalid EffortLevel %q", cp.ID, cp.EffortLevel)
		}
		if cp.QuickWin {
			quickWins++
		}
	}
	if quickWins == 0 {
		t.Fatal("expected at least one QuickWin choke point on demo estate")
	}

}
