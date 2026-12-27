package vuln

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"24.07", "24.09", -1},
		{"24.09", "24.09", 0},
		{"131.0.6778.205", "130.0.6723.58", 1},
		{"22631.3880", "22631.4317", -1},
		{"15.1", "15.1.1", -1},
		{"0.80", "0.81", -1},
		{"6.8.0-45-generic", "6.8.0-51-generic", -1},
		{"1.1.1k", "1.1.1w", -1},
		{"1.1.1", "1.1.1a", -1},
		{"1.0.2u", "1.0.2zk", -1},
		{"1.1.1k-fips", "1.1.1k", 0},
		{"3.0.0-rc1", "3.0.0", -1},
		{"3.0.0-beta2", "3.0.0-rc1", -1},
		{"3.0.1-rc1", "3.0.0", 1},
		{"v24.09", "24.09", 0},
		{"1:2.43.0-1ubuntu7", "2.43.0", 1},
		{"9.6p1", "9.6", 1},
		{"8.0.392-b08", "8.0.392", 1},
		{"24H2", "23H2", 1},
	}
	for _, tc := range cases {
		got := CompareVersions(tc.a, tc.b)
		if got != tc.want {
			t.Errorf("CompareVersions(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestLinuxPackagesAreNotJudgedByTheVendorsVersions(t *testing.T) {
	ctx := t.Context()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := NewEngine(st)
	if _, err := e.LoadBundledFeeds(ctx); err != nil {
		t.Fatal(err)
	}
	dev := &store.Device{ID: "lnx", Hostname: "LNX", OS: "linux", OSName: "Ubuntu 24.04.1 LTS", OSVersion: "24.04", Software: []protocol.SoftwareItem{
		// Ubuntu fixed the flaws in these without moving to the vendor's next version.
		{Name: "openssl", Version: "3.0.13-0ubuntu3.4", InstallSource: "dpkg"}, {Name: "curl", Version: "8.5.0-2ubuntu10.6", InstallSource: "dpkg"},
		// This only installs a snap, and is not Firefox at all.
		{Name: "firefox", Version: "1:1snap1-0ubuntu5", InstallSource: "dpkg"},
		{Name: "google-chrome-stable", Version: "120.0.6099.109-1", InstallSource: "dpkg"},
	}}
	if err := st.UpsertDevice(ctx, dev, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.EvaluateDevice(ctx, "lnx"); err != nil {
		t.Fatal(err)
	}
	found, err := st.ListVulnFindings(ctx, "lnx", "", "", false)
	if err != nil || len(found) == 0 {
		t.Fatalf("Google's own package has Google's version, so its flaws should be found: %v", err)
	}
	for _, f := range found {
		if f.SoftwareName != "google-chrome-stable" {
			t.Errorf("%s on %s: %s", f.CVEID, f.SoftwareName, f.InstalledVersion)
		}
	}
}

func TestCalculateRealRiskAndEssentialEightSLA(t *testing.T) {
	// Internet-facing ARTEX + KEV CVE -> extreme tier + 48h Essential Eight SLA.
	extreme := CalculateRealRisk(RealRiskInput{
		CVSSScore:      9.8,
		InKEV:          true,
		EPSSScore:      0.94,
		ArtexExploited: true,
		InternetFacing: true,
		Criticality:    "critical",
		IsOS:           false,
	})
	if extreme.Tier != "extreme" || extreme.SLAWindowHours != 48 || extreme.Score < 95 {
		t.Fatalf("unexpected extreme risk calculation: %+v", extreme)
	}

	// Internal medium CVE without KEV/ARTEX -> 14-day (336h) SLA.
	medium := CalculateRealRisk(RealRiskInput{
		CVSSScore:      6.7,
		InKEV:          false,
		EPSSScore:      0.12,
		ArtexExploited: false,
		InternetFacing: false,
		Criticality:    "standard",
		IsOS:           false,
	})
	if medium.SLAWindowHours != 336 || medium.E8Strategy != "Patch Applications" {
		t.Fatalf("unexpected medium risk calculation: %+v", medium)
	}
}

func TestEvaluateSeededEstateAndHealthCounters(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatalf("seed demo estate: %v", err)
	}

	eng := NewEngine(st)
	if _, err := eng.LoadBundledFeeds(ctx); err != nil {
		t.Fatalf("load sample advisories: %v", err)
	}
	count, err := eng.EvaluateEstate(ctx)
	if err != nil {
		t.Fatalf("EvaluateEstate failed: %v", err)
	}
	if count < 15 {
		t.Fatalf("expected at least 15 matched findings on seeded estate, got %d", count)
	}

	findings, err := st.ListVulnFindings(ctx, "", "", "open", false)
	if err != nil {
		t.Fatalf("ListVulnFindings: %v", err)
	}
	if len(findings) != count {
		t.Fatalf("open findings count mismatch: got %d want %d", len(findings), count)
	}
	// Highest-ranked finding should be the internet-facing ARTEX + KEV Langflow CVE.
	if findings[0].CVEID != "CVE-2025-3248" || !findings[0].ArtexExploited || !findings[0].InKEV {
		t.Fatalf("expected CVE-2025-3248 at top of real-risk queue, got %+v", findings[0])
	}

	health, err := eng.ComputeEstateHealth(ctx)
	if err != nil {
		t.Fatalf("ComputeEstateHealth failed: %v", err)
	}
	if len(health.Counters) != 6 {
		t.Fatalf("expected 6 zero-trust health counters, got %d", len(health.Counters))
	}
	if health.KEVFindings == 0 || health.ArtexFindings == 0 {
		t.Fatalf("expected KEV and ARTEX counts > 0, got %+v", health)
	}
	// These devices were created weeks ago, but the findings were detected just now.
	if health.Overdue48hSLA != 0 || health.Overdue14dSLA != 0 {
		t.Fatalf("a finding detected moments ago was reported overdue: %+v", health)
	}

	// Two days on, a 48-hour finding is overdue, and re-scanning does not restart its clock.
	target := findings[0]
	if err := st.SetFindingFirstDetected(ctx, target.ID, time.Now().Add(-49*time.Hour)); err != nil {
		t.Fatal(err)
	}
	status := func() string {
		if _, err := eng.EvaluateDevice(ctx, target.DeviceID); err != nil {
			t.Fatal(err)
		}
		all, _ := st.ListVulnFindings(ctx, target.DeviceID, "", "", false)
		for _, f := range all {
			if f.ID == target.ID {
				return f.SLAStatus
			}
		}
		return "missing"
	}
	if got := status(); got != "overdue" {
		t.Fatalf("expected the finding to be overdue after 49 hours, got %s", got)
	}

	// Fixed, then broken again later: that is a new exposure with a new clock.
	if err := st.UpdateVulnFindingStatus(ctx, target.ID, "resolved"); err != nil {
		t.Fatal(err)
	}
	if got := status(); got == "overdue" {
		t.Fatal("a regression inherited the SLA clock of the finding that was already fixed")
	}
}

func TestAirGapFeedBundleExportImportAndIntegrityCheck(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatalf("seed demo: %v", err)
	}

	eng := NewEngine(st)
	loaded, err := eng.LoadBundledFeeds(ctx)
	if err != nil || loaded < 60 {
		t.Fatalf("expected >= 60 sovereign bundled advisories, got %d (err=%v)", loaded, err)
	}

	bundle, err := eng.ExportFeedBundle(ctx)
	if err != nil || bundle.Count < 60 || bundle.SHA256 == "" {
		t.Fatalf("ExportFeedBundle failed: %+v err=%v", bundle, err)
	}
	seenIDs := map[string]bool{}
	for _, adv := range bundle.Advisories {
		if seenIDs[adv.CVEID] {
			t.Fatalf("duplicate CVE ID in sovereign offline catalogue: %s", adv.CVEID)
		}
		seenIDs[adv.CVEID] = true
		if adv.CVSSScore <= 0 || adv.CVSSScore > 10.0 {
			t.Fatalf("invalid CVSS score on %s: %v", adv.CVEID, adv.CVSSScore)
		}
	}

	// Tampered SHA-256 must be rejected.
	tampered := *bundle
	tampered.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, _, _, err := eng.ImportFeedBundle(ctx, &tampered); err == nil {
		t.Fatal("expected tampered SHA-256 air-gap bundle to be rejected")
	}

	// Custom air-gapped advisory import should match immediately.
	custom := &SovereignFeedBundle{
		SchemaVersion: "1.0",
		Source:        "acsc-classified-airgap-transfer",
		Advisories: []store.CVEAdvisory{{
			CVEID:           "CVE-2026-99999",
			Title:           "Custom Air-Gap Advisory for Visual Studio Code",
			Description:     "Synthetic air-gapped advisory verifying offline import matching.",
			ProductKey:      "visual studio code",
			AffectedProduct: "Visual Studio Code",
			VersionLT:       "1.96.0",
			FixedVersion:    "1.96.2",
			WingetID:        "Microsoft.VisualStudioCode",
			CVSSScore:       8.6,
			Severity:        "high",
			InKEV:           true,
			EPSSScore:       0.80,
		}},
	}
	imported, matched, _, err := eng.ImportFeedBundle(ctx, custom)
	if err != nil || imported != 1 || matched < 15 {
		t.Fatalf("ImportFeedBundle failed: imported=%d matched=%d err=%v", imported, matched, err)
	}
}

func TestRenderVulnsCSVFormulaSanitisation(t *testing.T) {
	csvBytes, err := RenderVulnsCSV([]store.VulnFinding{
		{
			CVEID:           "=HYPERLINK(\"http://evil\")",
			Hostname:        "+CMD|' /C calc'!A0",
			SoftwareName:    "@SUM(1+1)",
			RemediationHint: "-2+3+cmd",
			RiskTier:        "extreme",
		},
	})
	if err != nil {
		t.Fatalf("RenderVulnsCSV: %v", err)
	}
	text := string(csvBytes)
	for _, want := range []string{"'=HYPERLINK", "'+CMD", "'@SUM", "'-2+3+cmd"} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected sanitised formula cell containing %q, got:\n%s", want, text)
		}
	}
}
