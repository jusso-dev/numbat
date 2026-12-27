package vuln

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

func TestSARIFAndCSVExportAndExpiringExceptionsLifecycle(t *testing.T) {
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
	if _, err := eng.LoadBundledFeeds(ctx); err != nil {
		t.Fatalf("load feeds: %v", err)
	}
	if _, err := eng.EvaluateEstate(ctx); err != nil {
		t.Fatalf("evaluate: %v", err)
	}

	findings, err := st.ListVulnFindings(ctx, "", "", "open", false)
	if err != nil || len(findings) == 0 {
		t.Fatalf("expected open findings, got len=%d err=%v", len(findings), err)
	}

	// 1. SARIF 2.1.0 export
	sarif := BuildSARIFReport("Southern Cross Civic Services", findings)
	if sarif.Version != "2.1.0" || len(sarif.Runs) != 1 || len(sarif.Runs[0].Results) != len(findings) {
		t.Fatalf("unexpected SARIF output: version=%s runs=%d results=%d", sarif.Version, len(sarif.Runs), len(sarif.Runs[0].Results))
	}
	if len(sarif.Runs[0].Tool.Driver.Rules) == 0 {
		t.Fatal("expected SARIF driver rules to be populated")
	}

	// 2. CSV export
	csvBytes, err := RenderVulnsCSV(findings)
	if err != nil || !strings.Contains(string(csvBytes), "CVE ID,Hostname,OS") || !strings.Contains(string(csvBytes), findings[0].CVEID) {
		t.Fatalf("unexpected CSV export: err=%v len=%d", err, len(csvBytes))
	}

	// 3. Expiring risk exception marks finding accepted_risk, and once expired automatically reopens on re-evaluation!
	target := findings[0]
	ex := &store.VulnException{
		CVEID:               target.CVEID,
		DeviceID:            target.DeviceID,
		SoftwareName:        target.SoftwareName,
		Reason:              "Vendor hotfix scheduled for next change window",
		CompensatingControl: "WAF virtual patching and Entra Conditional Access block",
		ApprovedBy:          "david.patel@southerncross.gov.au",
		ExpiresAt:           time.Now().UTC().Add(14 * 24 * time.Hour),
	}
	if n, err := st.CreateVulnException(ctx, ex); err != nil || n == 0 {
		t.Fatalf("create exception: %v", err)
	}
	if _, err := eng.EvaluateDevice(ctx, target.DeviceID); err != nil {
		t.Fatalf("re-evaluate device: %v", err)
	}
	accepted, _ := st.ListVulnFindings(ctx, target.DeviceID, "", "accepted_risk", false)
	foundAccepted := false
	for _, f := range accepted {
		if f.CVEID == target.CVEID {
			foundAccepted = true
		}
	}
	if !foundAccepted {
		t.Fatalf("expected active exception to set %s on %s to accepted_risk", target.CVEID, target.DeviceID)
	}

	// Force-expire the exception in DB and re-evaluate -> finding must reopen automatically!
	_, _ = st.DB().Exec(`UPDATE vuln_exceptions SET expires_at = ? WHERE id = ?`, time.Now().UTC().Add(-time.Hour).Format(time.RFC3339), ex.ID)
	if _, err := eng.EvaluateDevice(ctx, target.DeviceID); err != nil {
		t.Fatalf("re-evaluate after expiry: %v", err)
	}
	reopened, _ := st.ListVulnFindings(ctx, target.DeviceID, "", "open", false)
	foundReopened := false
	for _, f := range reopened {
		if f.CVEID == target.CVEID {
			foundReopened = true
		}
	}
	if !foundReopened {
		t.Fatalf("expected expired exception to automatically reopen %s on %s", target.CVEID, target.DeviceID)
	}
}
