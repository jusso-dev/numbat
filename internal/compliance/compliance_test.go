package compliance

import (
	"bytes"
	"context"
	"encoding/csv"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func TestComplianceFrameworksAttackPathsAndUltimateCyberReport(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatalf("seed demo: %v", err)
	}

	auditLog := audit.NewLogger(st.DB())
	_, _ = auditLog.Record(ctx, audit.RecordInput{
		ActorID:      "sys",
		ActorEmail:   "system@southerncross.gov.au",
		ActorRole:    "system",
		Action:       "estate.initialised",
		ResourceType: "tenant",
		ResourceID:   "southerncross",
		Outcome:      "success",
	})

	ve := vuln.NewEngine(st)
	if _, err := ve.LoadBundledFeeds(ctx); err != nil {
		t.Fatalf("LoadBundledFeeds: %v", err)
	}
	if _, err := ve.EvaluateEstate(ctx); err != nil {
		t.Fatalf("EvaluateEstate: %v", err)
	}
	mc := m365.NewDemoConnector(st)
	if _, err := mc.Sync(ctx); err != nil {
		t.Fatalf("m365 sync: %v", err)
	}

	ce := NewEngine(st, ve, mc, auditLog)
	posture, err := ce.Evaluate(ctx)
	if err != nil {
		t.Fatalf("Evaluate compliance: %v", err)
	}
	if len(posture.Frameworks) != 6 {
		t.Fatalf("expected 6 compliance frameworks, got %d", len(posture.Frameworks))
	}
	if len(posture.EssentialEightMatrix) != 8 {
		t.Fatalf("expected 8 Essential Eight strategies, got %d", len(posture.EssentialEightMatrix))
	}
	if posture.AttackPathSummary == nil || posture.AttackPathSummary.TotalPaths < 5 || len(posture.TopChokePoints) < 2 {
		t.Fatalf("the sample estate should have attack paths and fixes, got %+v and %d fixes", posture.AttackPathSummary, len(posture.TopChokePoints))
	}

	kqlPack, err := ce.BuildKQLHuntingPack(ctx)
	if err != nil || len(kqlPack) != 40 {
		t.Fatalf("BuildKQLHuntingPack failed: len=%d err=%v", len(kqlPack), err)
	}
	if !strings.Contains(kqlPack[0].KQL, "CVE-2025-3248") || !strings.Contains(kqlPack[1].KQL, "cbr-app-lnx01") {
		t.Fatalf("KQL hunting queries missing live tenant CVE/host context: %+v", kqlPack)
	}
	kqlText := RenderKQLPackText("Southern Cross Civic Services", kqlPack)
	if !strings.Contains(kqlText, "AADServicePrincipalSignInLogs") ||
		!strings.Contains(kqlText, "DeviceNetworkEvents") ||
		!strings.Contains(kqlText, "UserAccountAddedToLocalGroup") ||
		!strings.Contains(kqlText, "KQL-ENTRA-AITM-SESSION") ||
		!strings.Contains(kqlText, "KQL-RANSOMWARE-CFA-ASR") ||
		!strings.Contains(kqlText, "AuditLogs") ||
		!strings.Contains(kqlText, "KQL-ENTRA-APP-CONSENT") ||
		!strings.Contains(kqlText, "KQL-ENTRA-CREDS-ROLES") ||
		!strings.Contains(kqlText, "DeviceInfo") ||
		!strings.Contains(kqlText, "KQL-DEFENDER-SENSOR-HEALTH") ||
		!strings.Contains(kqlText, "KQL-ENTRA-CROSS-TENANT-ACCESS") ||
		!strings.Contains(kqlText, "OfficeActivity") ||
		!strings.Contains(kqlText, "KQL-SPO-ANONYMOUS-LINKS") ||
		!strings.Contains(kqlText, "AzureDiagnostics") ||
		!strings.Contains(kqlText, "KQL-AZURE-BACKUP-VAULT-TAMPER") ||
		!strings.Contains(kqlText, "KQL-AZURE-KEYVAULT-ACCESS") ||
		!strings.Contains(kqlText, "KQL-ENTRA-DEVICE-JOIN") ||
		!strings.Contains(kqlText, "KQL-AZURE-SQL-PUBLIC-AUDIT") ||
		!strings.Contains(kqlText, "KQL-INTUNE-UNMANAGED-MOBILE") ||
		!strings.Contains(kqlText, "KQL-ENTRA-RISKY-SIGNINS") ||
		!strings.Contains(kqlText, "KQL-ENTRA-CA-POLICY-CHANGES") ||
		!strings.Contains(kqlText, "KQL-ENTRA-PIM-ACTIVATIONS") ||
		!strings.Contains(kqlText, "KQL-EXO-MAILBOX-FORWARDING") ||
		!strings.Contains(kqlText, "KQL-ENTRA-SECINFO-REG") ||
		!strings.Contains(kqlText, "KQL-LINUX-SSH-BRUTEFORCE") ||
		!strings.Contains(kqlText, "KQL-ENTRA-DEVICE-CODE-SIGNINS") ||
		!strings.Contains(kqlText, "KQL-AZURE-SNAPSHOT-EXPORT") ||
		!strings.Contains(kqlText, "KQL-ENTRA-GROUP-SETTINGS-CHANGE") ||
		!strings.Contains(kqlText, "KQL-ENTRA-RISKY-WORKLOAD-SIGNINS") ||
		!strings.Contains(kqlText, "KQL-AZURE-BACKUP-IMMUTABILITY-CHANGE") ||
		strings.Contains(kqlText, "\u2014") {
		t.Fatalf("RenderKQLPackText missing expected hunting queries or contained em dash")
	}

	// Verify per-framework assessor CSV export filtering.
	ismCSV, slugName, err := RenderFrameworkCSV(posture, "australian-ism", "")
	if err != nil || slugName != "australian-ism" || strings.Contains(string(ismCSV), "\u2014") {
		t.Fatalf("RenderFrameworkCSV australian-ism failed: slug=%s err=%v", slugName, err)
	}
	ismRows, err := csv.NewReader(bytes.NewReader(ismCSV)).ReadAll()
	if err != nil || len(ismRows) < 4 || ismRows[1][1] != "australian-ism" {
		t.Fatalf("unexpected australian-ism CSV rows (err=%v): %+v", err, ismRows)
	}
	failCSV, _, err := RenderFrameworkCSV(posture, "essential-eight", "fail")
	if err != nil {
		t.Fatalf("RenderFrameworkCSV essential-eight fail: %v", err)
	}
	failRows, err := csv.NewReader(bytes.NewReader(failCSV)).ReadAll()
	if err != nil || len(failRows) < 2 {
		t.Fatalf("expected failing essential-eight rows in filtered CSV, got err=%v rows=%d", err, len(failRows))
	}
	for _, row := range failRows[1:] {
		if row[5] != "fail" {
			t.Fatalf("expected only fail rows when status=fail, got %+v", row)
		}
	}
}

func TestRenderReportCSVFormulaSanitisation(t *testing.T) {
	raw, err := RenderReportCSV(&ReportBundle{
		Vulnerabilities: []store.VulnFinding{
			{
				CVEID:           "=1+1",
				Hostname:        "@host",
				Title:           "+payload",
				SoftwareName:    "-evil",
				RemediationHint: "=CMD()",
			},
		},
		AttackPathAssignments: []store.AttackPathAssignment{
			{
				PathID:     "AP-1",
				OwnerEmail: "=attacker@evil.example",
				Status:     "open",
				Notes:      "+notes",
			},
		},
	})
	if err != nil {
		t.Fatalf("RenderReportCSV: %v", err)
	}
	text := string(raw)
	for _, want := range []string{"'=1+1", "'@host", "'+payload", "'-evil", "'=CMD()", "'=attacker@evil.example", "'+notes"} {
		if !strings.Contains(text, want) {
			t.Fatalf("expected sanitised CSV cell %q, got:\n%s", want, text)
		}
	}
}
