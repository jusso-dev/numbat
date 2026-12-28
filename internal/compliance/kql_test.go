package compliance

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/kqlcheck"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func TestHuntingQueriesOnlyUseColumnsThatExist(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := NewEngine(st, vuln.NewEngine(st), m365.NewDemoConnector(st), audit.NewLogger(st.DB()))
	queries, err := e.BuildKQLHuntingPack(t.Context())
	if err != nil || len(queries) != 44 {
		t.Fatalf("%d queries, %v", len(queries), err)
	}
	seen := map[string]bool{}
	for _, q := range queries {
		seen[q.ID] = true
		for _, problem := range kqlcheck.Problems(q.KQL) {
			t.Errorf("%s: %s", q.ID, problem)
		}
	}
	for _, wantID := range []string{"KQL-ENTRA-DEVICE-JOIN", "KQL-AZURE-SQL-PUBLIC-AUDIT", "KQL-INTUNE-UNMANAGED-MOBILE", "KQL-ENTRA-RISKY-SIGNINS", "KQL-ENTRA-CA-POLICY-CHANGES", "KQL-ENTRA-PIM-ACTIVATIONS", "KQL-EXO-MAILBOX-FORWARDING", "KQL-ENTRA-SECINFO-REG", "KQL-LINUX-SSH-BRUTEFORCE", "KQL-ENTRA-DEVICE-CODE-SIGNINS", "KQL-ENTRA-NO-CA-SIGNINS", "KQL-INTUNE-NONCOMPLIANT-DESKTOP", "KQL-AZURE-ACTIVITY-TAMPER", "KQL-ENTRA-OAUTH-CONSENT", "KQL-AZURE-STORAGE-SAS-KEYS", "KQL-AZURE-SNAPSHOT-EXPORT", "KQL-ENTRA-GROUP-SETTINGS-CHANGE", "KQL-ENTRA-RISKY-WORKLOAD-SIGNINS", "KQL-AZURE-BACKUP-IMMUTABILITY-CHANGE", "KQL-ENTRA-TOKEN-LIFETIME-CHANGE", "KQL-ENTRA-CROSS-TENANT-PARTNER-CHANGE", "KQL-ENTRA-TAP-ISSUED", "KQL-ENTRA-ADMIN-PORTALS-NO-MFA", "KQL-AZURE-BASTION-SHAREABLE-LINK", "KQL-ENTRA-IDLE-TIMEOUT-CHANGE", "KQL-AZURE-WEB-BASIC-AUTH", "KQL-ENTRA-CROSS-TENANT-DEFAULT-CHANGE", "KQL-ENTRA-UNKNOWN-PLATFORM-SIGNINS", "KQL-AZURE-STORAGE-COPY-SCOPE-CHANGE"} {
		if !seen[wantID] {
			t.Errorf("missing hunting query %s", wantID)
		}
	}
}

func TestHuntingPackIncludesCertAppsAndDeduplicatesTargets(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	snap := &m365.Snapshot{
		Mode: m365.ModeLive,
		PrivilegedIdentity: m365.PIMSummary{
			Assignments: []m365.PrivilegedRoleAssignment{
				{PrincipalName: "dup.admin@example.org", AssignmentType: "permanent", IsBreakGlass: false},
				{PrincipalName: "dup.admin@example.org", AssignmentType: "permanent", IsBreakGlass: false},
				{PrincipalName: "alpha.admin@example.org", AssignmentType: "permanent", IsBreakGlass: false},
			},
		},
		ServicePrincipals: []m365.ServicePrincipalRisk{
			{AppID: "app-1", DisplayName: "Dual App", CredentialType: "client_secret"},
			{AppID: "app-1", DisplayName: "Dual App", CredentialType: "certificate"},
			{AppID: "app-2", DisplayName: "Cert Only App", CredentialType: "certificate"},
		},
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveM365Snapshot(t.Context(), &store.M365SnapshotRecord{
		ID:           "snap-kql-test",
		TenantID:     "tid",
		TenantName:   "Test Tenant",
		Mode:         m365.ModeLive,
		SyncedAt:     time.Now().UTC(),
		SnapshotJSON: string(raw),
	}); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(st, vuln.NewEngine(st), m365.NewConnector(st, m365.GraphConfig{}), audit.NewLogger(st.DB()))
	queries, err := e.BuildKQLHuntingPack(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]KQLHuntingQuery{}
	for _, q := range queries {
		byID[q.ID] = q
		for _, problem := range kqlcheck.Problems(q.KQL) {
			t.Errorf("%s: %s", q.ID, problem)
		}
	}
	admins := byID["KQL-ENTRA-ADMINS"].KQL
	if !strings.Contains(admins, `let StandingAdmins = dynamic(["alpha.admin@example.org", "dup.admin@example.org"]);`) {
		t.Errorf("expected sorted deduplicated StandingAdmins, got:\n%s", admins)
	}
	apps := byID["KQL-ENTRA-SPN-SECRETS"].KQL
	if !strings.Contains(apps, `let RiskyApps = dynamic(["Cert Only App", "Dual App"]);`) {
		t.Errorf("expected sorted deduplicated RiskyApps with cert apps, got:\n%s", apps)
	}
}
