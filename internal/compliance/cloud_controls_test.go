package compliance

import (
	"context"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func testM365Snap(areas []string, findings ...m365.M365Finding) *m365.Snapshot {
	cov := make(map[string]m365.AreaStatus, len(areas))
	for _, a := range areas {
		cov[a] = m365.AreaStatus{Status: m365.AreaOK}
	}
	return &m365.Snapshot{Coverage: cov, Findings: findings}
}

func testCloudFinding(id, severity, status string) cloud.Finding {
	return cloud.Finding{
		Check: cloud.Check{
			ID:       id,
			Severity: severity,
			Title:    id + " is properly configured",
			Problem:  id + " failed",
			Fix:      "Fix " + id + ".",
		},
		Status: status,
		Found:  id + " status is " + status + ".",
	}
}

func testAzureService(connected bool, problem string, findings ...cloud.Finding) cloud.Service {
	svc := cloud.Service{
		ID:        cloud.Azure,
		Name:      "Azure",
		Connected: connected,
		Problem:   problem,
	}
	if findings != nil {
		svc.Snapshot = &cloud.Snapshot{Service: cloud.Azure, Findings: findings}
	}
	return svc
}

func TestEntraAppConsentAndRegFailClosed(t *testing.T) {
	bothAreas := []string{m365.AreaEntraPolicies, m365.AreaAdminConsent}
	cases := []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "nil snapshot", snap: nil, want: StatusNotAssessed},
		{name: "area not covered even with pass findings", snap: testM365Snap(nil,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "admin consent area unread even with pass findings", snap: testM365Snap([]string{m365.AreaEntraPolicies},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "area not covered even with fail findings", snap: testM365Snap(nil,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "fail"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "fail"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "fail"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "fail"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "fail"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "fail"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "fail"},
		), want: StatusNotAssessed},
		{name: "all six missing", snap: testM365Snap(bothAreas), want: StatusNotAssessed},
		{name: "missing tenant create", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "missing security groups", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "security groups not_assessed", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "not_assessed", CurrentValue: "Missing field."},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "security groups fails others pass", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "fail", CurrentValue: "Standard users can create security groups."},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusFail},
		{name: "missing bitlocker keys", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "bitlocker keys not_assessed", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "not_assessed", CurrentValue: "Missing field."},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "bitlocker keys fails others pass", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "fail", CurrentValue: "Standard users can read BitLocker keys."},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusFail},
		{name: "tenant create not_assessed", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "not_assessed", CurrentValue: "Missing field."},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "tenant create fails others pass", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "fail", CurrentValue: "Standard users can create tenants."},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusFail},
		{name: "five pass one missing admin consent", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "five pass one not_assessed", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "not_assessed", CurrentValue: "Custom policy assigned."},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "five pass admin consent not_assessed", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "not_assessed", CurrentValue: "Missing reviewers."},
		), want: StatusNotAssessed},
		{name: "five pass one unknown status", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "unexpected"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "app reg fails others pass", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "fail", CurrentValue: "Users can register apps.", Remediation: "Disable app registration."},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusFail},
		{name: "admin consent fails others pass", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "fail", CurrentValue: "Admin consent workflow is disabled."},
		), want: StatusFail},
		{name: "consent fails other not_assessed", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "not_assessed", CurrentValue: "Missing field."},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "fail", CurrentValue: "Legacy consent enabled."},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusFail},
		{name: "duplicate check id keeps fail over pass", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "fail", CurrentValue: "Users can register apps."},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusFail},
		{name: "all seven pass", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusPass},
		{name: "missing risky consent", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "risky consent not_assessed", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "not_assessed", CurrentValue: "Missing field."},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "risky consent fails others pass", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TENANT-CREATE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SECURITY-GROUPS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-BITLOCKER-KEYS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "fail", CurrentValue: "Risky consent allowed."},
			m365.M365Finding{CheckID: "M365-ENTRA-ADMIN-CONSENT", Status: "pass"},
		), want: StatusFail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := entraAppConsentAndReg(&facts{m365: tc.snap})
			if got.Status != tc.want {
				t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
			}
		})
	}
}

func TestEntraNoWeakMFAMethodsFailClosed(t *testing.T) {
	areas := []string{m365.AreaAuthMethods}
	cases := []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "nil snapshot", snap: nil, want: StatusNotAssessed},
		{name: "area not covered", snap: testM365Snap(nil,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "missing context finding", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "context not_assessed", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "not_assessed", CurrentValue: "Missing featureSettings."},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "fido2 missing", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "email otp fails overrides others pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "fail", CurrentValue: "Email OTP enabled."},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusFail},
		{name: "context fails overrides others pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "fail", CurrentValue: "Location context disabled."},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusFail},
		{name: "migration fails overrides weak mfa pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "fail", CurrentValue: "preMigration."},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusFail},
		{name: "weak mfa fails overrides migration not_assessed", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "fail", CurrentValue: "SMS enabled."},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "not_assessed", CurrentValue: "Missing."},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusFail},
		{name: "all eight pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusPass},
		{name: "missing reg campaign", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "reg campaign not_assessed", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "not_assessed", CurrentValue: "Microsoft default."},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "reg campaign fails overrides others pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "fail", CurrentValue: "Campaign disabled."},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusFail},
		{name: "missing system-preferred mfa", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "system-preferred mfa not_assessed", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "not_assessed", CurrentValue: "Default."},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "system-preferred mfa fails", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "fail", CurrentValue: "Disabled."},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "pass"},
		), want: StatusFail},
		{name: "missing tap policy", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "tap policy not_assessed", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "not_assessed", CurrentValue: "Incomplete."},
		), want: StatusNotAssessed},
		{name: "tap policy fails", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-ENTRA-WEAK-MFA-METHODS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-MIGRATION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-AUTH-CONTEXT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-FIDO2-ENABLED", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EMAIL-OTP", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-REG-CAMPAIGN", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TAP-POLICY", Status: "fail", CurrentValue: "Reusable."},
		), want: StatusFail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := entraNoWeakMFAMethods(&facts{m365: tc.snap})
			if got.Status != tc.want {
				t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
			}
		})
	}
}

func TestSingleM365ControlsFailClosed(t *testing.T) {
	specs := []struct {
		name  string
		area  string
		id    string
		check func(*facts) assessment
	}{
		{name: "device join mfa", area: m365.AreaDeviceRegistration, id: "M365-ENTRA-DEVICE-JOIN-MFA", check: entraDeviceJoinMFA},
		{name: "entra join scope", area: m365.AreaDeviceRegistration, id: "M365-ENTRA-JOIN-SCOPE", check: entraJoinScope},
		{name: "entra device quota", area: m365.AreaDeviceRegistration, id: "M365-ENTRA-DEVICE-QUOTA", check: entraDeviceQuota},
		{name: "entra join local admin", area: m365.AreaDeviceRegistration, id: "M365-ENTRA-JOIN-LOCAL-ADMIN", check: entraJoinLocalAdmin},
		{name: "intune no jailbroken", area: m365.AreaIntune, id: "M365-INTUNE-JAILBROKEN", check: intuneNoJailbroken},
		{name: "sign-in risk policy", area: m365.AreaConditionalAccess, id: "M365-CA-SIGNIN-RISK", check: entraSignInRiskPolicy},
		{name: "user risk policy", area: m365.AreaConditionalAccess, id: "M365-CA-USER-RISK", check: entraUserRiskPolicy},
		{name: "admin session limits", area: m365.AreaConditionalAccess, id: "M365-CA-ADMIN-SESSION", check: entraAdminSessionLimits},
		{name: "security info registration", area: m365.AreaConditionalAccess, id: "M365-CA-REG-SECURITY-INFO", check: entraRegSecurityInfo},
		{name: "device code flow", area: m365.AreaConditionalAccess, id: "M365-CA-DEVICE-CODE-FLOW", check: entraDeviceCodeFlowBlocked},
		{name: "token protection", area: m365.AreaConditionalAccess, id: "M365-CA-TOKEN-PROTECTION", check: entraTokenProtection},
		{name: "admin portals mfa", area: m365.AreaConditionalAccess, id: "M365-CA-ADMIN-PORTALS-MFA", check: entraAdminPortalsMFA},
		{name: "azure mgmt mfa", area: m365.AreaConditionalAccess, id: "M365-CA-AZURE-MGMT-MFA", check: entraAzureMgmtMFA},
		{name: "mobile app protection", area: m365.AreaConditionalAccess, id: "M365-CA-MOBILE-APP-PROTECTION", check: entraMobileAppProtection},
		{name: "unknown platforms blocked", area: m365.AreaConditionalAccess, id: "M365-CA-BLOCK-UNKNOWN-PLATFORMS", check: entraUnknownPlatformsBlocked},
	}
	for _, sp := range specs {
		t.Run(sp.name, func(t *testing.T) {
			cases := []struct {
				name string
				snap *m365.Snapshot
				want Status
			}{
				{name: "nil snapshot", snap: nil, want: StatusNotAssessed},
				{name: "area not covered", snap: testM365Snap(nil, m365.M365Finding{CheckID: sp.id, Status: "pass"}), want: StatusNotAssessed},
				{name: "missing finding", snap: testM365Snap([]string{sp.area}), want: StatusNotAssessed},
				{name: "not_assessed finding", snap: testM365Snap([]string{sp.area}, m365.M365Finding{CheckID: sp.id, Status: "not_assessed", CurrentValue: "Unknown."}), want: StatusNotAssessed},
				{name: "unknown status", snap: testM365Snap([]string{sp.area}, m365.M365Finding{CheckID: sp.id, Status: ""}), want: StatusNotAssessed},
				{name: "fail", snap: testM365Snap([]string{sp.area}, m365.M365Finding{CheckID: sp.id, Status: "fail", CurrentValue: "Too permissive."}), want: StatusFail},
				{name: "pass", snap: testM365Snap([]string{sp.area}, m365.M365Finding{CheckID: sp.id, Status: "pass"}), want: StatusPass},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					got := sp.check(&facts{m365: tc.snap})
					if got.Status != tc.want {
						t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
					}
				})
			}
		})
	}
}

func TestDefenderSensorsAndAlertsFailClosed(t *testing.T) {
	bothAreas := []string{m365.AreaDefenderSensors, m365.AreaDefenderAlerts}
	cases := []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "nil snapshot", snap: nil, want: StatusNotAssessed},
		{name: "both areas unread", snap: testM365Snap(nil), want: StatusNotAssessed},
		{name: "sensors pass alerts unread", snap: testM365Snap([]string{m365.AreaDefenderSensors},
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "sensors pass alerts missing", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "sensors pass alerts not_assessed", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "not_assessed", CurrentValue: "Unknown alert severity."},
		), want: StatusNotAssessed},
		{name: "sensors unread alerts fail", snap: testM365Snap([]string{m365.AreaDefenderAlerts},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "fail", CurrentValue: "2 High alerts open."},
		), want: StatusFail},
		{name: "sensors fail alerts pass", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "fail", CurrentValue: "1 sensor impaired."},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
		), want: StatusFail},
		{name: "sensors not_assessed alerts fail", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "not_assessed", CurrentValue: "Unknown health."},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "fail", CurrentValue: "1 Critical alert open."},
		), want: StatusFail},
		{name: "both pass", snap: testM365Snap(bothAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
		), want: StatusPass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := defenderSensorsAndAlerts(&facts{m365: tc.snap})
			if got.Status != tc.want {
				t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
			}
		})
	}
}

func TestDefenderXDRIncidentsFailClosed(t *testing.T) {
	allAreas := []string{m365.AreaDefenderSensors, m365.AreaDefenderAlerts, m365.AreaSecurityIncidents, m365.AreaRiskyUsers, m365.AreaRiskyWorkloads}
	cases := []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "nil snapshot", snap: nil, want: StatusNotAssessed},
		{name: "area unread", snap: testM365Snap([]string{m365.AreaDefenderSensors, m365.AreaDefenderAlerts},
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "finding missing", snap: testM365Snap(allAreas), want: StatusNotAssessed},
		{name: "not_assessed", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "not_assessed", CurrentValue: "Unknown incident severity."},
		), want: StatusNotAssessed},
		{name: "fail", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "fail", CurrentValue: "1 active High incident open."},
		), want: StatusFail},
		{name: "pass", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "pass"},
		), want: StatusPass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := defenderXDRIncidents(&facts{m365: tc.snap}); got.Status != tc.want {
				t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
			}
		})
	}

	// Verify A.8.16 and DE.CM-09 fail when Defender XDR incidents fail, and are not_assessed when unread.
	for _, scenario := range []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "xdr fails", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "fail", CurrentValue: "1 active High incident open."},
		), want: StatusFail},
		{name: "xdr unread", snap: testM365Snap([]string{m365.AreaDefenderSensors, m365.AreaDefenderAlerts},
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "all pass", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "pass"},
		), want: StatusPass},
	} {
		fws := otherFrameworks(&facts{m365: scenario.snap})
		for _, fw := range fws {
			for _, c := range fw.Controls {
				if (fw.FrameworkID == "iso-27001" && c.ControlID == "A.8.16") || (fw.FrameworkID == "nist-csf" && c.ControlID == "DE.CM-09") {
					if c.Status != scenario.want {
						t.Errorf("%s %s/%s: got %q, want %q (%s)", scenario.name, fw.FrameworkID, c.ControlID, c.Status, scenario.want, c.Evidence)
					}
				}
			}
		}
	}
}

func TestEntraRiskyUsersFailClosed(t *testing.T) {
	allAreas := []string{m365.AreaConditionalAccess, m365.AreaDefenderSensors, m365.AreaDefenderAlerts, m365.AreaSecurityIncidents, m365.AreaRiskyUsers, m365.AreaRiskyWorkloads}
	for _, tc := range []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "nil snapshot", snap: nil, want: StatusNotAssessed},
		{name: "area unread", snap: testM365Snap([]string{}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "pass"}), want: StatusNotAssessed},
		{name: "finding missing", snap: testM365Snap([]string{m365.AreaRiskyUsers}), want: StatusNotAssessed},
		{name: "not_assessed", snap: testM365Snap([]string{m365.AreaRiskyUsers}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "not_assessed", CurrentValue: "Hidden risk level."}), want: StatusNotAssessed},
		{name: "fail", snap: testM365Snap([]string{m365.AreaRiskyUsers}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "fail", CurrentValue: "1 confirmed compromised user."}), want: StatusFail},
		{name: "pass", snap: testM365Snap([]string{m365.AreaRiskyUsers}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "pass"}), want: StatusPass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := entraRiskyUsers(&facts{m365: tc.snap}); got.Status != tc.want {
				t.Fatalf("status = %q, want %q (%s)", got.Status, tc.want, got.Evidence)
			}
		})
	}

	for _, scenario := range []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "risky users fail", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-CA-USER-RISK", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "fail", CurrentValue: "1 confirmed compromised user."},
		), want: StatusFail},
		{name: "risky users unread", snap: testM365Snap([]string{m365.AreaConditionalAccess, m365.AreaDefenderSensors, m365.AreaDefenderAlerts, m365.AreaSecurityIncidents, m365.AreaRiskyWorkloads},
			m365.M365Finding{CheckID: "M365-CA-USER-RISK", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "all pass", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-CA-USER-RISK", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "pass"},
		), want: StatusPass},
	} {
		fws := otherFrameworks(&facts{m365: scenario.snap})
		for _, fw := range fws {
			for _, c := range fw.Controls {
				if (fw.FrameworkID == "cis-benchmarks" && c.ControlID == "CIS-M365-5.2.2.7") || (fw.FrameworkID == "iso-27001" && c.ControlID == "A.8.16") || (fw.FrameworkID == "nist-csf" && c.ControlID == "DE.CM-09") {
					if c.Status != scenario.want {
						t.Errorf("%s %s/%s: got %q, want %q (%s)", scenario.name, fw.FrameworkID, c.ControlID, c.Status, scenario.want, c.Evidence)
					}
				}
			}
		}
	}
}

func TestEntraRiskyWorkloadsFailClosed(t *testing.T) {
	allAreas := []string{m365.AreaDefenderSensors, m365.AreaDefenderAlerts, m365.AreaSecurityIncidents, m365.AreaRiskyUsers, m365.AreaRiskyWorkloads}
	for _, tc := range []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "nil snapshot", snap: nil, want: StatusNotAssessed},
		{name: "area unread", snap: testM365Snap([]string{}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "pass"}), want: StatusNotAssessed},
		{name: "finding missing", snap: testM365Snap([]string{m365.AreaRiskyWorkloads}), want: StatusNotAssessed},
		{name: "not_assessed", snap: testM365Snap([]string{m365.AreaRiskyWorkloads}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "not_assessed", CurrentValue: "Hidden risk level."}), want: StatusNotAssessed},
		{name: "fail", snap: testM365Snap([]string{m365.AreaRiskyWorkloads}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "fail", CurrentValue: "1 confirmed compromised workload identity."}), want: StatusFail},
		{name: "pass", snap: testM365Snap([]string{m365.AreaRiskyWorkloads}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "pass"}), want: StatusPass},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := entraRiskyWorkloads(&facts{m365: tc.snap}); got.Status != tc.want {
				t.Fatalf("status = %q, want %q (%s)", got.Status, tc.want, got.Evidence)
			}
		})
	}

	for _, scenario := range []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "workloads fail", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "fail", CurrentValue: "1 confirmed compromised workload identity."},
		), want: StatusFail},
		{name: "workloads unread", snap: testM365Snap([]string{m365.AreaDefenderSensors, m365.AreaDefenderAlerts, m365.AreaSecurityIncidents, m365.AreaRiskyUsers},
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "all pass", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-DEFENDER-SENSORS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-ALERTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-DEFENDER-XDR-INCIDENTS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "pass"},
		), want: StatusPass},
	} {
		fws := otherFrameworks(&facts{m365: scenario.snap})
		for _, fw := range fws {
			for _, c := range fw.Controls {
				if (fw.FrameworkID == "iso-27001" && c.ControlID == "A.8.16") || (fw.FrameworkID == "nist-csf" && c.ControlID == "DE.CM-09") {
					if c.Status != scenario.want {
						t.Errorf("%s %s/%s: got %q, want %q (%s)", scenario.name, fw.FrameworkID, c.ControlID, c.Status, scenario.want, c.Evidence)
					}
				}
			}
		}
	}
}

func TestEntraGuestRestrictionsFailClosed(t *testing.T) {
	allAreas := []string{m365.AreaEntraPolicies, m365.AreaCrossTenant, m365.AreaPrivilegedRoles}
	cases := []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "nil snapshot", snap: nil, want: StatusNotAssessed},
		{name: "cross-tenant unread", snap: testM365Snap([]string{m365.AreaEntraPolicies, m365.AreaPrivilegedRoles},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "privileged roles unread", snap: testM365Snap([]string{m365.AreaEntraPolicies, m365.AreaCrossTenant},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "inbound trust missing", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "inbound trust not_assessed", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "not_assessed", CurrentValue: "Missing trust settings."},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "inbound trust fails overrides others pass", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "fail", CurrentValue: "External MFA trusted."},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		), want: StatusFail},
		{name: "guest admins fails overrides others pass", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "fail", CurrentValue: "Guest holds Global Administrator."},
		), want: StatusFail},
		{name: "cross-tenant fails overrides guest pass", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "fail", CurrentValue: "Default inbound B2B allowed."},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		), want: StatusFail},
		{name: "direct connect fails overrides others pass", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "fail", CurrentValue: "Default inbound B2B direct connect allowed."},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		), want: StatusFail},
		{name: "guest admins not_assessed", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "not_assessed", CurrentValue: "Missing userType."},
		), want: StatusNotAssessed},
		{name: "cross-tenant not_assessed", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "not_assessed", CurrentValue: "Missing target."},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "direct connect not_assessed", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "not_assessed", CurrentValue: "Missing target."},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "all five pass", snap: testM365Snap(allAreas,
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		), want: StatusPass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := entraGuestRestrictions(&facts{m365: tc.snap}); got.Status != tc.want {
				t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
			}
		})
	}
}

func TestAzurePerimeterAndPublicDataFailClosed(t *testing.T) {
	allPass := []cloud.Finding{
		testCloudFinding("AZ-NETWORK-REMOTE", "high", cloud.Pass),
		testCloudFinding("AZ-NETWORK-DATABASE", "high", cloud.Pass),
		testCloudFinding("AZ-NETWORK-NO-NSG", "high", cloud.Pass),
		testCloudFinding("AZ-APPGW-WAF", "high", cloud.Pass),
		testCloudFinding("AZ-FRONTDOOR-WAF", "high", cloud.Pass),
		testCloudFinding("AZ-STORAGE-PUBLIC", "high", cloud.Pass),
		testCloudFinding("AZ-REGISTRY-ANONYMOUS", "high", cloud.Pass),
		testCloudFinding("AZ-AKS-API-ACCESS", "high", cloud.Pass),
		testCloudFinding("AZ-DISK-PUBLIC", "high", cloud.Pass),
		testCloudFinding("AZ-SNAPSHOT-PUBLIC", "high", cloud.Pass),
		testCloudFinding("AZ-WEB-REMOTE-DEBUG", "high", cloud.Pass),
		testCloudFinding("AZ-WEB-CORS", "high", cloud.Pass),
		testCloudFinding("AZ-SQL-FIREWALL", "critical", cloud.Pass),
		testCloudFinding("AZ-SQL-OUTBOUND", "medium", cloud.Pass),
		testCloudFinding("AZ-LOGICAPP-TRIGGERS", "high", cloud.Pass),
		testCloudFinding("AZ-OSSDB-FIREWALL", "critical", cloud.Pass),
		testCloudFinding("AZ-ACI-PUBLIC", "high", cloud.Pass),
		testCloudFinding("AZ-SUBNET-NO-NSG", "high", cloud.Pass),
		testCloudFinding("AZ-AKS-NODE-PUBLIC-IP", "high", cloud.Pass),
		testCloudFinding("AZ-AKS-HTTP-ROUTING", "high", cloud.Pass),
		testCloudFinding("AZ-BASTION-SHAREABLE-LINK", "high", cloud.Pass),
	}
	with := func(id, status string) []cloud.Finding {
		out := append([]cloud.Finding(nil), allPass...)
		for i := range out {
			if out[i].ID == id {
				out[i] = testCloudFinding(id, out[i].Severity, status)
			}
		}
		return out
	}
	cases := []struct {
		name     string
		services []cloud.Service
		want     Status
	}{
		{name: "empty cloud list", services: nil, want: StatusNotAssessed},
		{name: "azure disconnected with snapshot", services: []cloud.Service{testAzureService(false, "", allPass...)}, want: StatusNotAssessed},
		{name: "azure connected with nil snapshot", services: []cloud.Service{testAzureService(true, "token expired")}, want: StatusNotAssessed},
		{name: "missing sql firewall finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:12]...), allPass[13:]...)...)}, want: StatusNotAssessed},
		{name: "missing sql outbound finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:13]...), allPass[14:]...)...)}, want: StatusNotAssessed},
		{name: "missing logic app triggers finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:14]...), allPass[15:]...)...)}, want: StatusNotAssessed},
		{name: "missing ossdb firewall finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:15]...), allPass[16:]...)...)}, want: StatusNotAssessed},
		{name: "missing aci public finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:16]...), allPass[17:]...)...)}, want: StatusNotAssessed},
		{name: "missing subnet no nsg finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:17]...), allPass[18:]...)...)}, want: StatusNotAssessed},
		{name: "subnet no nsg not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-SUBNET-NO-NSG", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "subnet no nsg fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-SUBNET-NO-NSG", cloud.Fail)...)}, want: StatusFail},
		{name: "missing aks node public ip finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:18]...), allPass[19:]...)...)}, want: StatusNotAssessed},
		{name: "aks node public ip not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-AKS-NODE-PUBLIC-IP", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "aks node public ip fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-AKS-NODE-PUBLIC-IP", cloud.Fail)...)}, want: StatusFail},
		{name: "missing aks http routing finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:19]...), allPass[20:]...)...)}, want: StatusNotAssessed},
		{name: "aks http routing not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-AKS-HTTP-ROUTING", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "aks http routing fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-AKS-HTTP-ROUTING", cloud.Fail)...)}, want: StatusFail},
		{name: "missing bastion shareable link finding", services: []cloud.Service{testAzureService(true, "", allPass[:20]...)}, want: StatusNotAssessed},
		{name: "bastion shareable link not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-BASTION-SHAREABLE-LINK", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "bastion shareable link fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-BASTION-SHAREABLE-LINK", cloud.Fail)...)}, want: StatusFail},
		{name: "missing web cors finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:11]...), allPass[12:]...)...)}, want: StatusNotAssessed},
		{name: "web cors not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-WEB-CORS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "web cors fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-WEB-CORS", cloud.Fail)...)}, want: StatusFail},
		{name: "missing snapshot public finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:9]...), allPass[10:]...)...)}, want: StatusNotAssessed},
		{name: "snapshot public not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-SNAPSHOT-PUBLIC", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "snapshot public fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-SNAPSHOT-PUBLIC", cloud.Fail)...)}, want: StatusFail},
		{name: "ossdb firewall not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-OSSDB-FIREWALL", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "ossdb firewall fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-OSSDB-FIREWALL", cloud.Fail)...)}, want: StatusFail},
		{name: "aci public not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-ACI-PUBLIC", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "aci public fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-ACI-PUBLIC", cloud.Fail)...)}, want: StatusFail},
		{name: "missing web remote debug finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:10]...), allPass[11:]...)...)}, want: StatusNotAssessed},
		{name: "sql firewall not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-SQL-FIREWALL", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "sql firewall fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-SQL-FIREWALL", cloud.Fail)...)}, want: StatusFail},
		{name: "sql outbound not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-SQL-OUTBOUND", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "sql outbound fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-SQL-OUTBOUND", cloud.Fail)...)}, want: StatusFail},
		{name: "logic app triggers not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-LOGICAPP-TRIGGERS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "logic app triggers fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-LOGICAPP-TRIGGERS", cloud.Fail)...)}, want: StatusFail},
		{name: "missing appgw waf finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:3]...), allPass[4:]...)...)}, want: StatusNotAssessed},
		{name: "missing front door waf finding", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:4]...), allPass[5:]...)...)}, want: StatusNotAssessed},
		{name: "appgw waf not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-APPGW-WAF", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "appgw waf fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-APPGW-WAF", cloud.Fail)...)}, want: StatusFail},
		{name: "front door waf not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-FRONTDOOR-WAF", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "front door waf fails when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-FRONTDOOR-WAF", cloud.Fail)...)}, want: StatusFail},
		{name: "web remote debug not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-WEB-REMOTE-DEBUG", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "aks api not_assessed when others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-AKS-API-ACCESS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "web remote debug fails others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-WEB-REMOTE-DEBUG", cloud.Fail)...)}, want: StatusFail},
		{name: "no nsg fails others pass", services: []cloud.Service{testAzureService(true, "", with("AZ-NETWORK-NO-NSG", cloud.Fail)...)}, want: StatusFail},
		{name: "all not_applicable", services: []cloud.Service{testAzureService(true, "",
			testCloudFinding("AZ-NETWORK-REMOTE", "high", cloud.Nothing),
			testCloudFinding("AZ-NETWORK-DATABASE", "high", cloud.Nothing),
			testCloudFinding("AZ-NETWORK-NO-NSG", "high", cloud.Nothing),
			testCloudFinding("AZ-APPGW-WAF", "high", cloud.Nothing),
			testCloudFinding("AZ-FRONTDOOR-WAF", "high", cloud.Nothing),
			testCloudFinding("AZ-STORAGE-PUBLIC", "high", cloud.Nothing),
			testCloudFinding("AZ-REGISTRY-ANONYMOUS", "high", cloud.Nothing),
			testCloudFinding("AZ-AKS-API-ACCESS", "high", cloud.Nothing),
			testCloudFinding("AZ-AKS-NODE-PUBLIC-IP", "high", cloud.Nothing),
			testCloudFinding("AZ-AKS-HTTP-ROUTING", "high", cloud.Nothing),
			testCloudFinding("AZ-BASTION-SHAREABLE-LINK", "high", cloud.Nothing),
			testCloudFinding("AZ-DISK-PUBLIC", "high", cloud.Nothing),
			testCloudFinding("AZ-SNAPSHOT-PUBLIC", "high", cloud.Nothing),
			testCloudFinding("AZ-WEB-REMOTE-DEBUG", "high", cloud.Nothing),
			testCloudFinding("AZ-WEB-CORS", "high", cloud.Nothing),
			testCloudFinding("AZ-SQL-FIREWALL", "critical", cloud.Nothing),
			testCloudFinding("AZ-SQL-OUTBOUND", "medium", cloud.Nothing),
			testCloudFinding("AZ-LOGICAPP-TRIGGERS", "high", cloud.Nothing),
			testCloudFinding("AZ-OSSDB-FIREWALL", "critical", cloud.Nothing),
			testCloudFinding("AZ-ACI-PUBLIC", "high", cloud.Nothing),
			testCloudFinding("AZ-SUBNET-NO-NSG", "high", cloud.Nothing),
		)}, want: StatusNotAssessed},
		{name: "one pass seventeen not_applicable", services: []cloud.Service{testAzureService(true, "",
			testCloudFinding("AZ-NETWORK-REMOTE", "high", cloud.Pass),
			testCloudFinding("AZ-NETWORK-DATABASE", "high", cloud.Nothing),
			testCloudFinding("AZ-NETWORK-NO-NSG", "high", cloud.Nothing),
			testCloudFinding("AZ-SUBNET-NO-NSG", "high", cloud.Nothing),
			testCloudFinding("AZ-APPGW-WAF", "high", cloud.Nothing),
			testCloudFinding("AZ-FRONTDOOR-WAF", "high", cloud.Nothing),
			testCloudFinding("AZ-STORAGE-PUBLIC", "high", cloud.Nothing),
			testCloudFinding("AZ-REGISTRY-ANONYMOUS", "high", cloud.Nothing),
			testCloudFinding("AZ-AKS-API-ACCESS", "high", cloud.Nothing),
			testCloudFinding("AZ-AKS-NODE-PUBLIC-IP", "high", cloud.Nothing),
			testCloudFinding("AZ-AKS-HTTP-ROUTING", "high", cloud.Nothing),
			testCloudFinding("AZ-BASTION-SHAREABLE-LINK", "high", cloud.Nothing),
			testCloudFinding("AZ-DISK-PUBLIC", "high", cloud.Nothing),
			testCloudFinding("AZ-SNAPSHOT-PUBLIC", "high", cloud.Nothing),
			testCloudFinding("AZ-WEB-REMOTE-DEBUG", "high", cloud.Nothing),
			testCloudFinding("AZ-WEB-CORS", "high", cloud.Nothing),
			testCloudFinding("AZ-SQL-FIREWALL", "critical", cloud.Nothing),
			testCloudFinding("AZ-SQL-OUTBOUND", "medium", cloud.Nothing),
			testCloudFinding("AZ-LOGICAPP-TRIGGERS", "high", cloud.Nothing),
			testCloudFinding("AZ-OSSDB-FIREWALL", "critical", cloud.Nothing),
			testCloudFinding("AZ-ACI-PUBLIC", "high", cloud.Nothing),
		)}, want: StatusPass},
		{name: "all fifteen pass", services: []cloud.Service{testAzureService(true, "", allPass...)}, want: StatusPass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := azurePerimeterAndPublicData(&facts{cloud: tc.services})
			if got.Status != tc.want {
				t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
			}
		})
	}
}

func TestCloudEncryptionInTransitFailClosed(t *testing.T) {
	allPass := []cloud.Finding{
		testCloudFinding("AZ-APPGW-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-STORAGE-HTTPS", "medium", cloud.Pass),
		testCloudFinding("AZ-STORAGE-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-SQL-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-SQLMI-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-REDIS-SSL", "high", cloud.Pass),
		testCloudFinding("AZ-REDIS-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-MESSAGING-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-CONTAINERAPP-HTTPS", "medium", cloud.Pass),
		testCloudFinding("AZ-WEB-HTTPS", "medium", cloud.Pass),
		testCloudFinding("AZ-WEB-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-WEB-FTPS", "medium", cloud.Pass),
		testCloudFinding("AZ-IOTHUB-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-APIM-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-APIM-CIPHERS", "medium", cloud.Pass),
		testCloudFinding("AZ-REDISENT-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-WEB-SCM-TLS", "medium", cloud.Pass),
		testCloudFinding("AZ-COSMOS-TLS", "medium", cloud.Pass),
	}
	with := func(id, status string) []cloud.Finding {
		out := append([]cloud.Finding(nil), allPass...)
		for i := range out {
			if out[i].ID == id {
				out[i] = testCloudFinding(id, out[i].Severity, status)
			}
		}
		return out
	}
	cases := []struct {
		name     string
		services []cloud.Service
		want     Status
	}{
		{name: "not connected", services: nil, want: StatusNotAssessed},
		{name: "nil snapshot", services: []cloud.Service{testAzureService(true, "")}, want: StatusNotAssessed},
		{name: "missing sqlmi tls", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:4]...), allPass[5:]...)...)}, want: StatusNotAssessed},
		{name: "missing web ftps", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:11]...), allPass[12:]...)...)}, want: StatusNotAssessed},
		{name: "missing iothub tls", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:12]...), allPass[13:]...)...)}, want: StatusNotAssessed},
		{name: "missing apim tls", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:13]...), allPass[14:]...)...)}, want: StatusNotAssessed},
		{name: "missing redisent tls", services: []cloud.Service{testAzureService(true, "", append(append([]cloud.Finding(nil), allPass[:14]...), allPass[15:]...)...)}, want: StatusNotAssessed},
		{name: "missing web scm tls", services: []cloud.Service{testAzureService(true, "", allPass[:15]...)}, want: StatusNotAssessed},
		{name: "missing cosmos tls", services: []cloud.Service{testAzureService(true, "", allPass[:17]...)}, want: StatusNotAssessed},
		{name: "missing appgw tls", services: []cloud.Service{testAzureService(true, "", allPass[1:]...)}, want: StatusNotAssessed},
		{name: "sqlmi tls not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-SQLMI-TLS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "sqlmi tls fails", services: []cloud.Service{testAzureService(true, "", with("AZ-SQLMI-TLS", cloud.Fail)...)}, want: StatusFail},
		{name: "appgw tls not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-APPGW-TLS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "appgw tls fails", services: []cloud.Service{testAzureService(true, "", with("AZ-APPGW-TLS", cloud.Fail)...)}, want: StatusFail},
		{name: "iothub tls not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-IOTHUB-TLS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "iothub tls fails", services: []cloud.Service{testAzureService(true, "", with("AZ-IOTHUB-TLS", cloud.Fail)...)}, want: StatusFail},
		{name: "apim tls not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-APIM-TLS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "apim tls fails", services: []cloud.Service{testAzureService(true, "", with("AZ-APIM-TLS", cloud.Fail)...)}, want: StatusFail},
		{name: "apim ciphers not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-APIM-CIPHERS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "apim ciphers fails", services: []cloud.Service{testAzureService(true, "", with("AZ-APIM-CIPHERS", cloud.Fail)...)}, want: StatusFail},
		{name: "redisent tls not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-REDISENT-TLS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "redisent tls fails", services: []cloud.Service{testAzureService(true, "", with("AZ-REDISENT-TLS", cloud.Fail)...)}, want: StatusFail},
		{name: "web scm tls not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-WEB-SCM-TLS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "web scm tls fails", services: []cloud.Service{testAzureService(true, "", with("AZ-WEB-SCM-TLS", cloud.Fail)...)}, want: StatusFail},
		{name: "cosmos tls not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-COSMOS-TLS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "cosmos tls fails", services: []cloud.Service{testAzureService(true, "", with("AZ-COSMOS-TLS", cloud.Fail)...)}, want: StatusFail},
		{name: "container app https not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-CONTAINERAPP-HTTPS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "messaging tls not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-MESSAGING-TLS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "redis tls not_assessed", services: []cloud.Service{testAzureService(true, "", with("AZ-REDIS-TLS", cloud.NotKnown)...)}, want: StatusNotAssessed},
		{name: "all not_applicable", services: []cloud.Service{testAzureService(true, "",
			testCloudFinding("AZ-APPGW-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-STORAGE-HTTPS", "medium", cloud.Nothing),
			testCloudFinding("AZ-STORAGE-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-SQL-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-SQLMI-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-REDIS-SSL", "high", cloud.Nothing),
			testCloudFinding("AZ-REDIS-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-REDISENT-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-MESSAGING-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-CONTAINERAPP-HTTPS", "medium", cloud.Nothing),
			testCloudFinding("AZ-WEB-HTTPS", "medium", cloud.Nothing),
			testCloudFinding("AZ-WEB-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-WEB-SCM-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-WEB-FTPS", "medium", cloud.Nothing),
			testCloudFinding("AZ-IOTHUB-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-APIM-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-APIM-CIPHERS", "medium", cloud.Nothing),
			testCloudFinding("AZ-COSMOS-TLS", "medium", cloud.Nothing),
		)}, want: StatusNotAssessed},
		{name: "container app https fails", services: []cloud.Service{testAzureService(true, "", with("AZ-CONTAINERAPP-HTTPS", cloud.Fail)...)}, want: StatusFail},
		{name: "messaging tls fails", services: []cloud.Service{testAzureService(true, "", with("AZ-MESSAGING-TLS", cloud.Fail)...)}, want: StatusFail},
		{name: "redis ssl fails", services: []cloud.Service{testAzureService(true, "", with("AZ-REDIS-SSL", cloud.Fail)...)}, want: StatusFail},
		{name: "some pass some not_applicable", services: []cloud.Service{testAzureService(true, "",
			testCloudFinding("AZ-APPGW-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-STORAGE-HTTPS", "medium", cloud.Pass),
			testCloudFinding("AZ-STORAGE-TLS", "medium", cloud.Pass),
			testCloudFinding("AZ-SQL-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-SQLMI-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-REDIS-SSL", "high", cloud.Nothing),
			testCloudFinding("AZ-REDIS-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-REDISENT-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-MESSAGING-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-CONTAINERAPP-HTTPS", "medium", cloud.Nothing),
			testCloudFinding("AZ-WEB-HTTPS", "medium", cloud.Nothing),
			testCloudFinding("AZ-WEB-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-WEB-SCM-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-WEB-FTPS", "medium", cloud.Nothing),
			testCloudFinding("AZ-IOTHUB-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-APIM-TLS", "medium", cloud.Nothing),
			testCloudFinding("AZ-APIM-CIPHERS", "medium", cloud.Nothing),
			testCloudFinding("AZ-COSMOS-TLS", "medium", cloud.Nothing),
		)}, want: StatusPass},
		{name: "all eighteen pass", services: []cloud.Service{testAzureService(true, "", allPass...)}, want: StatusPass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := cloudEncryptionInTransit(&facts{cloud: tc.services})
			if got.Status != tc.want {
				t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
			}
		})
	}
}

func TestSampleAzureTLSFailsEncryptionInTransit(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c := cloud.NewConnector(st, cloud.Config{})
	c.UseSample()
	services, err := c.Connected(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := cloudEncryptionInTransit(&facts{cloud: services})
	if got.Status != StatusFail || !strings.Contains(got.Evidence, "sccsbackup2019") {
		t.Fatalf("expected sample sccsbackup2019 TLS1_0 to fail PR.DS-02, got status=%q evidence=%q", got.Status, got.Evidence)
	}
}

func TestCloudServicesPostureFailClosed(t *testing.T) {
	cases := []struct {
		name         string
		services     []cloud.Service
		want         Status
		wantContains string
	}{
		{name: "empty cloud list", services: nil, want: StatusNotAssessed},
		{name: "disconnected failing snapshot ignored", services: []cloud.Service{
			testAzureService(false, "", testCloudFinding("AZ-STORAGE-PUBLIC", "critical", cloud.Fail)),
		}, want: StatusNotAssessed},
		{name: "connected with nil snapshot only", services: []cloud.Service{
			{ID: cloud.Azure, Name: "Azure", Connected: true},
			{ID: cloud.DevOps, Name: "Azure DevOps", Connected: true},
		}, want: StatusNotAssessed, wantContains: "Azure, Azure DevOps"},
		{name: "unknown service id ignored", services: []cloud.Service{
			{ID: "other", Name: "Other", Connected: true, Snapshot: &cloud.Snapshot{Findings: []cloud.Finding{testCloudFinding("X-1", "critical", cloud.Fail)}}},
		}, want: StatusNotAssessed},
		{name: "empty snapshot no high or critical", services: []cloud.Service{
			{ID: cloud.Azure, Name: "Azure", Connected: true, Snapshot: &cloud.Snapshot{Service: cloud.Azure}},
		}, want: StatusNotAssessed},
		{name: "all high or critical not_applicable", services: []cloud.Service{
			testAzureService(true, "", testCloudFinding("AZ-STORAGE-PUBLIC", "high", cloud.Nothing)),
		}, want: StatusNotAssessed},
		{name: "medium fail ignored when high passes", services: []cloud.Service{
			testAzureService(true, "",
				testCloudFinding("AZ-STORAGE-PUBLIC", "high", cloud.Pass),
				testCloudFinding("AZ-STORAGE-HTTPS", "medium", cloud.Fail),
			),
		}, want: StatusPass},
		{name: "high fail overrides other not_assessed", services: []cloud.Service{
			testAzureService(true, "", testCloudFinding("AZ-STORAGE-PUBLIC", "high", cloud.NotKnown)),
			{ID: cloud.Atlassian, Name: "Jira and Confluence", Connected: true, Snapshot: &cloud.Snapshot{
				Service:  cloud.Atlassian,
				Findings: []cloud.Finding{testCloudFinding("AT-CONFLUENCE-SPACES", "critical", cloud.Fail)},
			}},
		}, want: StatusFail},
		{name: "no fail with high not_assessed", services: []cloud.Service{
			testAzureService(true, "", testCloudFinding("AZ-STORAGE-PUBLIC", "high", cloud.Pass)),
			{ID: cloud.DevOps, Name: "Azure DevOps", Connected: true, Snapshot: &cloud.Snapshot{
				Service:  cloud.DevOps,
				Findings: []cloud.Finding{testCloudFinding("DO-REPO-REVIEW", "high", cloud.NotKnown)},
			}},
		}, want: StatusNotAssessed},
		{name: "all three connected services pass", services: []cloud.Service{
			testAzureService(true, "", testCloudFinding("AZ-STORAGE-PUBLIC", "high", cloud.Pass)),
			{ID: cloud.DevOps, Name: "Azure DevOps", Connected: true, Snapshot: &cloud.Snapshot{
				Service:  cloud.DevOps,
				Findings: []cloud.Finding{testCloudFinding("DO-PROJECT-PUBLIC", "critical", cloud.Pass)},
			}},
			{ID: cloud.Atlassian, Name: "Jira and Confluence", Connected: true, Snapshot: &cloud.Snapshot{
				Service:  cloud.Atlassian,
				Findings: []cloud.Finding{testCloudFinding("AT-JIRA-PROJECTS", "critical", cloud.Pass)},
			}},
		}, want: StatusPass},
		{name: "unread sibling prevents pass", services: []cloud.Service{
			testAzureService(true, "", testCloudFinding("AZ-STORAGE-PUBLIC", "high", cloud.Pass)),
			{ID: cloud.DevOps, Name: "Azure DevOps", Connected: true},
		}, want: StatusNotAssessed, wantContains: "Azure DevOps"},
		{name: "fail beats unread sibling", services: []cloud.Service{
			testAzureService(true, "", testCloudFinding("AZ-STORAGE-PUBLIC", "high", cloud.Fail)),
			{ID: cloud.DevOps, Name: "Azure DevOps", Connected: true},
		}, want: StatusFail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := cloudServicesPosture(&facts{cloud: tc.services})
			if got.Status != tc.want {
				t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
			}
			if tc.wantContains != "" && !strings.Contains(got.Evidence, tc.wantContains) {
				t.Fatalf("evidence %q missing %q", got.Evidence, tc.wantContains)
			}
		})
	}
}

func TestSharePointSharingAndLegacyAuthFailClosed(t *testing.T) {
	areas := []string{m365.AreaSharePoint}
	cases := []struct {
		name string
		snap *m365.Snapshot
		want Status
	}{
		{name: "nil snapshot", snap: nil, want: StatusNotAssessed},
		{name: "area unread even with pass findings", snap: testM365Snap(nil,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-INVITED-USER-MATCH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-DOMAIN-RESTRICTION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "missing new findings", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "missing domain restriction", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-INVITED-USER-MATCH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "domain restriction not_assessed others pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-INVITED-USER-MATCH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-DOMAIN-RESTRICTION", Status: "not_assessed", CurrentValue: "Missing field."},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "domain restriction fail overrides others pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-INVITED-USER-MATCH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-DOMAIN-RESTRICTION", Status: "fail", CurrentValue: "No domain restriction."},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "pass"},
		), want: StatusFail},
		{name: "missing invited user match", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-DOMAIN-RESTRICTION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "invited user match not_assessed others pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-INVITED-USER-MATCH", Status: "not_assessed", CurrentValue: "Missing field."},
			m365.M365Finding{CheckID: "M365-SPO-DOMAIN-RESTRICTION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "invited user match fail overrides others pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-INVITED-USER-MATCH", Status: "fail", CurrentValue: "Different account can redeem."},
			m365.M365Finding{CheckID: "M365-SPO-DOMAIN-RESTRICTION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "pass"},
		), want: StatusFail},
		{name: "idle signout not_assessed others pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-INVITED-USER-MATCH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-DOMAIN-RESTRICTION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "not_assessed", CurrentValue: "Missing timeout."},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "pass"},
		), want: StatusNotAssessed},
		{name: "unmanaged sync fail overrides others pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-INVITED-USER-MATCH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-DOMAIN-RESTRICTION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "fail", CurrentValue: "Unmanaged sync allowed."},
		), want: StatusFail},
		{name: "one fail overrides not_assessed", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "fail", CurrentValue: "Anyone links enabled."},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "not_assessed", CurrentValue: "Missing field."},
			m365.M365Finding{CheckID: "M365-SPO-INVITED-USER-MATCH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-DOMAIN-RESTRICTION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "pass"},
		), want: StatusFail},
		{name: "all seven pass", snap: testM365Snap(areas,
			m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-GUEST-RESHARING", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-INVITED-USER-MATCH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-DOMAIN-RESTRICTION", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-LEGACY-AUTH", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-IDLE-SIGNOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-SPO-UNMANAGED-SYNC", Status: "pass"},
		), want: StatusPass},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sharePointSharingAndLegacyAuth(&facts{m365: tc.snap})
			if got.Status != tc.want {
				t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
			}
		})
	}
}

func TestFrameworksIncludeCloudAndDeepM365Controls(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	e := NewEngine(st, vuln.NewEngine(st), m365.NewConnector(st, m365.GraphConfig{}), audit.NewLogger(st.DB()))
	// Nil cloud connector must remain safe and fail closed to not_assessed.
	posture, err := e.Evaluate(ctx)
	if err != nil {
		t.Fatalf("Evaluate with nil cloud connector: %v", err)
	}
	if len(posture.Frameworks) != 6 {
		t.Fatalf("expected 6 frameworks, got %d", len(posture.Frameworks))
	}
	wantByFW := map[string]struct {
		total    int
		coverage string
		ids      []string
	}{
		"cis-benchmarks": {
			total:    41,
			coverage: "Numbat checks 8 of 153 safeguards, 24 M365 and 9 Azure checks",
			ids:      []string{"CIS-M365-1.3.2", "CIS-M365-2.1", "CIS-M365-5.1.1", "CIS-M365-5.1.2", "CIS-M365-5.1.4.1", "CIS-M365-5.1.4.2", "CIS-M365-5.1.4.3", "CIS-M365-5.1.4.4", "CIS-M365-5.1.6", "CIS-M365-5.2.2.4", "CIS-M365-5.2.2.6", "CIS-M365-5.2.2.7", "CIS-M365-5.2.2.8", "CIS-M365-5.2.2.9", "CIS-M365-5.2.2.10", "CIS-M365-5.2.2.11", "CIS-M365-5.2.2.12", "CIS-M365-5.2.2.13", "CIS-M365-5.2.2.16", "CIS-M365-5.2.3", "CIS-M365-5.3", "CIS-M365-7.2", "CIS-AZURE-1", "CIS-AZURE-2", "CIS-AZURE-3", "CIS-AZURE-4", "CIS-AZURE-5", "CIS-AZURE-6", "CIS-AZURE-7", "CIS-AZURE-8", "CIS-AZURE-9"},
		},
		"iso-27001": {
			total:    12,
			coverage: "Numbat checks 12 of 93 Annex A controls",
			ids:      []string{"A.5.23", "A.8.1", "A.8.13", "A.8.16", "A.8.25"},
		},
		"nist-csf": {
			total:    11,
			coverage: "Numbat checks 11 of 106 outcomes",
			ids:      []string{"DE.CM-09", "PR.DS-02", "PR.DS-11", "PR.PS-06"},
		},
	}
	byID := map[string]FrameworkScore{}
	for _, fw := range posture.Frameworks {
		byID[fw.FrameworkID] = fw
		if strings.Contains(fw.Coverage, "\u2014") || strings.Contains(fw.Summary, "\u2014") {
			t.Errorf("%s contains em dash", fw.FrameworkID)
		}
		for _, c := range fw.Controls {
			if strings.Contains(c.Title, "\u2014") || strings.Contains(c.Evidence, "\u2014") || strings.Contains(c.Remediation, "\u2014") {
				t.Errorf("%s/%s contains em dash", fw.FrameworkID, c.ControlID)
			}
		}
	}
	for fwID, want := range wantByFW {
		fw, ok := byID[fwID]
		if !ok {
			t.Fatalf("missing framework %s", fwID)
		}
		if fw.Total != want.total {
			t.Errorf("%s total = %d, want %d", fwID, fw.Total, want.total)
		}
		if fw.Coverage != want.coverage {
			t.Errorf("%s coverage = %q, want %q", fwID, fw.Coverage, want.coverage)
		}
		controls := map[string]ControlEvidence{}
		for _, c := range fw.Controls {
			controls[c.ControlID] = c
		}
		for _, cid := range want.ids {
			c, ok := controls[cid]
			if !ok {
				t.Errorf("%s missing control %s", fwID, cid)
				continue
			}
			if c.Status != StatusNotAssessed {
				t.Errorf("%s/%s with nothing connected = %q, want not_assessed", fwID, cid, c.Status)
			}
		}
	}
}

func TestAzureBackupAndKeyVaultFailClosed(t *testing.T) {
	t.Run("backup protection", func(t *testing.T) {
		allPass := []cloud.Finding{
			testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
			testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
			testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
			testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
			testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
			testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
			testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
			testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
			testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
		}
		cases := []struct {
			name     string
			services []cloud.Service
			want     Status
		}{
			{name: "disconnected", services: nil, want: StatusNotAssessed},
			{name: "unread", services: []cloud.Service{testAzureService(true, "expired")}, want: StatusNotAssessed},
			{name: "missing backup vault checks", services: []cloud.Service{testAzureService(true, "", allPass[:2]...)}, want: StatusNotAssessed},
			{name: "missing backup vault immutable", services: []cloud.Service{testAzureService(true, "", allPass[:3]...)}, want: StatusNotAssessed},
			{name: "missing pgmysql backup", services: []cloud.Service{testAzureService(true, "", allPass[:4]...)}, want: StatusNotAssessed},
			{name: "missing ossdb geo backup", services: []cloud.Service{testAzureService(true, "", allPass[:5]...)}, want: StatusNotAssessed},
			{name: "missing sql db geo backup", services: []cloud.Service{testAzureService(true, "", allPass[:6]...)}, want: StatusNotAssessed},
			{name: "missing cosmos continuous backup", services: []cloud.Service{testAzureService(true, "", allPass[:7]...)}, want: StatusNotAssessed},
			{name: "missing registry soft delete", services: []cloud.Service{testAzureService(true, "", allPass[:8]...)}, want: StatusNotAssessed},
			{name: "partial not_known", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.NotKnown),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusNotAssessed},
			{name: "backup vault soft delete not_known", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.NotKnown),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusNotAssessed},
			{name: "pgmysql backup not_known", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.NotKnown),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusNotAssessed},
			{name: "ossdb geo backup not_known", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.NotKnown),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusNotAssessed},
			{name: "sql db geo backup not_known", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.NotKnown),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusNotAssessed},
			{name: "cosmos continuous backup not_known", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.NotKnown),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusNotAssessed},
			{name: "registry soft delete not_known", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.NotKnown),
			)}, want: StatusNotAssessed},
			{name: "all not_applicable", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Nothing),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Nothing),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Nothing),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Nothing),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Nothing),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Nothing),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Nothing),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Nothing),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Nothing),
			)}, want: StatusNotAssessed},
			{name: "fail overrides not_known", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Fail),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.NotKnown),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusFail},
			{name: "backup vault immutable fail overrides pass", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Fail),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusFail},
			{name: "pgmysql backup fail overrides pass", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Fail),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusFail},
			{name: "ossdb geo backup fail overrides pass", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Fail),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusFail},
			{name: "sql db geo backup fail overrides pass", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Fail),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusFail},
			{name: "cosmos continuous backup fail overrides pass", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Fail),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Pass),
			)}, want: StatusFail},
			{name: "registry soft delete fail overrides pass", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-BACKUP-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUP-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-SOFTDELETE", "high", cloud.Pass),
				testCloudFinding("AZ-BACKUPVAULT-IMMUTABLE", "medium", cloud.Pass),
				testCloudFinding("AZ-PGMYSQL-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-OSSDB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-SQL-DB-GEO-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-COSMOS-CONTINUOUS-BACKUP", "medium", cloud.Pass),
				testCloudFinding("AZ-REGISTRY-SOFTDELETE", "medium", cloud.Fail),
			)}, want: StatusFail},
			{name: "all nine pass", services: []cloud.Service{testAzureService(true, "", allPass...)}, want: StatusPass},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := azureBackupProtection(&facts{cloud: tc.services}); got.Status != tc.want {
					t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
				}
			})
		}
	})

	t.Run("key vault security", func(t *testing.T) {
		allPass := []cloud.Finding{
			testCloudFinding("AZ-VAULT-SOFTDELETE", "medium", cloud.Pass),
			testCloudFinding("AZ-VAULT-RETENTION", "medium", cloud.Pass),
			testCloudFinding("AZ-VAULT-PURGE", "medium", cloud.Pass),
			testCloudFinding("AZ-VAULT-RBAC", "medium", cloud.Pass),
			testCloudFinding("AZ-VAULT-NETWORK", "medium", cloud.Pass),
		}
		cases := []struct {
			name     string
			services []cloud.Service
			want     Status
		}{
			{name: "disconnected", services: nil, want: StatusNotAssessed},
			{name: "unread", services: []cloud.Service{testAzureService(true, "expired")}, want: StatusNotAssessed},
			{name: "missing one", services: []cloud.Service{testAzureService(true, "", allPass[:4]...)}, want: StatusNotAssessed},
			{name: "partial not_known", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-VAULT-SOFTDELETE", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-RETENTION", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-PURGE", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-RBAC", "medium", cloud.NotKnown),
				testCloudFinding("AZ-VAULT-NETWORK", "medium", cloud.Pass),
			)}, want: StatusNotAssessed},
			{name: "retention not_known", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-VAULT-SOFTDELETE", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-RETENTION", "medium", cloud.NotKnown),
				testCloudFinding("AZ-VAULT-PURGE", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-RBAC", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-NETWORK", "medium", cloud.Pass),
			)}, want: StatusNotAssessed},
			{name: "all not_applicable", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-VAULT-SOFTDELETE", "medium", cloud.Nothing),
				testCloudFinding("AZ-VAULT-RETENTION", "medium", cloud.Nothing),
				testCloudFinding("AZ-VAULT-PURGE", "medium", cloud.Nothing),
				testCloudFinding("AZ-VAULT-RBAC", "medium", cloud.Nothing),
				testCloudFinding("AZ-VAULT-NETWORK", "medium", cloud.Nothing),
			)}, want: StatusNotAssessed},
			{name: "fail overrides pass", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-VAULT-SOFTDELETE", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-RETENTION", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-PURGE", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-RBAC", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-NETWORK", "medium", cloud.Fail),
			)}, want: StatusFail},
			{name: "retention fail overrides pass", services: []cloud.Service{testAzureService(true, "",
				testCloudFinding("AZ-VAULT-SOFTDELETE", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-RETENTION", "medium", cloud.Fail),
				testCloudFinding("AZ-VAULT-PURGE", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-RBAC", "medium", cloud.Pass),
				testCloudFinding("AZ-VAULT-NETWORK", "medium", cloud.Pass),
			)}, want: StatusFail},
			{name: "all pass", services: []cloud.Service{testAzureService(true, "", allPass...)}, want: StatusPass},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := azureKeyVaultSecurity(&facts{cloud: tc.services}); got.Status != tc.want {
					t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
				}
			})
		}
	})
}

func TestCISAzureControlsThreeToSixFailClosed(t *testing.T) {
	controls := []struct {
		name string
		fn   func(*facts) assessment
		ids  []string
	}{
		{"CIS-AZURE-3 defender", azureDefenderForCloud, []string{"AZ-DEFENDER-PLANS", "AZ-DEFENDER-ARM", "AZ-DEFENDER-CSPM", "AZ-DEFENDER-CONTACTS", "AZ-DEFENDER-MDE", "AZ-DEFENDER-MDA"}},
		{"CIS-AZURE-4 access", azureSubscriptionAccess, []string{"AZ-ACCESS-OWNERS", "AZ-ACCESS-APPS"}},
		{"CIS-AZURE-5 compute and AKS", azureComputeAndAKSHardening, []string{"AZ-VM-SSH-PASSWORD", "AZ-VMSS-SSH-PASSWORD", "AZ-VM-PATCH-MODE", "AZ-VM-LINUX-PATCH-MODE", "AZ-VM-MANAGED-DISK", "AZ-VMSS-AUTO-UPGRADE", "AZ-DISK-ENTRA-AUTH", "AZ-SNAPSHOT-ENTRA-AUTH", "AZ-AKS-RBAC", "AZ-AKS-AZURE-RBAC", "AZ-AKS-LOCAL-ACCOUNTS", "AZ-AKS-RUN-COMMAND", "AZ-AKS-NODE-OS-UPGRADE", "AZ-AKS-NET-POLICY", "AZ-AKS-AZURE-POLICY"}},
		{"CIS-AZURE-6 logging", azureLoggingSecurity, []string{"AZ-LOGS-RETENTION", "AZ-LOGS-AUTH", "AZ-ACTIVITY-ALERTS"}},
	}
	makeAll := func(ids []string, status string) []cloud.Finding {
		out := make([]cloud.Finding, 0, len(ids))
		for _, id := range ids {
			out = append(out, testCloudFinding(id, "medium", status))
		}
		return out
	}
	for _, ctrl := range controls {
		t.Run(ctrl.name, func(t *testing.T) {
			allPass := makeAll(ctrl.ids, cloud.Pass)
			withIdx := func(idx int, status string) []cloud.Finding {
				out := append([]cloud.Finding(nil), allPass...)
				out[idx] = testCloudFinding(ctrl.ids[idx], "medium", status)
				return out
			}
			failOverUnknown := append([]cloud.Finding(nil), allPass...)
			failOverUnknown[0] = testCloudFinding(ctrl.ids[0], "medium", cloud.Fail)
			failOverUnknown[1] = testCloudFinding(ctrl.ids[1], "medium", cloud.NotKnown)
			cases := []struct {
				name     string
				services []cloud.Service
				want     Status
			}{
				{name: "disconnected", services: nil, want: StatusNotAssessed},
				{name: "unread", services: []cloud.Service{testAzureService(true, "expired")}, want: StatusNotAssessed},
				{name: "missing last check", services: []cloud.Service{testAzureService(true, "", allPass[:len(allPass)-1]...)}, want: StatusNotAssessed},
				{name: "partial not_known", services: []cloud.Service{testAzureService(true, "", withIdx(0, cloud.NotKnown)...)}, want: StatusNotAssessed},
				{name: "all not_applicable", services: []cloud.Service{testAzureService(true, "", makeAll(ctrl.ids, cloud.Nothing)...)}, want: StatusNotAssessed},
				{name: "fail overrides not_known", services: []cloud.Service{testAzureService(true, "", failOverUnknown...)}, want: StatusFail},
				{name: "fail overrides pass", services: []cloud.Service{testAzureService(true, "", withIdx(len(allPass)-1, cloud.Fail)...)}, want: StatusFail},
				{name: "all pass", services: []cloud.Service{testAzureService(true, "", allPass...)}, want: StatusPass},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					if got := ctrl.fn(&facts{cloud: tc.services}); got.Status != tc.want {
						t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
					}
				})
			}
		})
	}
}

func TestCISAzureSevenAndDevOpsSecureDeliveryFailClosed(t *testing.T) {
	serviceOf := func(id, name string, connected bool, problem string, findings ...cloud.Finding) cloud.Service {
		svc := cloud.Service{ID: id, Name: name, Connected: connected, Problem: problem}
		if problem == "" {
			svc.Snapshot = &cloud.Snapshot{Service: id, Findings: findings}
		}
		return svc
	}
	controls := []struct {
		name      string
		serviceID string
		label     string
		fn        func(*facts) assessment
		ids       []string
	}{
		{
			name:      "CIS-AZURE-7 entra-only auth",
			serviceID: cloud.Azure,
			label:     "Azure",
			fn:        azureEntraOnlyAuth,
			ids: []string{
				"AZ-STORAGE-KEYS", "AZ-STORAGE-OAUTH", "AZ-STORAGE-COPY-SCOPE", "AZ-STORAGE-SFTP", "AZ-STORAGE-SAS-POLICY", "AZ-STORAGE-KEY-ROTATION",
				"AZ-SQL-ENTRA", "AZ-SQLMI-ENTRA", "AZ-PG-ENTRA-ONLY",
				"AZ-COSMOS-KEYS", "AZ-COSMOS-META-WRITE", "AZ-REDIS-AUTH",
				"AZ-MESSAGING-AUTH", "AZ-EVENTGRID-AUTH", "AZ-SIGNALR-AUTH", "AZ-WEBPUBSUB-AUTH", "AZ-ACS-AUTH",
				"AZ-REGISTRY-ADMIN", "AZ-WEB-BASIC-AUTH", "AZ-APPCONFIG-AUTH", "AZ-AUTOMATION-AUTH",
				"AZ-AI-AUTH", "AZ-BOT-AUTH", "AZ-SEARCH-AUTH", "AZ-SYNAPSE-ENTRA", "AZ-MAPS-AUTH",
				"AZ-BATCH-AUTH", "AZ-APPINSIGHTS-AUTH", "AZ-GRAFANA-APIKEY", "AZ-IOTHUB-AUTH",
			},
		},
		{
			name:      "DevOps secure delivery",
			serviceID: cloud.DevOps,
			label:     "Azure DevOps",
			fn:        devOpsSecureDelivery,
			ids: []string{
				"DO-PROJECT-PUBLIC", "DO-REPO-REVIEW", "DO-REPO-LAST-PUSH", "DO-REPO-RESET-VOTES", "DO-REPO-BUILD",
				"DO-CONNECTION-OPEN", "DO-CONNECTION-CHECKS", "DO-CONNECTION-SECRET",
				"DO-QUEUE-OPEN", "DO-QUEUE-CHECKS", "DO-VARIABLES-SECRET", "DO-VARIABLES-OPEN", "DO-VARIABLES-CHECKS",
				"DO-ENV-OPEN", "DO-ENV-CHECKS", "DO-SECUREFILE-OPEN", "DO-SECUREFILE-CHECKS",
				"DO-PIPELINE-FORKS", "DO-PIPELINE-FORK-APPROVAL", "DO-PIPELINE-SCOPE", "DO-PIPELINE-INPUTS", "DO-PIPELINE-CLASSIC",
			},
		},
	}
	makeAll := func(ids []string, status string) []cloud.Finding {
		out := make([]cloud.Finding, 0, len(ids))
		for _, id := range ids {
			out = append(out, testCloudFinding(id, "medium", status))
		}
		return out
	}
	for _, ctrl := range controls {
		t.Run(ctrl.name, func(t *testing.T) {
			allPass := makeAll(ctrl.ids, cloud.Pass)
			withIdx := func(idx int, status string) []cloud.Finding {
				out := append([]cloud.Finding(nil), allPass...)
				out[idx] = testCloudFinding(ctrl.ids[idx], "medium", status)
				return out
			}
			failOverUnknown := append([]cloud.Finding(nil), allPass...)
			failOverUnknown[0] = testCloudFinding(ctrl.ids[0], "medium", cloud.Fail)
			failOverUnknown[1] = testCloudFinding(ctrl.ids[1], "medium", cloud.NotKnown)
			cases := []struct {
				name     string
				services []cloud.Service
				want     Status
			}{
				{name: "disconnected", services: nil, want: StatusNotAssessed},
				{name: "unread", services: []cloud.Service{serviceOf(ctrl.serviceID, ctrl.label, true, "expired")}, want: StatusNotAssessed},
				{name: "missing last check", services: []cloud.Service{serviceOf(ctrl.serviceID, ctrl.label, true, "", allPass[:len(allPass)-1]...)}, want: StatusNotAssessed},
				{name: "partial not_known", services: []cloud.Service{serviceOf(ctrl.serviceID, ctrl.label, true, "", withIdx(0, cloud.NotKnown)...)}, want: StatusNotAssessed},
				{name: "all not_applicable", services: []cloud.Service{serviceOf(ctrl.serviceID, ctrl.label, true, "", makeAll(ctrl.ids, cloud.Nothing)...)}, want: StatusNotAssessed},
				{name: "fail overrides not_known", services: []cloud.Service{serviceOf(ctrl.serviceID, ctrl.label, true, "", failOverUnknown...)}, want: StatusFail},
				{name: "fail overrides pass", services: []cloud.Service{serviceOf(ctrl.serviceID, ctrl.label, true, "", withIdx(len(allPass)-1, cloud.Fail)...)}, want: StatusFail},
				{name: "all pass", services: []cloud.Service{serviceOf(ctrl.serviceID, ctrl.label, true, "", allPass...)}, want: StatusPass},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					if got := ctrl.fn(&facts{cloud: tc.services}); got.Status != tc.want {
						t.Fatalf("status = %q, want %q (evidence: %s)", got.Status, tc.want, got.Evidence)
					}
				})
			}
		})
	}
}

func TestEntraTokenLifetimeAndExtSelfServiceFailClosed(t *testing.T) {
	t.Run("entraTokenLifetime", func(t *testing.T) {
		build := func(cov, status string) *m365.Snapshot {
			return &m365.Snapshot{
				Coverage: map[string]m365.AreaStatus{m365.AreaTokenPolicies: {Status: cov}},
				Findings: []m365.M365Finding{{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: status, CurrentValue: "v", Remediation: "r"}},
			}
		}
		if got := entraTokenLifetime(&facts{}); got.Status != StatusNotAssessed {
			t.Fatalf("disconnected: got %q", got.Status)
		}
		if got := entraTokenLifetime(&facts{m365: build(m365.AreaNoPermission, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("unread: got %q", got.Status)
		}
		if got := entraTokenLifetime(&facts{m365: build(m365.AreaOK, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("not_assessed: got %q", got.Status)
		}
		if got := entraTokenLifetime(&facts{m365: build(m365.AreaOK, "fail")}); got.Status != StatusFail {
			t.Fatalf("fail: got %q", got.Status)
		}
		if got := entraTokenLifetime(&facts{m365: build(m365.AreaOK, "pass")}); got.Status != StatusPass {
			t.Fatalf("pass: got %q", got.Status)
		}
	})

	t.Run("entraIdleTimeout", func(t *testing.T) {
		build := func(cov, status string) *m365.Snapshot {
			return &m365.Snapshot{
				Coverage: map[string]m365.AreaStatus{m365.AreaIdleTimeout: {Status: cov}},
				Findings: []m365.M365Finding{{CheckID: "M365-ENTRA-IDLE-TIMEOUT", Status: status, CurrentValue: "v", Remediation: "r"}},
			}
		}
		if got := entraIdleTimeout(&facts{}); got.Status != StatusNotAssessed {
			t.Fatalf("disconnected: got %q", got.Status)
		}
		if got := entraIdleTimeout(&facts{m365: build(m365.AreaNoPermission, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("unread: got %q", got.Status)
		}
		if got := entraIdleTimeout(&facts{m365: build(m365.AreaOK, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("not_assessed: got %q", got.Status)
		}
		if got := entraIdleTimeout(&facts{m365: build(m365.AreaOK, "fail")}); got.Status != StatusFail {
			t.Fatalf("fail: got %q", got.Status)
		}
		if got := entraIdleTimeout(&facts{m365: build(m365.AreaOK, "pass")}); got.Status != StatusPass {
			t.Fatalf("pass: got %q", got.Status)
		}
	})

	t.Run("entraExtSelfServiceSignUp", func(t *testing.T) {
		build := func(cov, status string) *m365.Snapshot {
			return &m365.Snapshot{
				Coverage: map[string]m365.AreaStatus{m365.AreaAuthFlows: {Status: cov}},
				Findings: []m365.M365Finding{{CheckID: "M365-ENTRA-EXT-SELFSERVICE", Status: status, CurrentValue: "v", Remediation: "r"}},
			}
		}
		if got := entraExtSelfServiceSignUp(&facts{}); got.Status != StatusNotAssessed {
			t.Fatalf("disconnected: got %q", got.Status)
		}
		if got := entraExtSelfServiceSignUp(&facts{m365: build(m365.AreaNoPermission, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("unread: got %q", got.Status)
		}
		if got := entraExtSelfServiceSignUp(&facts{m365: build(m365.AreaOK, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("not_assessed: got %q", got.Status)
		}
		if got := entraExtSelfServiceSignUp(&facts{m365: build(m365.AreaOK, "fail")}); got.Status != StatusFail {
			t.Fatalf("fail: got %q", got.Status)
		}
		if got := entraExtSelfServiceSignUp(&facts{m365: build(m365.AreaOK, "pass")}); got.Status != StatusPass {
			t.Fatalf("pass: got %q", got.Status)
		}
	})

	t.Run("CIS-M365-5.1.6 and CIS-M365-5.2.2.8 fail closed on new checks", func(t *testing.T) {
		baseAreas := []string{
			m365.AreaEntraPolicies, m365.AreaCrossTenant, m365.AreaPrivilegedRoles,
			m365.AreaGroupSettings, m365.AreaConditionalAccess,
		}
		baseFindings := []m365.M365Finding{
			{CheckID: "M365-ENTRA-GUEST-ACCESS", Status: "pass"},
			{CheckID: "M365-ENTRA-CROSS-TENANT-B2B", Status: "pass"},
			{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT", Status: "pass"},
			{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "pass"},
			{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
			{CheckID: "M365-ENTRA-GROUP-GUESTS", Status: "pass"},
			{CheckID: "M365-CA-ADMIN-SESSION", Status: "pass"},
		}
		getCtrl := func(snap *m365.Snapshot, id string) Status {
			for _, fw := range otherFrameworks(&facts{m365: snap}) {
				if fw.FrameworkID != "cis-benchmarks" {
					continue
				}
				for _, c := range fw.Controls {
					if c.ControlID == id {
						return c.Status
					}
				}
			}
			t.Fatalf("control %s not found", id)
			return ""
		}

		// Missing new areas must never pass.
		snapMissing := testM365Snap(baseAreas, baseFindings...)
		if st := getCtrl(snapMissing, "CIS-M365-5.1.6"); st != StatusNotAssessed {
			t.Errorf("CIS-M365-5.1.6 without AreaAuthFlows = %q, want not_assessed", st)
		}
		if st := getCtrl(snapMissing, "CIS-M365-5.2.2.8"); st != StatusNotAssessed {
			t.Errorf("CIS-M365-5.2.2.8 without AreaTokenPolicies = %q, want not_assessed", st)
		}

		fullAreas := append(append([]string(nil), baseAreas...), m365.AreaAuthFlows, m365.AreaTokenPolicies, m365.AreaIdleTimeout, m365.AreaCrossTenantPartners)
		outboundPass := []m365.M365Finding{
			{CheckID: "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND", Status: "pass"},
			{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND", Status: "pass"},
		}
		snapNoOutbound := testM365Snap(fullAreas, append(append([]m365.M365Finding(nil), baseFindings...),
			m365.M365Finding{CheckID: "M365-ENTRA-EXT-SELFSERVICE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-IDLE-TIMEOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT", Status: "pass"},
		)...)
		if st := getCtrl(snapNoOutbound, "CIS-M365-5.1.6"); st != StatusNotAssessed {
			t.Errorf("CIS-M365-5.1.6 without outbound cross-tenant checks = %q, want not_assessed", st)
		}

		snapNoPartners := testM365Snap(append(append([]string(nil), baseAreas...), m365.AreaAuthFlows, m365.AreaTokenPolicies), append(append(append([]m365.M365Finding(nil), baseFindings...), outboundPass...),
			m365.M365Finding{CheckID: "M365-ENTRA-EXT-SELFSERVICE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: "pass"},
		)...)
		if st := getCtrl(snapNoPartners, "CIS-M365-5.1.6"); st != StatusNotAssessed {
			t.Errorf("CIS-M365-5.1.6 without AreaCrossTenantPartners = %q, want not_assessed", st)
		}
		if st := getCtrl(snapNoPartners, "CIS-M365-5.2.2.8"); st != StatusNotAssessed {
			t.Errorf("CIS-M365-5.2.2.8 without AreaIdleTimeout = %q, want not_assessed", st)
		}

		snapFail := testM365Snap(fullAreas, append(append(append([]m365.M365Finding(nil), baseFindings...), outboundPass...),
			m365.M365Finding{CheckID: "M365-ENTRA-EXT-SELFSERVICE", Status: "fail", CurrentValue: "enabled"},
			m365.M365Finding{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: "fail", CurrentValue: "long"},
			m365.M365Finding{CheckID: "M365-ENTRA-IDLE-TIMEOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT", Status: "pass"},
		)...)
		if st := getCtrl(snapFail, "CIS-M365-5.1.6"); st != StatusFail {
			t.Errorf("CIS-M365-5.1.6 with failing ext self-service = %q, want fail", st)
		}
		if st := getCtrl(snapFail, "CIS-M365-5.2.2.8"); st != StatusFail {
			t.Errorf("CIS-M365-5.2.2.8 with failing token lifetime = %q, want fail", st)
		}

		snapOutboundFail := testM365Snap(fullAreas, append(append([]m365.M365Finding(nil), baseFindings...),
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND", Status: "fail", CurrentValue: "allowed"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-EXT-SELFSERVICE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-IDLE-TIMEOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT", Status: "pass"},
		)...)
		if st := getCtrl(snapOutboundFail, "CIS-M365-5.1.6"); st != StatusFail {
			t.Errorf("CIS-M365-5.1.6 with failing outbound B2B = %q, want fail", st)
		}

		snapIdleFail := testM365Snap(fullAreas, append(append(append([]m365.M365Finding(nil), baseFindings...), outboundPass...),
			m365.M365Finding{CheckID: "M365-ENTRA-EXT-SELFSERVICE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-IDLE-TIMEOUT", Status: "fail", CurrentValue: "missing"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT", Status: "pass"},
		)...)
		if st := getCtrl(snapIdleFail, "CIS-M365-5.2.2.8"); st != StatusFail {
			t.Errorf("CIS-M365-5.2.2.8 with failing idle timeout = %q, want fail", st)
		}

		snapPass := testM365Snap(fullAreas, append(append(append([]m365.M365Finding(nil), baseFindings...), outboundPass...),
			m365.M365Finding{CheckID: "M365-ENTRA-EXT-SELFSERVICE", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-IDLE-TIMEOUT", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "pass"},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT", Status: "pass"},
		)...)
		if st := getCtrl(snapPass, "CIS-M365-5.1.6"); st != StatusPass {
			t.Errorf("CIS-M365-5.1.6 all pass = %q, want pass", st)
		}
		if st := getCtrl(snapPass, "CIS-M365-5.2.2.8"); st != StatusPass {
			t.Errorf("CIS-M365-5.2.2.8 all pass = %q, want pass", st)
		}
	})
}

func TestEntraCrossTenantOutboundFailClosed(t *testing.T) {
	build := func(cov string, findings ...m365.M365Finding) *m365.Snapshot {
		return &m365.Snapshot{
			Coverage: map[string]m365.AreaStatus{m365.AreaCrossTenant: {Status: cov}},
			Findings: findings,
		}
	}
	b2bPass := m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND", Status: "pass"}
	directPass := m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND", Status: "pass"}
	if got := entraCrossTenantOutbound(&facts{}); got.Status != StatusNotAssessed {
		t.Fatalf("disconnected: got %q", got.Status)
	}
	if got := entraCrossTenantOutbound(&facts{m365: build(m365.AreaNoPermission, b2bPass, directPass)}); got.Status != StatusNotAssessed {
		t.Fatalf("unread: got %q", got.Status)
	}
	if got := entraCrossTenantOutbound(&facts{m365: build(m365.AreaOK, b2bPass)}); got.Status != StatusNotAssessed {
		t.Fatalf("missing finding: got %q", got.Status)
	}
	if got := entraCrossTenantOutbound(&facts{m365: build(m365.AreaOK, b2bPass, m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND", Status: "not_assessed"})}); got.Status != StatusNotAssessed {
		t.Fatalf("partial not_assessed: got %q", got.Status)
	}
	if got := entraCrossTenantOutbound(&facts{m365: build(m365.AreaOK, m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND", Status: "fail", CurrentValue: "outbound allowed"}, m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND", Status: "not_assessed"})}); got.Status != StatusFail {
		t.Fatalf("fail overrides not_assessed: got %q", got.Status)
	}
	if got := entraCrossTenantOutbound(&facts{m365: build(m365.AreaOK, b2bPass, directPass)}); got.Status != StatusPass {
		t.Fatalf("both pass: got %q", got.Status)
	}
}

func TestEntraCrossTenantPartnersFailClosed(t *testing.T) {
	build := func(cov string, findings ...m365.M365Finding) *m365.Snapshot {
		return &m365.Snapshot{
			Coverage: map[string]m365.AreaStatus{m365.AreaCrossTenantPartners: {Status: cov}},
			Findings: findings,
		}
	}
	trustPass := m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "pass"}
	autoPass := m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT", Status: "pass"}
	if got := entraCrossTenantPartners(&facts{}); got.Status != StatusNotAssessed {
		t.Fatalf("disconnected: got %q", got.Status)
	}
	if got := entraCrossTenantPartners(&facts{m365: build(m365.AreaNoPermission, trustPass, autoPass)}); got.Status != StatusNotAssessed {
		t.Fatalf("unread: got %q", got.Status)
	}
	if got := entraCrossTenantPartners(&facts{m365: build(m365.AreaOK, trustPass)}); got.Status != StatusNotAssessed {
		t.Fatalf("missing finding: got %q", got.Status)
	}
	if got := entraCrossTenantPartners(&facts{m365: build(m365.AreaOK, trustPass, m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT", Status: "not_assessed"})}); got.Status != StatusNotAssessed {
		t.Fatalf("partial not_assessed: got %q", got.Status)
	}
	if got := entraCrossTenantPartners(&facts{m365: build(m365.AreaOK, m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "fail", CurrentValue: "trusts MFA"}, m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT", Status: "not_assessed"})}); got.Status != StatusFail {
		t.Fatalf("fail overrides not_assessed: got %q", got.Status)
	}
	if got := entraCrossTenantPartners(&facts{m365: build(m365.AreaOK, trustPass, autoPass)}); got.Status != StatusPass {
		t.Fatalf("both pass: got %q", got.Status)
	}
}

func TestCISSecurityDefaultsAndPIMPolicyFailClosed(t *testing.T) {
	t.Run("CIS-M365-5.1.1 security defaults", func(t *testing.T) {
		snap := func(cov string, status string) *m365.Snapshot {
			return &m365.Snapshot{
				Coverage: map[string]m365.AreaStatus{m365.AreaSecurityDefaults: {Status: cov}},
				Findings: []m365.M365Finding{{CheckID: "M365-ENTRA-SECURITY-DEFAULTS", Status: status, CurrentValue: "v", Remediation: "r"}},
			}
		}
		if got := entraSecurityDefaults(&facts{}); got.Status != StatusNotAssessed {
			t.Fatalf("disconnected: got %q", got.Status)
		}
		if got := entraSecurityDefaults(&facts{m365: snap(m365.AreaNoPermission, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("unread: got %q", got.Status)
		}
		if got := entraSecurityDefaults(&facts{m365: snap(m365.AreaOK, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("not_assessed: got %q", got.Status)
		}
		if got := entraSecurityDefaults(&facts{m365: snap(m365.AreaOK, "fail")}); got.Status != StatusFail {
			t.Fatalf("fail: got %q", got.Status)
		}
		if got := entraSecurityDefaults(&facts{m365: snap(m365.AreaOK, "pass")}); got.Status != StatusPass {
			t.Fatalf("pass: got %q", got.Status)
		}
	})

	t.Run("CIS-M365-5.3 global admin PIM policy", func(t *testing.T) {
		ids := []string{"M365-ENTRA-PIM-GA-MFA", "M365-ENTRA-PIM-GA-APPROVAL", "M365-ENTRA-PIM-GA-DURATION", "M365-ENTRA-PIM-GA-NO-PERM"}
		buildSnap := func(cov string, statuses ...string) *m365.Snapshot {
			var fs []m365.M365Finding
			for i, st := range statuses {
				fs = append(fs, m365.M365Finding{CheckID: ids[i], Status: st, CurrentValue: "v", Remediation: "r"})
			}
			return &m365.Snapshot{
				Coverage: map[string]m365.AreaStatus{m365.AreaPIMPolicy: {Status: cov}},
				Findings: fs,
			}
		}
		if got := entraPIMRolePolicy(&facts{}); got.Status != StatusNotAssessed {
			t.Fatalf("disconnected: got %q", got.Status)
		}
		if got := entraPIMRolePolicy(&facts{m365: buildSnap(m365.AreaNoPermission, "not_assessed", "not_assessed", "not_assessed", "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("unread: got %q", got.Status)
		}
		if got := entraPIMRolePolicy(&facts{m365: buildSnap(m365.AreaOK, "pass", "pass", "pass", "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("partial not_assessed: got %q", got.Status)
		}
		if got := entraPIMRolePolicy(&facts{m365: buildSnap(m365.AreaOK, "fail", "pass", "pass", "not_assessed")}); got.Status != StatusFail {
			t.Fatalf("fail overrides not_assessed: got %q", got.Status)
		}
		if got := entraPIMRolePolicy(&facts{m365: buildSnap(m365.AreaOK, "pass", "pass", "pass", "pass")}); got.Status != StatusPass {
			t.Fatalf("all pass: got %q", got.Status)
		}
	})

	t.Run("CIS-M365-1.3.2 domain password expiry", func(t *testing.T) {
		snap := func(cov, status string) *m365.Snapshot {
			return &m365.Snapshot{
				Coverage: map[string]m365.AreaStatus{m365.AreaDomains: {Status: cov}},
				Findings: []m365.M365Finding{{CheckID: "M365-ENTRA-PASSWORD-EXPIRY", Status: status, CurrentValue: "v", Remediation: "r"}},
			}
		}
		if got := entraPasswordExpiry(&facts{}); got.Status != StatusNotAssessed {
			t.Fatalf("disconnected: got %q", got.Status)
		}
		if got := entraPasswordExpiry(&facts{m365: snap(m365.AreaNoPermission, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("unread: got %q", got.Status)
		}
		if got := entraPasswordExpiry(&facts{m365: snap(m365.AreaOK, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("not_assessed: got %q", got.Status)
		}
		if got := entraPasswordExpiry(&facts{m365: snap(m365.AreaOK, "fail")}); got.Status != StatusFail {
			t.Fatalf("fail: got %q", got.Status)
		}
		if got := entraPasswordExpiry(&facts{m365: snap(m365.AreaOK, "pass")}); got.Status != StatusPass {
			t.Fatalf("pass: got %q", got.Status)
		}
	})

	t.Run("ISO 27001 A.8.1 intune default compliance settings", func(t *testing.T) {
		buildSnap := func(cov, s1, s2 string) *m365.Snapshot {
			return &m365.Snapshot{
				Coverage: map[string]m365.AreaStatus{m365.AreaIntuneSettings: {Status: cov}},
				Findings: []m365.M365Finding{
					{CheckID: "M365-INTUNE-SECURE-BY-DEFAULT", Status: s1, CurrentValue: "v", Remediation: "r"},
					{CheckID: "M365-INTUNE-CHECKIN-THRESHOLD", Status: s2, CurrentValue: "v", Remediation: "r"},
				},
			}
		}
		if got := intuneSecureByDefault(&facts{}); got.Status != StatusNotAssessed {
			t.Fatalf("disconnected: got %q", got.Status)
		}
		if got := intuneSecureByDefault(&facts{m365: buildSnap(m365.AreaNoPermission, "not_assessed", "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("unread: got %q", got.Status)
		}
		if got := intuneSecureByDefault(&facts{m365: buildSnap(m365.AreaOK, "pass", "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("partial not_assessed: got %q", got.Status)
		}
		if got := intuneSecureByDefault(&facts{m365: buildSnap(m365.AreaOK, "fail", "not_assessed")}); got.Status != StatusFail {
			t.Fatalf("fail overrides not_assessed: got %q", got.Status)
		}
		if got := intuneSecureByDefault(&facts{m365: buildSnap(m365.AreaOK, "pass", "pass")}); got.Status != StatusPass {
			t.Fatalf("all pass: got %q", got.Status)
		}
	})

	t.Run("CIS-M365-5.1.2 oauth risky grants", func(t *testing.T) {
		buildSnap := func(cov, status string) *m365.Snapshot {
			return &m365.Snapshot{
				Coverage: map[string]m365.AreaStatus{m365.AreaOAuthGrants: {Status: cov}},
				Findings: []m365.M365Finding{
					{CheckID: "M365-ENTRA-OAUTH-RISKY-GRANTS", Status: status, CurrentValue: "v", Remediation: "r"},
				},
			}
		}
		if got := entraOAuthRiskyGrants(&facts{}); got.Status != StatusNotAssessed {
			t.Fatalf("disconnected: got %q", got.Status)
		}
		if got := entraOAuthRiskyGrants(&facts{m365: buildSnap(m365.AreaNoPermission, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("unread: got %q", got.Status)
		}
		if got := entraOAuthRiskyGrants(&facts{m365: buildSnap(m365.AreaOK, "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("not_assessed: got %q", got.Status)
		}
		if got := entraOAuthRiskyGrants(&facts{m365: buildSnap(m365.AreaOK, "fail")}); got.Status != StatusFail {
			t.Fatalf("fail: got %q", got.Status)
		}
		if got := entraOAuthRiskyGrants(&facts{m365: buildSnap(m365.AreaOK, "pass")}); got.Status != StatusPass {
			t.Fatalf("pass: got %q", got.Status)
		}
	})

	t.Run("ISO 27001 A.8.1 intune enrolment restrictions", func(t *testing.T) {
		buildSnap := func(cov, s1, s2, s3 string) *m365.Snapshot {
			return &m365.Snapshot{
				Coverage: map[string]m365.AreaStatus{m365.AreaIntuneEnrollment: {Status: cov}},
				Findings: []m365.M365Finding{
					{CheckID: "M365-INTUNE-PERSONAL-ENROL", Status: s1, CurrentValue: "v", Remediation: "r"},
					{CheckID: "M365-INTUNE-ANDROID-DA", Status: s2, CurrentValue: "v", Remediation: "r"},
					{CheckID: "M365-INTUNE-DEVICE-LIMIT", Status: s3, CurrentValue: "v", Remediation: "r"},
				},
			}
		}
		if got := intuneEnrollmentRestrictions(&facts{}); got.Status != StatusNotAssessed {
			t.Fatalf("disconnected: got %q", got.Status)
		}
		if got := intuneEnrollmentRestrictions(&facts{m365: buildSnap(m365.AreaNoPermission, "not_assessed", "not_assessed", "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("unread: got %q", got.Status)
		}
		if got := intuneEnrollmentRestrictions(&facts{m365: buildSnap(m365.AreaOK, "pass", "pass", "not_assessed")}); got.Status != StatusNotAssessed {
			t.Fatalf("partial not_assessed: got %q", got.Status)
		}
		if got := intuneEnrollmentRestrictions(&facts{m365: buildSnap(m365.AreaOK, "pass", "not_assessed", "fail")}); got.Status != StatusFail {
			t.Fatalf("fail overrides not_assessed: got %q", got.Status)
		}
		if got := intuneEnrollmentRestrictions(&facts{m365: buildSnap(m365.AreaOK, "pass", "pass", "pass")}); got.Status != StatusPass {
			t.Fatalf("all pass: got %q", got.Status)
		}
	})

	t.Run("CIS M365 group governance and password protection controls", func(t *testing.T) {
		cases := []struct {
			name    string
			checkID string
			fn      func(*facts) assessment
		}{
			{"CIS-M365-5.1.2 group creation", "M365-ENTRA-GROUP-CREATION", entraGroupCreationRestricted},
			{"CIS-M365-5.1.6 group guests", "M365-ENTRA-GROUP-GUESTS", entraGroupGuestsRestricted},
			{"CIS-M365-1.3.2 password protection", "M365-ENTRA-PASSWORD-PROTECTION", entraPasswordProtection},
		}
		for _, tc := range cases {
			buildSnap := func(cov, status string) *m365.Snapshot {
				return &m365.Snapshot{
					Coverage: map[string]m365.AreaStatus{m365.AreaGroupSettings: {Status: cov}},
					Findings: []m365.M365Finding{
						{CheckID: tc.checkID, Status: status, CurrentValue: "v", Remediation: "r"},
					},
				}
			}
			if got := tc.fn(&facts{}); got.Status != StatusNotAssessed {
				t.Fatalf("%s disconnected: got %q", tc.name, got.Status)
			}
			if got := tc.fn(&facts{m365: buildSnap(m365.AreaNoPermission, "not_assessed")}); got.Status != StatusNotAssessed {
				t.Fatalf("%s unread: got %q", tc.name, got.Status)
			}
			if got := tc.fn(&facts{m365: buildSnap(m365.AreaOK, "not_assessed")}); got.Status != StatusNotAssessed {
				t.Fatalf("%s not_assessed: got %q", tc.name, got.Status)
			}
			if got := tc.fn(&facts{m365: buildSnap(m365.AreaOK, "fail")}); got.Status != StatusFail {
				t.Fatalf("%s fail: got %q", tc.name, got.Status)
			}
			if got := tc.fn(&facts{m365: buildSnap(m365.AreaOK, "pass")}); got.Status != StatusPass {
				t.Fatalf("%s pass: got %q", tc.name, got.Status)
			}
		}
	})
}
