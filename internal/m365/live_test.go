package m365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

const (
	graph1        = "/v1.0/"
	allAppsUsers  = `"applications":{"includeApplications":["All"]},"users":{"includeUsers":["All"],"excludeUsers":["bg-1"]}`
	legacyClients = `"clientAppTypes":["exchangeActiveSync","other"]`
)

// tenant is a mock of the Microsoft endpoints. A path set to "" answers 403, as a missing permission does, and "404" that.
func tenant(t *testing.T, routes map[string]string, dns fakeDNS) (*Connector, *store.Store) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			_, _ = w.Write([]byte(`{"access_token":"t"}`))
			return
		}
		body, ok := routes[r.URL.Path]
		switch {
		case ok && body == "":
			w.WriteHeader(http.StatusForbidden)
		case body == "404":
			w.WriteHeader(http.StatusNotFound)
		case ok:
			_, _ = w.Write([]byte(body))
		default:
			_, _ = w.Write([]byte(`{"value":[]}`))
		}
	}))
	t.Cleanup(srv.Close)
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	c := NewConnector(st, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: srv.URL, GraphBaseURL: srv.URL, DefenderBaseURL: srv.URL})
	c.SetTXTResolver(dns)
	return c, st
}

type fakeDNS map[string]string

func (f fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	v, ok := f[name]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	if v == "timeout" {
		return nil, &net.DNSError{Err: "timeout", Name: name, IsTimeout: true}
	}
	return strings.Split(v, "\n"), nil
}

func policies(ps ...string) string { return `{"value":[` + strings.Join(ps, ",") + `]}` }

func syncTenant(t *testing.T, routes map[string]string, dns fakeDNS) *Snapshot {
	t.Helper()
	c, _ := tenant(t, routes, dns)
	snap, err := c.Sync(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// withEmergency adds two emergency accounts, bg-1 and bg-2. Policies still have to leave them out.
func withEmergency(routes map[string]string) map[string]string {
	const ga = `"roleDefinitionId":"` + globalAdminTemplateID + `","assignmentType":"Assigned"`
	routes[graph1+"roleManagement/directory/roleDefinitions"] = `{"value":[{"id":"` + globalAdminTemplateID + `","templateId":"` + globalAdminTemplateID + `","displayName":"Global Administrator"}]}`
	routes[graph1+"roleManagement/directory/roleAssignmentScheduleInstances"] = `{"value":[{"principalId":"bg-1",` + ga + `,"principal":{"userPrincipalName":"em1@a"}},{"principalId":"bg-2",` + ga + `,"principal":{"userPrincipalName":"em2@a"}}]}`
	return routes
}

func finding(s *Snapshot, id string) M365Finding {
	for _, f := range s.Findings {
		if f.CheckID == id {
			return f
		}
	}
	return M365Finding{}
}

func TestConditionalAccessIsJudgedByEffectNotName(t *testing.T) {
	path := graph1 + "identity/conditionalAccess/policies"
	block := `"grantControls":{"operator":"OR","builtInControls":["block"]}`
	strength := `"grantControls":{"operator":"OR","builtInControls":[],"authenticationStrength":{"id":"` + phishingResistantStrengthID + `","displayName":"Phishing-resistant MFA"}}`
	cases := []struct {
		name, policy              string
		legacy, prAdmins, devices bool
	}{
		{"a reassuring name with nothing behind it", `{"displayName":"Block Legacy Auth for All, Phishing-Resistant Admin MFA, Compliant Device","state":"enabled"}`, false, false, false},
		{"a plain name that does block legacy clients", `{"displayName":"Policy 7","state":"enabled","conditions":{` + legacyClients + `,` + allAppsUsers + `},` + block + `}`, true, false, false},
		{"legacy block in report-only", `{"displayName":"x","state":"enabledForReportingButNotEnforced","conditions":{` + legacyClients + `,` + allAppsUsers + `},` + block + `}`, false, false, false},
		{"legacy block for one platform only", `{"displayName":"x","state":"enabled","conditions":{` + legacyClients + `,"platforms":{"includePlatforms":["iOS"]},` + allAppsUsers + `},` + block + `}`, false, false, false},
		{"phishing-resistant strength for one role", `{"displayName":"x","state":"enabled","conditions":{"clientAppTypes":["all"],"applications":{"includeApplications":["All"]},"users":{"includeRoles":["` + globalAdminTemplateID + `"]}},` + strength + `}`, false, false, false},
		{"phishing-resistant strength for admins", `{"displayName":"x","state":"enabled","conditions":{"clientAppTypes":["all"],"applications":{"includeApplications":["All"]},"users":{"includeRoles":["` + strings.Join(minimumRoles, `","`) + `"]}},` + strength + `}`, false, true, false},
		{"compliant device required", `{"displayName":"x","state":"enabled","conditions":{"clientAppTypes":["all"],` + allAppsUsers + `},"grantControls":{"operator":"OR","builtInControls":["compliantDevice"]}}`, true, false, true}, // old apps cannot show that they are on one
		{"compliant device or just MFA", `{"displayName":"x","state":"enabled","conditions":{"clientAppTypes":["all"],` + allAppsUsers + `},"grantControls":{"operator":"OR","builtInControls":["compliantDevice","mfa"]}}`, true, false, false},
	}
	for _, c := range cases {
		ca := syncTenant(t, withEmergency(map[string]string{path: policies(c.policy)}), nil).ConditionalAccess
		if ca.LegacyAuthBlocked != c.legacy || ca.PhishingResistantAdmins != c.prAdmins || ca.CompliantDeviceEnforced != c.devices {
			t.Errorf("%s: legacy=%v admins=%v devices=%v", c.name, ca.LegacyAuthBlocked, ca.PhishingResistantAdmins, ca.CompliantDeviceEnforced)
		}
	}
}

func TestMissingPermissionsAreNotReportedAsCleanResults(t *testing.T) {
	snap := syncTenant(t, map[string]string{
		graph1 + "identity/conditionalAccess/policies":                   "",
		graph1 + "roleManagement/directory/roleDefinitions":              "",
		graph1 + "reports/authenticationMethods/userRegistrationDetails": "",
		graph1 + "deviceManagement/managedDevices":                       "",
	}, nil)
	for _, id := range []string{"M365-CA-LEGACY-AUTH", "M365-ENTRA-PRMFA-ADMINS", "M365-PIM-GLOBAL-ADMINS", "M365-EMERGENCY-ACCOUNTS", "M365-CA-COMPLIANT-DEVICE", "M365-INTUNE-COMPLIANCE"} {
		if f := finding(snap, id); f.Status != "not_assessed" || f.CurrentValue == "" {
			t.Errorf("%s was reported as %q with no data behind it (%s)", id, f.Status, f.CurrentValue)
		}
	}
	if st := snap.Coverage[AreaConditionalAccess]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Policy.Read.All") {
		t.Errorf("the missing permission is not named: %+v", st)
	}
	if snap.LegacyAuthGap() || snap.PhishingResistantAdminGap() || snap.CompliantDeviceGap() {
		t.Error("an unreadable area was treated as a known weakness")
	}
}

func TestPrivilegedRolesSeparateStandingEligibleAndBreakGlass(t *testing.T) {
	role := graph1 + "roleManagement/directory/"
	ga := func(id, kind, end string) string {
		return `{"principalId":"` + id + `","roleDefinitionId":"` + globalAdminTemplateID + `","assignmentType":"` + kind + `","endDateTime":` + end + `,"principal":{"displayName":"` + id + `","userPrincipalName":"` + id + `@dept.gov.au"}}`
	}
	routes := map[string]string{
		graph1 + "identity/conditionalAccess/policies": policies(`{"state":"enabled","conditions":{"clientAppTypes":["all"],` + allAppsUsers + `},"grantControls":{"operator":"OR","builtInControls":["mfa"]}}`),
		role + "roleDefinitions":                       `{"value":[{"id":"` + globalAdminTemplateID + `","templateId":"` + globalAdminTemplateID + `","displayName":"Global Administrator"}]}`,
		role + "roleAssignmentScheduleInstances":       policies(ga("bg-1", "Assigned", "null"), ga("standing", "Assigned", "null"), ga("activated", "Activated", `"2026-12-26T10:00:00Z"`)),
		role + "roleEligibilityScheduleInstances":      policies(ga("activated", "", "null"), ga("eligible", "", "null")),
	}
	pim := syncTenant(t, routes, nil).PrivilegedIdentity
	if pim.PermanentGlobalAdmins != 2 || pim.TotalGlobalAdmins != 4 || pim.EligiblePIMAssignments != 2 {
		t.Fatalf("role counts are wrong: %+v", pim)
	}
	for _, a := range pim.Assignments {
		if a.IsBreakGlass != (a.PrincipalName == "bg-1@dept.gov.au") {
			t.Errorf("%s: break glass = %v", a.PrincipalName, a.IsBreakGlass)
		}
	}

	// Without a PIM licence every assignment is standing.
	routes[role+"roleAssignmentScheduleInstances"] = ""
	routes[role+"roleAssignments"] = policies(ga("a", "", "null"), ga("b", "", "null"), ga("c", "", "null"))
	snap := syncTenant(t, routes, nil)
	if p := snap.PrivilegedIdentity; p.PIMEnabled || p.PermanentGlobalAdmins != 3 || finding(snap, "M365-PIM-GLOBAL-ADMINS").Status != "fail" {
		t.Fatalf("standing administrators were missed without PIM: %+v", p)
	}
}

func TestEmergencyAccountsAreNotAProblem(t *testing.T) {
	admin := func(name, kind string, emergency bool) PrivilegedRoleAssignment {
		return PrivilegedRoleAssignment{PrincipalName: name, RoleName: "Global Administrator", AssignmentType: kind, IsBreakGlass: emergency}
	}
	tenant := func(readCA bool, admins ...PrivilegedRoleAssignment) *Snapshot {
		s := &Snapshot{Coverage: map[string]AreaStatus{AreaPrivilegedRoles: {Status: AreaOK}}}
		if readCA {
			s.Coverage[AreaConditionalAccess] = AreaStatus{Status: AreaOK}
		}
		s.PrivilegedIdentity.Assignments = admins
		for _, a := range admins {
			if a.AssignmentType == "permanent" {
				s.PrivilegedIdentity.PermanentGlobalAdmins++
			}
		}
		s.Findings = evaluateM365Findings(s)
		return s
	}
	one, two := admin("e1", "permanent", true), admin("e2", "permanent", true)
	for _, c := range []struct {
		name                string
		snap                *Snapshot
		standing, emergency string
	}{
		{"two emergency accounts and nobody else", tenant(true, one, two, admin("a", "pim_eligible", false)), "pass", "pass"},
		{"somebody else is permanent too", tenant(true, one, two, admin("a", "permanent", false)), "fail", "pass"},
		{"one emergency account", tenant(true, one), "pass", "fail"},
		{"two permanent accounts, and Conditional Access was not read", tenant(false, admin("a", "permanent", false), admin("b", "permanent", false)), "not_assessed", "not_assessed"},
		{"three permanent accounts, and Conditional Access was not read", tenant(false, admin("a", "permanent", false), admin("b", "permanent", false), admin("c", "permanent", false)), "fail", "not_assessed"},
	} {
		if got := finding(c.snap, "M365-PIM-GLOBAL-ADMINS"); got.Status != c.standing {
			t.Errorf("%s: standing administrators %s, want %s (%s)", c.name, got.Status, c.standing, got.CurrentValue)
		}
		if got := finding(c.snap, "M365-EMERGENCY-ACCOUNTS"); got.Status != c.emergency {
			t.Errorf("%s: emergency accounts %s, want %s (%s)", c.name, got.Status, c.emergency, got.CurrentValue)
		}
	}
}

func TestAppSecretsAreMatchedToGrantedPermissions(t *testing.T) {
	snap := syncTenant(t, map[string]string{
		graph1 + "servicePrincipals(appId='" + graphAppID + "')": `{"id":"graph-sp","appRoles":[{"id":"r1","value":"RoleManagement.ReadWrite.Directory"},{"id":"r2","value":"User.Read.All"}]}`,
		graph1 + "servicePrincipals/graph-sp/appRoleAssignedTo":  `{"value":[{"principalId":"sp-1","appRoleId":"r1"},{"principalId":"sp-2","appRoleId":"r2"}]}`,
		graph1 + "servicePrincipals":                             `{"value":[{"id":"sp-1","appId":"app-1"},{"id":"sp-2","appId":"app-2"},{"id":"sp-3","appId":"app-3"}]}`,
		graph1 + "applications": `{"value":[
			{"appId":"app-2","displayName":"Reader","passwordCredentials":[{"startDateTime":"2024-01-01T00:00:00Z","endDateTime":"2099-01-01T00:00:00Z"}]},
			{"appId":"app-1","displayName":"HR Sync","passwordCredentials":[{"startDateTime":"2025-01-01T00:00:00Z","endDateTime":"2099-01-01T00:00:00Z"}]},
			{"appId":"app-3","displayName":"Expired","passwordCredentials":[{"startDateTime":"2020-01-01T00:00:00Z","endDateTime":"2021-01-01T00:00:00Z"}]}]}`,
	}, nil)
	if len(snap.ServicePrincipals) != 2 {
		t.Fatalf("expected two apps with a usable secret, got %+v", snap.ServicePrincipals)
	}
	if top := snap.ServicePrincipals[0]; top.DisplayName != "HR Sync" || !top.Tier0Escalation || snap.ServicePrincipals[1].Tier0Escalation {
		t.Fatalf("tenant takeover risk was assigned to the wrong app: %+v", snap.ServicePrincipals)
	}
	if finding(snap, "M365-ENTRA-SPN-PRIV").Status != "fail" {
		t.Fatal("a secret that can take over the tenant raised no finding")
	}
}

func TestEmailAuthenticationComesFromDNS(t *testing.T) {
	org := map[string]string{graph1 + "organization": `{"value":[{"displayName":"Dept","verifiedDomains":[{"name":"dept.gov.au","isDefault":true},{"name":"dept.onmicrosoft.com"}]}]}`}
	dns := fakeDNS{
		"dept.gov.au":                      "v=spf1 include:spf.protection.outlook.com -all",
		"_dmarc.dept.gov.au":               "v=DMARC1; p=reject; pct=20",
		"selector1._domainkey.dept.gov.au": "v=DKIM1; k=rsa; p=MIGf",
		"selector2._domainkey.dept.gov.au": "v=DKIM1; p=",
	}
	snap := syncTenant(t, org, dns)
	d := snap.ExchangeEmail.Domains
	if len(d) != 1 || d[0].SPFStatus != "pass" || d[0].DKIMSelector != "selector1" {
		t.Fatalf("unexpected email posture: %+v", d)
	}
	if d[0].DMARCStatus != DMARCQuarantine || finding(snap, "M365-EXO-DMARC").Status != "fail" {
		t.Fatalf("rejecting 20%% of mail was accepted as enforcement: %+v", d[0])
	}
	if f := finding(snap, "M365-EXO-SPF"); f.Status != "pass" {
		t.Fatalf("SPF -all should pass: %+v", f)
	}
	if f := finding(snap, "M365-EXO-DKIM"); f.Status != "pass" {
		t.Fatalf("active DKIM selector1 should pass: %+v", f)
	}
	dns["_dmarc.dept.gov.au"] = "v=DMARC1;p=reject"
	if finding(syncTenant(t, org, dns), "M365-EXO-DMARC").Status != "pass" {
		t.Fatal("p=reject for all mail should pass")
	}
	dns["dept.gov.au"] = "v=spf1 include:spf.protection.outlook.com ~all"
	if f := finding(syncTenant(t, org, dns), "M365-EXO-SPF"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "~all") {
		t.Fatalf("SPF ~all should fail: %+v", f)
	}
	delete(dns, "dept.gov.au")
	if f := finding(syncTenant(t, org, dns), "M365-EXO-SPF"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "no SPF record") {
		t.Fatalf("missing SPF should fail: %+v", f)
	}
	dns["selector1._domainkey.dept.gov.au"] = "v=DKIM1; p="
	if f := finding(syncTenant(t, org, dns), "M365-EXO-DKIM"); f.Status != "fail" {
		t.Fatalf("revoked DKIM keys should fail: %+v", f)
	}
	dns["_dmarc.dept.gov.au"] = "timeout"
	if snap := syncTenant(t, org, dns); snap.Coverage[AreaEmailAuth].Status != AreaFailed {
		t.Fatalf("a DNS timeout was read as a missing record: %+v", snap.Coverage[AreaEmailAuth])
	}
	if f := finding(syncTenant(t, org, dns), "M365-EXO-SPF"); f.Status != "not_assessed" {
		t.Fatalf("DNS timeout should mark SPF not_assessed: %+v", f)
	}
	if f := finding(syncTenant(t, org, dns), "M365-EXO-DKIM"); f.Status != "not_assessed" {
		t.Fatalf("DNS timeout should mark DKIM not_assessed: %+v", f)
	}
}

func TestEmailAuthenticationRFCEdgeCases(t *testing.T) {
	org := map[string]string{graph1 + "organization": `{"value":[{"displayName":"Dept","verifiedDomains":[{"name":"dept.gov.au","isDefault":true}]}]}`}
	base := func() fakeDNS {
		return fakeDNS{
			"dept.gov.au":                      "v=spf1 include:spf.protection.outlook.com -all",
			"_dmarc.dept.gov.au":               "v=DMARC1; p=reject",
			"selector1._domainkey.dept.gov.au": "v=DKIM1; k=rsa; p=MIGf",
		}
	}

	// Duplicate SPF records fail.
	dns := base()
	dns["dept.gov.au"] = "v=spf1 include:spf.protection.outlook.com -all\nv=spf1 -all"
	if f := finding(syncTenant(t, org, dns), "M365-EXO-SPF"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "More than one SPF record") {
		t.Fatalf("duplicate SPF should fail: %+v", f)
	}

	// 11 DNS lookups fail while 10 lookups pass.
	dns = base()
	dns["dept.gov.au"] = "v=spf1 include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example include:h.example a mx ptr -all"
	if f := finding(syncTenant(t, org, dns), "M365-EXO-SPF"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "10 DNS lookup limit") {
		t.Fatalf("11-lookup SPF should fail: %+v", f)
	}
	dns["dept.gov.au"] = "v=spf1 include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example a mx exists:%{i}.example -all"
	if f := finding(syncTenant(t, org, dns), "M365-EXO-SPF"); f.Status != "pass" {
		t.Fatalf("10-lookup SPF should pass: %+v", f)
	}

	// Left-to-right all evaluation rejects "+all -all" and ignores "v=spf10".
	dns = base()
	dns["dept.gov.au"] = "v=spf1 +all -all"
	if f := finding(syncTenant(t, org, dns), "M365-EXO-SPF"); f.Status != "fail" {
		t.Fatalf("+all before -all should fail: %+v", f)
	}
	dns["dept.gov.au"] = "v=spf10 -all"
	if f := finding(syncTenant(t, org, dns), "M365-EXO-SPF"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "no SPF record") {
		t.Fatalf("v=spf10 must not match SPF: %+v", f)
	}

	// Duplicate DMARC records fail.
	dns = base()
	dns["_dmarc.dept.gov.au"] = "v=DMARC1; p=reject\nv=DMARC1; p=quarantine"
	if f := finding(syncTenant(t, org, dns), "M365-EXO-DMARC"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "More than one DMARC record") {
		t.Fatalf("duplicate DMARC should fail: %+v", f)
	}

	// Subdomain sp tag enforcement checks.
	for _, tc := range []struct {
		rec        string
		wantStatus string
		wantCheck  string
	}{
		{"v=DMARC1; p=reject; sp=none", DMARCMonitor, "fail"},
		{"v=DMARC1; p=reject; sp=quarantine", DMARCQuarantine, "fail"},
		{"v=DMARC1; p=reject; sp=reject", DMARCEnforced, "pass"},
	} {
		dns = base()
		dns["_dmarc.dept.gov.au"] = tc.rec
		snap := syncTenant(t, org, dns)
		got := snap.ExchangeEmail.Domains[0]
		f := finding(snap, "M365-EXO-DMARC")
		if got.DMARCStatus != tc.wantStatus || f.Status != tc.wantCheck {
			t.Errorf("%s: got dmarc=%s check=%s, want %s/%s", tc.rec, got.DMARCStatus, f.Status, tc.wantStatus, tc.wantCheck)
		}
	}
}

func TestProductionNeverShowsTheSampleTenant(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := NewDemoConnector(st).Sync(ctx); err != nil {
		t.Fatal(err)
	}

	prod := NewConnector(st, GraphConfig{})
	snap, err := prod.Latest(ctx)
	if err != nil || snap.Mode != ModeNotConnected || snap.TenantName != "" || len(snap.PrivilegedIdentity.Assignments) != 0 {
		t.Fatalf("sample data leaked into production: %+v err=%v", snap, err)
	}
	if _, err := prod.Sync(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected a clear not-configured error, got %v", err)
	}

	// Credentials that stop working must not replace the last good data, or fall back to the sample.
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	defer broken.Close()
	good := &Snapshot{Mode: ModeLive, TenantName: "Real Dept"}
	raw, _ := json.Marshal(good)
	if err := st.SaveM365Snapshot(ctx, &store.M365SnapshotRecord{Mode: ModeLive, SnapshotJSON: string(raw)}); err != nil {
		t.Fatal(err)
	}
	live := NewConnector(st, GraphConfig{TenantID: "t", ClientID: "c", ClientSecret: "expired", AuthorityURL: broken.URL, GraphBaseURL: broken.URL, DefenderBaseURL: broken.URL})
	live.SetDemoMode(true)
	if _, err := live.Sync(ctx); err == nil {
		t.Fatal("a failed sync reported success")
	}
	if snap, _ := live.Latest(ctx); snap.TenantName != "Real Dept" {
		t.Fatalf("the last good snapshot was lost: %+v", snap)
	}
}

func policy(users, apps, controls string) string {
	return `{"id":"1","displayName":"p","state":"enabled","conditions":{"clientAppTypes":["all"],"applications":{"includeApplications":["` + apps + `"]},"users":` + users + `},"grantControls":{"operator":"OR","builtInControls":[` + controls + `]}}`
}

func TestACompliantDevicePolicyIsRecognisedHoweverItIsWritten(t *testing.T) {
	const everyone, some = `{"includeUsers":["All"]}`, `{"includeUsers":[],"includeGroups":["g"]}`
	for name, tc := range map[string]struct {
		users, apps, controls string
		enforced, partly      bool
	}{
		"every app":                     {everyone, "All", `"compliantDevice"`, true, false},
		"Office 365, as Numbat advises": {everyone, "Office365", `"compliantDevice"`, true, false},
		"or hybrid joined":              {everyone, "Office365", `"compliantDevice","domainJoinedDevice"`, true, false},
		"or just MFA":                   {everyone, "All", `"compliantDevice","mfa"`, false, false},
		"some people":                   {some, "Office365", `"compliantDevice"`, false, true},
		"another app":                   {everyone, "11111111-2222-3333-4444-555555555555", `"compliantDevice"`, false, false},
	} {
		snap := syncTenant(t, map[string]string{graph1 + "identity/conditionalAccess/policies": policies(policy(tc.users, tc.apps, tc.controls))}, nil)
		if ca := snap.ConditionalAccess; ca.CompliantDeviceEnforced != tc.enforced || ca.CompliantDevicePartly != tc.partly {
			t.Errorf("%s: enforced=%v partly=%v", name, ca.CompliantDeviceEnforced, ca.CompliantDevicePartly)
		}
	}

	// The policy that Numbat hands out has to pass its own check once it is turned on.
	for _, tpl := range BuildConditionalAccessTemplates(&Snapshot{}) {
		if tpl.ID != "CA-BASE-03" {
			continue
		}
		tpl.GraphPayload["state"] = "enabled"
		for _, widened := range []bool{false, true} {
			if widened { // to phones and Macs, as it says to do when you turn it on
				delete(tpl.GraphPayload["conditions"].(map[string]any), "platforms")
			}
			raw, err := json.Marshal(tpl.GraphPayload)
			if err != nil {
				t.Fatal(err)
			}
			ca := syncTenant(t, map[string]string{graph1 + "identity/conditionalAccess/policies": policies(string(raw))}, nil).ConditionalAccess
			if ca.CompliantDeviceEnforced != widened || ca.CompliantDevicePartly == widened {
				t.Errorf("Numbat's own policy, widened %v: %+v", widened, ca)
			}
		}
	}
}

func TestEmergencyAccountsCanBeLeftOutThroughAGroup(t *testing.T) {
	const ga = `"roleDefinitionId":"` + globalAdminTemplateID + `","assignmentType":"Assigned"`
	routes := func(members string) map[string]string {
		return map[string]string{
			graph1 + "identity/conditionalAccess/policies":                      policies(policy(`{"includeUsers":["All"],"excludeGroups":["grp"]}`, "All", `"mfa"`)),
			graph1 + "groups/grp/transitiveMembers":                             members,
			graph1 + "roleManagement/directory/roleDefinitions":                 `{"value":[{"id":"` + globalAdminTemplateID + `","templateId":"` + globalAdminTemplateID + `","displayName":"Global Administrator"}]}`,
			graph1 + "roleManagement/directory/roleAssignmentScheduleInstances": `{"value":[{"principalId":"bg-1",` + ga + `,"principal":{"userPrincipalName":"em1@a"}},{"principalId":"bg-2",` + ga + `,"principal":{"userPrincipalName":"em2@a"}}]}`,
		}
	}
	read := syncTenant(t, routes(`{"value":[{"id":"bg-1"},{"id":"bg-2"}]}`), nil)
	if read.EmergencyAccounts() != 2 || len(read.StandingAdmins()) != 0 {
		t.Fatalf("emergency=%d standing=%v", read.EmergencyAccounts(), read.StandingAdmins())
	}
	unread := syncTenant(t, routes(""), nil)
	if len(unread.StandingAdmins()) != 0 || finding(unread, "M365-EMERGENCY-ACCOUNTS").Status != "not_assessed" {
		t.Fatalf("a group Numbat could not read was held against you: %v, %+v", unread.StandingAdmins(), finding(unread, "M365-EMERGENCY-ACCOUNTS"))
	}
	crowd := syncTenant(t, routes(`{"value":[{"id":"bg-1"},{"id":"bg-2"},{"id":"3"},{"id":"4"},{"id":"5"},{"id":"6"}]}`), nil)
	if crowd.EmergencyAccounts() != 0 || crowd.UnsureAdmins() != 2 || finding(crowd, "M365-PIM-GLOBAL-ADMINS").Status != "not_assessed" {
		t.Fatalf("two administrators in a large exception group: %d are for emergencies, and %d may be", crowd.EmergencyAccounts(), crowd.UnsureAdmins())
	}
}

func TestOnlyBrokenRulesCountAgainstADevice(t *testing.T) {
	snap := syncTenant(t, map[string]string{graph1 + "deviceManagement/managedDevices": `{"value":[
		{"id":"1","deviceName":"A","complianceState":"compliant"},{"id":"2","deviceName":"B","complianceState":"noncompliant"},{"id":"3","deviceName":"C","complianceState":"inGracePeriod"},
		{"id":"4","deviceName":"D","complianceState":"configManager"},{"id":"5","deviceName":"E","complianceState":"unknown"}]}`}, nil)
	if snap.Intune.NonCompliantCount != 1 || snap.Intune.TotalDevices != 5 {
		t.Fatalf("%+v", snap.Intune)
	}
}

func TestEncryptionDriftNamesTheRightSide(t *testing.T) {
	agent := func(encrypted bool, failed ...string) store.Device {
		return store.Device{ID: "d", Hostname: "PC1", OS: "windows", OSName: "Windows 11", SecurityPosture: protocol.SecurityPosture{DiskEncrypted: encrypted, FailedSections: failed}}
	}
	for name, tc := range map[string]struct {
		intune bool
		device store.Device
		want   string
	}{
		"Intune is wrong":              {true, agent(false), "encryption_drift"},
		"Intune has not caught up":     {false, agent(true), "intune_behind"},
		"the agent could not read it":  {true, agent(false, protocol.SectionEncryption), "aligned"},
		"both say it is not encrypted": {false, agent(false), "aligned"},
	} {
		snap := &Snapshot{Coverage: fullCoverage(), Intune: IntuneComplianceSummary{Devices: []IntuneDeviceRecord{{ID: "x", DeviceName: "PC1", OS: "Windows", ComplianceState: "compliant", IsEncrypted: tc.intune}}}}
		if got := CorrelateIntuneWithAgents(snap, []store.Device{tc.device}); got[0].CorrelationStatus != tc.want {
			t.Errorf("%s: %s", name, got[0].CorrelationStatus)
		}
	}
	phone := &Snapshot{Coverage: fullCoverage(), Intune: IntuneComplianceSummary{Devices: []IntuneDeviceRecord{{ID: "x", DeviceName: "iPhone", OS: "iOS"}}}}
	if got := CorrelateIntuneWithAgents(phone, nil); got[0].CorrelationStatus != "no_agent_available" {
		t.Errorf("a phone was asked to run the agent: %+v", got[0])
	}
}

// What gets past a policy decides whether it protects everyone, and Numbat has to say what that is.
func TestAPolicyIsJudgedByWhatItLeavesOut(t *testing.T) {
	const path = graph1 + "identity/conditionalAccess/policies"
	people := func(n int) string {
		ids := make([]string, n)
		for i := range ids {
			ids[i] = fmt.Sprintf(`{"id":"u%d"}`, i)
		}
		return `{"value":[` + strings.Join(ids, ",") + `]}`
	}
	const all, mfa = `"includeUsers":["All"]`, `"grantControls":{"operator":"OR","builtInControls":["mfa"]}`
	const phones, office = `,"platforms":{"includePlatforms":["all"],"excludePlatforms":["iOS","android"]}`, `,"locations":{"includeLocations":["All"],"excludeLocations":["AllTrusted"]}`
	policy := func(users, apps, conditions string) string {
		return `{"state":"enabled","conditions":{"clientAppTypes":["all"],"applications":{"includeApplications":["All"]` + apps + `},"users":{` + users + `}` + conditions + `},` + mfa + `}`
	}
	for name, tt := range map[string]struct {
		policies       string
		enforced       bool
		gap, judgement string
	}{
		"nothing left out":              {policy(all, "", `,"platforms":null,"locations":null,"devices":null,"authenticationFlows":null,"insiderRiskLevels":null`), true, "", ""},
		"two emergency accounts":        {policy(all+`,"excludeUsers":["bg-1","bg-2"]`, "", ""), true, "", ""},
		"a small group":                 {policy(all+`,"excludeGroups":["small"]`, "", ""), false, "", "a group of 2 members"},
		"the accounts that sync":        {policy(all+`,"excludeRoles":["`+directorySyncRoleID+`"]`, "", ""), true, "", ""},
		"every location and platform":   {policy(all, "", `,"locations":{"includeLocations":["All"],"excludeLocations":[]},"platforms":{"includePlatforms":["all"]}`), true, "", ""},
		"trusted locations":             {policy(all, "", `,"locations":{"includeLocations":["All"],"excludeLocations":["AllTrusted"]}`), false, "trusted locations", ""},
		"two named locations":           {policy(all, "", `,"locations":{"includeLocations":["All"],"excludeLocations":["a","b"]}`), false, "2 locations", ""},
		"phones":                        {policy(all, "", `,"platforms":{"includePlatforms":["all"],"excludePlatforms":["iOS","android"]}`), false, "devices that run Android or iOS", ""},
		"a device filter":               {policy(all, "", `,"devices":{"deviceFilter":{"mode":"exclude","rule":"device.isCompliant -eq True"}}`), false, "devices that a filter picks out", ""},
		"only the device code flow":     {policy(all, "", `,"authenticationFlows":{"transferMethods":"deviceCodeFlow"}`), false, "", ""},
		"only risky insiders":           {policy(all, "", `,"insiderRiskLevels":"elevated"`), false, "", ""},
		"only risky sign-ins":           {policy(all, "", `,"signInRiskLevels":["high"]`), false, "", ""},
		"a large group":                 {policy(all+`,"excludeGroups":["large"]`, "", ""), false, "a group of 40 members", ""},
		"many people by name":           {policy(all+`,"excludeUsers":["1","2","3","4","5","6"]`, "", ""), false, "6 people", ""},
		"an administrator role":         {policy(all+`,"excludeRoles":["`+globalAdminTemplateID+`"]`, "", ""), false, "people with the Global Administrator role", ""},
		"an app":                        {policy(all, `,"excludeApplications":["intune"]`, ""), false, "", "1 app"},
		"guests":                        {policy(all+`,"excludeGuestsOrExternalUsers":{"guestOrExternalUserTypes":"serviceProvider"}`, "", ""), false, "", "people from service providers"},
		"a group nobody can read":       {policy(all+`,"excludeGroups":["secret"]`, "", ""), false, "", "1 group that Numbat cannot read"},
		"a group that was deleted":      {policy(all+`,"excludeGroups":["gone"]`, "", ""), true, "", ""},
		"only the systems it names":     {policy(all, "", `,"platforms":{"includePlatforms":["android","iOS","windows","macOS","linux"]}`), false, "devices that run something else", ""},
		"a policy for the rest":         {policy(all, "", phones) + "," + policy(all, "", `,"platforms":{"includePlatforms":["iOS","android"]}`), true, "", ""},
		"a policy for half of the rest": {policy(all, "", phones) + "," + policy(all, "", `,"platforms":{"includePlatforms":["iOS"]}`), false, "devices that run Android", ""},
		"a policy for the office":       {policy(all, "", office) + "," + policy(all, "", `,"locations":{"includeLocations":["AllTrusted"]}`), true, "", ""},
		"a policy for the group":        {policy(all+`,"excludeGroups":["large"]`, "", "") + "," + policy(`"includeUsers":[],"includeGroups":["large"]`, "", ""), true, "", ""},
		"one for the group, with holes": {policy(all+`,"excludeGroups":["large"]`, "", "") + "," + policy(`"includeUsers":[],"includeGroups":["large"]`, "", office), false, "a group of 40 members", ""},
		"a policy for the role":         {policy(all+`,"excludeRoles":["`+globalAdminTemplateID+`"]`, "", "") + "," + policy(`"includeUsers":[],"includeRoles":["`+globalAdminTemplateID+`"]`, "", ""), true, "", ""},
		"another policy fills the hole": {policy(all, "", `,"locations":{"includeLocations":["All"],"excludeLocations":["AllTrusted"]}`) + "," + policy(all, "", ""), true, "", ""},
	} {
		snap := syncTenant(t, withEmergency(map[string]string{path: policies(tt.policies), graph1 + "groups/gone/transitiveMembers": "404", graph1 + "groups/small/transitiveMembers": people(2), graph1 + "groups/large/transitiveMembers": people(40), graph1 + "groups/secret/transitiveMembers": ""}), nil)
		ca := snap.ConditionalAccess
		if ca.AllUsersMFAEnforced != tt.enforced || AndList(ca.EveryoneMFA.LeavesOut) != tt.gap || AndList(ca.EveryoneMFA.ToJudge) != tt.judgement {
			t.Errorf("%s: enforced %v, %+v", name, ca.AllUsersMFAEnforced, ca.EveryoneMFA)
		}
		status := "fail"
		if tt.enforced {
			status = "pass"
		} else if tt.judgement != "" {
			status = "not_assessed"
		}
		if f := finding(snap, "M365-CA-MFA-EVERYONE"); f.Status != status || !strings.Contains(f.CurrentValue, tt.gap+tt.judgement) {
			t.Errorf("%s: %s, %s", name, f.Status, f.CurrentValue)
		}
	}

	// A policy that blocks old sign-in methods is judged the same way.
	block := `{"state":"enabled","conditions":{` + legacyClients + `,"applications":{"includeApplications":["All"]},"users":{` + all + `,"excludeGroups":["large"]}},"grantControls":{"operator":"OR","builtInControls":["block"]}}`
	snap := syncTenant(t, map[string]string{path: policies(block), graph1 + "groups/large/transitiveMembers": people(40)}, nil)
	if f := finding(snap, "M365-CA-LEGACY-AUTH"); snap.ConditionalAccess.LegacyAuthBlocked || !strings.Contains(f.CurrentValue, "leaves out a group of 40 members") {
		t.Errorf("%+v", f)
	}
}

func TestSecurityDefaultsAreNeitherNothingNorEnough(t *testing.T) {
	const defaults, path = graph1 + "policies/identitySecurityDefaultsEnforcementPolicy", graph1 + "identity/conditionalAccess/policies"
	for name, routes := range map[string]map[string]string{
		"no policies":             {defaults: `{"isEnabled":true}`},
		"no licence for policies": {defaults: `{"isEnabled":true}`, path: ""},
	} {
		snap := syncTenant(t, routes, nil)
		ca := snap.ConditionalAccess
		if !snap.Covers(AreaConditionalAccess) || !ca.SecurityDefaults || !ca.LegacyAuthBlocked || !ca.AdminMFAEnforced || ca.AllUsersMFAEnforced {
			t.Errorf("%s: %+v, %+v", name, snap.Coverage[AreaConditionalAccess], ca)
		}
		if f := finding(snap, "M365-CA-MFA-EVERYONE"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "only when Microsoft thinks it is necessary") {
			t.Errorf("%s: %+v", name, f)
		}
	}
	// If nothing else protects the tenant and nobody can tell whether they are on, that is not a finding.
	if snap := syncTenant(t, map[string]string{defaults: ""}, nil); snap.Covers(AreaConditionalAccess) {
		t.Error("the state of security defaults is unknown, and it was treated as off")
	}
}

func TestGuestsDoNotCountAgainstMFA(t *testing.T) {
	user := func(name, kind string, admin, registered bool, methods string) string {
		return fmt.Sprintf(`{"userPrincipalName":%q,"userDisplayName":%q,"userType":%q,"isAdmin":%v,"isMfaRegistered":%v,"methodsRegistered":[%s]}`, name, name, kind, admin, registered, methods)
	}
	snap := syncTenant(t, map[string]string{graph1 + "reports/authenticationMethods/userRegistrationDetails": policies(
		user("staff", "member", false, true, `"passKeyDeviceBound"`),
		user("mac", "member", false, true, `"macOsSecureEnclaveKey"`),
		user("supplier", "guest", false, false, ""),
		user("partner", "guest", true, false, ""),
	)}, nil)
	m := snap.EntraMFA
	if m.TotalUsers != 3 || m.Guests != 1 || m.PhishingResistantCount != 2 || m.MFARegisteredCount != 2 || m.AdminsWithoutPRMFACount != 1 || len(m.Users) != 1 || m.Users[0].UserPrincipalName != "partner" {
		t.Errorf("%+v", m)
	}
}

// Microsoft's API only filters on some properties, pages with $top and $skip, and refuses anything else.
func TestDefenderIsAskedTheWayMicrosoftDocuments(t *testing.T) {
	const total = defenderPage + 300
	var scopes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
			_ = r.ParseForm()
			scopes = append(scopes, r.PostForm.Get("scope"))
			_, _ = w.Write([]byte(`{"access_token":"t"}`))
		case r.URL.Path == "/api/exposureScore":
			_, _ = w.Write([]byte(`{"score":33.49}`))
		case r.URL.Path == "/api/vulnerabilities":
			top, err1 := strconv.Atoi(q.Get("$top"))
			skip, err2 := strconv.Atoi(q.Get("$skip"))
			if q.Has("$filter") || err1 != nil || err2 != nil || top > 8000 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var rows []string
			for i := skip; i < min(skip+top, total); i++ {
				id := fmt.Sprintf("CVE-2026-%05d", i)
				rows = append(rows, fmt.Sprintf(`{"id":%q,"name":%q,"severity":"High","cvssV3":8,"exposedMachines":%d}`, id, id, i%2))
			}
			_, _ = w.Write([]byte(policies(rows...)))
		default:
			_, _ = w.Write([]byte(`{"value":[]}`))
		}
	}))
	defer srv.Close()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	c := NewConnector(st, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: srv.URL, GraphBaseURL: srv.URL, DefenderBaseURL: srv.URL})
	c.SetTXTResolver(fakeDNS{})
	snap, err := c.Sync(t.Context())
	if err != nil || !snap.Covers(AreaDefender) {
		t.Fatalf("%v, %+v", err, snap.Coverage[AreaDefender])
	}
	if n := len(snap.Defender.Vulnerabilities); n != total/2 || snap.Defender.ExposureScore != 33 {
		t.Errorf("%d vulnerabilities, exposure %d", n, snap.Defender.ExposureScore)
	}
	if v := snap.Defender.Vulnerabilities[0]; v.Product != "" || v.ExposedMachines != 1 {
		t.Errorf("%+v", v)
	}
	if !slices.Contains(scopes, "https://api.securitycenter.microsoft.com/.default") {
		t.Errorf("tokens were asked for %v", scopes)
	}
	// What Numbat knows about the software fills in what Defender does not say.
	items := CorrelateDefenderWithNumbat(snap, []store.VulnFinding{{DeviceID: "d", CVEID: "CVE-2026-00001", SoftwareName: "7-Zip", Status: "open"}})
	if at := slices.IndexFunc(items, func(i DefenderCorrelationItem) bool { return i.CVEID == "CVE-2026-00001" }); at < 0 || items[at].Product != "7-Zip" {
		t.Error("the product is missing")
	}
}
