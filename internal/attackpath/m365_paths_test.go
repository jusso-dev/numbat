package attackpath

import (
	"slices"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/kqlcheck"
	"github.com/jusso-dev/numbat/internal/m365"
)

func testM365PostureSnap(areas []string, findings ...m365.M365Finding) *m365.Snapshot {
	cov := map[string]m365.AreaStatus{}
	for _, a := range areas {
		cov[a] = m365.AreaStatus{Status: m365.AreaOK}
	}
	return &m365.Snapshot{
		TenantName:    "Civic Test Agency",
		PrimaryDomain: "civic.gov.au",
		Coverage:      cov,
		ConditionalAccess: m365.ConditionalAccessSummary{
			LegacyAuthBlocked:       true,
			AllUsersMFAEnforced:     true,
			AdminMFAEnforced:        true,
			PhishingResistantAdmins: true,
			CompliantDeviceEnforced: true,
		},
		Findings: findings,
	}
}

func findPath(t *testing.T, res *AnalysisResult, id string) DiscoveredPath {
	t.Helper()
	for _, p := range res.Paths {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("missing attack path %s in %d paths", id, len(res.Paths))
	return DiscoveredPath{}
}

func TestM365PosturePathsFailClosed(t *testing.T) {
	if got := Analyze(Input{M365: nil}); len(got.Paths) != 0 {
		t.Fatalf("expected 0 paths for nil M365, got %d", len(got.Paths))
	}
	uncovered := testM365PostureSnap(nil,
		m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "fail"},
		m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "fail"},
		m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "fail"},
		m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "fail"},
		m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "fail"},
		m365.M365Finding{CheckID: "M365-INTUNE-JAILBROKEN", Status: "fail"},
		m365.M365Finding{CheckID: "M365-ENTRA-DEVICE-JOIN-MFA", Status: "fail"},
		m365.M365Finding{CheckID: "M365-ENTRA-JOIN-LOCAL-ADMIN", Status: "fail"},
		m365.M365Finding{CheckID: "M365-CA-SIGNIN-RISK", Status: "fail"},
		m365.M365Finding{CheckID: "M365-CA-USER-RISK", Status: "fail"},
		m365.M365Finding{CheckID: "M365-CA-REG-SECURITY-INFO", Status: "fail"},
		m365.M365Finding{CheckID: "M365-CA-DEVICE-CODE-FLOW", Status: "fail"},
		m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "fail"},
		m365.M365Finding{CheckID: "M365-ENTRA-APP-CERT-AGE", Status: "fail"},
	)
	if got := Analyze(Input{M365: uncovered}); len(got.Paths) != 0 {
		t.Fatalf("expected 0 paths for uncovered areas, got %d", len(got.Paths))
	}
	allAreas := []string{m365.AreaEntraPolicies, m365.AreaSharePoint, m365.AreaPrivilegedRoles, m365.AreaCrossTenant, m365.AreaIntune, m365.AreaDeviceRegistration, m365.AreaConditionalAccess, m365.AreaAppCredentials}
	nonFail := testM365PostureSnap(allAreas,
		m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "pass"},
		m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "not_assessed"},
		m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "not_assessed"},
		m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "pass"},
		m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "not_assessed"},
		m365.M365Finding{CheckID: "M365-INTUNE-JAILBROKEN", Status: "not_assessed"},
		m365.M365Finding{CheckID: "M365-ENTRA-DEVICE-JOIN-MFA", Status: "pass"},
		m365.M365Finding{CheckID: "M365-ENTRA-JOIN-LOCAL-ADMIN", Status: "not_assessed"},
		m365.M365Finding{CheckID: "M365-CA-SIGNIN-RISK", Status: "not_assessed"},
		m365.M365Finding{CheckID: "M365-CA-USER-RISK", Status: "not_assessed"},
		m365.M365Finding{CheckID: "M365-CA-REG-SECURITY-INFO", Status: "pass"},
		m365.M365Finding{CheckID: "M365-CA-DEVICE-CODE-FLOW", Status: "pass"},
		m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "not_assessed"},
		m365.M365Finding{CheckID: "M365-ENTRA-APP-CERT-AGE", Status: "pass"},
	)
	if got := Analyze(Input{M365: nonFail}); len(got.Paths) != 0 {
		t.Fatalf("expected 0 paths for pass/not_assessed findings, got %d", len(got.Paths))
	}
}

func TestM365PosturePathsIndividualAndCombined(t *testing.T) {
	cases := []struct {
		name      string
		areas     []string
		finding   m365.M365Finding
		wantID    string
		wantSev   string
		wantEntry string
	}{
		{
			name:      "user consent",
			areas:     []string{m365.AreaEntraPolicies},
			finding:   m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "fail", CurrentValue: "Legacy consent enabled.", Remediation: "Restrict user consent to verified publishers."},
			wantID:    "AP-CLOUD-ENTRA-CONSENT",
			wantSev:   "high",
			wantEntry: "email",
		},
		{
			name:      "app registration",
			areas:     []string{m365.AreaEntraPolicies},
			finding:   m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "fail", CurrentValue: "Users can register apps.", Remediation: "Set app registration to No."},
			wantID:    "AP-CLOUD-ENTRA-CONSENT",
			wantSev:   "high",
			wantEntry: "email",
		},
		{
			name:      "sharepoint anonymous links",
			areas:     []string{m365.AreaSharePoint},
			finding:   m365.M365Finding{CheckID: "M365-SPO-ANONYMOUS-LINKS", Status: "fail", CurrentValue: "Anonymous links are enabled.", Remediation: "Disable anonymous sharing links."},
			wantID:    "AP-CLOUD-SPO-ANONYMOUS",
			wantSev:   "high",
			wantEntry: "internet",
		},
		{
			name:      "guest admin",
			areas:     []string{m365.AreaPrivilegedRoles},
			finding:   m365.M365Finding{CheckID: "M365-ENTRA-GUEST-ADMINS", Status: "fail", CurrentValue: "1 guest holds a directory role.", Remediation: "Remove directory roles from guest accounts."},
			wantID:    "AP-CLOUD-ENTRA-GUEST-ADMIN",
			wantSev:   "critical",
			wantEntry: "cloud_identity",
		},
		{
			name:      "cross-tenant inbound trust",
			areas:     []string{m365.AreaCrossTenant},
			finding:   m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-TRUST", Status: "fail", CurrentValue: "Default cross-tenant access trusts MFA from any external organisation.", Remediation: "Clear default inbound trust settings."},
			wantID:    "AP-CLOUD-ENTRA-CROSS-TENANT-TRUST",
			wantSev:   "high",
			wantEntry: "cloud_identity",
		},
		{
			name:      "intune jailbroken device",
			areas:     []string{m365.AreaIntune},
			finding:   m365.M365Finding{CheckID: "M365-INTUNE-JAILBROKEN", Status: "fail", CurrentValue: "1 of 4 managed devices is jailbroken or rooted: IOS-ROOTED.", Remediation: "Mark jailbroken or rooted devices non-compliant and block them with Conditional Access."},
			wantID:    "AP-CLOUD-INTUNE-JAILBROKEN",
			wantSev:   "high",
			wantEntry: "endpoint",
		},
		{
			name:      "device join without MFA",
			areas:     []string{m365.AreaDeviceRegistration},
			finding:   m365.M365Finding{CheckID: "M365-ENTRA-DEVICE-JOIN-MFA", Status: "fail", CurrentValue: "MFA is not required to register or join devices.", Remediation: "Require MFA to register or join devices in Entra ID device settings."},
			wantID:    "AP-CLOUD-ENTRA-DEVICE-JOIN-MFA",
			wantSev:   "high",
			wantEntry: "cloud_identity",
		},
		{
			name:      "entra join local admin",
			areas:     []string{m365.AreaDeviceRegistration},
			finding:   m365.M365Finding{CheckID: "M365-ENTRA-JOIN-LOCAL-ADMIN", Status: "fail", CurrentValue: "Every user who joins a device to Entra ID is automatically made a local administrator.", Remediation: "Restrict registering users to None or Selected in Entra ID device settings."},
			wantID:    "AP-CLOUD-ENTRA-JOIN-LOCAL-ADMIN",
			wantSev:   "high",
			wantEntry: "endpoint",
		},
		{
			name:      "sign-in risk gap",
			areas:     []string{m365.AreaConditionalAccess},
			finding:   m365.M365Finding{CheckID: "M365-CA-SIGNIN-RISK", Status: "fail", CurrentValue: "No policy blocks or requires MFA for high-risk sign-ins.", Remediation: "Add a Conditional Access policy for high-risk sign-ins."},
			wantID:    "AP-CLOUD-M365-SIGNIN-RISK",
			wantSev:   "high",
			wantEntry: "cloud_identity",
		},
		{
			name:      "risky app consent",
			areas:     []string{m365.AreaEntraPolicies},
			finding:   m365.M365Finding{CheckID: "M365-ENTRA-RISKY-CONSENT", Status: "fail", CurrentValue: "Users are allowed to consent to applications Microsoft flags as risky.", Remediation: "Set allowUserConsentForRiskyApps to false."},
			wantID:    "AP-CLOUD-ENTRA-RISKY-CONSENT",
			wantSev:   "high",
			wantEntry: "email",
		},
		{
			name:      "user risk gap",
			areas:     []string{m365.AreaConditionalAccess},
			finding:   m365.M365Finding{CheckID: "M365-CA-USER-RISK", Status: "fail", CurrentValue: "No policy blocks or requires password change for high-risk users.", Remediation: "Add a Conditional Access policy for high-risk users."},
			wantID:    "AP-CLOUD-M365-USER-RISK",
			wantSev:   "high",
			wantEntry: "cloud_identity",
		},
		{
			name:      "security info registration gap",
			areas:     []string{m365.AreaConditionalAccess},
			finding:   m365.M365Finding{CheckID: "M365-CA-REG-SECURITY-INFO", Status: "fail", CurrentValue: "No policy protects security info registration.", Remediation: "Add a Conditional Access policy for security info registration."},
			wantID:    "AP-CLOUD-M365-REG-SECINFO",
			wantSev:   "high",
			wantEntry: "cloud_identity",
		},
		{
			name:      "device code flow gap",
			areas:     []string{m365.AreaConditionalAccess},
			finding:   m365.M365Finding{CheckID: "M365-CA-DEVICE-CODE-FLOW", Status: "fail", CurrentValue: "No policy blocks OAuth device code sign-in flow.", Remediation: "Block device code flow with Conditional Access."},
			wantID:    "AP-CLOUD-M365-DEVICE-CODE-FLOW",
			wantSev:   "high",
			wantEntry: "email",
		},
		{
			name:      "privileged app certificate age",
			areas:     []string{m365.AreaAppCredentials},
			finding:   m365.M365Finding{CheckID: "M365-ENTRA-APP-CERT-AGE", Status: "fail", CurrentValue: "1 app with high-privilege permissions holds a stale certificate.", Remediation: "Move privileged apps to managed identity or workload identity federation."},
			wantID:    "AP-CLOUD-ENTRA-APP-CERT",
			wantSev:   "high",
			wantEntry: "cloud_identity",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Analyze(Input{M365: testM365PostureSnap(tc.areas, tc.finding)})
			if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
				t.Errorf("%s: expected LookedAt to contain Microsoft 365, got %v", tc.name, res.Summary.LookedAt)
			}
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry {
				t.Fatalf("%s: got sev=%q entry=%q, want %q/%q", p.ID, p.Severity, p.EntryVector, tc.wantSev, tc.wantEntry)
			}
			if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("%s: expected 1 proved remediation, got %+v", p.ID, p.BreakTheChain)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("%s: expected Simulate to drop paths to 0, got %d", p.ID, sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("%s KQL problems: %v", p.ID, probs)
			}
			checkTexts := append([]string{p.Title, p.Likelihood, p.BusinessRisk, p.CrownJewel, p.BreakTheChain[0].Title, p.BreakTheChain[0].Summary}, p.Steps...)
			for _, s := range checkTexts {
				if found := jargon.FindString(s); found != "" {
					t.Errorf("%s has jargon %q in %q", p.ID, found, s)
				}
				if strings.Contains(s, "\u2014") {
					t.Errorf("%s has em dash in %q", p.ID, s)
				}
			}
			if len(p.Title) > 120 || strings.HasSuffix(p.Title, ".") {
				t.Errorf("%s invalid title: %q", p.ID, p.Title)
			}
			assertCloudPathInvariants(t, res)
		})
	}

	t.Run("combined consent and app reg requires both fixes", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaEntraPolicies},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-CONSENT", Status: "fail", Remediation: "Restrict consent."},
			m365.M365Finding{CheckID: "M365-ENTRA-USER-APP-REG", Status: "fail", Remediation: "Restrict app registration."},
		)
		res := Analyze(Input{M365: snap})
		p := findPath(t, res, "AP-CLOUD-ENTRA-CONSENT")
		if len(p.BreakTheChain) != 2 {
			t.Fatalf("expected 2 actions, got %+v", p.BreakTheChain)
		}
		if p.BreakTheChain[0].Breaks || p.BreakTheChain[1].Breaks {
			t.Fatalf("expected neither single fix to close the combined path: %+v", p.BreakTheChain)
		}
		id0, id1 := p.BreakTheChain[0].ID, p.BreakTheChain[1].ID
		if !slices.Contains(p.NeedsAll, id0) || !slices.Contains(p.NeedsAll, id1) {
			t.Fatalf("expected NeedsAll to contain %q and %q, got %v", id0, id1, p.NeedsAll)
		}
		if simOne := Simulate(res, []string{id0}); simOne.After.TotalPaths != 1 {
			t.Fatalf("fixing only one should leave path open, got %d remaining", simOne.After.TotalPaths)
		}
		if simBoth := Simulate(res, []string{id0, id1}); simBoth.After.TotalPaths != 0 {
			t.Fatalf("fixing both should close path, got %d remaining", simBoth.After.TotalPaths)
		}
	})
}

func TestSecurityDefaultsAttackPath(t *testing.T) {
	off, on := false, true
	makeSnap := func(areas []string, enabled *bool, caEnabled int) *m365.Snapshot {
		snap := testM365PostureSnap(areas)
		snap.SecurityDefaults = m365.SecurityDefaultsSummary{IsEnabled: enabled}
		snap.ConditionalAccess.EnabledCount = caEnabled
		return snap
	}

	// Fires when both areas are covered, Security Defaults is off, and 0 CA policies are enabled.
	res := Analyze(Input{M365: makeSnap([]string{m365.AreaSecurityDefaults, m365.AreaConditionalAccess}, &off, 0)})
	if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
		t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
	}
	p := findPath(t, res, "AP-CLOUD-ENTRA-NO-BASELINE")
	if p.Severity != "critical" || p.RiskScore != 92 || p.EntryVector != "internet" {
		t.Fatalf("unexpected path properties: %+v", p)
	}
	if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
		t.Fatalf("expected 1 proved remediation, got %+v", p.BreakTheChain)
	}
	if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
		t.Fatalf("expected Simulate to drop paths to 0, got %d", sim.After.TotalPaths)
	}
	if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
		t.Fatalf("KQL problems: %v", probs)
	}
	assertCloudPathInvariants(t, res)

	// Must not fire in safe or incomplete states.
	for name, snap := range map[string]*m365.Snapshot{
		"security defaults enabled": makeSnap([]string{m365.AreaSecurityDefaults, m365.AreaConditionalAccess}, &on, 0),
		"active CA policy present":  makeSnap([]string{m365.AreaSecurityDefaults, m365.AreaConditionalAccess}, &off, 1),
		"is_enabled unknown":        makeSnap([]string{m365.AreaSecurityDefaults, m365.AreaConditionalAccess}, nil, 0),
		"security_defaults unread":  makeSnap([]string{m365.AreaConditionalAccess}, &off, 0),
		"conditional_access unread": makeSnap([]string{m365.AreaSecurityDefaults}, &off, 0),
	} {
		t.Run(name, func(t *testing.T) {
			if got := Analyze(Input{M365: snap}); len(got.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, got.Paths)
			}
		})
	}
}

func TestPIMRolePolicyAttackPath(t *testing.T) {
	t.Run("MFA gap alone breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaPIMPolicy},
			m365.M365Finding{CheckID: "M365-ENTRA-PIM-GA-MFA", Status: "fail", Remediation: "Require MFA on activation."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-ENTRA-PIM-POLICY")
		if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("expected 1 proved remediation, got %+v", p.BreakTheChain)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	t.Run("permanent assignment gap alone breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaPIMPolicy},
			m365.M365Finding{CheckID: "M365-ENTRA-PIM-GA-NO-PERM", Status: "fail", Remediation: "Require active assignment expiry."},
		)
		res := Analyze(Input{M365: snap})
		p := findPath(t, res, "AP-CLOUD-ENTRA-PIM-POLICY")
		if len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("expected 1 proved remediation, got %+v", p.BreakTheChain)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		assertCloudPathInvariants(t, res)
	})

	t.Run("combined gaps require both fixes", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaPIMPolicy},
			m365.M365Finding{CheckID: "M365-ENTRA-PIM-GA-MFA", Status: "fail", Remediation: "Require MFA."},
			m365.M365Finding{CheckID: "M365-ENTRA-PIM-GA-NO-PERM", Status: "fail", Remediation: "Require expiry."},
		)
		res := Analyze(Input{M365: snap})
		p := findPath(t, res, "AP-CLOUD-ENTRA-PIM-POLICY")
		if len(p.BreakTheChain) != 2 || p.BreakTheChain[0].Breaks || p.BreakTheChain[1].Breaks {
			t.Fatalf("expected 2 actions neither breaking alone, got %+v", p.BreakTheChain)
		}
		if simOne := Simulate(res, []string{p.BreakTheChain[0].ID}); simOne.After.TotalPaths != 1 {
			t.Fatalf("expected 1 remaining path after one fix, got %d", simOne.After.TotalPaths)
		}
		if simBoth := Simulate(res, []string{p.BreakTheChain[0].ID, p.BreakTheChain[1].ID}); simBoth.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths after both fixes, got %d", simBoth.After.TotalPaths)
		}
	})

	t.Run("uncovered or passing produces no path", func(t *testing.T) {
		if res := Analyze(Input{M365: testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-ENTRA-PIM-GA-MFA", Status: "fail"})}); len(res.Paths) != 0 {
			t.Fatalf("expected 0 paths when area unread, got %+v", res.Paths)
		}
		if res := Analyze(Input{M365: testM365PostureSnap([]string{m365.AreaPIMPolicy}, m365.M365Finding{CheckID: "M365-ENTRA-PIM-GA-MFA", Status: "pass"}, m365.M365Finding{CheckID: "M365-ENTRA-PIM-GA-NO-PERM", Status: "pass"})}); len(res.Paths) != 0 {
			t.Fatalf("expected 0 paths when passing, got %+v", res.Paths)
		}
	})
}

func TestIntuneComplianceDefaultAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaIntuneSettings},
			m365.M365Finding{CheckID: "M365-INTUNE-SECURE-BY-DEFAULT", Status: "fail", CurrentValue: "Unassigned devices are marked compliant.", Remediation: "Set secureByDefault to true."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-INTUNE-COMPLIANCE-DEFAULT")
		if p.Severity != "high" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-INTUNE-SECURE-BY-DEFAULT", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaIntuneSettings}, m365.M365Finding{CheckID: "M365-INTUNE-SECURE-BY-DEFAULT", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaIntuneSettings}, m365.M365Finding{CheckID: "M365-INTUNE-SECURE-BY-DEFAULT", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestBroadTrustedIPAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaNamedLocations},
			m365.M365Finding{CheckID: "M365-CA-NAMED-LOCATIONS-BROAD", Status: "fail", CurrentValue: "Wide range 10.0.0.0/8.", Remediation: "Tighten CIDR."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-M365-BROAD-TRUSTED-IP")
		if p.Severity != "high" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-CA-NAMED-LOCATIONS-BROAD", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaNamedLocations}, m365.M365Finding{CheckID: "M365-CA-NAMED-LOCATIONS-BROAD", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaNamedLocations}, m365.M365Finding{CheckID: "M365-CA-NAMED-LOCATIONS-BROAD", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestOAuthGrantsAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaOAuthGrants},
			m365.M365Finding{CheckID: "M365-ENTRA-OAUTH-RISKY-GRANTS", Status: "fail", CurrentValue: "1 non-Microsoft app holds tenant-wide high-risk OAuth delegated grants: Vendor Sync (Mail.ReadWrite).", Remediation: "Revoke unneeded tenant-wide admin consent grants."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-ENTRA-OAUTH-GRANTS")
		if p.Severity != "high" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-ENTRA-OAUTH-RISKY-GRANTS", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaOAuthGrants}, m365.M365Finding{CheckID: "M365-ENTRA-OAUTH-RISKY-GRANTS", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaOAuthGrants}, m365.M365Finding{CheckID: "M365-ENTRA-OAUTH-RISKY-GRANTS", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestUnknownPlatformsMSOLAndSPOUnmanagedSyncAttackPaths(t *testing.T) {
	cases := []struct {
		area, checkID, wantID, wantSev, wantEntry string
	}{
		{m365.AreaConditionalAccess, "M365-CA-BLOCK-UNKNOWN-PLATFORMS", "AP-CLOUD-M365-UNKNOWN-PLATFORMS", "high", "endpoint"},
		{m365.AreaEntraPolicies, "M365-ENTRA-MSOL-BLOCK", "AP-CLOUD-ENTRA-MSOL-BLOCK", "high", "cloud_identity"},
		{m365.AreaSharePoint, "M365-SPO-UNMANAGED-SYNC", "AP-CLOUD-SPO-UNMANAGED-SYNC", "high", "endpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.checkID, func(t *testing.T) {
			snap := testM365PostureSnap([]string{tc.area},
				m365.M365Finding{CheckID: tc.checkID, Status: "fail", CurrentValue: "Setting weakened.", Remediation: "Fix setting."},
			)
			res := Analyze(Input{M365: snap})
			if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
				t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
			}
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("unexpected path: %+v", p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("KQL problems: %v", probs)
			}
			assertCloudPathInvariants(t, res)

			for name, skipSnap := range map[string]*m365.Snapshot{
				"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: tc.checkID, Status: "fail"}),
				"pass":         testM365PostureSnap([]string{tc.area}, m365.M365Finding{CheckID: tc.checkID, Status: "pass"}),
				"not_assessed": testM365PostureSnap([]string{tc.area}, m365.M365Finding{CheckID: tc.checkID, Status: "not_assessed"}),
			} {
				if r2 := Analyze(Input{M365: skipSnap}); len(r2.Paths) != 0 {
					t.Fatalf("%s/%s: expected 0 paths, got %+v", tc.checkID, name, r2.Paths)
				}
			}
		})
	}
}

func TestMobileAppProtectionAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaConditionalAccess},
			m365.M365Finding{CheckID: "M365-CA-MOBILE-APP-PROTECTION", Status: "fail", CurrentValue: "No policy enforces mobile app protection.", Remediation: "Add Conditional Access policy."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-M365-MOBILE-APP-PROTECTION")
		if p.Severity != "high" || p.EntryVector != "endpoint" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-CA-MOBILE-APP-PROTECTION", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaConditionalAccess}, m365.M365Finding{CheckID: "M365-CA-MOBILE-APP-PROTECTION", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaConditionalAccess}, m365.M365Finding{CheckID: "M365-CA-MOBILE-APP-PROTECTION", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestIntuneDeviceLimitGroupGuestsAndLAPSAttackPaths(t *testing.T) {
	cases := []struct {
		area, checkID, wantID, wantSev, wantEntry string
	}{
		{m365.AreaIntuneEnrollment, "M365-INTUNE-DEVICE-LIMIT", "AP-CLOUD-INTUNE-DEVICE-LIMIT", "high", "endpoint"},
		{m365.AreaGroupSettings, "M365-ENTRA-GROUP-GUESTS", "AP-CLOUD-ENTRA-GROUP-GUESTS", "high", "cloud_identity"},
		{m365.AreaDeviceRegistration, "M365-ENTRA-LAPS", "AP-CLOUD-ENTRA-LAPS", "high", "endpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.checkID, func(t *testing.T) {
			snap := testM365PostureSnap([]string{tc.area},
				m365.M365Finding{CheckID: tc.checkID, Status: "fail", CurrentValue: "Setting weakened.", Remediation: "Fix setting."},
			)
			res := Analyze(Input{M365: snap})
			if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
				t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
			}
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("unexpected path: %+v", p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("KQL problems: %v", probs)
			}
			assertCloudPathInvariants(t, res)

			for name, skipSnap := range map[string]*m365.Snapshot{
				"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: tc.checkID, Status: "fail"}),
				"pass":         testM365PostureSnap([]string{tc.area}, m365.M365Finding{CheckID: tc.checkID, Status: "pass"}),
				"not_assessed": testM365PostureSnap([]string{tc.area}, m365.M365Finding{CheckID: tc.checkID, Status: "not_assessed"}),
			} {
				if r2 := Analyze(Input{M365: skipSnap}); len(r2.Paths) != 0 {
					t.Fatalf("%s/%s: expected 0 paths, got %+v", tc.checkID, name, r2.Paths)
				}
			}
		})
	}
}

func TestEntraCrossTenantOutboundAttackPath(t *testing.T) {
	cases := []string{"M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND", "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND"}
	for _, checkID := range cases {
		t.Run(checkID, func(t *testing.T) {
			snap := testM365PostureSnap([]string{m365.AreaCrossTenant},
				m365.M365Finding{CheckID: checkID, Status: "fail", CurrentValue: "Outbound setting allowed.", Remediation: "Block outbound access."},
			)
			res := Analyze(Input{M365: snap})
			if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
				t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
			}
			p := findPath(t, res, "AP-CLOUD-ENTRA-CROSS-TENANT-OUTBOUND")
			if p.Severity != "high" || p.EntryVector != "cloud_identity" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("unexpected path: %+v", p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("KQL problems: %v", probs)
			}
			assertCloudPathInvariants(t, res)

			for name, skipSnap := range map[string]*m365.Snapshot{
				"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: checkID, Status: "fail"}),
				"pass":         testM365PostureSnap([]string{m365.AreaCrossTenant}, m365.M365Finding{CheckID: checkID, Status: "pass"}),
				"not_assessed": testM365PostureSnap([]string{m365.AreaCrossTenant}, m365.M365Finding{CheckID: checkID, Status: "not_assessed"}),
			} {
				if r2 := Analyze(Input{M365: skipSnap}); len(r2.Paths) != 0 {
					t.Fatalf("%s/%s: expected 0 paths, got %+v", checkID, name, r2.Paths)
				}
			}
		})
	}

	t.Run("combined requires both fixes", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaCrossTenant},
			m365.M365Finding{CheckID: cases[0], Status: "fail", CurrentValue: "Outbound B2B allowed.", Remediation: "Block B2B outbound."},
			m365.M365Finding{CheckID: cases[1], Status: "fail", CurrentValue: "Outbound direct connect allowed.", Remediation: "Block direct connect outbound."},
		)
		res := Analyze(Input{M365: snap})
		p := findPath(t, res, "AP-CLOUD-ENTRA-CROSS-TENANT-OUTBOUND")
		if len(p.BreakTheChain) != 2 || p.BreakTheChain[0].Breaks || p.BreakTheChain[1].Breaks {
			t.Fatalf("expected neither single fix to close combined path, got %+v", p.BreakTheChain)
		}
		id0, id1 := p.BreakTheChain[0].ID, p.BreakTheChain[1].ID
		if !slices.Contains(p.NeedsAll, id0) || !slices.Contains(p.NeedsAll, id1) {
			t.Fatalf("expected NeedsAll to contain %q and %q, got %v", id0, id1, p.NeedsAll)
		}
		if simOne := Simulate(res, []string{id0}); simOne.After.TotalPaths != 1 {
			t.Fatalf("fixing one should leave path open, got %d", simOne.After.TotalPaths)
		}
		if simBoth := Simulate(res, []string{id0, id1}); simBoth.After.TotalPaths != 0 {
			t.Fatalf("fixing both should close path, got %d", simBoth.After.TotalPaths)
		}
		assertCloudPathInvariants(t, res)
	})
}

func TestIntuneAndroidDABitLockerAndPasswordProtectionAttackPaths(t *testing.T) {
	cases := []struct {
		area, checkID, wantID, wantSev, wantEntry string
	}{
		{m365.AreaIntuneEnrollment, "M365-INTUNE-ANDROID-DA", "AP-CLOUD-INTUNE-ANDROID-DA", "high", "endpoint"},
		{m365.AreaEntraPolicies, "M365-ENTRA-BITLOCKER-KEYS", "AP-CLOUD-ENTRA-BITLOCKER-KEYS", "high", "endpoint"},
		{m365.AreaGroupSettings, "M365-ENTRA-PASSWORD-PROTECTION", "AP-CLOUD-ENTRA-PASSWORD-PROTECTION", "high", "internet"},
	}
	for _, tc := range cases {
		t.Run(tc.checkID, func(t *testing.T) {
			snap := testM365PostureSnap([]string{tc.area},
				m365.M365Finding{CheckID: tc.checkID, Status: "fail", CurrentValue: "Setting weakened.", Remediation: "Fix setting."},
			)
			res := Analyze(Input{M365: snap})
			if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
				t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
			}
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("unexpected path or remediation: %+v", p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("KQL problems: %v", probs)
			}
			assertCloudPathInvariants(t, res)

			for name, skipSnap := range map[string]*m365.Snapshot{
				"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: tc.checkID, Status: "fail"}),
				"pass":         testM365PostureSnap([]string{tc.area}, m365.M365Finding{CheckID: tc.checkID, Status: "pass"}),
				"not_assessed": testM365PostureSnap([]string{tc.area}, m365.M365Finding{CheckID: tc.checkID, Status: "not_assessed"}),
			} {
				if r2 := Analyze(Input{M365: skipSnap}); len(r2.Paths) != 0 {
					t.Fatalf("%s/%s: expected 0 paths, got %+v", tc.checkID, name, r2.Paths)
				}
			}
		})
	}
}

func TestEntraIdleTimeoutAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaIdleTimeout},
			m365.M365Finding{CheckID: "M365-ENTRA-IDLE-TIMEOUT", Status: "fail", CurrentValue: "No organisation-default Entra ID web idle session timeout policy is configured.", Remediation: "Set timeout to 180 minutes or less."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-ENTRA-IDLE-TIMEOUT")
		if p.Severity != "high" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-ENTRA-IDLE-TIMEOUT", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaIdleTimeout}, m365.M365Finding{CheckID: "M365-ENTRA-IDLE-TIMEOUT", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaIdleTimeout}, m365.M365Finding{CheckID: "M365-ENTRA-IDLE-TIMEOUT", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestDefenderIncidentsPartnerAutoConsentExtSelfServiceAndSPOLegacyAttackPaths(t *testing.T) {
	cases := []struct {
		area, checkID, wantID, wantSev, wantEntry string
	}{
		{m365.AreaSecurityIncidents, "M365-DEFENDER-XDR-INCIDENTS", "AP-CLOUD-DEFENDER-XDR-INCIDENTS", "critical", "cloud_identity"},
		{m365.AreaCrossTenantPartners, "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT", "AP-CLOUD-ENTRA-PARTNER-AUTO-CONSENT", "high", "cloud_identity"},
		{m365.AreaAuthFlows, "M365-ENTRA-EXT-SELFSERVICE", "AP-CLOUD-ENTRA-EXT-SELFSERVICE", "high", "internet"},
		{m365.AreaSharePoint, "M365-SPO-LEGACY-AUTH", "AP-CLOUD-SPO-LEGACY-AUTH", "high", "cloud_identity"},
	}
	for _, tc := range cases {
		t.Run(tc.checkID, func(t *testing.T) {
			snap := testM365PostureSnap([]string{tc.area},
				m365.M365Finding{CheckID: tc.checkID, Status: "fail", CurrentValue: "Setting weakened.", Remediation: "Fix setting."},
			)
			res := Analyze(Input{M365: snap})
			if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
				t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
			}
			p := findPath(t, res, tc.wantID)
			if p.Severity != tc.wantSev || p.EntryVector != tc.wantEntry || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
				t.Fatalf("unexpected path or remediation: %+v", p)
			}
			if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
				t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
			}
			if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
				t.Fatalf("KQL problems: %v", probs)
			}
			assertCloudPathInvariants(t, res)

			for name, skipSnap := range map[string]*m365.Snapshot{
				"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: tc.checkID, Status: "fail"}),
				"pass":         testM365PostureSnap([]string{tc.area}, m365.M365Finding{CheckID: tc.checkID, Status: "pass"}),
				"not_assessed": testM365PostureSnap([]string{tc.area}, m365.M365Finding{CheckID: tc.checkID, Status: "not_assessed"}),
			} {
				if r2 := Analyze(Input{M365: skipSnap}); len(r2.Paths) != 0 {
					t.Fatalf("%s/%s: expected 0 paths, got %+v", tc.checkID, name, r2.Paths)
				}
			}
		})
	}
}

func TestEntraAdminPortalsMFAAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaConditionalAccess},
			m365.M365Finding{CheckID: "M365-CA-ADMIN-PORTALS-MFA", Status: "fail", CurrentValue: "No policy requires MFA for Microsoft Admin Portals.", Remediation: "Add a Conditional Access policy requiring MFA."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-M365-ADMIN-PORTALS-MFA")
		if p.Severity != "high" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-CA-ADMIN-PORTALS-MFA", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaConditionalAccess}, m365.M365Finding{CheckID: "M365-CA-ADMIN-PORTALS-MFA", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaConditionalAccess}, m365.M365Finding{CheckID: "M365-CA-ADMIN-PORTALS-MFA", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestEntraAzureMgmtMFAAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaConditionalAccess},
			m365.M365Finding{CheckID: "M365-CA-AZURE-MGMT-MFA", Status: "fail", CurrentValue: "No policy requires MFA for Microsoft Azure Management.", Remediation: "Add a Conditional Access policy requiring MFA."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-M365-AZURE-MGMT-MFA")
		if p.Severity != "high" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-CA-AZURE-MGMT-MFA", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaConditionalAccess}, m365.M365Finding{CheckID: "M365-CA-AZURE-MGMT-MFA", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaConditionalAccess}, m365.M365Finding{CheckID: "M365-CA-AZURE-MGMT-MFA", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestEntraCrossTenantPartnerTrustAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaCrossTenantPartners},
			m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "fail", CurrentValue: "1 cross-tenant partner override trusts inbound MFA or device claims: partner-tenant (MFA).", Remediation: "Disable inbound trust."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-ENTRA-PARTNER-TRUST")
		if p.Severity != "high" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaCrossTenantPartners}, m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaCrossTenantPartners}, m365.M365Finding{CheckID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestEntraTokenLifetimeAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaTokenPolicies},
			m365.M365Finding{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: "fail", CurrentValue: "1 custom token lifetime policy extends access token lifetime past 1 hour: Long Token (08:00:00).", Remediation: "Remove or shorten custom policies."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-ENTRA-TOKEN-LIFETIME")
		if p.Severity != "high" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaTokenPolicies}, m365.M365Finding{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaTokenPolicies}, m365.M365Finding{CheckID: "M365-ENTRA-TOKEN-LIFETIME", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestEntraRiskyWorkloadsAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaRiskyWorkloads},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "fail", CurrentValue: "Entra ID Protection flags 1 confirmed compromised workload identity: Legacy Sync App.", Remediation: "Disable or rotate credentials."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-ENTRA-RISKY-WORKLOADS")
		if p.Severity != "critical" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaRiskyWorkloads}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaRiskyWorkloads}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-WORKLOADS", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestEntraRiskyUsersAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaRiskyUsers},
			m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "fail", CurrentValue: "Entra ID Protection flags 1 confirmed compromised user: alice@agency.gov.au.", Remediation: "Revoke sessions and reset credentials."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-ENTRA-RISKY-USERS")
		if p.Severity != "critical" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaRiskyUsers}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaRiskyUsers}, m365.M365Finding{CheckID: "M365-ENTRA-RISKY-USERS", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}

func TestIntunePersonalEnrollmentAttackPath(t *testing.T) {
	t.Run("fires on fail and breaks with single fix", func(t *testing.T) {
		snap := testM365PostureSnap([]string{m365.AreaIntuneEnrollment},
			m365.M365Finding{CheckID: "M365-INTUNE-PERSONAL-ENROL", Status: "fail", CurrentValue: "Default Intune enrolment restriction allows personal (BYOD) enrolment on: Windows, macOS.", Remediation: "Block personally owned devices."},
		)
		res := Analyze(Input{M365: snap})
		if !slices.Contains(res.Summary.LookedAt, "Microsoft 365") {
			t.Errorf("expected LookedAt to contain Microsoft 365, got %v", res.Summary.LookedAt)
		}
		p := findPath(t, res, "AP-CLOUD-INTUNE-PERSONAL-ENROL")
		if p.Severity != "high" || len(p.BreakTheChain) != 1 || !p.BreakTheChain[0].Breaks {
			t.Fatalf("unexpected path or remediation: %+v", p)
		}
		if sim := Simulate(res, []string{p.BreakTheChain[0].ID}); sim.After.TotalPaths != 0 {
			t.Fatalf("expected 0 remaining paths, got %d", sim.After.TotalPaths)
		}
		if probs := kqlcheck.Problems(p.DefenderKQL); len(probs) > 0 {
			t.Fatalf("KQL problems: %v", probs)
		}
		assertCloudPathInvariants(t, res)
	})

	for name, snap := range map[string]*m365.Snapshot{
		"unread":       testM365PostureSnap([]string{}, m365.M365Finding{CheckID: "M365-INTUNE-PERSONAL-ENROL", Status: "fail"}),
		"pass":         testM365PostureSnap([]string{m365.AreaIntuneEnrollment}, m365.M365Finding{CheckID: "M365-INTUNE-PERSONAL-ENROL", Status: "pass"}),
		"not_assessed": testM365PostureSnap([]string{m365.AreaIntuneEnrollment}, m365.M365Finding{CheckID: "M365-INTUNE-PERSONAL-ENROL", Status: "not_assessed"}),
	} {
		t.Run(name, func(t *testing.T) {
			if res := Analyze(Input{M365: snap}); len(res.Paths) != 0 {
				t.Fatalf("%s: expected 0 paths, got %+v", name, res.Paths)
			}
		})
	}
}
