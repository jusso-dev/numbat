package m365

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

func TestEntraAuthorizationPolicyChecks(t *testing.T) {
	const authzPath = graph1 + "policies/authorizationPolicy"

	t.Run("hardened policy passes all three checks including empty consent slice", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			authzPath: `{"allowInvitesFrom":"adminsAndGuestInviters","guestUserRoleId":"` + guestRoleRestrictedID + `","defaultUserRolePermissions":{"allowedToCreateApps":false,"permissionGrantPoliciesAssigned":[]}}`,
		}, nil)
		if !snap.Covers(AreaEntraPolicies) {
			t.Fatalf("expected %s ok, got %+v", AreaEntraPolicies, snap.Coverage[AreaEntraPolicies])
		}
		for _, id := range []string{"M365-ENTRA-USER-APP-REG", "M365-ENTRA-USER-CONSENT", "M365-ENTRA-GUEST-ACCESS"} {
			if f := finding(snap, id); f.Status != "pass" {
				t.Errorf("%s: got %s (%s), want pass", id, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("low and recommended consent policies pass and none invites passes", func(t *testing.T) {
		for _, pol := range []string{lowUserConsentPolicy, recommendedUserConsentPolicy} {
			snap := syncTenant(t, map[string]string{
				authzPath: `{"allowInvitesFrom":"none","guestUserRoleId":"` + guestRoleRestrictedID + `","defaultUserRolePermissions":{"allowedToCreateApps":false,"permissionGrantPoliciesAssigned":["` + pol + `"]}}`,
			}, nil)
			if f := finding(snap, "M365-ENTRA-USER-CONSENT"); f.Status != "pass" {
				t.Errorf("policy %s: got %s (%s), want pass", pol, f.Status, f.CurrentValue)
			}
			if f := finding(snap, "M365-ENTRA-GUEST-ACCESS"); f.Status != "pass" {
				t.Errorf("allowInvitesFrom=none: got %s (%s), want pass", f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("permissive policy fails all three checks", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			authzPath: `{"allowInvitesFrom":"everyone","guestUserRoleId":"` + guestRoleUserID + `","defaultUserRolePermissions":{"allowedToCreateApps":true,"permissionGrantPoliciesAssigned":["` + legacyUserConsentPolicy + `"]}}`,
		}, nil)
		for _, id := range []string{"M365-ENTRA-USER-APP-REG", "M365-ENTRA-USER-CONSENT", "M365-ENTRA-GUEST-ACCESS"} {
			if f := finding(snap, id); f.Status != "fail" {
				t.Errorf("%s: got %s (%s), want fail", id, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("missing fields never pass", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty object":       `{}`,
			"array default mock": `{"value":[]}`,
			"null sub-object":    `{"defaultUserRolePermissions":null}`,
		} {
			snap := syncTenant(t, map[string]string{authzPath: body}, nil)
			for _, id := range []string{"M365-ENTRA-USER-APP-REG", "M365-ENTRA-USER-CONSENT", "M365-ENTRA-GUEST-ACCESS"} {
				if f := finding(snap, id); f.Status != "not_assessed" {
					t.Errorf("%s / %s: got %s (%s), want not_assessed", name, id, f.Status, f.CurrentValue)
				}
			}
		}
	})

	t.Run("partial and unknown values become not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			authzPath: `{"allowInvitesFrom":"unexpectedValue","guestUserRoleId":"` + guestRoleRestrictedID + `","defaultUserRolePermissions":{"allowedToCreateApps":false,"permissionGrantPoliciesAssigned":["ManagePermissionGrantsForSelf.custom-policy"]}}`,
		}, nil)
		if f := finding(snap, "M365-ENTRA-USER-APP-REG"); f.Status != "pass" {
			t.Errorf("app reg: got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-USER-CONSENT"); f.Status != "not_assessed" {
			t.Errorf("custom consent: got %s (%s), want not_assessed", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-GUEST-ACCESS"); f.Status != "not_assessed" {
			t.Errorf("unknown allowInvitesFrom: got %s (%s), want not_assessed", f.Status, f.CurrentValue)
		}
		unknownRole := syncTenant(t, map[string]string{
			authzPath: `{"allowInvitesFrom":"none","guestUserRoleId":"00000000-0000-0000-0000-000000000099","defaultUserRolePermissions":{"allowedToCreateApps":false,"permissionGrantPoliciesAssigned":[]}}`,
		}, nil)
		if f := finding(unknownRole, "M365-ENTRA-GUEST-ACCESS"); f.Status != "not_assessed" {
			t.Errorf("unknown guestUserRoleId: got %s (%s), want not_assessed", f.Status, f.CurrentValue)
		}
	})

	t.Run("403 marks area no_permission and keeps auth methods independent", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			authzPath: "",
			graph1 + "policies/authenticationMethodsPolicy": `{"authenticationMethodConfigurations":[{"id":"Sms","state":"disabled","includeTargets":[{"id":"all_users","targetType":"group"}]},{"id":"Voice","state":"disabled","includeTargets":[{"id":"all_users","targetType":"group"}]}]}`,
		}, nil)
		st := snap.Coverage[AreaEntraPolicies]
		if st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Policy.Read.All") {
			t.Fatalf("unexpected coverage for %s: %+v", AreaEntraPolicies, st)
		}
		for _, id := range []string{"M365-ENTRA-USER-APP-REG", "M365-ENTRA-USER-CONSENT", "M365-ENTRA-GUEST-ACCESS"} {
			if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.All") {
				t.Errorf("%s: got %s (%s)", id, f.Status, f.CurrentValue)
			}
		}
		if !snap.Covers(AreaAuthMethods) || finding(snap, "M365-ENTRA-WEAK-MFA-METHODS").Status != "pass" {
			t.Errorf("auth methods should remain independent: %+v, %+v", snap.Coverage[AreaAuthMethods], finding(snap, "M365-ENTRA-WEAK-MFA-METHODS"))
		}
	})

	t.Run("empty consent slice survives store round-trip", func(t *testing.T) {
		c, _ := tenant(t, map[string]string{
			authzPath: `{"allowInvitesFrom":"none","guestUserRoleId":"` + guestRoleRestrictedID + `","defaultUserRolePermissions":{"allowedToCreateApps":false,"permissionGrantPoliciesAssigned":[]}}`,
		}, nil)
		if _, err := c.Sync(context.Background()); err != nil {
			t.Fatal(err)
		}
		latest, err := c.Latest(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !latest.EntraPolicy.PermissionGrantPoliciesKnown || len(latest.EntraPolicy.PermissionGrantPoliciesAssigned) != 0 {
			t.Fatalf("expected known empty consent slice after round-trip, got %+v", latest.EntraPolicy)
		}
		reEval := evaluateM365Findings(latest)
		latest.Findings = reEval
		if f := finding(latest, "M365-ENTRA-USER-CONSENT"); f.Status != "pass" {
			t.Errorf("after round-trip: got %s (%s), want pass", f.Status, f.CurrentValue)
		}
	})

	t.Run("tenant creation and MSOL PowerShell block fail closed", func(t *testing.T) {
		pass := syncTenant(t, map[string]string{
			authzPath: `{"blockMsolPowerShell":true,"defaultUserRolePermissions":{"allowedToCreateTenants":false}}`,
		}, nil)
		if f := finding(pass, "M365-ENTRA-TENANT-CREATE"); f.Status != "pass" {
			t.Errorf("tenant create pass: got %s (%s)", f.Status, f.CurrentValue)
		}
		if f := finding(pass, "M365-ENTRA-MSOL-BLOCK"); f.Status != "pass" {
			t.Errorf("msol block pass: got %s (%s)", f.Status, f.CurrentValue)
		}

		fail := syncTenant(t, map[string]string{
			authzPath: `{"blockMsolPowerShell":false,"defaultUserRolePermissions":{"allowedToCreateTenants":true}}`,
		}, nil)
		if f := finding(fail, "M365-ENTRA-TENANT-CREATE"); f.Status != "fail" {
			t.Errorf("tenant create fail: got %s (%s)", f.Status, f.CurrentValue)
		}
		if f := finding(fail, "M365-ENTRA-MSOL-BLOCK"); f.Status != "fail" {
			t.Errorf("msol block fail: got %s (%s)", f.Status, f.CurrentValue)
		}

		missing := syncTenant(t, map[string]string{
			authzPath: `{"blockMsolPowerShell":null,"defaultUserRolePermissions":{"allowedToCreateTenants":null}}`,
		}, nil)
		for _, id := range []string{"M365-ENTRA-TENANT-CREATE", "M365-ENTRA-MSOL-BLOCK"} {
			if f := finding(missing, id); f.Status != "not_assessed" {
				t.Errorf("missing %s: got %s (%s), want not_assessed", id, f.Status, f.CurrentValue)
			}
		}
	})
}

func TestEntraAuthenticationMethodsChecks(t *testing.T) {
	const methodsPath = graph1 + "policies/authenticationMethodsPolicy"
	cases := []struct {
		name string
		body string
		want string
		note string
	}{
		{
			name: "sms and voice disabled",
			body: `{"authenticationMethodConfigurations":[{"id":"Sms","state":"disabled","includeTargets":[{"id":"all_users"}]},{"id":"Voice","state":"disabled","includeTargets":[{"id":"all_users"}]}]}`,
			want: "pass",
		},
		{
			name: "sms scoped to migration group only",
			body: `{"authenticationMethodConfigurations":[{"id":"Sms","state":"enabled","includeTargets":[{"id":"grp-migration","targetType":"group"}]},{"id":"Voice","state":"disabled","includeTargets":[]}]}`,
			want: "pass",
		},
		{
			name: "sms enabled for all_users with exclusion group still fails",
			body: `{"authenticationMethodConfigurations":[{"id":"Sms","state":"enabled","includeTargets":[{"id":"all_users","targetType":"group"}],"excludeTargets":[{"id":"grp-breakglass","targetType":"group"}]},{"id":"Voice","state":"disabled","includeTargets":[]}]}`,
			want: "fail",
			note: "1 group excluded",
		},
		{
			name: "voice enabled for all_users fails",
			body: `{"authenticationMethodConfigurations":[{"id":"Sms","state":"disabled","includeTargets":[]},{"id":"Voice","state":"enabled","includeTargets":[{"id":"all_users","targetType":"group"}]}]}`,
			want: "fail",
			note: "Voice",
		},
		{
			name: "all_users explicitly excluded from sms passes",
			body: `{"authenticationMethodConfigurations":[{"id":"Sms","state":"enabled","includeTargets":[{"id":"all_users"}],"excludeTargets":[{"id":"all_users"}]},{"id":"Voice","state":"disabled","includeTargets":[]}]}`,
			want: "pass",
		},
		{
			name: "empty config list is not_assessed",
			body: `{"authenticationMethodConfigurations":[]}`,
			want: "not_assessed",
		},
		{
			name: "missing voice config prevents pass",
			body: `{"authenticationMethodConfigurations":[{"id":"Sms","state":"disabled","includeTargets":[]}]}`,
			want: "not_assessed",
		},
		{
			name: "enabled sms still fails even if voice config is missing",
			body: `{"authenticationMethodConfigurations":[{"id":"Sms","state":"enabled","includeTargets":[{"id":"all_users"}]}]}`,
			want: "fail",
			note: "SMS",
		},
		{
			name: "missing sms state is not_assessed",
			body: `{"authenticationMethodConfigurations":[{"id":"Sms","state":"","includeTargets":[{"id":"all_users"}]},{"id":"Voice","state":"disabled","includeTargets":[]}]}`,
			want: "not_assessed",
		},
		{
			name: "unrecognised sms state is not_assessed",
			body: `{"authenticationMethodConfigurations":[{"id":"Sms","state":"reportOnly","includeTargets":[{"id":"all_users"}]},{"id":"Voice","state":"disabled","includeTargets":[]}]}`,
			want: "not_assessed",
		},
		{
			name: "enabled sms without includeTargets is not_assessed",
			body: `{"authenticationMethodConfigurations":[{"id":"Sms","state":"enabled"},{"id":"Voice","state":"disabled","includeTargets":[]}]}`,
			want: "not_assessed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{methodsPath: tc.body}, nil)
			f := finding(snap, "M365-ENTRA-WEAK-MFA-METHODS")
			if f.Status != tc.want {
				t.Errorf("got %s (%s), want %s", f.Status, f.CurrentValue, tc.want)
			}
			if tc.note != "" && !strings.Contains(f.CurrentValue, tc.note) {
				t.Errorf("expected %q in %q", tc.note, f.CurrentValue)
			}
		})
	}

	t.Run("403 on auth methods does not affect entra policies", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			methodsPath:                             "",
			graph1 + "policies/authorizationPolicy": `{"allowInvitesFrom":"none","guestUserRoleId":"` + guestRoleRestrictedID + `","defaultUserRolePermissions":{"allowedToCreateApps":false,"permissionGrantPoliciesAssigned":[]}}`,
		}, nil)
		if snap.Coverage[AreaAuthMethods].Status != AreaNoPermission || !strings.Contains(snap.Coverage[AreaAuthMethods].Detail, "Policy.Read.All") {
			t.Fatalf("unexpected coverage: %+v", snap.Coverage[AreaAuthMethods])
		}
		if finding(snap, "M365-ENTRA-WEAK-MFA-METHODS").Status != "not_assessed" {
			t.Fatalf("expected not_assessed on 403")
		}
		if finding(snap, "M365-ENTRA-AUTH-MIGRATION").Status != "not_assessed" {
			t.Fatalf("expected auth migration not_assessed on 403")
		}
		if !snap.Covers(AreaEntraPolicies) || finding(snap, "M365-ENTRA-USER-APP-REG").Status != "pass" {
			t.Fatalf("entra policies should remain independent: %+v", snap.Coverage[AreaEntraPolicies])
		}
	})

	t.Run("policyMigrationState is evaluated independently of method list", func(t *testing.T) {
		for _, tc := range []struct {
			name, body, want string
		}{
			{"complete with empty list", `{"policyMigrationState":"migrationComplete","authenticationMethodConfigurations":[]}`, "pass"},
			{"preMigration fails", `{"policyMigrationState":"preMigration","authenticationMethodConfigurations":[]}`, "fail"},
			{"migrationInProgress fails", `{"policyMigrationState":"migrationInProgress","authenticationMethodConfigurations":[]}`, "fail"},
			{"missing is not_assessed", `{"authenticationMethodConfigurations":[]}`, "not_assessed"},
			{"unknownFutureValue is not_assessed", `{"policyMigrationState":"unknownFutureValue","authenticationMethodConfigurations":[]}`, "not_assessed"},
			{"custom value is not_assessed", `{"policyMigrationState":"unexpected","authenticationMethodConfigurations":[]}`, "not_assessed"},
		} {
			snap := syncTenant(t, map[string]string{methodsPath: tc.body}, nil)
			if f := finding(snap, "M365-ENTRA-AUTH-MIGRATION"); f.Status != tc.want {
				t.Errorf("%s: got %s (%s), want %s", tc.name, f.Status, f.CurrentValue, tc.want)
			}
		}
	})
}

func TestDefenderDeepPostureAndPermissionIndependence(t *testing.T) {
	t.Run("configurationScore, machines, alerts, pagination and single token", func(t *testing.T) {
		var defenderTokenHits atomic.Int32
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_ = r.ParseForm()
				if r.PostForm.Get("scope") == defenderScope {
					defenderTokenHits.Add(1)
				}
				_, _ = w.Write([]byte(`{"access_token":"tok"}`))
			case r.URL.Path == "/api/vulnerabilities":
				_, _ = w.Write([]byte(`{"value":[{"id":"CVE-2026-0001","name":"CVE-2026-0001","severity":"High","cvssV3":8.5,"exposedMachines":1}]}`))
			case r.URL.Path == "/api/exposureScore":
				_, _ = w.Write([]byte(`{"score":29.4}`))
			case r.URL.Path == "/api/configurationScore":
				_, _ = w.Write([]byte(`{"time":"2026-12-27T00:00:00Z","score":340.6}`))
			case r.URL.Path == "/api/machines" && r.URL.Query().Get("page") == "":
				_, _ = w.Write([]byte(`{"value":[
					{"id":"m1","onboardingStatus":"Onboarded","healthStatus":"Active"},
					{"id":"m2","onboardingStatus":"Onboarded","healthStatus":"ImpairedCommunication"},
					{"id":"m3","onboardingStatus":"CanBeOnboarded","healthStatus":"Inactive"}
				],"@odata.nextLink":"` + srv.URL + `/api/machines?page=2"}`))
			case r.URL.Path == "/api/machines" && r.URL.Query().Get("page") == "2":
				_, _ = w.Write([]byte(`{"value":[
					{"id":"m4","onboardingStatus":"Onboarded","healthStatus":"Inactive"},
					{"id":"m5","onboardingStatus":"Onboarded","healthStatus":"NoSensorDataImpairedCommunication"}
				]}`))
			case r.URL.Path == "/api/alerts":
				_, _ = w.Write([]byte(`{"value":[
					{"id":"a1","severity":"High","status":"New"},
					{"id":"a2","severity":"Critical","status":"InProgress"},
					{"id":"a3","severity":"High","status":"Resolved"},
					{"id":"a4","severity":"Medium","status":"New"},
					{"id":"a5","severity":"Informational","status":"New"}
				]}`))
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
		snap, err := c.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if defenderTokenHits.Load() != 1 {
			t.Errorf("expected 1 Defender token acquisition, got %d", defenderTokenHits.Load())
		}
		if snap.Defender.ExposureScore != 29 || snap.Defender.DeviceSecureScore != 340 {
			t.Errorf("scores mismatch: %+v", snap.Defender)
		}
		if snap.Defender.OnboardedDevices != 4 || snap.Defender.ImpairedSensors != 2 || snap.Defender.InactiveSensors != 1 {
			t.Errorf("sensor counts mismatch: %+v", snap.Defender)
		}
		if snap.Defender.ActiveAlerts != 2 {
			t.Errorf("active alerts mismatch: got %d, want 2", snap.Defender.ActiveAlerts)
		}
		if f := finding(snap, "M365-DEFENDER-SENSORS"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "3 of 4 onboarded devices have sensor issues") {
			t.Errorf("unexpected sensor finding: %+v", f)
		}
		if f := finding(snap, "M365-DEFENDER-ALERTS"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "2 unresolved") {
			t.Errorf("unexpected alert finding: %+v", f)
		}
	})

	t.Run("partial Defender 403 and configurationScore error preserve independent areas", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			"/api/vulnerabilities":    `{"value":[{"id":"CVE-2026-0002","name":"CVE-2026-0002","severity":"High","cvssV3":7.5,"exposedMachines":2}]}`,
			"/api/exposureScore":      `{"score":41.0}`,
			"/api/configurationScore": "",
			"/api/machines":           "",
			"/api/alerts":             "",
		}, nil)
		if !snap.Covers(AreaDefender) || snap.Defender.ExposureScore != 41 || len(snap.Defender.Vulnerabilities) != 1 {
			t.Fatalf("AreaDefender should remain ok despite optional endpoint 403s: %+v, %+v", snap.Coverage[AreaDefender], snap.Defender)
		}
		if st := snap.Coverage[AreaDefenderSensors]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Machine.Read.All") {
			t.Errorf("unexpected sensors coverage: %+v", st)
		}
		if st := snap.Coverage[AreaDefenderAlerts]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Alert.Read.All") {
			t.Errorf("unexpected alerts coverage: %+v", st)
		}
		if f := finding(snap, "M365-DEFENDER-SENSORS"); f.Status != "not_assessed" {
			t.Errorf("expected not_assessed for sensors, got %+v", f)
		}
		if f := finding(snap, "M365-DEFENDER-ALERTS"); f.Status != "not_assessed" {
			t.Errorf("expected not_assessed for alerts, got %+v", f)
		}
	})

	t.Run("healthy sensors and no alerts pass; zero onboarded devices fail; missing value is not_assessed", func(t *testing.T) {
		clean := syncTenant(t, map[string]string{
			"/api/machines": `{"value":[{"id":"m1","onboardingStatus":"Onboarded","healthStatus":"Active"}]}`,
			"/api/alerts":   `{"value":[{"id":"a1","severity":"High","status":"Resolved"}]}`,
		}, nil)
		if f := finding(clean, "M365-DEFENDER-SENSORS"); f.Status != "pass" {
			t.Errorf("healthy sensors: %+v", f)
		}
		if f := finding(clean, "M365-DEFENDER-ALERTS"); f.Status != "pass" {
			t.Errorf("resolved alerts: %+v", f)
		}

		empty := syncTenant(t, map[string]string{
			"/api/machines": `{"value":[]}`,
			"/api/alerts":   `{}`,
		}, nil)
		if f := finding(empty, "M365-DEFENDER-SENSORS"); f.Status != "fail" {
			t.Errorf("zero onboarded devices should fail: %+v", f)
		}
		if f := finding(empty, "M365-DEFENDER-ALERTS"); f.Status != "not_assessed" {
			t.Errorf("missing value array should be not_assessed: %+v", f)
		}
		if snap := syncTenant(t, map[string]string{"/api/machines": `{}`}, nil); finding(snap, "M365-DEFENDER-SENSORS").Status != "not_assessed" {
			t.Errorf("missing machines value array should be not_assessed")
		}
		unknownHealth := syncTenant(t, map[string]string{
			"/api/machines": `{"value":[{"id":"m1","onboardingStatus":"Onboarded","healthStatus":"Unknown"}]}`,
			"/api/alerts":   `{"value":[{"id":"a1","severity":"","status":"New"}]}`,
		}, nil)
		if f := finding(unknownHealth, "M365-DEFENDER-SENSORS"); f.Status != "not_assessed" || unknownHealth.Defender.UnknownSensors != 1 {
			t.Errorf("unknown sensor health should be not_assessed: %+v, %+v", f, unknownHealth.Defender)
		}
		if f := finding(unknownHealth, "M365-DEFENDER-ALERTS"); f.Status != "not_assessed" || unknownHealth.Defender.UnknownSeverityAlerts != 1 {
			t.Errorf("unknown alert severity should be not_assessed: %+v, %+v", f, unknownHealth.Defender)
		}
		missingHealth := syncTenant(t, map[string]string{
			"/api/machines": `{"value":[{"id":"m1","onboardingStatus":"Onboarded"}]}`,
		}, nil)
		if f := finding(missingHealth, "M365-DEFENDER-SENSORS"); f.Status != "not_assessed" {
			t.Errorf("missing sensor health should be not_assessed: %+v", f)
		}
		unknownOnboarding := syncTenant(t, map[string]string{
			"/api/machines": `{"value":[{"id":"m1"}]}`,
		}, nil)
		if f := finding(unknownOnboarding, "M365-DEFENDER-SENSORS"); f.Status != "not_assessed" || unknownOnboarding.Defender.UnknownOnboardingDevices != 1 {
			t.Errorf("missing onboardingStatus should be not_assessed: %+v, %+v", f, unknownOnboarding.Defender)
		}
		impairedAndUnknown := syncTenant(t, map[string]string{
			"/api/machines": `{"value":[{"id":"m1","onboardingStatus":"Onboarded","healthStatus":"Inactive"},{"id":"m2","onboardingStatus":"Onboarded","healthStatus":"Unknown"}]}`,
		}, nil)
		if f := finding(impairedAndUnknown, "M365-DEFENDER-SENSORS"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "2 of 2 onboarded devices have sensor issues") || !strings.Contains(f.CurrentValue, "1 unknown") {
			t.Errorf("inactive plus unknown should fail with unknown noted: %+v", f)
		}
		oneOfEight := syncTenant(t, map[string]string{
			"/api/machines": `{"value":[
				{"id":"m1","onboardingStatus":"Onboarded","healthStatus":"ImpairedCommunication"},
				{"id":"m2","onboardingStatus":"Onboarded","healthStatus":"Active"},
				{"id":"m3","onboardingStatus":"Onboarded","healthStatus":"Active"},
				{"id":"m4","onboardingStatus":"Onboarded","healthStatus":"Active"},
				{"id":"m5","onboardingStatus":"Onboarded","healthStatus":"Active"},
				{"id":"m6","onboardingStatus":"Onboarded","healthStatus":"Active"},
				{"id":"m7","onboardingStatus":"Onboarded","healthStatus":"Active"},
				{"id":"m8","onboardingStatus":"Onboarded","healthStatus":"Active"}
			]}`,
		}, nil)
		if f := finding(oneOfEight, "M365-DEFENDER-SENSORS"); f.Status != "fail" || f.CurrentValue != "1 of 8 onboarded devices has sensor issues (1 impaired, 0 inactive)." {
			t.Errorf("single unhealthy device should use singular 'has': %+v", f)
		}
	})

	t.Run("untrusted nextLink is rejected", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			"/api/machines": `{"value":[{"id":"m1","onboardingStatus":"Onboarded","healthStatus":"Active"}],"@odata.nextLink":"https://evil.example/api/machines?page=2"}`,
		}, nil)
		if snap.Coverage[AreaDefenderSensors].Status != AreaFailed || finding(snap, "M365-DEFENDER-SENSORS").Status != "not_assessed" {
			t.Errorf("expected failed/not_assessed on untrusted nextLink, got %+v", snap.Coverage[AreaDefenderSensors])
		}
	})
}

func TestAppSecretAgeHygiene(t *testing.T) {
	now := time.Now().UTC()
	recentStart := now.Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	recentEnd := now.Add(150 * 24 * time.Hour).Format(time.RFC3339)
	longEnd := now.Add(400 * 24 * time.Hour).Format(time.RFC3339)
	oldStart := now.Add(-200 * 24 * time.Hour).Format(time.RFC3339)
	oldEnd := now.Add(60 * 24 * time.Hour).Format(time.RFC3339)

	baseRoutes := func(appsJSON string) map[string]string {
		return map[string]string{
			graph1 + "servicePrincipals(appId='" + graphAppID + "')": `{"id":"graph-sp","appRoles":[{"id":"r1","value":"RoleManagement.ReadWrite.Directory"},{"id":"r2","value":"Mail.Send"},{"id":"r3","value":"User.Read.All"}]}`,
			graph1 + "servicePrincipals/graph-sp/appRoleAssignedTo":  `{"value":[{"principalId":"sp-1","appRoleId":"r1"},{"principalId":"sp-2","appRoleId":"r2"},{"principalId":"sp-3","appRoleId":"r3"}]}`,
			graph1 + "servicePrincipals":                             `{"value":[{"id":"sp-1","appId":"app-1"},{"id":"sp-2","appId":"app-2"},{"id":"sp-3","appId":"app-3"}]}`,
			graph1 + "applications":                                  appsJSON,
		}
	}

	t.Run("short-lived fresh privileged secret and old low-priv secret pass", func(t *testing.T) {
		snap := syncTenant(t, baseRoutes(`{"value":[
			{"appId":"app-1","displayName":"Fresh Priv","passwordCredentials":[{"startDateTime":"`+recentStart+`","endDateTime":"`+recentEnd+`"}]},
			{"appId":"app-3","displayName":"Old Reader","passwordCredentials":[{"startDateTime":"`+oldStart+`","endDateTime":"`+longEnd+`"}]}
		]}`), nil)
		if f := finding(snap, "M365-ENTRA-APP-SECRET-AGE"); f.Status != "pass" {
			t.Errorf("got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if got := snap.ServicePrincipals[0].MaxSecretLifetimeDays; got < 178 || got > 182 {
			t.Errorf("unexpected MaxSecretLifetimeDays: %d", got)
		}
	})

	t.Run("secret older than 180d or lifetime over 365d fails", func(t *testing.T) {
		snap := syncTenant(t, baseRoutes(`{"value":[
			{"appId":"app-1","displayName":"Long Life Priv","passwordCredentials":[{"startDateTime":"`+recentStart+`","endDateTime":"`+longEnd+`"}]},
			{"appId":"app-2","displayName":"Aged Mail Relay","passwordCredentials":[{"startDateTime":"`+oldStart+`","endDateTime":"`+oldEnd+`"}]}
		]}`), nil)
		f := finding(snap, "M365-ENTRA-APP-SECRET-AGE")
		if f.Status != "fail" || !strings.Contains(f.CurrentValue, "Long Life Priv") || !strings.Contains(f.CurrentValue, "Aged Mail Relay") {
			t.Fatalf("unexpected finding: %+v", f)
		}
	})

	t.Run("active secret with missing startDateTime is not_assessed and not dropped", func(t *testing.T) {
		snap := syncTenant(t, baseRoutes(`{"value":[
			{"appId":"app-1","displayName":"No Start Priv","passwordCredentials":[{"endDateTime":"`+recentEnd+`"}]}
		]}`), nil)
		if len(snap.ServicePrincipals) != 1 || !snap.ServicePrincipals[0].SecretAgeUnknown {
			t.Fatalf("expected app retained with SecretAgeUnknown=true, got %+v", snap.ServicePrincipals)
		}
		if f := finding(snap, "M365-ENTRA-APP-SECRET-AGE"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "No Start Priv") {
			t.Fatalf("unexpected finding: %+v", f)
		}
	})

	t.Run("lifetime of 365 days and 23 hours fails instead of truncating", func(t *testing.T) {
		edgeStart := now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
		edgeEnd := now.Add(355*24*time.Hour + 23*time.Hour).Format(time.RFC3339)
		snap := syncTenant(t, baseRoutes(`{"value":[
			{"appId":"app-1","displayName":"Borderline Life","passwordCredentials":[{"startDateTime":"`+edgeStart+`","endDateTime":"`+edgeEnd+`"}]}
		]}`), nil)
		if snap.ServicePrincipals[0].MaxSecretLifetimeDays != 366 {
			t.Fatalf("expected ceiling lifetime 366, got %d", snap.ServicePrincipals[0].MaxSecretLifetimeDays)
		}
		if f := finding(snap, "M365-ENTRA-APP-SECRET-AGE"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "366d lifetime") {
			t.Fatalf("unexpected finding: %+v", f)
		}
	})

	t.Run("unknown age does not mask another failing secret", func(t *testing.T) {
		snap := syncTenant(t, baseRoutes(`{"value":[
			{"appId":"app-1","displayName":"No Start Priv","passwordCredentials":[{"endDateTime":"`+recentEnd+`"}]},
			{"appId":"app-2","displayName":"Aged Mail Relay","passwordCredentials":[{"startDateTime":"`+oldStart+`","endDateTime":"`+oldEnd+`"}]}
		]}`), nil)
		if f := finding(snap, "M365-ENTRA-APP-SECRET-AGE"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "Aged Mail Relay") {
			t.Fatalf("unexpected finding: %+v", f)
		}
	})

	t.Run("403 on applications reports not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			graph1 + "servicePrincipals(appId='" + graphAppID + "')": "",
		}, nil)
		if f := finding(snap, "M365-ENTRA-APP-SECRET-AGE"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Application.Read.All") {
			t.Fatalf("unexpected finding: %+v", f)
		}
	})
}

func TestAppCertificateHygieneAndPolicy(t *testing.T) {
	now := time.Now().UTC()
	recentStart := now.Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	recentEnd := now.Add(150 * 24 * time.Hour).Format(time.RFC3339)
	expiredStart := now.Add(-500 * 24 * time.Hour).Format(time.RFC3339)
	expiredEnd := now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	oldStart := now.Add(-400 * 24 * time.Hour).Format(time.RFC3339)
	oldEnd := now.Add(60 * 24 * time.Hour).Format(time.RFC3339)
	longEnd := now.Add(400 * 24 * time.Hour).Format(time.RFC3339)
	const appMgmtPath = graph1 + "policies/defaultAppManagementPolicy"

	baseRoutes := func(appsJSON string) map[string]string {
		return map[string]string{
			graph1 + "servicePrincipals(appId='" + graphAppID + "')": `{"id":"graph-sp","appRoles":[{"id":"r1","value":"RoleManagement.ReadWrite.Directory"},{"id":"r2","value":"Mail.Send"},{"id":"r3","value":"User.Read.All"}]}`,
			graph1 + "servicePrincipals/graph-sp/appRoleAssignedTo":  `{"value":[{"principalId":"sp-1","appRoleId":"r1"},{"principalId":"sp-2","appRoleId":"r2"},{"principalId":"sp-3","appRoleId":"r3"}]}`,
			graph1 + "servicePrincipals":                             `{"value":[{"id":"sp-1","appId":"app-1"},{"id":"sp-2","appId":"app-2"},{"id":"sp-3","appId":"app-3"}]}`,
			graph1 + "applications":                                  appsJSON,
		}
	}

	t.Run("fresh short-lived cert, encrypt cert, expired cert and low-priv old cert pass", func(t *testing.T) {
		snap := syncTenant(t, baseRoutes(`{"value":[
			{"appId":"app-1","displayName":"Fresh Cert","keyCredentials":[
				{"startDateTime":"`+recentStart+`","endDateTime":"`+recentEnd+`","usage":"Verify","type":"AsymmetricX509Cert"},
				{"startDateTime":"`+oldStart+`","endDateTime":"`+longEnd+`","usage":"Encrypt","type":"AsymmetricX509Cert"},
				{"startDateTime":"`+expiredStart+`","endDateTime":"`+expiredEnd+`","usage":"Verify","type":"AsymmetricX509Cert"}
			]},
			{"appId":"app-3","displayName":"Old Reader Cert","keyCredentials":[{"startDateTime":"`+oldStart+`","endDateTime":"`+longEnd+`","usage":"Verify","type":"AsymmetricX509Cert"}]}
		]}`), nil)
		if f := finding(snap, "M365-ENTRA-APP-CERT-AGE"); f.Status != "pass" {
			t.Fatalf("got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if len(snap.ServicePrincipals) != 2 || snap.ServicePrincipals[0].CredentialType != "certificate" {
			t.Fatalf("unexpected ServicePrincipals: %+v", snap.ServicePrincipals)
		}
		if got := snap.ServicePrincipals[0].MaxSecretLifetimeDays; got < 178 || got > 182 {
			t.Errorf("Encrypt/expired cert leaked into lifetime calculation: %d", got)
		}
	})

	t.Run("stale cert or lifetime over 365 days fails", func(t *testing.T) {
		snap := syncTenant(t, baseRoutes(`{"value":[
			{"appId":"app-1","displayName":"Long Life Cert","keyCredentials":[{"startDateTime":"`+recentStart+`","endDateTime":"`+longEnd+`","usage":"Verify","type":"AsymmetricX509Cert"}]},
			{"appId":"app-2","displayName":"Aged Mail Cert","keyCredentials":[{"startDateTime":"`+oldStart+`","endDateTime":"`+oldEnd+`","usage":"Verify","type":"AsymmetricX509Cert"}]}
		]}`), nil)
		f := finding(snap, "M365-ENTRA-APP-CERT-AGE")
		if f.Status != "fail" || !strings.Contains(f.CurrentValue, "Long Life Cert") || !strings.Contains(f.CurrentValue, "Aged Mail Cert") {
			t.Fatalf("unexpected finding: %+v", f)
		}
	})

	t.Run("active cert with missing startDateTime is not_assessed and retains both secret and cert", func(t *testing.T) {
		snap := syncTenant(t, baseRoutes(`{"value":[
			{"appId":"app-1","displayName":"Dual Cred App",
			 "passwordCredentials":[{"startDateTime":"`+recentStart+`","endDateTime":"`+recentEnd+`"}],
			 "keyCredentials":[{"endDateTime":"`+recentEnd+`","usage":"Verify","type":"AsymmetricX509Cert"}]}
		]}`), nil)
		if len(snap.ServicePrincipals) != 2 {
			t.Fatalf("expected separate secret and cert entries, got %+v", snap.ServicePrincipals)
		}
		if f := finding(snap, "M365-ENTRA-APP-SECRET-AGE"); f.Status != "pass" {
			t.Errorf("secret check should pass: %+v", f)
		}
		if f := finding(snap, "M365-ENTRA-APP-CERT-AGE"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Dual Cred App") {
			t.Errorf("cert check should be not_assessed: %+v", f)
		}
	})

	t.Run("certificate lifetime policy within 365 days passes", func(t *testing.T) {
		for _, dur := range []string{"P180D", "P365D", "P1Y"} {
			snap := syncTenant(t, map[string]string{
				appMgmtPath: `{"isEnabled":true,"applicationRestrictions":{"keyCredentials":[{"restrictionType":"asymmetricKeyLifetime","state":"enabled","maxLifetime":"` + dur + `"}]}}`,
			}, nil)
			if f := finding(snap, "M365-ENTRA-APP-CERT-POLICY"); f.Status != "pass" {
				t.Errorf("%s: got %s (%s), want pass", dur, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("certificate lifetime policy over 365 days, disabled, empty, or future cutoff fails", func(t *testing.T) {
		for name, body := range map[string]string{
			"over 365d":     `{"isEnabled":true,"applicationRestrictions":{"keyCredentials":[{"restrictionType":"asymmetricKeyLifetime","state":"enabled","maxLifetime":"P366D"}]}}`,
			"disabled":      `{"isEnabled":false}`,
			"empty rules":   `{"isEnabled":true,"applicationRestrictions":{"keyCredentials":[]}}`,
			"future cutoff": `{"isEnabled":true,"applicationRestrictions":{"keyCredentials":[{"restrictionType":"asymmetricKeyLifetime","state":"enabled","maxLifetime":"P90D","restrictForAppsCreatedAfterDateTime":"2099-01-01T00:00:00Z"}]}}`,
		} {
			snap := syncTenant(t, map[string]string{appMgmtPath: body}, nil)
			if f := finding(snap, "M365-ENTRA-APP-CERT-POLICY"); f.Status != "fail" {
				t.Errorf("%s: got %s (%s), want fail", name, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("certificate policy missing, invalid, unknown state, or 403 is not_assessed", func(t *testing.T) {
		for name, body := range map[string]string{
			"missing keyCredentials": `{"isEnabled":true,"applicationRestrictions":{"passwordCredentials":[]}}`,
			"invalid duration":       `{"isEnabled":true,"applicationRestrictions":{"keyCredentials":[{"restrictionType":"asymmetricKeyLifetime","state":"enabled","maxLifetime":"bad"}]}}`,
			"unknown state":          `{"isEnabled":true,"applicationRestrictions":{"keyCredentials":[{"restrictionType":"asymmetricKeyLifetime","state":"audit","maxLifetime":"P90D"}]}}`,
			"403 denied":             "",
		} {
			snap := syncTenant(t, map[string]string{appMgmtPath: body}, nil)
			if f := finding(snap, "M365-ENTRA-APP-CERT-POLICY"); f.Status != "not_assessed" {
				t.Errorf("%s: got %s (%s), want not_assessed", name, f.Status, f.CurrentValue)
			}
		}
	})
}

func TestSharePointSettingsChecks(t *testing.T) {
	const spoPath = graph1 + "admin/sharepoint/settings"

	t.Run("hardened settings pass all six checks", func(t *testing.T) {
		for _, capVal := range []string{"disabled", "existingExternalUserSharingOnly", "externalUserSharingOnly"} {
			snap := syncTenant(t, map[string]string{
				spoPath: `{"sharingCapability":"` + capVal + `","isResharingByExternalUsersEnabled":false,"isRequireAcceptingUserToMatchInvitedUserEnabled":true,"isLegacyAuthProtocolsEnabled":false,"idleSessionSignOut":{"isEnabled":true,"warnAfterInSeconds":300,"signOutAfterInSeconds":3600},"isUnmanagedSyncAppForTenantRestricted":true}`,
			}, nil)
			if !snap.Covers(AreaSharePoint) {
				t.Fatalf("cap %s: expected %s ok, got %+v", capVal, AreaSharePoint, snap.Coverage[AreaSharePoint])
			}
			for _, id := range []string{"M365-SPO-ANONYMOUS-LINKS", "M365-SPO-GUEST-RESHARING", "M365-SPO-INVITED-USER-MATCH", "M365-SPO-LEGACY-AUTH", "M365-SPO-IDLE-SIGNOUT", "M365-SPO-UNMANAGED-SYNC"} {
				if f := finding(snap, id); f.Status != "pass" {
					t.Errorf("cap %s / %s: got %s (%s), want pass", capVal, id, f.Status, f.CurrentValue)
				}
			}
		}
	})

	t.Run("permissive settings fail all six checks", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			spoPath: `{"sharingCapability":"externalUserAndGuestSharing","isResharingByExternalUsersEnabled":true,"isRequireAcceptingUserToMatchInvitedUserEnabled":false,"isLegacyAuthProtocolsEnabled":true,"idleSessionSignOut":{"isEnabled":false},"isUnmanagedSyncAppForTenantRestricted":false}`,
		}, nil)
		for _, id := range []string{"M365-SPO-ANONYMOUS-LINKS", "M365-SPO-GUEST-RESHARING", "M365-SPO-INVITED-USER-MATCH", "M365-SPO-LEGACY-AUTH", "M365-SPO-IDLE-SIGNOUT", "M365-SPO-UNMANAGED-SYNC"} {
			if f := finding(snap, id); f.Status != "fail" {
				t.Errorf("%s: got %s (%s), want fail", id, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("idle sign-out over 3 hours fails and zero timeout is not_assessed", func(t *testing.T) {
		tooLong := syncTenant(t, map[string]string{
			spoPath: `{"idleSessionSignOut":{"isEnabled":true,"signOutAfterInSeconds":14400}}`,
		}, nil)
		if f := finding(tooLong, "M365-SPO-IDLE-SIGNOUT"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "4 hours") {
			t.Errorf("tooLong: got %s (%s), want fail mentioning 4 hours", f.Status, f.CurrentValue)
		}
		zeroTimeout := syncTenant(t, map[string]string{
			spoPath: `{"idleSessionSignOut":{"isEnabled":true,"signOutAfterInSeconds":0}}`,
		}, nil)
		if f := finding(zeroTimeout, "M365-SPO-IDLE-SIGNOUT"); f.Status != "not_assessed" {
			t.Errorf("zeroTimeout: got %s (%s), want not_assessed", f.Status, f.CurrentValue)
		}
	})

	t.Run("missing, null and unrecognised values become not_assessed", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty object":       `{}`,
			"unrecognised value": `{"sharingCapability":"futureUnknownMode","isResharingByExternalUsersEnabled":null,"isRequireAcceptingUserToMatchInvitedUserEnabled":null,"isLegacyAuthProtocolsEnabled":null,"idleSessionSignOut":null,"isUnmanagedSyncAppForTenantRestricted":null}`,
		} {
			snap := syncTenant(t, map[string]string{spoPath: body}, nil)
			for _, id := range []string{"M365-SPO-ANONYMOUS-LINKS", "M365-SPO-GUEST-RESHARING", "M365-SPO-INVITED-USER-MATCH", "M365-SPO-LEGACY-AUTH", "M365-SPO-IDLE-SIGNOUT", "M365-SPO-UNMANAGED-SYNC"} {
				if f := finding(snap, id); f.Status != "not_assessed" {
					t.Errorf("%s / %s: got %s (%s), want not_assessed", name, id, f.Status, f.CurrentValue)
				}
			}
		}
	})

	t.Run("403 on sharepoint settings reports no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{spoPath: ""}, nil)
		if snap.Coverage[AreaSharePoint].Status != AreaNoPermission {
			t.Fatalf("expected no_permission, got %+v", snap.Coverage[AreaSharePoint])
		}
		for _, id := range []string{"M365-SPO-ANONYMOUS-LINKS", "M365-SPO-GUEST-RESHARING", "M365-SPO-INVITED-USER-MATCH", "M365-SPO-LEGACY-AUTH", "M365-SPO-IDLE-SIGNOUT", "M365-SPO-UNMANAGED-SYNC"} {
			if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "SharePointTenantSettings.Read.All") {
				t.Errorf("%s: got %+v, want not_assessed citing SharePointTenantSettings.Read.All", id, f)
			}
		}
	})
}

func TestCrossTenantAccessDefaultChecks(t *testing.T) {
	const ctPath = graph1 + "policies/crossTenantAccessPolicy/default"

	t.Run("blocked for AllUsers passes", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			ctPath: `{"isServiceDefault":false,"b2bCollaborationInbound":{"usersAndGroups":{"accessType":"blocked","targets":[{"target":"AllUsers","targetType":"user"}]}},"b2bDirectConnectInbound":{"usersAndGroups":{"accessType":"blocked","targets":[{"target":"AllUsers","targetType":"user"}]}},"b2bCollaborationOutbound":{"usersAndGroups":{"accessType":"blocked","targets":[{"target":"AllUsers","targetType":"user"}]}},"b2bDirectConnectOutbound":{"usersAndGroups":{"accessType":"blocked","targets":[{"target":"AllUsers","targetType":"user"}]}}}`,
		}, nil)
		if !snap.Covers(AreaCrossTenant) {
			t.Fatalf("expected %s ok, got %+v", AreaCrossTenant, snap.Coverage[AreaCrossTenant])
		}
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-B2B"); f.Status != "pass" {
			t.Fatalf("B2B collab got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-DIRECT"); f.Status != "pass" {
			t.Fatalf("B2B direct got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND"); f.Status != "pass" {
			t.Fatalf("B2B collab outbound got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND"); f.Status != "pass" {
			t.Fatalf("B2B direct outbound got %s (%s), want pass", f.Status, f.CurrentValue)
		}
	})

	t.Run("allowed for AllUsers fails", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			ctPath: `{"isServiceDefault":false,"b2bCollaborationInbound":{"usersAndGroups":{"accessType":"allowed","targets":[{"target":"AllUsers","targetType":"user"}]}},"b2bDirectConnectInbound":{"usersAndGroups":{"accessType":"allowed","targets":[{"target":"AllUsers","targetType":"user"}]}},"b2bCollaborationOutbound":{"usersAndGroups":{"accessType":"allowed","targets":[{"target":"AllUsers","targetType":"user"}]}},"b2bDirectConnectOutbound":{"usersAndGroups":{"accessType":"allowed","targets":[{"target":"AllUsers","targetType":"user"}]}}}`,
		}, nil)
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-B2B"); f.Status != "fail" {
			t.Fatalf("B2B collab got %s (%s), want fail", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-DIRECT"); f.Status != "fail" {
			t.Fatalf("B2B direct got %s (%s), want fail", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND"); f.Status != "fail" {
			t.Fatalf("B2B collab outbound got %s (%s), want fail", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND"); f.Status != "fail" {
			t.Fatalf("B2B direct outbound got %s (%s), want fail", f.Status, f.CurrentValue)
		}
	})

	t.Run("service default fails B2B collaboration and passes B2B direct connect", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			ctPath: `{"isServiceDefault":true}`,
		}, nil)
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-B2B"); f.Status != "fail" {
			t.Fatalf("B2B collab got %s (%s), want fail", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-DIRECT"); f.Status != "pass" {
			t.Fatalf("B2B direct got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND"); f.Status != "fail" {
			t.Fatalf("B2B collab outbound got %s (%s), want fail", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND"); f.Status != "pass" {
			t.Fatalf("B2B direct outbound got %s (%s), want pass", f.Status, f.CurrentValue)
		}
	})

	t.Run("scoped target, missing, and unrecognised values become not_assessed", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty object":       `{}`,
			"scoped non-alluser": `{"isServiceDefault":false,"b2bCollaborationInbound":{"usersAndGroups":{"accessType":"blocked","targets":[{"target":"group-1","targetType":"group"}]}},"b2bDirectConnectInbound":{"usersAndGroups":{"accessType":"blocked","targets":[{"target":"group-1","targetType":"group"}]}},"b2bCollaborationOutbound":{"usersAndGroups":{"accessType":"blocked","targets":[{"target":"group-1","targetType":"group"}]}},"b2bDirectConnectOutbound":{"usersAndGroups":{"accessType":"blocked","targets":[{"target":"group-1","targetType":"group"}]}}}`,
			"missing targets":    `{"isServiceDefault":false,"b2bCollaborationInbound":{"usersAndGroups":{"accessType":"blocked"}},"b2bDirectConnectInbound":{"usersAndGroups":{"accessType":"blocked"}},"b2bCollaborationOutbound":{"usersAndGroups":{"accessType":"blocked"}},"b2bDirectConnectOutbound":{"usersAndGroups":{"accessType":"blocked"}}}`,
			"unrecognised type":  `{"isServiceDefault":false,"b2bCollaborationInbound":{"usersAndGroups":{"accessType":"unknown","targets":[{"target":"AllUsers","targetType":"user"}]}},"b2bDirectConnectInbound":{"usersAndGroups":{"accessType":"unknown","targets":[{"target":"AllUsers","targetType":"user"}]}},"b2bCollaborationOutbound":{"usersAndGroups":{"accessType":"unknown","targets":[{"target":"AllUsers","targetType":"user"}]}},"b2bDirectConnectOutbound":{"usersAndGroups":{"accessType":"unknown","targets":[{"target":"AllUsers","targetType":"user"}]}}}`,
		} {
			snap := syncTenant(t, map[string]string{ctPath: body}, nil)
			if f := finding(snap, "M365-ENTRA-CROSS-TENANT-B2B"); f.Status != "not_assessed" {
				t.Errorf("%s collab: got %s (%s), want not_assessed", name, f.Status, f.CurrentValue)
			}
			if f := finding(snap, "M365-ENTRA-CROSS-TENANT-DIRECT"); f.Status != "not_assessed" {
				t.Errorf("%s direct: got %s (%s), want not_assessed", name, f.Status, f.CurrentValue)
			}
			if f := finding(snap, "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND"); f.Status != "not_assessed" {
				t.Errorf("%s collab outbound: got %s (%s), want not_assessed", name, f.Status, f.CurrentValue)
			}
			if f := finding(snap, "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND"); f.Status != "not_assessed" {
				t.Errorf("%s direct outbound: got %s (%s), want not_assessed", name, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("403 reports no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{ctPath: ""}, nil)
		if snap.Coverage[AreaCrossTenant].Status != AreaNoPermission {
			t.Fatalf("expected no_permission, got %+v", snap.Coverage[AreaCrossTenant])
		}
		for _, id := range []string{"M365-ENTRA-CROSS-TENANT-B2B", "M365-ENTRA-CROSS-TENANT-DIRECT", "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND", "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND"} {
			if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.All") {
				t.Fatalf("%s: got %+v, want not_assessed citing Policy.Read.All", id, f)
			}
		}
	})
}

func TestAdminConsentRequestPolicyChecks(t *testing.T) {
	const consentPath = graph1 + "policies/adminConsentRequestPolicy"

	t.Run("enabled with reviewers passes", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			consentPath: `{"isEnabled":true,"notifyReviewers":true,"requestDurationInDays":30,"reviewers":[{"query":"/users/11111111-1111-1111-1111-111111111111"}]}`,
		}, nil)
		if !snap.Covers(AreaAdminConsent) {
			t.Fatalf("expected %s ok, got %+v", AreaAdminConsent, snap.Coverage[AreaAdminConsent])
		}
		if f := finding(snap, "M365-ENTRA-ADMIN-CONSENT"); f.Status != "pass" || !strings.Contains(f.CurrentValue, "1 reviewer scope") {
			t.Fatalf("got %s (%s), want pass with 1 reviewer scope", f.Status, f.CurrentValue)
		}
	})

	t.Run("disabled fails", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			consentPath: `{"isEnabled":false,"reviewers":[]}`,
		}, nil)
		if f := finding(snap, "M365-ENTRA-ADMIN-CONSENT"); f.Status != "fail" {
			t.Fatalf("got %s (%s), want fail", f.Status, f.CurrentValue)
		}
	})

	t.Run("enabled with no reviewers fails", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty reviewers": `{"isEnabled":true,"reviewers":[]}`,
			"blank query":     `{"isEnabled":true,"reviewers":[{"query":"   "}]}`,
		} {
			snap := syncTenant(t, map[string]string{consentPath: body}, nil)
			if f := finding(snap, "M365-ENTRA-ADMIN-CONSENT"); f.Status != "fail" {
				t.Errorf("%s: got %s (%s), want fail", name, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("missing isEnabled or reviewers becomes not_assessed", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty object":      `{}`,
			"omitted reviewers": `{"isEnabled":true}`,
			"null reviewers":    `{"isEnabled":true,"reviewers":null}`,
		} {
			snap := syncTenant(t, map[string]string{consentPath: body}, nil)
			if f := finding(snap, "M365-ENTRA-ADMIN-CONSENT"); f.Status != "not_assessed" {
				t.Errorf("%s: got %s (%s), want not_assessed", name, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("403 reports no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{consentPath: ""}, nil)
		if snap.Coverage[AreaAdminConsent].Status != AreaNoPermission {
			t.Fatalf("expected no_permission, got %+v", snap.Coverage[AreaAdminConsent])
		}
		if f := finding(snap, "M365-ENTRA-ADMIN-CONSENT"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.All") {
			t.Fatalf("got %+v, want not_assessed citing Policy.Read.All", f)
		}
	})
}

func TestDefaultAppManagementPolicyChecks(t *testing.T) {
	const appMgmtPath = graph1 + "policies/defaultAppManagementPolicy"

	t.Run("passwordAddition enabled passes", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			appMgmtPath: `{"isEnabled":true,"applicationRestrictions":{"passwordCredentials":[{"restrictionType":"passwordAddition","state":"enabled"}]}}`,
		}, nil)
		if !snap.Covers(AreaAppManagement) {
			t.Fatalf("expected %s ok, got %+v", AreaAppManagement, snap.Coverage[AreaAppManagement])
		}
		if f := finding(snap, "M365-ENTRA-APP-CRED-POLICY"); f.Status != "pass" {
			t.Fatalf("got %s (%s), want pass", f.Status, f.CurrentValue)
		}
	})

	t.Run("passwordLifetime within 365 days passes", func(t *testing.T) {
		for _, dur := range []string{"P180D", "P365D", "P1Y", "PT24H"} {
			snap := syncTenant(t, map[string]string{
				appMgmtPath: `{"isEnabled":true,"applicationRestrictions":{"passwordCredentials":[{"restrictionType":"passwordLifetime","state":"enabled","maxLifetime":"` + dur + `"}]}}`,
			}, nil)
			if f := finding(snap, "M365-ENTRA-APP-CRED-POLICY"); f.Status != "pass" {
				t.Errorf("%s: got %s (%s), want pass", dur, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("passwordLifetime over 365 days fails", func(t *testing.T) {
		for _, dur := range []string{"P366D", "P2Y"} {
			snap := syncTenant(t, map[string]string{
				appMgmtPath: `{"isEnabled":true,"applicationRestrictions":{"passwordCredentials":[{"restrictionType":"passwordLifetime","state":"enabled","maxLifetime":"` + dur + `"}]}}`,
			}, nil)
			if f := finding(snap, "M365-ENTRA-APP-CRED-POLICY"); f.Status != "fail" {
				t.Errorf("%s: got %s (%s), want fail", dur, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("disabled, empty, or future cutoff fails", func(t *testing.T) {
		for name, body := range map[string]string{
			"disabled":      `{"isEnabled":false}`,
			"empty rules":   `{"isEnabled":true,"applicationRestrictions":{"passwordCredentials":[]}}`,
			"future cutoff": `{"isEnabled":true,"applicationRestrictions":{"passwordCredentials":[{"restrictionType":"passwordLifetime","state":"enabled","maxLifetime":"P90D","restrictForAppsCreatedAfterDateTime":"2099-01-01T00:00:00Z"}]}}`,
		} {
			snap := syncTenant(t, map[string]string{appMgmtPath: body}, nil)
			if f := finding(snap, "M365-ENTRA-APP-CRED-POLICY"); f.Status != "fail" {
				t.Errorf("%s: got %s (%s), want fail", name, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("invalid, unknown, or missing fields become not_assessed", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty object":          `{}`,
			"missing restrictions":  `{"isEnabled":true}`,
			"missing passwordCreds": `{"isEnabled":true,"applicationRestrictions":{}}`,
			"invalid duration":      `{"isEnabled":true,"applicationRestrictions":{"passwordCredentials":[{"restrictionType":"passwordLifetime","state":"enabled","maxLifetime":"90days"}]}}`,
			"zero duration":         `{"isEnabled":true,"applicationRestrictions":{"passwordCredentials":[{"restrictionType":"passwordLifetime","state":"enabled","maxLifetime":"P0D"}]}}`,
			"negative duration":     `{"isEnabled":true,"applicationRestrictions":{"passwordCredentials":[{"restrictionType":"passwordLifetime","state":"enabled","maxLifetime":"P-5D"}]}}`,
			"unknown state":         `{"isEnabled":true,"applicationRestrictions":{"passwordCredentials":[{"restrictionType":"passwordLifetime","state":"unknownFutureValue","maxLifetime":"P90D"}]}}`,
		} {
			snap := syncTenant(t, map[string]string{appMgmtPath: body}, nil)
			if f := finding(snap, "M365-ENTRA-APP-CRED-POLICY"); f.Status != "not_assessed" {
				t.Errorf("%s: got %s (%s), want not_assessed", name, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("403 reports no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{appMgmtPath: ""}, nil)
		if snap.Coverage[AreaAppManagement].Status != AreaNoPermission {
			t.Fatalf("expected no_permission, got %+v", snap.Coverage[AreaAppManagement])
		}
		if f := finding(snap, "M365-ENTRA-APP-CRED-POLICY"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.All") {
			t.Fatalf("got %+v, want not_assessed citing Policy.Read.All", f)
		}
	})
}

func TestDeviceRegistrationPolicyChecks(t *testing.T) {
	const devRegPath = graph1 + "policies/deviceRegistrationPolicy"

	t.Run("required MFA and LAPS enabled both pass", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			devRegPath: `{"multiFactorAuthConfiguration":"required","localAdminPassword":{"isEnabled":true}}`,
		}, nil)
		if !snap.Covers(AreaDeviceRegistration) {
			t.Fatalf("expected %s ok, got %+v", AreaDeviceRegistration, snap.Coverage[AreaDeviceRegistration])
		}
		if f := finding(snap, "M365-ENTRA-DEVICE-JOIN-MFA"); f.Status != "pass" {
			t.Errorf("join MFA: got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-LAPS"); f.Status != "pass" {
			t.Errorf("LAPS: got %s (%s), want pass", f.Status, f.CurrentValue)
		}
	})

	t.Run("notRequired MFA and LAPS disabled both fail", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			devRegPath: `{"multiFactorAuthConfiguration":"notRequired","localAdminPassword":{"isEnabled":false}}`,
		}, nil)
		if f := finding(snap, "M365-ENTRA-DEVICE-JOIN-MFA"); f.Status != "fail" {
			t.Errorf("join MFA: got %s (%s), want fail", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-ENTRA-LAPS"); f.Status != "fail" {
			t.Errorf("LAPS: got %s (%s), want fail", f.Status, f.CurrentValue)
		}
	})

	t.Run("missing, null, and unrecognised values become not_assessed", func(t *testing.T) {
		for name, body := range map[string]string{
			"empty object":     `{}`,
			"unrecognised MFA": `{"multiFactorAuthConfiguration":"conditional","localAdminPassword":null}`,
		} {
			snap := syncTenant(t, map[string]string{devRegPath: body}, nil)
			for _, id := range []string{"M365-ENTRA-DEVICE-JOIN-MFA", "M365-ENTRA-LAPS"} {
				if f := finding(snap, id); f.Status != "not_assessed" {
					t.Errorf("%s / %s: got %s (%s), want not_assessed", name, id, f.Status, f.CurrentValue)
				}
			}
		}
	})

	t.Run("403 reports no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{devRegPath: ""}, nil)
		if snap.Coverage[AreaDeviceRegistration].Status != AreaNoPermission {
			t.Fatalf("expected no_permission, got %+v", snap.Coverage[AreaDeviceRegistration])
		}
		for _, id := range []string{"M365-ENTRA-DEVICE-JOIN-MFA", "M365-ENTRA-LAPS"} {
			if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.DeviceConfiguration") {
				t.Errorf("%s: got %+v, want not_assessed citing Policy.Read.DeviceConfiguration", id, f)
			}
		}
	})
}

func TestDemoAndNotConnectedIncludeDeepAreasAndNoEmDashes(t *testing.T) {
	demo := buildDemoSnapshot()
	for _, area := range AllAreas {
		if !demo.Covers(area) {
			t.Errorf("demo snapshot missing coverage for %s: %+v", area, demo.Coverage[area])
		}
	}
	wantDemo := map[string]string{
		"M365-ENTRA-USER-APP-REG":                 "pass",
		"M365-ENTRA-TENANT-CREATE":                "pass",
		"M365-ENTRA-SECURITY-GROUPS":              "pass",
		"M365-ENTRA-MSOL-BLOCK":                   "pass",
		"M365-ENTRA-BITLOCKER-KEYS":               "pass",
		"M365-ENTRA-SELF-SERVICE-SIGNUP":          "pass",
		"M365-ENTRA-USER-CONSENT":                 "fail",
		"M365-ENTRA-RISKY-CONSENT":                "pass",
		"M365-ENTRA-ADMIN-CONSENT":                "pass",
		"M365-ENTRA-APP-CRED-POLICY":              "pass",
		"M365-ENTRA-APP-CERT-POLICY":              "pass",
		"M365-ENTRA-DEVICE-JOIN-MFA":              "pass",
		"M365-ENTRA-LAPS":                         "pass",
		"M365-ENTRA-JOIN-LOCAL-ADMIN":             "pass",
		"M365-ENTRA-JOIN-SCOPE":                   "pass",
		"M365-ENTRA-DEVICE-QUOTA":                 "pass",
		"M365-ENTRA-GUEST-ACCESS":                 "pass",
		"M365-ENTRA-WEAK-MFA-METHODS":             "fail",
		"M365-ENTRA-AUTH-MIGRATION":               "pass",
		"M365-ENTRA-AUTH-CONTEXT":                 "pass",
		"M365-ENTRA-FIDO2-ENABLED":                "pass",
		"M365-ENTRA-EMAIL-OTP":                    "pass",
		"M365-ENTRA-REG-CAMPAIGN":                 "pass",
		"M365-ENTRA-GUEST-ADMINS":                 "pass",
		"M365-DEFENDER-SENSORS":                   "fail",
		"M365-DEFENDER-ALERTS":                    "fail",
		"M365-DEFENDER-XDR-INCIDENTS":             "pass",
		"M365-ENTRA-RISKY-USERS":                  "pass",
		"M365-ENTRA-RISKY-WORKLOADS":              "pass",
		"M365-ENTRA-APP-SECRET-AGE":               "fail",
		"M365-ENTRA-APP-CERT-AGE":                 "pass",
		"M365-SPO-ANONYMOUS-LINKS":                "fail",
		"M365-SPO-GUEST-RESHARING":                "fail",
		"M365-SPO-INVITED-USER-MATCH":             "pass",
		"M365-SPO-DOMAIN-RESTRICTION":             "pass",
		"M365-SPO-LEGACY-AUTH":                    "pass",
		"M365-SPO-IDLE-SIGNOUT":                   "pass",
		"M365-SPO-UNMANAGED-SYNC":                 "pass",
		"M365-ENTRA-CROSS-TENANT-B2B":             "pass",
		"M365-ENTRA-CROSS-TENANT-DIRECT":          "pass",
		"M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND":    "pass",
		"M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND": "pass",
		"M365-ENTRA-CROSS-TENANT-TRUST":           "pass",
		"M365-INTUNE-ENCRYPTION":                  "fail",
		"M365-INTUNE-STALE":                       "pass",
		"M365-INTUNE-JAILBROKEN":                  "pass",
		"M365-CA-TOKEN-PROTECTION":                "fail",
		"M365-CA-AZURE-MGMT-MFA":                  "pass",
		"M365-CA-ADMIN-PORTALS-MFA":               "pass",
		"M365-CA-MOBILE-APP-PROTECTION":           "pass",
		"M365-CA-BLOCK-UNKNOWN-PLATFORMS":         "pass",
		"M365-ENTRA-SECURITY-DEFAULTS":            "pass",
		"M365-ENTRA-PIM-GA-MFA":                   "pass",
		"M365-ENTRA-PIM-GA-APPROVAL":              "pass",
		"M365-ENTRA-PIM-GA-DURATION":              "pass",
		"M365-ENTRA-PIM-GA-NO-PERM":               "pass",
		"M365-INTUNE-SECURE-BY-DEFAULT":           "pass",
		"M365-INTUNE-CHECKIN-THRESHOLD":           "pass",
		"M365-ENTRA-PASSWORD-EXPIRY":              "pass",
		"M365-CA-NAMED-LOCATIONS-BROAD":           "pass",
		"M365-ENTRA-OAUTH-RISKY-GRANTS":           "pass",
		"M365-INTUNE-PERSONAL-ENROL":              "pass",
		"M365-INTUNE-ANDROID-DA":                  "pass",
		"M365-ENTRA-GROUP-CREATION":               "pass",
		"M365-ENTRA-GROUP-GUESTS":                 "pass",
		"M365-ENTRA-PASSWORD-PROTECTION":          "pass",
		"M365-ENTRA-SYSTEM-PREFERRED-MFA":         "pass",
		"M365-ENTRA-TAP-POLICY":                   "pass",
		"M365-ENTRA-IDLE-TIMEOUT":                 "pass",
		"M365-INTUNE-DEVICE-LIMIT":                "pass",
	}
	failed, total := 0, 0
	for _, f := range demo.Findings {
		if f.Status != "not_assessed" {
			total++
			if f.Status == "fail" {
				failed++
			}
		}
	}
	if failed != 19 || total != 94 {
		t.Errorf("demo counts: got %d of %d failing, want 19 of 94", failed, total)
	}
	for id, want := range wantDemo {
		f := finding(demo, id)
		if f.Status != want {
			t.Errorf("demo %s: got %s (%s), want %s", id, f.Status, f.CurrentValue, want)
		}
	}
	for _, f := range demo.Findings {
		if strings.Contains(f.Title+f.CurrentValue+f.Remediation, "\u2014") {
			t.Errorf("em dash found in %s", f.CheckID)
		}
	}

	nc := notConnectedSnapshot(false)
	for _, area := range AllAreas {
		if nc.Coverage[area].Status != AreaNotConnected {
			t.Errorf("notConnected %s: got %+v", area, nc.Coverage[area])
		}
	}
	nc.Findings = evaluateM365Findings(nc)
	for id := range wantDemo {
		if f := finding(nc, id); f.Status != "not_assessed" {
			t.Errorf("notConnected %s: got %s, want not_assessed", id, f.Status)
		}
	}
}

func TestMicrosoftAuthenticatorContextAndGuestAdminsChecks(t *testing.T) {
	const (
		methodsPath = graph1 + "policies/authenticationMethodsPolicy"
		roleDefs    = graph1 + "roleManagement/directory/roleDefinitions"
		roleAssigns = graph1 + "roleManagement/directory/roleAssignments"
	)

	t.Run("Microsoft Authenticator push context fails closed", func(t *testing.T) {
		for _, tc := range []struct {
			name, body, want string
		}{
			{
				"enabled with all_users and zero-UUID exclusion passes",
				`{"authenticationMethodConfigurations":[{"id":"MicrosoftAuthenticator","state":"enabled","featureSettings":{"displayAppInformationRequiredState":{"state":"enabled","includeTarget":{"id":"all_users"},"excludeTarget":{"id":"00000000-0000-0000-0000-000000000000"}},"displayLocationInformationRequiredState":{"state":"enabled","includeTarget":{"id":"all_users"},"excludeTarget":{"id":"00000000-0000-0000-0000-000000000000"}}}}]}`,
				"pass",
			},
			{
				"Authenticator disabled passes",
				`{"authenticationMethodConfigurations":[{"id":"MicrosoftAuthenticator","state":"disabled"}]}`,
				"pass",
			},
			{
				"app context disabled fails",
				`{"authenticationMethodConfigurations":[{"id":"MicrosoftAuthenticator","state":"enabled","featureSettings":{"displayAppInformationRequiredState":{"state":"disabled"},"displayLocationInformationRequiredState":{"state":"enabled","includeTarget":{"id":"all_users"}}}}]}`,
				"fail",
			},
			{
				"location context default fails",
				`{"authenticationMethodConfigurations":[{"id":"MicrosoftAuthenticator","state":"enabled","featureSettings":{"displayAppInformationRequiredState":{"state":"enabled","includeTarget":{"id":"all_users"}},"displayLocationInformationRequiredState":{"state":"default"}}}]}`,
				"fail",
			},
			{
				"group exclusion fails",
				`{"authenticationMethodConfigurations":[{"id":"MicrosoftAuthenticator","state":"enabled","featureSettings":{"displayAppInformationRequiredState":{"state":"enabled","includeTarget":{"id":"all_users"},"excludeTarget":{"id":"grp-1"}},"displayLocationInformationRequiredState":{"state":"enabled","includeTarget":{"id":"all_users"}}}}]}`,
				"fail",
			},
			{
				"scoped include group fails",
				`{"authenticationMethodConfigurations":[{"id":"MicrosoftAuthenticator","state":"enabled","featureSettings":{"displayAppInformationRequiredState":{"state":"enabled","includeTarget":{"id":"grp-pilot"}},"displayLocationInformationRequiredState":{"state":"enabled","includeTarget":{"id":"all_users"}}}}]}`,
				"fail",
			},
			{
				"missing featureSettings is not_assessed",
				`{"authenticationMethodConfigurations":[{"id":"MicrosoftAuthenticator","state":"enabled"}]}`,
				"not_assessed",
			},
			{
				"missing includeTarget is not_assessed",
				`{"authenticationMethodConfigurations":[{"id":"MicrosoftAuthenticator","state":"enabled","featureSettings":{"displayAppInformationRequiredState":{"state":"enabled"},"displayLocationInformationRequiredState":{"state":"enabled","includeTarget":{"id":"all_users"}}}}]}`,
				"not_assessed",
			},
			{
				"unrecognised state is not_assessed",
				`{"authenticationMethodConfigurations":[{"id":"MicrosoftAuthenticator","state":"reportOnly"}]}`,
				"not_assessed",
			},
		} {
			snap := syncTenant(t, map[string]string{methodsPath: tc.body}, nil)
			if f := finding(snap, "M365-ENTRA-AUTH-CONTEXT"); f.Status != tc.want {
				t.Errorf("%s: got %s (%s), want %s", tc.name, f.Status, f.CurrentValue, tc.want)
			}
		}

		denied := syncTenant(t, map[string]string{methodsPath: ""}, nil)
		if f := finding(denied, "M365-ENTRA-AUTH-CONTEXT"); f.Status != "not_assessed" {
			t.Errorf("403: got %s (%s), want not_assessed", f.Status, f.CurrentValue)
		}
	})

	t.Run("guest directory role holders fail closed", func(t *testing.T) {
		defs := `{"value":[{"id":"r1","templateId":"` + globalAdminTemplateID + `","displayName":"Global Administrator"}]}`
		roleInstances := graph1 + "roleManagement/directory/roleAssignmentScheduleInstances"
		for _, tc := range []struct {
			name, assigns, want string
		}{
			{
				"member admin passes",
				`{"value":[{"principalId":"u1","roleDefinitionId":"r1","principal":{"@odata.type":"#microsoft.graph.user","displayName":"Admin","userPrincipalName":"admin@example.org","userType":"Member"}}]}`,
				"pass",
			},
			{
				"service principal role holder passes",
				`{"value":[{"principalId":"sp1","roleDefinitionId":"r1","principal":{"@odata.type":"#microsoft.graph.servicePrincipal","displayName":"Deploy App"}}]}`,
				"pass",
			},
			{
				"guest userType fails",
				`{"value":[{"principalId":"u2","roleDefinitionId":"r1","principal":{"@odata.type":"#microsoft.graph.user","displayName":"External Admin","userPrincipalName":"ext@partner.org","userType":"Guest"}}]}`,
				"fail",
			},
			{
				"EXT userPrincipalName fails",
				`{"value":[{"principalId":"u3","roleDefinitionId":"r1","principal":{"@odata.type":"#microsoft.graph.user","displayName":"Guest","userPrincipalName":"alice_partner.org#EXT#@agency.onmicrosoft.com"}}]}`,
				"fail",
			},
			{
				"user missing userType and userPrincipalName is not_assessed",
				`{"value":[{"principalId":"u4","roleDefinitionId":"r1","principal":{"@odata.type":"#microsoft.graph.user","displayName":"Unknown User"}}]}`,
				"not_assessed",
			},
		} {
			snap := syncTenant(t, map[string]string{
				roleDefs:      defs,
				roleInstances: tc.assigns,
			}, nil)
			if f := finding(snap, "M365-ENTRA-GUEST-ADMINS"); f.Status != tc.want {
				t.Errorf("%s: got %s (%s), want %s", tc.name, f.Status, f.CurrentValue, tc.want)
			}
		}

		// When PIM schedules return 403, fallback roleAssignments must also detect guest admins.
		fallback := syncTenant(t, map[string]string{
			roleDefs:      defs,
			roleInstances: "",
			roleAssigns:   `{"value":[{"principalId":"u2","roleDefinitionId":"r1","principal":{"@odata.type":"#microsoft.graph.user","displayName":"External Admin","userPrincipalName":"ext@partner.org","userType":"Guest"}}]}`,
		}, nil)
		if f := finding(fallback, "M365-ENTRA-GUEST-ADMINS"); f.Status != "fail" {
			t.Errorf("roleAssignments fallback: got %s (%s), want fail", f.Status, f.CurrentValue)
		}

		denied := syncTenant(t, map[string]string{roleDefs: ""}, nil)
		if f := finding(denied, "M365-ENTRA-GUEST-ADMINS"); f.Status != "not_assessed" {
			t.Errorf("403: got %s (%s), want not_assessed", f.Status, f.CurrentValue)
		}
	})
}

func TestEntraBitLockerKeysAndSelfServiceSignUpChecks(t *testing.T) {
	const authzPath = graph1 + "policies/authorizationPolicy"
	for _, tc := range []struct {
		name, body, wantBL, wantSS string
		wantSSSub                  string
	}{
		{
			name:   "all blocked passes",
			body:   `{"allowEmailVerifiedUsersToJoinOrganization":false,"allowedToSignUpEmailBasedSubscriptions":false,"defaultUserRolePermissions":{"allowedToReadBitlockerKeysForOwnedDevice":false}}`,
			wantBL: "pass", wantSS: "pass",
		},
		{
			name:   "all allowed fails",
			body:   `{"allowEmailVerifiedUsersToJoinOrganization":true,"allowedToSignUpEmailBasedSubscriptions":true,"defaultUserRolePermissions":{"allowedToReadBitlockerKeysForOwnedDevice":true}}`,
			wantBL: "fail", wantSS: "fail",
			wantSSSub: "email-verified tenant join and email-based viral subscriptions",
		},
		{
			name:   "join allowed and subs missing fails and notes missing field",
			body:   `{"allowEmailVerifiedUsersToJoinOrganization":true,"defaultUserRolePermissions":{"allowedToReadBitlockerKeysForOwnedDevice":false}}`,
			wantBL: "pass", wantSS: "fail",
			wantSSSub: "allowedToSignUpEmailBasedSubscriptions",
		},
		{
			name:   "subs allowed and join false fails",
			body:   `{"allowEmailVerifiedUsersToJoinOrganization":false,"allowedToSignUpEmailBasedSubscriptions":true,"defaultUserRolePermissions":{"allowedToReadBitlockerKeysForOwnedDevice":false}}`,
			wantBL: "pass", wantSS: "fail",
			wantSSSub: "email-based viral subscriptions",
		},
		{
			name:   "one false one missing is not_assessed",
			body:   `{"allowEmailVerifiedUsersToJoinOrganization":false,"defaultUserRolePermissions":{}}`,
			wantBL: "not_assessed", wantSS: "not_assessed",
			wantSSSub: "allowedToSignUpEmailBasedSubscriptions",
		},
		{
			name:   "all missing is not_assessed",
			body:   `{}`,
			wantBL: "not_assessed", wantSS: "not_assessed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{authzPath: tc.body}, nil)
			if f := finding(snap, "M365-ENTRA-BITLOCKER-KEYS"); f.Status != tc.wantBL {
				t.Errorf("BitLocker keys: got %s (%s), want %s", f.Status, f.CurrentValue, tc.wantBL)
			}
			f := finding(snap, "M365-ENTRA-SELF-SERVICE-SIGNUP")
			if f.Status != tc.wantSS {
				t.Errorf("self-service sign-up: got %s (%s), want %s", f.Status, f.CurrentValue, tc.wantSS)
			}
			if tc.wantSSSub != "" && !strings.Contains(f.CurrentValue, tc.wantSSSub) {
				t.Errorf("self-service sign-up detail %q missing %q", f.CurrentValue, tc.wantSSSub)
			}
		})
	}
	t.Run("403 reports not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{authzPath: ""}, nil)
		for _, id := range []string{"M365-ENTRA-BITLOCKER-KEYS", "M365-ENTRA-SELF-SERVICE-SIGNUP"} {
			if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.All") {
				t.Errorf("%s: got %+v, want not_assessed citing Policy.Read.All", id, f)
			}
		}
	})
}

func TestCrossTenantInboundTrustCheck(t *testing.T) {
	const ctPath = graph1 + "policies/crossTenantAccessPolicy/default"
	for _, tc := range []struct {
		name, body, want, wantSub string
	}{
		{
			name: "all false passes",
			body: `{"isServiceDefault":false,"inboundTrust":{"isMfaAccepted":false,"isCompliantDeviceAccepted":false,"isHybridAzureADJoinedDeviceAccepted":false}}`,
			want: "pass",
		},
		{
			name: "service default with omitted inboundTrust passes",
			body: `{"isServiceDefault":true}`,
			want: "pass",
		},
		{
			name:    "MFA trusted fails",
			body:    `{"isServiceDefault":false,"inboundTrust":{"isMfaAccepted":true,"isCompliantDeviceAccepted":false,"isHybridAzureADJoinedDeviceAccepted":false}}`,
			want:    "fail",
			wantSub: "MFA",
		},
		{
			name:    "device claim trusted and missing field fails noting missing",
			body:    `{"isServiceDefault":false,"inboundTrust":{"isCompliantDeviceAccepted":true,"isHybridAzureADJoinedDeviceAccepted":false}}`,
			want:    "fail",
			wantSub: "isMfaAccepted",
		},
		{
			name:    "partial false and nil is not_assessed",
			body:    `{"isServiceDefault":false,"inboundTrust":{"isMfaAccepted":false,"isCompliantDeviceAccepted":false}}`,
			want:    "not_assessed",
			wantSub: "isHybridAzureADJoinedDeviceAccepted",
		},
		{
			name: "empty object is not_assessed",
			body: `{}`,
			want: "not_assessed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{ctPath: tc.body}, nil)
			f := finding(snap, "M365-ENTRA-CROSS-TENANT-TRUST")
			if f.Status != tc.want {
				t.Errorf("got %s (%s), want %s", f.Status, f.CurrentValue, tc.want)
			}
			if tc.wantSub != "" && !strings.Contains(f.CurrentValue, tc.wantSub) {
				t.Errorf("detail %q missing %q", f.CurrentValue, tc.wantSub)
			}
		})
	}
	t.Run("403 reports not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{ctPath: ""}, nil)
		if f := finding(snap, "M365-ENTRA-CROSS-TENANT-TRUST"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.All") {
			t.Errorf("got %+v, want not_assessed citing Policy.Read.All", f)
		}
	})
}

func TestIntuneEncryptionAndStaleSyncChecks(t *testing.T) {
	const intunePath = graph1 + "deviceManagement/managedDevices"
	now := time.Now().UTC()
	fresh := now.Add(-2 * time.Hour).Format(time.RFC3339)
	stale := now.Add(-45 * 24 * time.Hour).Format(time.RFC3339)

	t.Run("all encrypted and recently synced pass", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			intunePath: `{"value":[{"id":"d1","deviceName":"LT-OK-1","complianceState":"compliant","isEncrypted":true,"lastSyncDateTime":"` + fresh + `"}]}`,
		}, nil)
		if f := finding(snap, "M365-INTUNE-ENCRYPTION"); f.Status != "pass" {
			t.Errorf("encryption: got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-INTUNE-STALE"); f.Status != "pass" {
			t.Errorf("stale: got %s (%s), want pass", f.Status, f.CurrentValue)
		}
	})

	t.Run("unencrypted fails naming unencrypted device and not unknown device", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			intunePath: `{"value":[
				{"id":"d1","deviceName":"LT-UNENC-1","complianceState":"noncompliant","isEncrypted":false,"lastSyncDateTime":"` + fresh + `"},
				{"id":"d2","deviceName":"LT-UNK-1","complianceState":"compliant","lastSyncDateTime":"` + fresh + `"}
			]}`,
		}, nil)
		f := finding(snap, "M365-INTUNE-ENCRYPTION")
		if f.Status != "fail" || !strings.Contains(f.CurrentValue, "LT-UNENC-1") || strings.Contains(f.CurrentValue, "LT-UNK-1") || !strings.Contains(f.CurrentValue, "1 additional device") {
			t.Errorf("encryption: unexpected finding %+v", f)
		}
		if snap.Intune.UnencryptedCount != 1 || snap.Intune.UnknownEncryptionCount != 1 {
			t.Errorf("counts: got %+v", snap.Intune)
		}
	})

	t.Run("omitted isEncrypted only is not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			intunePath: `{"value":[{"id":"d1","deviceName":"LT-NOENC-1","complianceState":"compliant","lastSyncDateTime":"` + fresh + `"}]}`,
		}, nil)
		if f := finding(snap, "M365-INTUNE-ENCRYPTION"); f.Status != "not_assessed" {
			t.Errorf("encryption: got %s (%s), want not_assessed", f.Status, f.CurrentValue)
		}
	})

	t.Run("stale device over 30 days fails and ignores invalid timestamp in device list", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			intunePath: `{"value":[
				{"id":"d1","deviceName":"LT-STALE-1","complianceState":"compliant","isEncrypted":true,"lastSyncDateTime":"` + stale + `"},
				{"id":"d2","deviceName":"LT-BADTS-1","complianceState":"compliant","isEncrypted":true,"lastSyncDateTime":"not-a-date"}
			]}`,
		}, nil)
		f := finding(snap, "M365-INTUNE-STALE")
		if f.Status != "fail" || !strings.Contains(f.CurrentValue, "LT-STALE-1") || strings.Contains(f.CurrentValue, "LT-BADTS-1") || !strings.Contains(f.CurrentValue, "1 additional device") {
			t.Errorf("stale: unexpected finding %+v", f)
		}
		if snap.Intune.StaleDevicesCount != 1 || snap.Intune.UnknownSyncCount != 1 {
			t.Errorf("counts: got %+v", snap.Intune)
		}
	})

	t.Run("missing or invalid lastSyncDateTime only is not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			intunePath: `{"value":[
				{"id":"d1","deviceName":"LT-BLANKSYNC","complianceState":"compliant","isEncrypted":true,"lastSyncDateTime":""},
				{"id":"d2","deviceName":"LT-BADSYNC","complianceState":"compliant","isEncrypted":true,"lastSyncDateTime":"yesterday"}
			]}`,
		}, nil)
		if f := finding(snap, "M365-INTUNE-STALE"); f.Status != "not_assessed" {
			t.Errorf("stale: got %s (%s), want not_assessed", f.Status, f.CurrentValue)
		}
	})

	t.Run("zero devices reports not_assessed for both checks", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			intunePath: `{"value":[]}`,
		}, nil)
		for _, id := range []string{"M365-INTUNE-ENCRYPTION", "M365-INTUNE-STALE"} {
			if f := finding(snap, id); f.Status != "not_assessed" {
				t.Errorf("%s: got %s (%s), want not_assessed", id, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("403 reports not_assessed for both checks", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			intunePath: "",
		}, nil)
		for _, id := range []string{"M365-INTUNE-ENCRYPTION", "M365-INTUNE-STALE"} {
			if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "DeviceManagementManagedDevices.Read.All") {
				t.Errorf("%s: got %+v, want not_assessed citing DeviceManagementManagedDevices.Read.All", id, f)
			}
		}
	})
}

func TestEntraSecurityGroupsCheck(t *testing.T) {
	const authzPath = graph1 + "policies/authorizationPolicy"
	for _, tc := range []struct {
		name, body, want string
	}{
		{"false passes", `{"defaultUserRolePermissions":{"allowedToCreateSecurityGroups":false}}`, "pass"},
		{"true fails", `{"defaultUserRolePermissions":{"allowedToCreateSecurityGroups":true}}`, "fail"},
		{"omitted is not_assessed", `{"defaultUserRolePermissions":{}}`, "not_assessed"},
		{"null is not_assessed", `{"defaultUserRolePermissions":{"allowedToCreateSecurityGroups":null}}`, "not_assessed"},
		{"empty object is not_assessed", `{}`, "not_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{authzPath: tc.body}, nil)
			if f := finding(snap, "M365-ENTRA-SECURITY-GROUPS"); f.Status != tc.want {
				t.Errorf("got %s (%s), want %s", f.Status, f.CurrentValue, tc.want)
			}
		})
	}
	t.Run("403 reports not_assessed citing Policy.Read.All", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{authzPath: ""}, nil)
		if f := finding(snap, "M365-ENTRA-SECURITY-GROUPS"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.All") {
			t.Errorf("got %+v, want not_assessed citing Policy.Read.All", f)
		}
	})
}

func TestIntuneJailbrokenCheck(t *testing.T) {
	const intunePath = graph1 + "deviceManagement/managedDevices"
	now := time.Now().UTC().Format(time.RFC3339)

	t.Run("desktop Unknown and mobile False passes with zero unknown jailbreak count", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			intunePath: `{"value":[
				{"id":"d1","deviceName":"WIN-1","operatingSystem":"Windows","complianceState":"compliant","isEncrypted":true,"jailBroken":"Unknown","lastSyncDateTime":"` + now + `"},
				{"id":"d2","deviceName":"MAC-1","operatingSystem":"macOS","complianceState":"compliant","isEncrypted":true,"jailBroken":"","lastSyncDateTime":"` + now + `"},
				{"id":"d3","deviceName":"IOS-1","operatingSystem":"iOS","complianceState":"compliant","isEncrypted":true,"jailBroken":"False","lastSyncDateTime":"` + now + `"},
				{"id":"d4","deviceName":"AND-1","operatingSystem":"Android Enterprise","complianceState":"compliant","isEncrypted":true,"jailBroken":"false","lastSyncDateTime":"` + now + `"}
			]}`,
		}, nil)
		f := finding(snap, "M365-INTUNE-JAILBROKEN")
		if f.Status != "pass" {
			t.Errorf("got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if snap.Intune.JailbrokenCount != 0 || snap.Intune.UnknownJailbreakCount != 0 {
			t.Errorf("counts: got jailbroken=%d unknown=%d, want 0, 0", snap.Intune.JailbrokenCount, snap.Intune.UnknownJailbreakCount)
		}
	})

	t.Run("jailbroken True fails naming device and notes unknown mobile count", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			intunePath: `{"value":[
				{"id":"d1","deviceName":"IOS-ROOTED","operatingSystem":"iOS","complianceState":"noncompliant","isEncrypted":true,"jailBroken":"True","lastSyncDateTime":"` + now + `"},
				{"id":"d2","deviceName":"AND-UNK","operatingSystem":"Android","complianceState":"compliant","isEncrypted":true,"jailBroken":"Unknown","lastSyncDateTime":"` + now + `"}
			]}`,
		}, nil)
		f := finding(snap, "M365-INTUNE-JAILBROKEN")
		if f.Status != "fail" || !strings.Contains(f.CurrentValue, "IOS-ROOTED") || strings.Contains(f.CurrentValue, "AND-UNK") || !strings.Contains(f.CurrentValue, "1 additional device") {
			t.Errorf("unexpected finding %+v", f)
		}
		if snap.Intune.JailbrokenCount != 1 || snap.Intune.UnknownJailbreakCount != 1 {
			t.Errorf("counts: got jailbroken=%d unknown=%d, want 1, 1", snap.Intune.JailbrokenCount, snap.Intune.UnknownJailbreakCount)
		}
	})

	t.Run("lowercase true fails", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			intunePath: `{"value":[{"id":"d1","deviceName":"AND-ROOT","operatingSystem":"Android","complianceState":"noncompliant","isEncrypted":true,"jailBroken":"true","lastSyncDateTime":"` + now + `"}]}`,
		}, nil)
		if f := finding(snap, "M365-INTUNE-JAILBROKEN"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "AND-ROOT") {
			t.Errorf("got %+v, want fail naming AND-ROOT", f)
		}
	})

	t.Run("mobile Unknown or blank is not_assessed", func(t *testing.T) {
		for _, tc := range []struct{ name, body string }{
			{"iPadOS Unknown", `{"value":[{"id":"d1","deviceName":"IPAD-1","operatingSystem":"iPadOS","complianceState":"compliant","isEncrypted":true,"jailBroken":"Unknown","lastSyncDateTime":"` + now + `"}]}`},
			{"Android blank", `{"value":[{"id":"d1","deviceName":"AND-1","operatingSystem":"Android","complianceState":"compliant","isEncrypted":true,"jailBroken":"","lastSyncDateTime":"` + now + `"}]}`},
			{"blank OS Unknown", `{"value":[{"id":"d1","deviceName":"UNK-1","operatingSystem":"","complianceState":"compliant","isEncrypted":true,"jailBroken":"Unknown","lastSyncDateTime":"` + now + `"}]}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				snap := syncTenant(t, map[string]string{intunePath: tc.body}, nil)
				if f := finding(snap, "M365-INTUNE-JAILBROKEN"); f.Status != "not_assessed" {
					t.Errorf("got %s (%s), want not_assessed", f.Status, f.CurrentValue)
				}
			})
		}
	})

	t.Run("zero devices is not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{intunePath: `{"value":[]}`}, nil)
		if f := finding(snap, "M365-INTUNE-JAILBROKEN"); f.Status != "not_assessed" {
			t.Errorf("got %s (%s), want not_assessed", f.Status, f.CurrentValue)
		}
	})

	t.Run("403 is not_assessed citing permission", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{intunePath: ""}, nil)
		if f := finding(snap, "M365-INTUNE-JAILBROKEN"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "DeviceManagementManagedDevices.Read.All") {
			t.Errorf("got %+v, want not_assessed citing DeviceManagementManagedDevices.Read.All", f)
		}
	})
}

func TestEntraJoinLocalAdminCheck(t *testing.T) {
	const devPath = graph1 + "policies/deviceRegistrationPolicy"
	for _, tc := range []struct {
		name, body, want string
	}{
		{"none with hash passes", `{"azureADJoin":{"localAdmins":{"registeringUsers":{"@odata.type":"#microsoft.graph.noDeviceRegistrationMembership"}}}}`, "pass"},
		{"selected without hash passes", `{"azureADJoin":{"localAdmins":{"registeringUsers":{"@odata.type":"microsoft.graph.enumeratedDeviceRegistrationMembership"}}}}`, "pass"},
		{"all fails", `{"azureADJoin":{"localAdmins":{"registeringUsers":{"@odata.type":"#microsoft.graph.allDeviceRegistrationMembership"}}}}`, "fail"},
		{"omitted is not_assessed", `{"multiFactorAuthConfiguration":"required"}`, "not_assessed"},
		{"unrecognised is not_assessed", `{"azureADJoin":{"localAdmins":{"registeringUsers":{"@odata.type":"#microsoft.graph.customMembership"}}}}`, "not_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{devPath: tc.body}, nil)
			if f := finding(snap, "M365-ENTRA-JOIN-LOCAL-ADMIN"); f.Status != tc.want {
				t.Errorf("got %s (%s), want %s", f.Status, f.CurrentValue, tc.want)
			}
		})
	}
	t.Run("403 reports not_assessed citing Policy.Read.DeviceConfiguration", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{devPath: ""}, nil)
		if f := finding(snap, "M365-ENTRA-JOIN-LOCAL-ADMIN"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.DeviceConfiguration") {
			t.Errorf("got %+v, want not_assessed citing Policy.Read.DeviceConfiguration", f)
		}
	})
}

func TestSharePointDomainRestrictionCheck(t *testing.T) {
	const spoPath = graph1 + "admin/sharepoint/settings"
	for _, tc := range []struct {
		name, body, want string
	}{
		{"sharing disabled passes even with none", `{"sharingCapability":"disabled","sharingDomainRestrictionMode":"none"}`, "pass"},
		{"allowList with domain passes", `{"sharingCapability":"externalUserSharingOnly","sharingDomainRestrictionMode":"allowList","sharingAllowedDomainList":["partner.gov.au"," "]}`, "pass"},
		{"allowList empty fails", `{"sharingCapability":"externalUserSharingOnly","sharingDomainRestrictionMode":"allowList","sharingAllowedDomainList":[" "]}`, "fail"},
		{"blockList with domain passes", `{"sharingCapability":"externalUserSharingOnly","sharingDomainRestrictionMode":"blockList","sharingBlockedDomainList":["blocked.example"]}`, "pass"},
		{"blockList empty fails", `{"sharingCapability":"externalUserSharingOnly","sharingDomainRestrictionMode":"blockList","sharingBlockedDomainList":[]}`, "fail"},
		{"none fails", `{"sharingCapability":"externalUserAndGuestSharing","sharingDomainRestrictionMode":"none"}`, "fail"},
		{"unknownFutureValue is not_assessed", `{"sharingCapability":"externalUserSharingOnly","sharingDomainRestrictionMode":"unknownFutureValue"}`, "not_assessed"},
		{"omitted is not_assessed", `{"sharingCapability":"externalUserSharingOnly"}`, "not_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{spoPath: tc.body}, nil)
			if f := finding(snap, "M365-SPO-DOMAIN-RESTRICTION"); f.Status != tc.want {
				t.Errorf("got %s (%s), want %s", f.Status, f.CurrentValue, tc.want)
			}
		})
	}
	t.Run("403 reports not_assessed citing SharePointTenantSettings.Read.All", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{spoPath: ""}, nil)
		if f := finding(snap, "M365-SPO-DOMAIN-RESTRICTION"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "SharePointTenantSettings.Read.All") {
			t.Errorf("got %+v, want not_assessed citing SharePointTenantSettings.Read.All", f)
		}
	})
}

func TestEntraFido2AndEmailOTPChecks(t *testing.T) {
	const authPath = graph1 + "policies/authenticationMethodsPolicy"
	for _, tc := range []struct {
		name, body, wantFido2, wantEmail string
	}{
		{
			name:      "fido2 enabled and email otp disabled both pass",
			body:      `{"authenticationMethodConfigurations":[{"id":"Fido2","state":"enabled"},{"id":"Email","state":"disabled","allowExternalIdToUseEmailOtp":"disabled"}]}`,
			wantFido2: "pass", wantEmail: "pass",
		},
		{
			name:      "fido2 disabled and email otp enabled both fail",
			body:      `{"authenticationMethodConfigurations":[{"id":"Fido2","state":"disabled"},{"id":"Email","state":"enabled","allowExternalIdToUseEmailOtp":"disabled"}]}`,
			wantFido2: "fail", wantEmail: "fail",
		},
		{
			name:      "external email otp default fails even when state disabled",
			body:      `{"authenticationMethodConfigurations":[{"id":"Fido2","state":"enabled"},{"id":"Email","state":"disabled","allowExternalIdToUseEmailOtp":"default"}]}`,
			wantFido2: "pass", wantEmail: "fail",
		},
		{
			name:      "external email otp enabled fails even when state disabled",
			body:      `{"authenticationMethodConfigurations":[{"id":"Email","state":"disabled","allowExternalIdToUseEmailOtp":"enabled"}]}`,
			wantFido2: "not_assessed", wantEmail: "fail",
		},
		{
			name:      "unknownFutureValue external email otp is not_assessed",
			body:      `{"authenticationMethodConfigurations":[{"id":"Fido2","state":"custom"},{"id":"Email","state":"disabled","allowExternalIdToUseEmailOtp":"unknownFutureValue"}]}`,
			wantFido2: "not_assessed", wantEmail: "not_assessed",
		},
		{
			name:      "omitted external email otp when state disabled is not_assessed",
			body:      `{"authenticationMethodConfigurations":[{"id":"Email","state":"disabled"}]}`,
			wantFido2: "not_assessed", wantEmail: "not_assessed",
		},
		{
			name:      "omitted state when external email otp disabled is not_assessed",
			body:      `{"authenticationMethodConfigurations":[{"id":"Email","allowExternalIdToUseEmailOtp":"disabled"}]}`,
			wantFido2: "not_assessed", wantEmail: "not_assessed",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{authPath: tc.body}, nil)
			if f := finding(snap, "M365-ENTRA-FIDO2-ENABLED"); f.Status != tc.wantFido2 {
				t.Errorf("fido2: got %s (%s), want %s", f.Status, f.CurrentValue, tc.wantFido2)
			}
			if f := finding(snap, "M365-ENTRA-EMAIL-OTP"); f.Status != tc.wantEmail {
				t.Errorf("email otp: got %s (%s), want %s", f.Status, f.CurrentValue, tc.wantEmail)
			}
		})
	}
	t.Run("403 reports not_assessed citing permission", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{authPath: ""}, nil)
		for _, id := range []string{"M365-ENTRA-FIDO2-ENABLED", "M365-ENTRA-EMAIL-OTP"} {
			if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.All") {
				t.Errorf("%s: got %+v, want not_assessed citing Policy.Read.All", id, f)
			}
		}
	})
}

func TestEntraRiskyConsentAndRegCampaignChecks(t *testing.T) {
	authzPath := graph1 + "policies/authorizationPolicy"
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"risky consent false passes", `{"allowUserConsentForRiskyApps":false}`, "pass"},
		{"risky consent true fails", `{"allowUserConsentForRiskyApps":true}`, "fail"},
		{"risky consent omitted is not_assessed", `{}`, "not_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{authzPath: tc.body}, nil)
			if f := finding(snap, "M365-ENTRA-RISKY-CONSENT"); f.Status != tc.want {
				t.Errorf("%s: got %s (%s), want %s", tc.name, f.Status, f.CurrentValue, tc.want)
			}
		})
	}

	authPath := graph1 + "policies/authenticationMethodsPolicy"
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"campaign enabled passes", `{"registrationEnforcement":{"authenticationMethodsRegistrationCampaign":{"state":"enabled"}}}`, "pass"},
		{"campaign disabled fails", `{"registrationEnforcement":{"authenticationMethodsRegistrationCampaign":{"state":"disabled"}}}`, "fail"},
		{"campaign default is not_assessed", `{"registrationEnforcement":{"authenticationMethodsRegistrationCampaign":{"state":"default"}}}`, "not_assessed"},
		{"campaign blank is not_assessed", `{"registrationEnforcement":{"authenticationMethodsRegistrationCampaign":{"state":""}}}`, "not_assessed"},
		{"campaign unknown is not_assessed", `{"registrationEnforcement":{"authenticationMethodsRegistrationCampaign":{"state":"futureMode"}}}`, "not_assessed"},
		{"campaign omitted is not_assessed", `{}`, "not_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{authPath: tc.body}, nil)
			if f := finding(snap, "M365-ENTRA-REG-CAMPAIGN"); f.Status != tc.want {
				t.Errorf("%s: got %s (%s), want %s", tc.name, f.Status, f.CurrentValue, tc.want)
			}
		})
	}
}

func TestEntraJoinScopeAndDeviceQuotaChecks(t *testing.T) {
	const devPath = graph1 + "policies/deviceRegistrationPolicy"
	for _, tc := range []struct {
		name      string
		body      string
		wantScope string
		wantQuota string
	}{
		{"none and zero pass", `{"azureADJoin":{"allowedToJoin":{"@odata.type":"#microsoft.graph.noDeviceRegistrationMembership"}},"userDeviceQuota":0}`, "pass", "pass"},
		{"selected and 10 pass", `{"azureADJoin":{"allowedToJoin":{"@odata.type":"microsoft.graph.enumeratedDeviceRegistrationMembership"}},"userDeviceQuota":10}`, "pass", "pass"},
		{"selected and 20 pass", `{"azureADJoin":{"allowedToJoin":{"@odata.type":"#microsoft.graph.enumeratedDeviceRegistrationMembership"}},"userDeviceQuota":20}`, "pass", "pass"},
		{"all and 21 fail", `{"azureADJoin":{"allowedToJoin":{"@odata.type":"#microsoft.graph.allDeviceRegistrationMembership"}},"userDeviceQuota":21}`, "fail", "fail"},
		{"all and 50 fail", `{"azureADJoin":{"allowedToJoin":{"@odata.type":"#microsoft.graph.allDeviceRegistrationMembership"}},"userDeviceQuota":50}`, "fail", "fail"},
		{"omitted is not_assessed", `{}`, "not_assessed", "not_assessed"},
		{"unrecognised and negative are not_assessed", `{"azureADJoin":{"allowedToJoin":{"@odata.type":"#microsoft.graph.futureMembership"}},"userDeviceQuota":-1}`, "not_assessed", "not_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{devPath: tc.body}, nil)
			if f := finding(snap, "M365-ENTRA-JOIN-SCOPE"); f.Status != tc.wantScope {
				t.Errorf("M365-ENTRA-JOIN-SCOPE: got %s (%s), want %s", f.Status, f.CurrentValue, tc.wantScope)
			}
			if f := finding(snap, "M365-ENTRA-DEVICE-QUOTA"); f.Status != tc.wantQuota {
				t.Errorf("M365-ENTRA-DEVICE-QUOTA: got %s (%s), want %s", f.Status, f.CurrentValue, tc.wantQuota)
			}
		})
	}
	t.Run("403 returns not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{devPath: ""}, nil)
		for _, id := range []string{"M365-ENTRA-JOIN-SCOPE", "M365-ENTRA-DEVICE-QUOTA"} {
			if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Policy.Read.DeviceConfiguration") {
				t.Errorf("%s on 403: got %+v", id, f)
			}
		}
	})
}

func TestSecurityDefaultsPolicyChecks(t *testing.T) {
	const sdPath = graph1 + "policies/identitySecurityDefaultsEnforcementPolicy"
	const caPath = graph1 + "identity/conditionalAccess/policies"
	reportOnly := policies(`{"id":"ca-ro","displayName":"Report Only","state":"enabledForReportingButNotEnforced"}`)
	enabledCA := policies(`{"id":"ca-on","displayName":"Enabled","state":"enabled"}`)

	for _, tc := range []struct {
		name   string
		routes map[string]string
		want   string
	}{
		{"enabled passes with no CA policies", map[string]string{sdPath: `{"isEnabled":true}`, caPath: policies()}, "pass"},
		{"disabled with enabled CA passes", map[string]string{sdPath: `{"isEnabled":false}`, caPath: enabledCA}, "pass"},
		{"disabled with no CA fails", map[string]string{sdPath: `{"isEnabled":false}`, caPath: policies()}, "fail"},
		{"disabled with report-only CA fails", map[string]string{sdPath: `{"isEnabled":false}`, caPath: reportOnly}, "fail"},
		{"disabled with CA 403 is not_assessed", map[string]string{sdPath: `{"isEnabled":false}`, caPath: ""}, "not_assessed"},
		{"empty object is not_assessed", map[string]string{sdPath: `{}`}, "not_assessed"},
		{"array default mock is not_assessed", map[string]string{sdPath: `{"value":[]}`}, "not_assessed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, tc.routes, nil)
			f := finding(snap, "M365-ENTRA-SECURITY-DEFAULTS")
			if f.Status != tc.want {
				t.Errorf("%s: got %s (%s), want %s", tc.name, f.Status, f.CurrentValue, tc.want)
			}
		})
	}

	t.Run("403 returns no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{sdPath: ""}, nil)
		if st := snap.Coverage[AreaSecurityDefaults]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Policy.Read.All") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		if f := finding(snap, "M365-ENTRA-SECURITY-DEFAULTS"); f.Status != "not_assessed" {
			t.Fatalf("expected not_assessed on 403, got %+v", f)
		}
	})
}

func TestPIMRolePolicyChecks(t *testing.T) {
	const pimPath = graph1 + "policies/roleManagementPolicyAssignments"
	wrap := func(rules string) string {
		return `{"value":[{"roleDefinitionId":"` + globalAdminTemplateID + `","policy":{"rules":[` + rules + `]}}]}`
	}
	hardened := wrap(strings.Join([]string{
		`{"id":"Enablement_EndUser_Assignment","enabledRules":["MultiFactorAuthentication","Justification"]}`,
		`{"id":"Approval_EndUser_Assignment","setting":{"isApprovalRequired":true}}`,
		`{"id":"Expiration_EndUser_Assignment","isExpirationRequired":true,"maximumDuration":"PT8H"}`,
		`{"id":"Expiration_Admin_Assignment","isExpirationRequired":true}`,
	}, ","))
	authCtx := wrap(strings.Join([]string{
		`{"id":"Enablement_EndUser_Assignment","enabledRules":["Justification"]}`,
		`{"id":"AuthenticationContext_EndUser_Assignment","isEnabled":true,"claimValue":"c1"}`,
		`{"id":"Approval_EndUser_Assignment","setting":{"isApprovalRequired":true}}`,
		`{"id":"Expiration_EndUser_Assignment","isExpirationRequired":true,"maximumDuration":"PT4H"}`,
		`{"id":"Expiration_Admin_Assignment","isExpirationRequired":true}`,
	}, ","))
	permissive := wrap(strings.Join([]string{
		`{"id":"Enablement_EndUser_Assignment","enabledRules":["Justification"]}`,
		`{"id":"Approval_EndUser_Assignment","setting":{"isApprovalRequired":false}}`,
		`{"id":"Expiration_EndUser_Assignment","isExpirationRequired":true,"maximumDuration":"PT12H"}`,
		`{"id":"Expiration_Admin_Assignment","isExpirationRequired":false}`,
	}, ","))
	noExpiry := wrap(`{"id":"Expiration_EndUser_Assignment","isExpirationRequired":false}`)
	badDuration := wrap(`{"id":"Expiration_EndUser_Assignment","isExpirationRequired":true,"maximumDuration":"bad"}`)

	t.Run("hardened policy passes all four checks", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{pimPath: hardened}, nil)
		for _, id := range []string{"M365-ENTRA-PIM-GA-MFA", "M365-ENTRA-PIM-GA-APPROVAL", "M365-ENTRA-PIM-GA-DURATION", "M365-ENTRA-PIM-GA-NO-PERM"} {
			if f := finding(snap, id); f.Status != "pass" {
				t.Errorf("%s: got %s (%s), want pass", id, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("authentication context satisfies activation MFA", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{pimPath: authCtx}, nil)
		f := finding(snap, "M365-ENTRA-PIM-GA-MFA")
		if f.Status != "pass" || !strings.Contains(f.CurrentValue, "c1") {
			t.Fatalf("expected pass mentioning c1, got %+v", f)
		}
	})

	t.Run("permissive policy fails all four checks", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{pimPath: permissive}, nil)
		for _, id := range []string{"M365-ENTRA-PIM-GA-MFA", "M365-ENTRA-PIM-GA-APPROVAL", "M365-ENTRA-PIM-GA-DURATION", "M365-ENTRA-PIM-GA-NO-PERM"} {
			if f := finding(snap, id); f.Status != "fail" {
				t.Errorf("%s: got %s (%s), want fail", id, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("non-expiring activation fails duration check", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{pimPath: noExpiry}, nil)
		if f := finding(snap, "M365-ENTRA-PIM-GA-DURATION"); f.Status != "fail" {
			t.Fatalf("expected fail, got %+v", f)
		}
	})

	t.Run("unrecognised duration is not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{pimPath: badDuration}, nil)
		if f := finding(snap, "M365-ENTRA-PIM-GA-DURATION"); f.Status != "not_assessed" {
			t.Fatalf("expected not_assessed, got %+v", f)
		}
	})

	t.Run("empty assignment list marks all four not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{pimPath: `{"value":[]}`}, nil)
		for _, id := range []string{"M365-ENTRA-PIM-GA-MFA", "M365-ENTRA-PIM-GA-APPROVAL", "M365-ENTRA-PIM-GA-DURATION", "M365-ENTRA-PIM-GA-NO-PERM"} {
			if f := finding(snap, id); f.Status != "not_assessed" {
				t.Errorf("%s: got %s (%s), want not_assessed", id, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("403 returns no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{pimPath: ""}, nil)
		if st := snap.Coverage[AreaPIMPolicy]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "RoleManagement") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		for _, id := range []string{"M365-ENTRA-PIM-GA-MFA", "M365-ENTRA-PIM-GA-APPROVAL", "M365-ENTRA-PIM-GA-DURATION", "M365-ENTRA-PIM-GA-NO-PERM"} {
			if f := finding(snap, id); f.Status != "not_assessed" {
				t.Errorf("%s on 403: got %+v", id, f)
			}
		}
	})
}

func TestIntuneSettingsChecks(t *testing.T) {
	const settingsPath = graph1 + "deviceManagement/settings"
	for _, tc := range []struct {
		name     string
		body     string
		wantDef  string
		wantDays string
	}{
		{"hardened defaults pass", `{"secureByDefault":true,"deviceComplianceCheckinThresholdDays":30}`, "pass", "pass"},
		{"insecure default and long threshold fail", `{"secureByDefault":false,"deviceComplianceCheckinThresholdDays":45}`, "fail", "fail"},
		{"missing fields are not_assessed", `{}`, "not_assessed", "not_assessed"},
		{"zero threshold is not_assessed", `{"secureByDefault":true,"deviceComplianceCheckinThresholdDays":0}`, "pass", "not_assessed"},
		{"31 day threshold fails", `{"secureByDefault":true,"deviceComplianceCheckinThresholdDays":31}`, "pass", "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{settingsPath: tc.body}, nil)
			if got := finding(snap, "M365-INTUNE-SECURE-BY-DEFAULT"); got.Status != tc.wantDef {
				t.Errorf("secureByDefault: got %s (%s), want %s", got.Status, got.CurrentValue, tc.wantDef)
			}
			if got := finding(snap, "M365-INTUNE-CHECKIN-THRESHOLD"); got.Status != tc.wantDays {
				t.Errorf("threshold: got %s (%s), want %s", got.Status, got.CurrentValue, tc.wantDays)
			}
		})
	}

	t.Run("403 returns no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{settingsPath: ""}, nil)
		if st := snap.Coverage[AreaIntuneSettings]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "DeviceManagementServiceConfig.Read.All") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		for _, id := range []string{"M365-INTUNE-SECURE-BY-DEFAULT", "M365-INTUNE-CHECKIN-THRESHOLD"} {
			if f := finding(snap, id); f.Status != "not_assessed" {
				t.Errorf("%s on 403: got %+v", id, f)
			}
		}
	})
}

func TestDomainPasswordExpiryChecks(t *testing.T) {
	const domainsPath = graph1 + "domains"
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"explicit never expire passes", `{"value":[{"id":"agency.gov.au","isVerified":true,"authenticationType":"Managed","passwordValidityPeriodInDays":2147483647}]}`, "pass"},
		{"90 day expiration fails", `{"value":[{"id":"agency.gov.au","isVerified":true,"authenticationType":"Managed","passwordValidityPeriodInDays":90}]}`, "fail"},
		{"null expiration is not_assessed", `{"value":[{"id":"agency.gov.au","isVerified":true,"authenticationType":"Managed","passwordValidityPeriodInDays":null}]}`, "not_assessed"},
		{"fail overrides null on another domain", `{"value":[{"id":"a.gov.au","isVerified":true,"authenticationType":"Managed","passwordValidityPeriodInDays":null},{"id":"b.gov.au","isVerified":true,"authenticationType":"Managed","passwordValidityPeriodInDays":60}]}`, "fail"},
		{"federated only is not_assessed", `{"value":[{"id":"fed.gov.au","isVerified":true,"authenticationType":"Federated","passwordValidityPeriodInDays":90}]}`, "not_assessed"},
		{"unverified domain is ignored", `{"value":[{"id":"unverified.gov.au","isVerified":false,"authenticationType":"Managed","passwordValidityPeriodInDays":30},{"id":"ok.gov.au","isVerified":true,"authenticationType":"Managed","passwordValidityPeriodInDays":2147483647}]}`, "pass"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{domainsPath: tc.body}, nil)
			if got := finding(snap, "M365-ENTRA-PASSWORD-EXPIRY"); got.Status != tc.want {
				t.Errorf("%s: got %s (%s), want %s", tc.name, got.Status, got.CurrentValue, tc.want)
			}
		})
	}

	t.Run("403 returns no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{domainsPath: ""}, nil)
		if st := snap.Coverage[AreaDomains]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Domain.Read.All") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		if f := finding(snap, "M365-ENTRA-PASSWORD-EXPIRY"); f.Status != "not_assessed" {
			t.Fatalf("expected not_assessed on 403, got %+v", f)
		}
	})
}

func TestSecureScoreActionsParsing(t *testing.T) {
	const (
		scoresPath   = graph1 + "security/secureScores"
		profilesPath = graph1 + "security/secureScoreControlProfiles"
	)
	scoresBody := `{"value":[{"currentScore":10,"maxScore":30,"controlScores":[
		{"controlName":"open_big","controlCategory":"Apps","score":1,"scoreInPercentage":10,"implementationStatus":"<p>Partially done</p>"},
		{"controlName":"open_small","controlCategory":"Data","score":2,"scoreInPercentage":50,"description":"Fallback description"},
		{"controlName":"complete_one","controlCategory":"Identity","score":5,"scoreInPercentage":100},
		{"controlName":"deprecated_one","controlCategory":"Identity","score":0,"scoreInPercentage":0},
		{"controlName":"not_applicable","controlCategory":"Device","score":0,"scoreInPercentage":0,"IsApplicable":"false"},
		{"controlName":"ignored_one","controlCategory":"Identity","score":0,"scoreInPercentage":0},
		{"controlName":"third_party_one","controlCategory":"Device","score":0,"scoreInPercentage":0}
	]}]}`
	profilesBody := `{"value":[
		{"id":"open_big","title":"Big Action \u2014 Enable Now","maxScore":10,"remediation":"<div>Go to <b>portal</b>\u2014click on.</div>","implementationCost":"Low","service":"MDO"},
		{"id":"open_small","title":"Small Action","maxScore":4,"implementationCost":"Moderate","service":"Exchange"},
		{"id":"deprecated_one","title":"Deprecated Action","maxScore":9,"deprecated":true},
		{"id":"ignored_one","title":"Ignored Action","maxScore":8,"controlStateUpdates":[{"state":"Default","updatedDateTime":"2026-01-01T00:00:00Z"},{"state":"Ignored","updatedDateTime":"2026-06-01T00:00:00Z"}]},
		{"id":"third_party_one","title":"Third Party Action","maxScore":7,"controlStateUpdates":[{"state":"ThirdParty","updatedDateTime":"2026-06-01T00:00:00Z"}]}
	]}`

	t.Run("joins profiles, scrubs HTML and em dashes, filters and sorts", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{scoresPath: scoresBody, profilesPath: profilesBody}, nil)
		if snap.Coverage[AreaSecureScore].Status != AreaOK || snap.SecureScorePct != 33 {
			t.Fatalf("unexpected secure score summary: cov=%+v pct=%d", snap.Coverage[AreaSecureScore], snap.SecureScorePct)
		}
		if len(snap.SecureScoreActions) != 2 {
			t.Fatalf("got %d actions (%+v), want 2", len(snap.SecureScoreActions), snap.SecureScoreActions)
		}
		first, second := snap.SecureScoreActions[0], snap.SecureScoreActions[1]
		if first.ControlName != "open_big" || first.ScoreGap != 9 || first.Title != "Big Action - Enable Now" {
			t.Fatalf("unexpected first action: %+v", first)
		}
		if strings.Contains(first.Remediation, "<") || strings.Contains(first.Remediation, "\u2014") || first.Remediation != "Go to portal - click on." {
			t.Fatalf("unexpected cleaned remediation: %q", first.Remediation)
		}
		if first.ImplementationStatus != "Partially done" || first.Service != "MDO" {
			t.Fatalf("unexpected cleaned status/service: %+v", first)
		}
		if second.ControlName != "open_small" || second.ScoreGap != 2 || second.Remediation != "Fallback description" {
			t.Fatalf("unexpected second action: %+v", second)
		}
	})

	t.Run("falls back cleanly when profiles endpoint returns 403", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{scoresPath: scoresBody, profilesPath: ""}, nil)
		if snap.Coverage[AreaSecureScore].Status != AreaOK || snap.SecureScorePct != 33 {
			t.Fatalf("secure score should still succeed when profiles fail: %+v", snap.Coverage[AreaSecureScore])
		}
		if len(snap.SecureScoreActions) == 0 {
			t.Fatalf("expected fallback actions from controlScores")
		}
	})
}

func TestNamedLocationsChecks(t *testing.T) {
	const locPath = graph1 + "identity/conditionalAccess/namedLocations"
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{"tight IPv4 /24 passes", `{"value":[{"@odata.type":"#microsoft.graph.ipNamedLocation","id":"1","displayName":"HQ","isTrusted":true,"ipRanges":[{"cidrAddress":"203.0.113.0/24"}]}]}`, "pass"},
		{"no trusted locations passes", `{"value":[{"@odata.type":"#microsoft.graph.ipNamedLocation","id":"1","displayName":"Guest","isTrusted":false,"ipRanges":[{"cidrAddress":"0.0.0.0/0"}]}]}`, "pass"},
		{"country location ignored", `{"value":[{"@odata.type":"#microsoft.graph.countryNamedLocation","id":"1","displayName":"AU"}]}`, "pass"},
		{"IPv4 /8 fails", `{"value":[{"@odata.type":"#microsoft.graph.ipNamedLocation","id":"1","displayName":"Huge","isTrusted":true,"ipRanges":[{"cidrAddress":"10.0.0.0/8"}]}]}`, "fail"},
		{"IPv4 0.0.0.0/0 fails", `{"value":[{"@odata.type":"#microsoft.graph.ipNamedLocation","id":"1","displayName":"All","isTrusted":true,"ipRanges":[{"cidrAddress":"0.0.0.0/0"}]}]}`, "fail"},
		{"IPv6 /16 fails", `{"value":[{"@odata.type":"#microsoft.graph.ipNamedLocation","id":"1","displayName":"WideV6","isTrusted":true,"ipRanges":[{"cidrAddress":"2001::/16"}]}]}`, "fail"},
		{"isTrusted null is not_assessed", `{"value":[{"@odata.type":"#microsoft.graph.ipNamedLocation","id":"1","displayName":"NullTrust","ipRanges":[{"cidrAddress":"203.0.113.0/24"}]}]}`, "not_assessed"},
		{"invalid CIDR is not_assessed", `{"value":[{"@odata.type":"#microsoft.graph.ipNamedLocation","id":"1","displayName":"BadCIDR","isTrusted":true,"ipRanges":[{"cidrAddress":"not-a-cidr"}]}]}`, "not_assessed"},
		{"fail overrides unknown", `{"value":[{"@odata.type":"#microsoft.graph.ipNamedLocation","id":"1","displayName":"BadCIDR","isTrusted":true,"ipRanges":[{"cidrAddress":"bad"}]},{"@odata.type":"#microsoft.graph.ipNamedLocation","id":"2","displayName":"Wide","isTrusted":true,"ipRanges":[{"cidrAddress":"1.0.0.0/8"}]}]}`, "fail"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{locPath: tc.body}, nil)
			if got := finding(snap, "M365-CA-NAMED-LOCATIONS-BROAD"); got.Status != tc.want {
				t.Errorf("%s: got %s (%s), want %s", tc.name, got.Status, got.CurrentValue, tc.want)
			}
		})
	}

	t.Run("403 returns no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{locPath: ""}, nil)
		if st := snap.Coverage[AreaNamedLocations]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Policy.Read.All") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		if f := finding(snap, "M365-CA-NAMED-LOCATIONS-BROAD"); f.Status != "not_assessed" {
			t.Fatalf("expected not_assessed on 403, got %+v", f)
		}
	})
}

func TestOAuthGrantsChecks(t *testing.T) {
	const (
		grantsPath = graph1 + "oauth2PermissionGrants"
		spsPath    = graph1 + "servicePrincipals"
	)
	const msTenant = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"

	t.Run("third-party AllPrincipals high-risk scope fails", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			grantsPath: `{"value":[{"id":"g1","clientId":"sp-3p","consentType":"AllPrincipals","scope":"openid Mail.ReadWrite User.Read"}]}`,
			spsPath:    `{"value":[{"id":"sp-3p","appId":"app-3p","displayName":"Vendor Sync","appOwnerOrganizationId":"11111111-1111-1111-1111-111111111111"}]}`,
		}, nil)
		f := finding(snap, "M365-ENTRA-OAUTH-RISKY-GRANTS")
		if f.Status != "fail" || !strings.Contains(f.CurrentValue, "Vendor Sync") || !strings.Contains(f.CurrentValue, "Mail.ReadWrite") {
			t.Fatalf("unexpected finding: %+v", f)
		}
		if len(snap.OAuthGrants.RiskyGrants) != 1 || snap.OAuthGrants.RiskyGrants[0].UnknownClient {
			t.Fatalf("unexpected risky grants: %+v", snap.OAuthGrants)
		}
	})

	t.Run("Microsoft first-party, single-user consent and benign scopes pass", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			grantsPath: `{"value":[
				{"id":"g1","clientId":"sp-ms","consentType":"AllPrincipals","scope":"Mail.ReadWrite Directory.ReadWrite.All"},
				{"id":"g2","clientId":"sp-user","consentType":"Principal","scope":"Mail.ReadWrite"},
				{"id":"g3","clientId":"sp-benign","consentType":"AllPrincipals","scope":"openid profile User.Read"}
			]}`,
			spsPath: `{"value":[
				{"id":"sp-ms","appId":"app-ms","displayName":"Microsoft Graph Command Line Tools","appOwnerOrganizationId":"` + msTenant + `"},
				{"id":"sp-user","appId":"app-user","displayName":"Personal Mail App","appOwnerOrganizationId":"22222222-2222-2222-2222-222222222222"},
				{"id":"sp-benign","appId":"app-benign","displayName":"Directory Reader Lite","appOwnerOrganizationId":"33333333-3333-3333-3333-333333333333"}
			]}`,
		}, nil)
		f := finding(snap, "M365-ENTRA-OAUTH-RISKY-GRANTS")
		if f.Status != "pass" || snap.OAuthGrants.TotalAllPrincipalsGrants != 2 || len(snap.OAuthGrants.RiskyGrants) != 0 {
			t.Fatalf("unexpected finding/summary: %+v %+v", f, snap.OAuthGrants)
		}
	})

	t.Run("unresolved clientId fails closed with UnknownClient", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			grantsPath: `{"value":[{"id":"g1","clientId":"sp-orphan","consentType":"AllPrincipals","scope":"Files.ReadWrite.All"}]}`,
			spsPath:    `{"value":[]}`,
		}, nil)
		f := finding(snap, "M365-ENTRA-OAUTH-RISKY-GRANTS")
		if f.Status != "fail" || len(snap.OAuthGrants.RiskyGrants) != 1 || !snap.OAuthGrants.RiskyGrants[0].UnknownClient || snap.OAuthGrants.RiskyGrants[0].DisplayName != "sp-orphan" {
			t.Fatalf("expected fail with UnknownClient=true: %+v %+v", f, snap.OAuthGrants)
		}
	})

	t.Run("403 returns no_permission and not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{grantsPath: ""}, nil)
		if st := snap.Coverage[AreaOAuthGrants]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Directory.Read.All") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		if f := finding(snap, "M365-ENTRA-OAUTH-RISKY-GRANTS"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Directory.Read.All") {
			t.Fatalf("expected not_assessed mentioning Directory.Read.All, got %+v", f)
		}
	})
}

func TestIntuneEnrollmentChecks(t *testing.T) {
	const enrolPath = graph1 + "deviceManagement/deviceEnrollmentConfigurations"
	const settingsPath = graph1 + "deviceManagement/settings"
	const platType = "#microsoft.graph.deviceEnrollmentPlatformRestrictionsConfiguration"
	const limitType = "#microsoft.graph.deviceEnrollmentLimitConfiguration"

	t.Run("hardened default passes both checks and parses device limit", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			enrolPath: `{"value":[
				{"@odata.type":"` + platType + `","id":"def-p","priority":0,
				 "windowsRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":true},
				 "macOSRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":true},
				 "iosRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":true},
				 "androidForWorkRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":true},
				 "androidRestriction":{"platformBlocked":true}},
				{"@odata.type":"` + limitType + `","id":"def-l","priority":0,"limit":5}
			]}`,
		}, nil)
		if f := finding(snap, "M365-INTUNE-PERSONAL-ENROL"); f.Status != "pass" {
			t.Errorf("personal enrol: got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if f := finding(snap, "M365-INTUNE-ANDROID-DA"); f.Status != "pass" {
			t.Errorf("android DA: got %s (%s), want pass", f.Status, f.CurrentValue)
		}
		if snap.IntuneEnrollment.DefaultDeviceLimit == nil || *snap.IntuneEnrollment.DefaultDeviceLimit != 5 {
			t.Fatalf("expected default limit 5, got %+v", snap.IntuneEnrollment.DefaultDeviceLimit)
		}
	})

	t.Run("platformBlocked true passes personal check even if BYOD false", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			enrolPath: `{"value":[{"@odata.type":"` + platType + `","id":"def-p","priority":0,
				"windowsRestriction":{"platformBlocked":true,"personalDeviceEnrollmentBlocked":false},
				"macOSRestriction":{"platformBlocked":true,"personalDeviceEnrollmentBlocked":false},
				"iosRestriction":{"platformBlocked":true,"personalDeviceEnrollmentBlocked":false},
				"androidForWorkRestriction":{"platformBlocked":true,"personalDeviceEnrollmentBlocked":false},
				"androidRestriction":{"platformBlocked":true}}]}`,
		}, nil)
		if f := finding(snap, "M365-INTUNE-PERSONAL-ENROL"); f.Status != "pass" {
			t.Errorf("got %s (%s), want pass", f.Status, f.CurrentValue)
		}
	})

	t.Run("personal allowed on Windows and macOS fails naming both, Android DA allowed fails", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			enrolPath: `{"value":[{"@odata.type":"` + platType + `","id":"def-p","priority":0,
				"windowsRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":false},
				"macOSRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":false},
				"iosRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":true},
				"androidForWorkRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":true},
				"androidRestriction":{"platformBlocked":false}}]}`,
		}, nil)
		fp := finding(snap, "M365-INTUNE-PERSONAL-ENROL")
		if fp.Status != "fail" || !strings.Contains(fp.CurrentValue, "Windows") || !strings.Contains(fp.CurrentValue, "macOS") {
			t.Errorf("personal enrol: got %+v", fp)
		}
		if fa := finding(snap, "M365-INTUNE-ANDROID-DA"); fa.Status != "fail" {
			t.Errorf("android DA: got %+v", fa)
		}
	})

	t.Run("non-zero priority or omitted priority is not_assessed", func(t *testing.T) {
		for name, body := range map[string]string{
			"priority 1 only":  `{"value":[{"@odata.type":"` + platType + `","id":"p1","priority":1,"windowsRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":false},"androidRestriction":{"platformBlocked":false}}]}`,
			"omitted priority": `{"value":[{"@odata.type":"` + platType + `","id":"pn","windowsRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":true},"androidRestriction":{"platformBlocked":true}}]}`,
		} {
			snap := syncTenant(t, map[string]string{enrolPath: body}, nil)
			for _, id := range []string{"M365-INTUNE-PERSONAL-ENROL", "M365-INTUNE-ANDROID-DA"} {
				if f := finding(snap, id); f.Status != "not_assessed" {
					t.Errorf("%s / %s: got %s (%s), want not_assessed", name, id, f.Status, f.CurrentValue)
				}
			}
		}
	})

	t.Run("missing platform restriction or nil bool is not_assessed, and fail overrides unknown", func(t *testing.T) {
		missing := syncTenant(t, map[string]string{
			enrolPath: `{"value":[{"@odata.type":"` + platType + `","id":"def-p","priority":0,
				"windowsRestriction":{"platformBlocked":false},
				"macOSRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":true},
				"iosRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":true}}]}`,
		}, nil)
		if f := finding(missing, "M365-INTUNE-PERSONAL-ENROL"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "Windows") || !strings.Contains(f.CurrentValue, "Android Enterprise") {
			t.Errorf("missing fields: got %+v", f)
		}
		if f := finding(missing, "M365-INTUNE-ANDROID-DA"); f.Status != "not_assessed" {
			t.Errorf("missing androidRestriction: got %+v", f)
		}

		failAndUnknown := syncTenant(t, map[string]string{
			enrolPath: `{"value":[{"@odata.type":"` + platType + `","id":"def-p","priority":0,
				"windowsRestriction":{"platformBlocked":false,"personalDeviceEnrollmentBlocked":false},
				"macOSRestriction":{"platformBlocked":false}}]}`,
		}, nil)
		if f := finding(failAndUnknown, "M365-INTUNE-PERSONAL-ENROL"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "Windows") || !strings.Contains(f.CurrentValue, "macOS") {
			t.Errorf("fail overrides unknown: got %+v", f)
		}
	})

	t.Run("403 returns no_permission and keeps intune_settings independent", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			enrolPath:    "",
			settingsPath: `{"secureByDefault":true,"deviceComplianceCheckinThresholdDays":30}`,
		}, nil)
		if st := snap.Coverage[AreaIntuneEnrollment]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "DeviceManagementServiceConfig.Read.All") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		for _, id := range []string{"M365-INTUNE-PERSONAL-ENROL", "M365-INTUNE-ANDROID-DA"} {
			if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "DeviceManagementServiceConfig.Read.All") {
				t.Errorf("%s on 403: got %+v", id, f)
			}
		}
		if !snap.Covers(AreaIntuneSettings) || finding(snap, "M365-INTUNE-SECURE-BY-DEFAULT").Status != "pass" {
			t.Errorf("intune_settings should stay independent: %+v", snap.Coverage[AreaIntuneSettings])
		}
	})
}

func TestGroupSettingsChecks(t *testing.T) {
	const groupPath = graph1 + "groupSettings"
	const authzPath = graph1 + "policies/authorizationPolicy"

	t.Run("hardened settings pass all three checks", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			groupPath: `{"value":[
				{"id":"g1","displayName":"Group.Unified","templateId":"` + groupUnifiedTemplateID + `","values":[
					{"name":"EnableGroupCreation","value":"false"},
					{"name":"AllowToAddGuests","value":"false"}
				]},
				{"id":"p1","displayName":"Password Rule Settings","templateId":"` + passwordRuleSettingsTemplateID + `","values":[
					{"name":"EnableBannedPasswordCheck","value":"true"},
					{"name":"LockoutThreshold","value":"10"}
				]}
			]}`,
		}, nil)
		for _, id := range []string{"M365-ENTRA-GROUP-CREATION", "M365-ENTRA-GROUP-GUESTS", "M365-ENTRA-PASSWORD-PROTECTION"} {
			if f := finding(snap, id); f.Status != "pass" {
				t.Errorf("%s: got %s (%s), want pass", id, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("empty overrides fail all three checks using Microsoft defaults", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{groupPath: `{"value":[]}`}, nil)
		for _, id := range []string{"M365-ENTRA-GROUP-CREATION", "M365-ENTRA-GROUP-GUESTS", "M365-ENTRA-PASSWORD-PROTECTION"} {
			if f := finding(snap, id); f.Status != "fail" {
				t.Errorf("%s: got %s (%s), want fail", id, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("permissive explicit values fail all three checks", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			groupPath: `{"value":[
				{"id":"g1","templateId":"` + groupUnifiedTemplateID + `","values":[
					{"name":"EnableGroupCreation","value":"true"},
					{"name":"AllowToAddGuests","value":"true"}
				]},
				{"id":"p1","templateId":"` + passwordRuleSettingsTemplateID + `","values":[
					{"name":"EnableBannedPasswordCheck","value":"false"},
					{"name":"LockoutThreshold","value":"20"}
				]}
			]}`,
		}, nil)
		for _, id := range []string{"M365-ENTRA-GROUP-CREATION", "M365-ENTRA-GROUP-GUESTS", "M365-ENTRA-PASSWORD-PROTECTION"} {
			if f := finding(snap, id); f.Status != "fail" {
				t.Errorf("%s: got %s (%s), want fail", id, f.Status, f.CurrentValue)
			}
		}
	})

	t.Run("banned password enabled with lockout 15 fails", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			groupPath: `{"value":[{"id":"p1","templateId":"` + passwordRuleSettingsTemplateID + `","values":[
				{"name":"EnableBannedPasswordCheck","value":"true"},
				{"name":"LockoutThreshold","value":"15"}
			]}]}`,
		}, nil)
		f := finding(snap, "M365-ENTRA-PASSWORD-PROTECTION")
		if f.Status != "fail" || !strings.Contains(f.CurrentValue, "15") {
			t.Fatalf("expected fail mentioning 15, got %+v", f)
		}
	})

	t.Run("omitted lockout with banned passwords enabled passes using default 10", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			groupPath: `{"value":[{"id":"p1","templateId":"` + passwordRuleSettingsTemplateID + `","values":[
				{"name":"EnableBannedPasswordCheck","value":"true"}
			]}]}`,
		}, nil)
		if f := finding(snap, "M365-ENTRA-PASSWORD-PROTECTION"); f.Status != "pass" || !strings.Contains(f.CurrentValue, "default 10") {
			t.Fatalf("expected pass mentioning default 10, got %+v", f)
		}
	})

	t.Run("unrecognised values return not_assessed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			groupPath: `{"value":[
				{"id":"g1","templateId":"` + groupUnifiedTemplateID + `","values":[
					{"name":"EnableGroupCreation","value":"maybe"},
					{"name":"AllowToAddGuests","value":"sometimes"}
				]},
				{"id":"p1","templateId":"` + passwordRuleSettingsTemplateID + `","values":[
					{"name":"EnableBannedPasswordCheck","value":"unknown"},
					{"name":"LockoutThreshold","value":"abc"}
				]}
			]}`,
		}, nil)
		for _, id := range []string{"M365-ENTRA-GROUP-CREATION", "M365-ENTRA-GROUP-GUESTS", "M365-ENTRA-PASSWORD-PROTECTION"} {
			if f := finding(snap, id); f.Status != "not_assessed" {
				t.Errorf("%s: got %s (%s), want not_assessed", id, f.Status, f.CurrentValue)
			}
		}
		zeroLockout := syncTenant(t, map[string]string{
			groupPath: `{"value":[{"id":"p1","templateId":"` + passwordRuleSettingsTemplateID + `","values":[
				{"name":"EnableBannedPasswordCheck","value":"true"},
				{"name":"LockoutThreshold","value":"0"}
			]}]}`,
		}, nil)
		if f := finding(zeroLockout, "M365-ENTRA-PASSWORD-PROTECTION"); f.Status != "not_assessed" {
			t.Errorf("zero lockout: got %+v, want not_assessed", f)
		}
	})

	t.Run("403 returns no_permission and keeps entra_policies independent", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			groupPath: "",
			authzPath: `{"allowInvitesFrom":"none","guestUserRoleId":"` + guestRoleRestrictedID + `","defaultUserRolePermissions":{"allowedToCreateApps":false,"permissionGrantPoliciesAssigned":[]}}`,
		}, nil)
		if st := snap.Coverage[AreaGroupSettings]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "GroupSettings.Read.All") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		for _, id := range []string{"M365-ENTRA-GROUP-CREATION", "M365-ENTRA-GROUP-GUESTS", "M365-ENTRA-PASSWORD-PROTECTION"} {
			if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "GroupSettings.Read.All") {
				t.Errorf("%s on 403: got %+v", id, f)
			}
		}
		if !snap.Covers(AreaEntraPolicies) || finding(snap, "M365-ENTRA-USER-APP-REG").Status != "pass" {
			t.Errorf("entra_policies should remain independent: %+v", snap.Coverage[AreaEntraPolicies])
		}
	})
}

func TestLiveSyncSecurityIncidents(t *testing.T) {
	const incPath = graph1 + "security/incidents"

	t.Run("active, inProgress and awaitingAction high incidents fail while resolved and redirected are ignored", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			incPath: `{"value":[
				{"id":"inc-1","displayName":"Token theft campaign","severity":"high","status":"active","createdDateTime":"2026-12-28T01:00:00Z"},
				{"id":"inc-2","displayName":"Ransomware attempt","severity":"critical","status":"inProgress","createdDateTime":"2026-12-28T02:00:00Z"},
				{"id":"inc-3","displayName":"Awaiting triage malware","severity":"high","status":"awaitingAction","createdDateTime":"2026-12-28T00:30:00Z"},
				{"id":"inc-4","displayName":"Closed phishing","severity":"high","status":"resolved","createdDateTime":"2026-12-27T12:00:00Z"},
				{"id":"inc-5","displayName":"Merged alert","severity":"critical","status":"redirected","createdDateTime":"2026-12-27T11:00:00Z"},
				{"id":"inc-6","displayName":"Suspicious mailbox rule","severity":"medium","status":"active","createdDateTime":"2026-12-28T01:30:00Z"},
				{"id":"inc-7","displayName":"Low spam report","severity":"low","status":"active","createdDateTime":"2026-12-28T01:15:00Z"},
				{"id":"INC-1","displayName":"Duplicate token theft","severity":"high","status":"active","createdDateTime":"2026-12-28T01:00:00Z"}
			]}`,
		}, nil)
		if !snap.Covers(AreaSecurityIncidents) {
			t.Fatalf("expected %s ok, got %+v", AreaSecurityIncidents, snap.Coverage[AreaSecurityIncidents])
		}
		si := snap.SecurityIncidents
		if si.ActiveHighCount != 3 || si.ActiveMediumCount != 1 || si.ActiveLowInfoCount != 1 || len(si.ActiveIncidents) != 3 {
			t.Fatalf("unexpected summary: %+v", si)
		}
		if si.ActiveIncidents[0].ID != "inc-2" || si.ActiveIncidents[1].ID != "inc-1" {
			t.Errorf("expected critical first then newest high, got %+v", si.ActiveIncidents)
		}
		f := finding(snap, "M365-DEFENDER-XDR-INCIDENTS")
		if f.Status != "fail" || !strings.Contains(f.CurrentValue, "3 active High or Critical") || !strings.Contains(f.CurrentValue, "Ransomware attempt") || !strings.Contains(f.CurrentValue, "Token theft campaign") {
			t.Errorf("unexpected finding: %+v", f)
		}
	})

	t.Run("403 returns no_permission naming SecurityIncident.Read.All", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{incPath: ""}, nil)
		st := snap.Coverage[AreaSecurityIncidents]
		if st.Status != AreaNoPermission || !strings.Contains(st.Detail, "SecurityIncident.Read.All") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		if f := finding(snap, "M365-DEFENDER-XDR-INCIDENTS"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "SecurityIncident.Read.All") {
			t.Errorf("unexpected finding: %+v", f)
		}
	})

	t.Run("clean with only medium incident passes", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			incPath: `{"value":[{"id":"inc-10","displayName":"Medium anomaly","severity":"medium","status":"active"},{"id":"inc-11","displayName":"Resolved high","severity":"high","status":"resolved"}]}`,
		}, nil)
		f := finding(snap, "M365-DEFENDER-XDR-INCIDENTS")
		if f.Status != "pass" || !strings.Contains(f.CurrentValue, "1 open Medium incident") {
			t.Errorf("unexpected finding: %+v", f)
		}
	})

	t.Run("missing value array fails closed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{incPath: `{}`}, nil)
		if st := snap.Coverage[AreaSecurityIncidents]; st.Status != AreaFailed {
			t.Fatalf("expected failed coverage, got %+v", st)
		}
		if f := finding(snap, "M365-DEFENDER-XDR-INCIDENTS"); f.Status != "not_assessed" {
			t.Errorf("expected not_assessed, got %+v", f)
		}
	})

	t.Run("unknown severity or status becomes not_assessed", func(t *testing.T) {
		unkSev := syncTenant(t, map[string]string{
			incPath: `{"value":[{"id":"inc-20","displayName":"Mystery sev","severity":"unknownFutureValue","status":"active"}]}`,
		}, nil)
		if unkSev.SecurityIncidents.UnknownSeverityCount != 1 {
			t.Errorf("expected UnknownSeverityCount=1, got %+v", unkSev.SecurityIncidents)
		}
		if f := finding(unkSev, "M365-DEFENDER-XDR-INCIDENTS"); f.Status != "not_assessed" {
			t.Errorf("unknown severity: got %+v, want not_assessed", f)
		}
		unkStatus := syncTenant(t, map[string]string{
			incPath: `{"value":[{"id":"inc-21","displayName":"Mystery status","severity":"high","status":"unknownFutureValue"}]}`,
		}, nil)
		if unkStatus.SecurityIncidents.UnknownStatusCount != 1 {
			t.Errorf("expected UnknownStatusCount=1, got %+v", unkStatus.SecurityIncidents)
		}
		if f := finding(unkStatus, "M365-DEFENDER-XDR-INCIDENTS"); f.Status != "not_assessed" {
			t.Errorf("unknown status: got %+v, want not_assessed", f)
		}
	})

	t.Run("follows nextLink and rejects untrusted nextLink host", func(t *testing.T) {
		var srvURL string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == incPath && r.URL.Query().Get("page") == "":
				_, _ = w.Write([]byte(`{"value":[{"id":"inc-a","displayName":"First incident","severity":"medium","status":"active"}],"@odata.nextLink":"` + srvURL + incPath + `?page=2"}`))
			case r.URL.Path == incPath && r.URL.Query().Get("page") == "2":
				_, _ = w.Write([]byte(`{"value":[{"id":"inc-b","displayName":"Second page high","severity":"high","status":"active"}]}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer srv.Close()
		srvURL = srv.URL
		st, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		c := NewConnector(st, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: srv.URL, GraphBaseURL: srv.URL, DefenderBaseURL: srv.URL})
		snap, err := c.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if snap.SecurityIncidents.ActiveHighCount != 1 || snap.SecurityIncidents.ActiveMediumCount != 1 {
			t.Fatalf("pagination failed: %+v", snap.SecurityIncidents)
		}
		if f := finding(snap, "M365-DEFENDER-XDR-INCIDENTS"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "Second page high") {
			t.Errorf("unexpected finding after pagination: %+v", f)
		}

		evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == incPath:
				_, _ = w.Write([]byte(`{"value":[],"@odata.nextLink":"https://attacker.example/v1.0/security/incidents?page=2"}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer evilSrv.Close()
		st2, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st2.Close() }()
		c2 := NewConnector(st2, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: evilSrv.URL, GraphBaseURL: evilSrv.URL, DefenderBaseURL: evilSrv.URL})
		snap2, err := c2.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st := snap2.Coverage[AreaSecurityIncidents]; st.Status != AreaFailed || !strings.Contains(st.Detail, "different host") {
			t.Fatalf("expected untrusted nextLink rejection, got %+v", st)
		}
	})
}

func TestLiveSyncRiskyUsers(t *testing.T) {
	const riskyPath = graph1 + "identityProtection/riskyUsers"

	t.Run("confirmedCompromised and high atRisk fail while remediated, dismissed, confirmedSafe and none are ignored", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			riskyPath: `{"value":[
				{"id":"u-1","userPrincipalName":"alice@agency.gov.au","riskLevel":"high","riskState":"confirmedCompromised","riskLastUpdatedDateTime":"2026-12-28T01:00:00Z"},
				{"id":"u-2","userPrincipalName":"bob@agency.gov.au","riskLevel":"high","riskState":"atRisk","riskLastUpdatedDateTime":"2026-12-28T02:00:00Z"},
				{"id":"u-3","userPrincipalName":"carol@agency.gov.au","riskLevel":"medium","riskState":"atRisk"},
				{"id":"u-4","userPrincipalName":"dave@agency.gov.au","riskLevel":"low","riskState":"atRisk"},
				{"id":"u-5","userPrincipalName":"eve@agency.gov.au","riskLevel":"high","riskState":"remediated"},
				{"id":"u-6","userPrincipalName":"frank@agency.gov.au","riskLevel":"high","riskState":"dismissed"},
				{"id":"u-7","userPrincipalName":"grace@agency.gov.au","riskLevel":"none","riskState":"confirmedSafe"},
				{"id":"u-8","userPrincipalName":"heidi@agency.gov.au","riskLevel":"none","riskState":"none"},
				{"id":"U-1","userPrincipalName":"alice@agency.gov.au","riskLevel":"high","riskState":"confirmedCompromised"}
			]}`,
		}, nil)
		if !snap.Covers(AreaRiskyUsers) {
			t.Fatalf("expected %s ok, got %+v", AreaRiskyUsers, snap.Coverage[AreaRiskyUsers])
		}
		ru := snap.RiskyUsers
		if ru.ConfirmedCompromisedCount != 1 || ru.HighRiskCount != 1 || ru.MediumRiskCount != 1 || ru.LowRiskCount != 1 || len(ru.Users) != 2 {
			t.Fatalf("unexpected summary: %+v", ru)
		}
		if ru.Users[0].ID != "u-1" || ru.Users[1].ID != "u-2" {
			t.Errorf("expected confirmedCompromised before high atRisk, got %+v", ru.Users)
		}
		f := finding(snap, "M365-ENTRA-RISKY-USERS")
		if f.Status != "fail" || !strings.Contains(f.CurrentValue, "alice@agency.gov.au") || !strings.Contains(f.CurrentValue, "bob@agency.gov.au") {
			t.Errorf("unexpected finding: %+v", f)
		}
	})

	t.Run("403 returns no_permission naming IdentityRiskyUser.Read.All", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{riskyPath: ""}, nil)
		st := snap.Coverage[AreaRiskyUsers]
		if st.Status != AreaNoPermission || !strings.Contains(st.Detail, "IdentityRiskyUser.Read.All") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		if f := finding(snap, "M365-ENTRA-RISKY-USERS"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "IdentityRiskyUser.Read.All") {
			t.Errorf("unexpected finding: %+v", f)
		}
	})

	t.Run("clean with only medium risky user passes", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			riskyPath: `{"value":[{"id":"u-10","userPrincipalName":"med@agency.gov.au","riskLevel":"medium","riskState":"atRisk"},{"id":"u-11","userPrincipalName":"old@agency.gov.au","riskLevel":"high","riskState":"remediated"}]}`,
		}, nil)
		f := finding(snap, "M365-ENTRA-RISKY-USERS")
		if f.Status != "pass" || !strings.Contains(f.CurrentValue, "1 medium-risk user") {
			t.Errorf("unexpected finding: %+v", f)
		}
	})

	t.Run("missing value array fails closed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{riskyPath: `{}`}, nil)
		if st := snap.Coverage[AreaRiskyUsers]; st.Status != AreaFailed {
			t.Fatalf("expected failed coverage, got %+v", st)
		}
		if f := finding(snap, "M365-ENTRA-RISKY-USERS"); f.Status != "not_assessed" {
			t.Errorf("expected not_assessed, got %+v", f)
		}
	})

	t.Run("hidden risk level or unknown risk state becomes not_assessed", func(t *testing.T) {
		hidden := syncTenant(t, map[string]string{
			riskyPath: `{"value":[{"id":"u-20","userPrincipalName":"h@agency.gov.au","riskLevel":"hidden","riskState":"atRisk"}]}`,
		}, nil)
		if hidden.RiskyUsers.UnknownRiskCount != 1 {
			t.Errorf("expected UnknownRiskCount=1, got %+v", hidden.RiskyUsers)
		}
		if f := finding(hidden, "M365-ENTRA-RISKY-USERS"); f.Status != "not_assessed" {
			t.Errorf("hidden risk level: got %+v, want not_assessed", f)
		}
		unkState := syncTenant(t, map[string]string{
			riskyPath: `{"value":[{"id":"u-21","userPrincipalName":"s@agency.gov.au","riskLevel":"high","riskState":"unknownFutureValue"}]}`,
		}, nil)
		if unkState.RiskyUsers.UnknownStateCount != 1 {
			t.Errorf("expected UnknownStateCount=1, got %+v", unkState.RiskyUsers)
		}
		if f := finding(unkState, "M365-ENTRA-RISKY-USERS"); f.Status != "not_assessed" {
			t.Errorf("unknown risk state: got %+v, want not_assessed", f)
		}
	})

	t.Run("follows nextLink and rejects untrusted nextLink host", func(t *testing.T) {
		var srvURL string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == riskyPath && r.URL.Query().Get("page") == "":
				_, _ = w.Write([]byte(`{"value":[{"id":"u-a","userPrincipalName":"a@agency.gov.au","riskLevel":"medium","riskState":"atRisk"}],"@odata.nextLink":"` + srvURL + riskyPath + `?page=2"}`))
			case r.URL.Path == riskyPath && r.URL.Query().Get("page") == "2":
				_, _ = w.Write([]byte(`{"value":[{"id":"u-b","userPrincipalName":"b@agency.gov.au","riskLevel":"high","riskState":"atRisk"}]}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer srv.Close()
		srvURL = srv.URL
		st, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		c := NewConnector(st, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: srv.URL, GraphBaseURL: srv.URL, DefenderBaseURL: srv.URL})
		snap, err := c.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if snap.RiskyUsers.HighRiskCount != 1 || snap.RiskyUsers.MediumRiskCount != 1 {
			t.Fatalf("pagination failed: %+v", snap.RiskyUsers)
		}

		evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == riskyPath:
				_, _ = w.Write([]byte(`{"value":[],"@odata.nextLink":"https://attacker.example/v1.0/identityProtection/riskyUsers?page=2"}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer evilSrv.Close()
		st2, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st2.Close() }()
		c2 := NewConnector(st2, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: evilSrv.URL, GraphBaseURL: evilSrv.URL, DefenderBaseURL: evilSrv.URL})
		snap2, err := c2.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st := snap2.Coverage[AreaRiskyUsers]; st.Status != AreaFailed || !strings.Contains(st.Detail, "different host") {
			t.Fatalf("expected untrusted nextLink rejection, got %+v", st)
		}
	})
}

func TestLiveSyncRiskyWorkloads(t *testing.T) {
	const riskyPath = graph1 + "identityProtection/riskyServicePrincipals"

	t.Run("confirmedCompromised and high atRisk fail while remediated, dismissed, confirmedSafe and none are ignored", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			riskyPath: `{"value":[
				{"id":"sp-1","appId":"app-1","displayName":"Payroll Sync","riskLevel":"high","riskState":"confirmedCompromised","riskLastUpdatedDateTime":"2026-12-28T01:00:00Z"},
				{"id":"sp-2","appId":"app-2","displayName":"Billing Bot","riskLevel":"high","riskState":"atRisk","riskLastUpdatedDateTime":"2026-12-28T02:00:00Z"},
				{"id":"sp-3","displayName":"Medium App","riskLevel":"medium","riskState":"atRisk"},
				{"id":"sp-4","displayName":"Low App","riskLevel":"low","riskState":"atRisk"},
				{"id":"sp-5","displayName":"Fixed App","riskLevel":"high","riskState":"remediated"},
				{"id":"sp-6","displayName":"Dismissed App","riskLevel":"high","riskState":"dismissed"},
				{"id":"sp-7","displayName":"Safe App","riskLevel":"none","riskState":"confirmedSafe"},
				{"id":"sp-8","displayName":"None App","riskLevel":"none","riskState":"none"},
				{"id":"SP-1","appId":"app-1","displayName":"Duplicate Payroll Sync","riskLevel":"high","riskState":"confirmedCompromised"}
			]}`,
		}, nil)
		if !snap.Covers(AreaRiskyWorkloads) {
			t.Fatalf("expected %s ok, got %+v", AreaRiskyWorkloads, snap.Coverage[AreaRiskyWorkloads])
		}
		rw := snap.RiskyWorkloads
		if rw.ConfirmedCompromisedCount != 1 || rw.HighRiskCount != 1 || rw.MediumRiskCount != 1 || rw.LowRiskCount != 1 || len(rw.Workloads) != 2 {
			t.Fatalf("unexpected summary: %+v", rw)
		}
		if rw.Workloads[0].ID != "sp-1" || rw.Workloads[1].ID != "sp-2" {
			t.Errorf("expected confirmedCompromised before high atRisk, got %+v", rw.Workloads)
		}
		f := finding(snap, "M365-ENTRA-RISKY-WORKLOADS")
		if f.Status != "fail" || !strings.Contains(f.CurrentValue, "Payroll Sync") || !strings.Contains(f.CurrentValue, "Billing Bot") {
			t.Errorf("unexpected finding: %+v", f)
		}
	})

	t.Run("403 returns no_permission naming IdentityRiskyServicePrincipal.Read.All", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{riskyPath: ""}, nil)
		st := snap.Coverage[AreaRiskyWorkloads]
		if st.Status != AreaNoPermission || !strings.Contains(st.Detail, "IdentityRiskyServicePrincipal.Read.All") {
			t.Fatalf("unexpected coverage: %+v", st)
		}
		if f := finding(snap, "M365-ENTRA-RISKY-WORKLOADS"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "IdentityRiskyServicePrincipal.Read.All") {
			t.Errorf("unexpected finding: %+v", f)
		}
	})

	t.Run("clean with only medium risky workload passes", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			riskyPath: `{"value":[{"id":"sp-10","displayName":"Med App","riskLevel":"medium","riskState":"atRisk"},{"id":"sp-11","displayName":"Old App","riskLevel":"high","riskState":"remediated"}]}`,
		}, nil)
		f := finding(snap, "M365-ENTRA-RISKY-WORKLOADS")
		if f.Status != "pass" || !strings.Contains(f.CurrentValue, "1 medium-risk workload identity") {
			t.Errorf("unexpected finding: %+v", f)
		}
	})

	t.Run("missing value array fails closed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{riskyPath: `{}`}, nil)
		if st := snap.Coverage[AreaRiskyWorkloads]; st.Status != AreaFailed {
			t.Fatalf("expected failed coverage, got %+v", st)
		}
		if f := finding(snap, "M365-ENTRA-RISKY-WORKLOADS"); f.Status != "not_assessed" {
			t.Errorf("expected not_assessed, got %+v", f)
		}
	})

	t.Run("hidden risk level or unknown risk state becomes not_assessed", func(t *testing.T) {
		hidden := syncTenant(t, map[string]string{
			riskyPath: `{"value":[{"id":"sp-20","displayName":"Hidden App","riskLevel":"hidden","riskState":"atRisk"}]}`,
		}, nil)
		if hidden.RiskyWorkloads.UnknownRiskCount != 1 {
			t.Errorf("expected UnknownRiskCount=1, got %+v", hidden.RiskyWorkloads)
		}
		if f := finding(hidden, "M365-ENTRA-RISKY-WORKLOADS"); f.Status != "not_assessed" {
			t.Errorf("hidden risk level: got %+v, want not_assessed", f)
		}
		unkState := syncTenant(t, map[string]string{
			riskyPath: `{"value":[{"id":"sp-21","displayName":"Mystery App","riskLevel":"high","riskState":"unknownFutureValue"}]}`,
		}, nil)
		if unkState.RiskyWorkloads.UnknownStateCount != 1 {
			t.Errorf("expected UnknownStateCount=1, got %+v", unkState.RiskyWorkloads)
		}
		if f := finding(unkState, "M365-ENTRA-RISKY-WORKLOADS"); f.Status != "not_assessed" {
			t.Errorf("unknown risk state: got %+v, want not_assessed", f)
		}
	})

	t.Run("follows nextLink and rejects untrusted nextLink host", func(t *testing.T) {
		var srvURL string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == riskyPath && r.URL.Query().Get("page") == "":
				_, _ = w.Write([]byte(`{"value":[{"id":"sp-a","displayName":"App A","riskLevel":"medium","riskState":"atRisk"}],"@odata.nextLink":"` + srvURL + riskyPath + `?page=2"}`))
			case r.URL.Path == riskyPath && r.URL.Query().Get("page") == "2":
				_, _ = w.Write([]byte(`{"value":[{"id":"sp-b","displayName":"App B","riskLevel":"high","riskState":"atRisk"}]}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer srv.Close()
		srvURL = srv.URL
		st, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		c := NewConnector(st, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: srv.URL, GraphBaseURL: srv.URL, DefenderBaseURL: srv.URL})
		snap, err := c.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if snap.RiskyWorkloads.HighRiskCount != 1 || snap.RiskyWorkloads.MediumRiskCount != 1 {
			t.Fatalf("pagination failed: %+v", snap.RiskyWorkloads)
		}

		evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == riskyPath:
				_, _ = w.Write([]byte(`{"value":[],"@odata.nextLink":"https://attacker.example/v1.0/identityProtection/riskyServicePrincipals?page=2"}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer evilSrv.Close()
		st2, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st2.Close() }()
		c2 := NewConnector(st2, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: evilSrv.URL, GraphBaseURL: evilSrv.URL, DefenderBaseURL: evilSrv.URL})
		snap2, err := c2.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st := snap2.Coverage[AreaRiskyWorkloads]; st.Status != AreaFailed || !strings.Contains(st.Detail, "different host") {
			t.Fatalf("expected untrusted nextLink rejection, got %+v", st)
		}
	})
}

func TestLiveSyncTokenPoliciesAndAuthFlows(t *testing.T) {
	const tokPath = graph1 + "policies/tokenLifetimePolicies"
	const flowsPath = graph1 + "policies/authenticationFlowsPolicy"

	t.Run("long-lived hh:mm:ss and d.hh:mm:ss fail while short policy passes", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			tokPath: `{"value":[
				{"id":"tp-1","displayName":"Short Policy","isOrganizationDefault":false,"definition":["{\"TokenLifetimePolicy\":{\"Version\":1,\"AccessTokenLifetime\":\"00:45:00\"}}"]},
				{"id":"tp-2","displayName":"Long Hours","isOrganizationDefault":true,"definition":["{\"TokenLifetimePolicy\":{\"Version\":1,\"AccessTokenLifetime\":\"08:00:00\"}}"]},
				{"id":"tp-3","displayName":"Long Days","isOrganizationDefault":false,"definition":["{\"TokenLifetimePolicy\":{\"Version\":1,\"AccessTokenLifetime\":\"1.00:00:00\"}}"]},
				{"id":"TP-2","displayName":"Dup Long Hours","definition":["{\"TokenLifetimePolicy\":{\"Version\":1,\"AccessTokenLifetime\":\"08:00:00\"}}"]}
			]}`,
			flowsPath: `{"selfServiceSignUp":{"isEnabled":false}}`,
		}, nil)
		if !snap.Covers(AreaTokenPolicies) || !snap.Covers(AreaAuthFlows) {
			t.Fatalf("expected both areas ok, got tok=%+v flows=%+v", snap.Coverage[AreaTokenPolicies], snap.Coverage[AreaAuthFlows])
		}
		if snap.TokenPolicies.TotalPolicies != 3 || len(snap.TokenPolicies.LongLivedPolicies) != 2 || len(snap.TokenPolicies.UnknownPolicies) != 0 {
			t.Fatalf("unexpected token summary: %+v", snap.TokenPolicies)
		}
		fTok := finding(snap, "M365-ENTRA-TOKEN-LIFETIME")
		if fTok.Status != "fail" || !strings.Contains(fTok.CurrentValue, "Long Hours (org default) (08:00:00)") || !strings.Contains(fTok.CurrentValue, "Long Days (1.00:00:00)") {
			t.Errorf("unexpected token finding: %+v", fTok)
		}
		fFlows := finding(snap, "M365-ENTRA-EXT-SELFSERVICE")
		if fFlows.Status != "pass" {
			t.Errorf("unexpected auth flows finding: %+v", fFlows)
		}
	})

	t.Run("exact 1 hour and empty policies pass while auth flows enabled fails", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			tokPath:   `{"value":[{"id":"tp-ok","displayName":"Default Hour","definition":["{\"TokenLifetimePolicy\":{\"Version\":1,\"AccessTokenLifetime\":\"01:00:00\"}}"]}]}`,
			flowsPath: `{"selfServiceSignUp":{"isEnabled":true}}`,
		}, nil)
		if f := finding(snap, "M365-ENTRA-TOKEN-LIFETIME"); f.Status != "pass" {
			t.Errorf("expected pass for 01:00:00, got %+v", f)
		}
		if f := finding(snap, "M365-ENTRA-EXT-SELFSERVICE"); f.Status != "fail" {
			t.Errorf("expected fail when enabled, got %+v", f)
		}
		empty := syncTenant(t, map[string]string{
			tokPath: `{"value":[]}`,
		}, nil)
		if f := finding(empty, "M365-ENTRA-TOKEN-LIFETIME"); f.Status != "pass" || !strings.Contains(f.CurrentValue, "No custom token lifetime policies") {
			t.Errorf("expected pass for empty list, got %+v", f)
		}
	})

	t.Run("malformed json, bad timespan, empty definition and missing auth flow flag fail closed", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			tokPath: `{"value":[
				{"id":"tp-badjson","displayName":"Bad JSON","definition":["{not json"]},
				{"id":"tp-badts","displayName":"Bad Span","definition":["{\"TokenLifetimePolicy\":{\"Version\":1,\"AccessTokenLifetime\":\"25:00:00\"}}"]},
				{"id":"tp-empty","displayName":"Empty Def","definition":[]}
			]}`,
			flowsPath: `{}`,
		}, nil)
		if len(snap.TokenPolicies.UnknownPolicies) != 3 {
			t.Fatalf("expected 3 unknown policies, got %+v", snap.TokenPolicies)
		}
		if f := finding(snap, "M365-ENTRA-TOKEN-LIFETIME"); f.Status != "not_assessed" {
			t.Errorf("expected not_assessed for malformed policies, got %+v", f)
		}
		if f := finding(snap, "M365-ENTRA-EXT-SELFSERVICE"); f.Status != "not_assessed" {
			t.Errorf("expected not_assessed when isEnabled missing, got %+v", f)
		}
	})

	t.Run("403 returns no_permission naming Policy.Read.All", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{tokPath: "", flowsPath: ""}, nil)
		for _, area := range []string{AreaTokenPolicies, AreaAuthFlows} {
			st := snap.Coverage[area]
			if st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Policy.Read.All") {
				t.Errorf("%s coverage = %+v, want no_permission with Policy.Read.All", area, st)
			}
		}
		if f := finding(snap, "M365-ENTRA-TOKEN-LIFETIME"); f.Status != "not_assessed" {
			t.Errorf("expected not_assessed, got %+v", f)
		}
		if f := finding(snap, "M365-ENTRA-EXT-SELFSERVICE"); f.Status != "not_assessed" {
			t.Errorf("expected not_assessed, got %+v", f)
		}
	})

	t.Run("follows nextLink and rejects untrusted nextLink host", func(t *testing.T) {
		var srvURL string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == tokPath && r.URL.Query().Get("page") == "":
				_, _ = w.Write([]byte(`{"value":[{"id":"tp-a","displayName":"A","definition":["{\"TokenLifetimePolicy\":{\"Version\":1,\"AccessTokenLifetime\":\"00:30:00\"}}"]}],"@odata.nextLink":"` + srvURL + tokPath + `?page=2"}`))
			case r.URL.Path == tokPath && r.URL.Query().Get("page") == "2":
				_, _ = w.Write([]byte(`{"value":[{"id":"tp-b","displayName":"B","definition":["{\"TokenLifetimePolicy\":{\"Version\":1,\"AccessTokenLifetime\":\"02:00:00\"}}"]}]}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer srv.Close()
		srvURL = srv.URL
		st, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		c := NewConnector(st, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: srv.URL, GraphBaseURL: srv.URL, DefenderBaseURL: srv.URL})
		snap, err := c.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if snap.TokenPolicies.TotalPolicies != 2 || len(snap.TokenPolicies.LongLivedPolicies) != 1 {
			t.Fatalf("pagination failed: %+v", snap.TokenPolicies)
		}

		evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == tokPath:
				_, _ = w.Write([]byte(`{"value":[],"@odata.nextLink":"https://attacker.example/v1.0/policies/tokenLifetimePolicies?page=2"}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer evilSrv.Close()
		st2, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st2.Close() }()
		c2 := NewConnector(st2, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: evilSrv.URL, GraphBaseURL: evilSrv.URL, DefenderBaseURL: evilSrv.URL})
		snap2, err := c2.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st := snap2.Coverage[AreaTokenPolicies]; st.Status != AreaFailed || !strings.Contains(st.Detail, "different host") {
			t.Fatalf("expected untrusted nextLink rejection, got %+v", st)
		}
	})
}

func TestLiveSyncCrossTenantPartners(t *testing.T) {
	const partnersPath = graph1 + "policies/crossTenantAccessPolicy/partners"

	t.Run("flags inbound trust claims and auto-consent while ignoring nil or false overrides", func(t *testing.T) {
		snap := syncTenant(t, map[string]string{
			partnersPath: `{"value":[
				{"tenantId":"partner-a","inboundTrust":{"isMfaAccepted":true,"isCompliantNetworkAccepted":true},"automaticUserConsentSettings":{"inboundAllowed":false}},
				{"tenantId":"partner-b","inboundTrust":{"isMfaAccepted":false,"isCompliantDeviceAccepted":false},"automaticUserConsentSettings":{"inboundAllowed":true}},
				{"tenantId":"partner-c"},
				{"tenantId":"PARTNER-A","inboundTrust":{"isMfaAccepted":true}}
			]}`,
		}, nil)
		if !snap.Covers(AreaCrossTenantPartners) {
			t.Fatalf("expected %s ok, got %+v", AreaCrossTenantPartners, snap.Coverage[AreaCrossTenantPartners])
		}
		cp := snap.CrossTenantPartners
		if cp.TotalPartners != 3 || len(cp.InboundTrustPartners) != 1 || len(cp.AutoConsentPartners) != 1 {
			t.Fatalf("unexpected summary: %+v", cp)
		}
		fTrust := finding(snap, "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST")
		if fTrust.Status != "fail" || !strings.Contains(fTrust.CurrentValue, "partner-a (MFA, compliant network)") {
			t.Errorf("unexpected trust finding: %+v", fTrust)
		}
		fAuto := finding(snap, "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT")
		if fAuto.Status != "fail" || !strings.Contains(fAuto.CurrentValue, "partner-b") {
			t.Errorf("unexpected auto-consent finding: %+v", fAuto)
		}
	})

	t.Run("clean partners and empty list pass", func(t *testing.T) {
		clean := syncTenant(t, map[string]string{
			partnersPath: `{"value":[{"tenantId":"partner-ok","inboundTrust":{"isMfaAccepted":false},"automaticUserConsentSettings":{"inboundAllowed":false}}]}`,
		}, nil)
		if f := finding(clean, "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST"); f.Status != "pass" {
			t.Errorf("expected trust pass, got %+v", f)
		}
		if f := finding(clean, "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT"); f.Status != "pass" {
			t.Errorf("expected auto-consent pass, got %+v", f)
		}
		empty := syncTenant(t, map[string]string{partnersPath: `{"value":[]}`}, nil)
		if f := finding(empty, "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST"); f.Status != "pass" || !strings.Contains(f.CurrentValue, "No cross-tenant partner overrides") {
			t.Errorf("expected empty trust pass, got %+v", f)
		}
	})

	t.Run("missing value array fails closed and 403 names Policy.Read.All", func(t *testing.T) {
		bad := syncTenant(t, map[string]string{partnersPath: `{}`}, nil)
		if st := bad.Coverage[AreaCrossTenantPartners]; st.Status != AreaFailed {
			t.Fatalf("expected failed coverage, got %+v", st)
		}
		if f := finding(bad, "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST"); f.Status != "not_assessed" {
			t.Errorf("expected not_assessed, got %+v", f)
		}
		denied := syncTenant(t, map[string]string{partnersPath: ""}, nil)
		if st := denied.Coverage[AreaCrossTenantPartners]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Policy.Read.All") {
			t.Fatalf("expected no_permission with Policy.Read.All, got %+v", st)
		}
	})

	t.Run("follows nextLink and rejects untrusted nextLink host", func(t *testing.T) {
		var srvURL string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == partnersPath && r.URL.Query().Get("page") == "":
				_, _ = w.Write([]byte(`{"value":[{"tenantId":"p-1"}],"@odata.nextLink":"` + srvURL + partnersPath + `?page=2"}`))
			case r.URL.Path == partnersPath && r.URL.Query().Get("page") == "2":
				_, _ = w.Write([]byte(`{"value":[{"tenantId":"p-2","inboundTrust":{"isHybridAzureADJoinedDeviceAccepted":true}}]}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer srv.Close()
		srvURL = srv.URL
		st, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		c := NewConnector(st, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: srv.URL, GraphBaseURL: srv.URL, DefenderBaseURL: srv.URL})
		snap, err := c.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if snap.CrossTenantPartners.TotalPartners != 2 || len(snap.CrossTenantPartners.InboundTrustPartners) != 1 {
			t.Fatalf("pagination failed: %+v", snap.CrossTenantPartners)
		}

		evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == partnersPath:
				_, _ = w.Write([]byte(`{"value":[],"@odata.nextLink":"https://attacker.example/v1.0/policies/crossTenantAccessPolicy/partners?page=2"}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer evilSrv.Close()
		st2, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st2.Close() }()
		c2 := NewConnector(st2, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: evilSrv.URL, GraphBaseURL: evilSrv.URL, DefenderBaseURL: evilSrv.URL})
		snap2, err := c2.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st := snap2.Coverage[AreaCrossTenantPartners]; st.Status != AreaFailed || !strings.Contains(st.Detail, "different host") {
			t.Fatalf("expected untrusted nextLink rejection, got %+v", st)
		}
	})
}

func TestSystemPreferredMFAAndTAPPolicyFailClosed(t *testing.T) {
	const authPath = graph1 + "policies/authenticationMethodsPolicy"

	sysPrefCases := []struct {
		name, body, want, has string
	}{
		{"enabled all_users passes", `{"systemCredentialPreferences":{"state":"enabled","includeTargets":[{"id":"all_users","targetType":"group"}],"excludeTargets":[]}}`, "pass", "explicitly enabled for all users"},
		{"enabled all_users with zero UUID exclusion passes", `{"systemCredentialPreferences":{"state":"enabled","includeTargets":[{"id":"all_users","targetType":"group"}],"excludeTargets":[{"id":"00000000-0000-0000-0000-000000000000","targetType":"group"}]}}`, "pass", ""},
		{"enabled with group exclusion fails", `{"systemCredentialPreferences":{"state":"enabled","includeTargets":[{"id":"all_users","targetType":"group"}],"excludeTargets":[{"id":"grp-1","targetType":"group"}]}}`, "fail", "1 group"},
		{"enabled not all_users fails", `{"systemCredentialPreferences":{"state":"enabled","includeTargets":[{"id":"grp-1","targetType":"group"}],"excludeTargets":[]}}`, "fail", "does not target all users"},
		{"enabled missing includeTargets is not_assessed", `{"systemCredentialPreferences":{"state":"enabled"}}`, "not_assessed", "includeTargets"},
		{"disabled fails", `{"systemCredentialPreferences":{"state":"disabled"}}`, "fail", "disabled"},
		{"default is not_assessed", `{"systemCredentialPreferences":{"state":"default"}}`, "not_assessed", "Microsoft-managed default"},
		{"unrecognised is not_assessed", `{"systemCredentialPreferences":{"state":"futureMode"}}`, "not_assessed", "unrecognised"},
		{"missing is not_assessed", `{}`, "not_assessed", "did not return"},
	}
	for _, tc := range sysPrefCases {
		t.Run("systemPreferred/"+tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{authPath: tc.body}, nil)
			f := finding(snap, "M365-ENTRA-SYSTEM-PREFERRED-MFA")
			if f.Status != tc.want || (tc.has != "" && !strings.Contains(f.CurrentValue, tc.has)) {
				t.Errorf("%s: got %s (%s), want %s containing %q", tc.name, f.Status, f.CurrentValue, tc.want, tc.has)
			}
		})
	}

	tapCases := []struct {
		name, body, want, has string
	}{
		{"disabled passes", `{"authenticationMethodConfigurations":[{"id":"TemporaryAccessPass","state":"disabled"}]}`, "pass", "disabled"},
		{"enabled one-time 60m passes", `{"authenticationMethodConfigurations":[{"id":"TemporaryAccessPass","state":"enabled","isUsableOnce":true,"maximumLifetimeInMinutes":60}]}`, "pass", "60 minutes"},
		{"enabled one-time 480m passes", `{"authenticationMethodConfigurations":[{"id":"TemporaryAccessPass","state":"enabled","isUsableOnce":true,"maximumLifetimeInMinutes":480}]}`, "pass", "480 minutes"},
		{"enabled reusable fails", `{"authenticationMethodConfigurations":[{"id":"TemporaryAccessPass","state":"enabled","isUsableOnce":false,"maximumLifetimeInMinutes":60}]}`, "fail", "multiple uses"},
		{"enabled over 480m fails", `{"authenticationMethodConfigurations":[{"id":"TemporaryAccessPass","state":"enabled","isUsableOnce":true,"maximumLifetimeInMinutes":720}]}`, "fail", "720 minutes"},
		{"reusable beats missing max lifetime", `{"authenticationMethodConfigurations":[{"id":"TemporaryAccessPass","state":"enabled","isUsableOnce":false}]}`, "fail", "multiple uses"},
		{"enabled missing fields is not_assessed", `{"authenticationMethodConfigurations":[{"id":"TemporaryAccessPass","state":"enabled"}]}`, "not_assessed", "complete one-time use"},
		{"unrecognised state is not_assessed", `{"authenticationMethodConfigurations":[{"id":"TemporaryAccessPass","state":"custom"}]}`, "not_assessed", "unrecognised"},
		{"missing TAP config is not_assessed", `{"authenticationMethodConfigurations":[]}`, "not_assessed", "did not return"},
	}
	for _, tc := range tapCases {
		t.Run("tap/"+tc.name, func(t *testing.T) {
			snap := syncTenant(t, map[string]string{authPath: tc.body}, nil)
			f := finding(snap, "M365-ENTRA-TAP-POLICY")
			if f.Status != tc.want || (tc.has != "" && !strings.Contains(f.CurrentValue, tc.has)) {
				t.Errorf("%s: got %s (%s), want %s containing %q", tc.name, f.Status, f.CurrentValue, tc.want, tc.has)
			}
		})
	}
}

func TestLiveSyncIdleTimeoutAndIntuneDeviceLimit(t *testing.T) {
	const (
		idlePath  = graph1 + "policies/activityBasedTimeoutPolicies"
		enrolPath = graph1 + "deviceManagement/deviceEnrollmentConfigurations"
	)

	t.Run("idle timeout rules fail closed", func(t *testing.T) {
		for _, tc := range []struct {
			name, body, want, has string
		}{
			{"1 hour passes", `{"value":[{"id":"it-1","displayName":"Default Timeout","isOrganizationDefault":true,"definition":["{\"ActivityBasedTimeoutPolicy\":{\"Version\":1,\"ApplicationPolicies\":[{\"ApplicationId\":\"default\",\"WebSessionIdleTimeout\":\"01:00:00\"}]}}"]}]}`, "pass", "60 minutes"},
			{"3 hours passes", `{"value":[{"id":"it-2","displayName":"Default Timeout","isOrganizationDefault":true,"definition":["{\"ActivityBasedTimeoutPolicy\":{\"Version\":1,\"ApplicationPolicies\":[{\"ApplicationId\":\"default\",\"WebSessionIdleTimeout\":\"03:00:00\"}]}}"]}]}`, "pass", "180 minutes"},
			{"3 hours 1 second fails", `{"value":[{"id":"it-3","displayName":"Long Timeout","isOrganizationDefault":true,"definition":["{\"ActivityBasedTimeoutPolicy\":{\"Version\":1,\"ApplicationPolicies\":[{\"ApplicationId\":\"default\",\"WebSessionIdleTimeout\":\"03:00:01\"}]}}"]}]}`, "fail", "181 minutes"},
			{"empty list fails", `{"value":[]}`, "fail", "No organisation-default"},
			{"malformed JSON is not_assessed", `{"value":[{"id":"it-bad","displayName":"Bad Timeout","isOrganizationDefault":true,"definition":["{bad json"]}]}`, "not_assessed", "Bad Timeout"},
			{"bad timespan is not_assessed", `{"value":[{"id":"it-ts","displayName":"Bad Span","isOrganizationDefault":true,"definition":["{\"ActivityBasedTimeoutPolicy\":{\"Version\":1,\"ApplicationPolicies\":[{\"ApplicationId\":\"default\",\"WebSessionIdleTimeout\":\"nope\"}]}}"]}]}`, "not_assessed", "Bad Span"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				snap := syncTenant(t, map[string]string{idlePath: tc.body}, nil)
				f := finding(snap, "M365-ENTRA-IDLE-TIMEOUT")
				if f.Status != tc.want || (tc.has != "" && !strings.Contains(f.CurrentValue, tc.has)) {
					t.Errorf("%s: got %s (%s), want %s containing %q", tc.name, f.Status, f.CurrentValue, tc.want, tc.has)
				}
			})
		}

		missingVal := syncTenant(t, map[string]string{idlePath: `{}`}, nil)
		if st := missingVal.Coverage[AreaIdleTimeout]; st.Status != AreaFailed {
			t.Errorf("missing value: expected AreaFailed, got %+v", st)
		}

		denied := syncTenant(t, map[string]string{idlePath: ""}, nil)
		if st := denied.Coverage[AreaIdleTimeout]; st.Status != AreaNoPermission || !strings.Contains(st.Detail, "Policy.Read.All") {
			t.Errorf("403: expected AreaNoPermission citing Policy.Read.All, got %+v", st)
		}
	})

	t.Run("idle timeout pagination and untrusted nextLink", func(t *testing.T) {
		var srvURL string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == idlePath && r.URL.Query().Get("page") == "":
				_, _ = w.Write([]byte(`{"value":[{"id":"it-1","displayName":"P1","isOrganizationDefault":true,"definition":["{\"ActivityBasedTimeoutPolicy\":{\"Version\":1,\"ApplicationPolicies\":[{\"ApplicationId\":\"default\",\"WebSessionIdleTimeout\":\"01:00:00\"}]}}"]}],"@odata.nextLink":"` + srvURL + idlePath + `?page=2"}`))
			case r.URL.Path == idlePath && r.URL.Query().Get("page") == "2":
				_, _ = w.Write([]byte(`{"value":[{"id":"IT-1","displayName":"Dup","isOrganizationDefault":true,"definition":["{\"ActivityBasedTimeoutPolicy\":{\"Version\":1,\"ApplicationPolicies\":[{\"ApplicationId\":\"default\",\"WebSessionIdleTimeout\":\"01:00:00\"}]}}"]},{"id":"it-2","displayName":"Longer","isOrganizationDefault":true,"definition":["{\"ActivityBasedTimeoutPolicy\":{\"Version\":1,\"ApplicationPolicies\":[{\"ApplicationId\":\"default\",\"WebSessionIdleTimeout\":\"04:00:00\"}]}}"]}]}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer srv.Close()
		srvURL = srv.URL
		st, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st.Close() }()
		c := NewConnector(st, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: srv.URL, GraphBaseURL: srv.URL, DefenderBaseURL: srv.URL})
		snap, err := c.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if snap.IdleTimeout.TotalPolicies != 2 || snap.IdleTimeout.DefaultTimeoutMinutes == nil || *snap.IdleTimeout.DefaultTimeoutMinutes != 240 {
			t.Fatalf("pagination failed: %+v", snap.IdleTimeout)
		}

		evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token"):
				_, _ = w.Write([]byte(`{"access_token":"t"}`))
			case r.URL.Path == idlePath:
				_, _ = w.Write([]byte(`{"value":[],"@odata.nextLink":"https://attacker.example/v1.0/policies/activityBasedTimeoutPolicies?page=2"}`))
			default:
				_, _ = w.Write([]byte(`{"value":[]}`))
			}
		}))
		defer evilSrv.Close()
		st2, err := store.Open(":memory:")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = st2.Close() }()
		c2 := NewConnector(st2, GraphConfig{TenantID: "tid", ClientID: "c", ClientSecret: "s", AuthorityURL: evilSrv.URL, GraphBaseURL: evilSrv.URL, DefenderBaseURL: evilSrv.URL})
		snap2, err := c2.Sync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if st := snap2.Coverage[AreaIdleTimeout]; st.Status != AreaFailed || !strings.Contains(st.Detail, "different host") {
			t.Fatalf("expected untrusted nextLink rejection, got %+v", st)
		}
	})

	t.Run("intune device limit", func(t *testing.T) {
		for _, tc := range []struct {
			name, body, want string
		}{
			{"limit 5 passes", `{"value":[{"@odata.type":"#microsoft.graph.deviceEnrollmentLimitConfiguration","priority":0,"limit":5}]}`, "pass"},
			{"limit 10 passes", `{"value":[{"@odata.type":"#microsoft.graph.deviceEnrollmentLimitConfiguration","priority":0,"limit":10}]}`, "pass"},
			{"limit 15 fails", `{"value":[{"@odata.type":"#microsoft.graph.deviceEnrollmentLimitConfiguration","priority":0,"limit":15}]}`, "fail"},
			{"missing limit config is not_assessed", `{"value":[]}`, "not_assessed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				snap := syncTenant(t, map[string]string{enrolPath: tc.body}, nil)
				if f := finding(snap, "M365-INTUNE-DEVICE-LIMIT"); f.Status != tc.want {
					t.Errorf("%s: got %s (%s), want %s", tc.name, f.Status, f.CurrentValue, tc.want)
				}
			})
		}
	})
}
