package m365

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

const caPath = graph1 + "identity/conditionalAccess/policies"

// asking is a policy for everyone and every app, with these grant controls.
func asking(name, controls string) string {
	return `{"displayName":"` + name + `","state":"enabled","conditions":{"clientAppTypes":["all"],"applications":{"includeApplications":["All"]},"users":{"includeUsers":["All"]}},"grantControls":{` + controls + `}}`
}

// With "or", people can choose the weakest of the things a policy accepts.
func TestAPolicyIsOnlyAsStrongAsTheWeakestThingItAccepts(t *testing.T) {
	strength := func(id, satisfies, combinations string) string {
		return `"authenticationStrength":{"id":"` + id + `","requirementsSatisfied":"` + satisfies + `","allowedCombinations":[` + combinations + `]}`
	}
	const both = `"operator":"AND","builtInControls":["compliantDevice","mfa"]`
	for name, tt := range map[string]struct {
		controls            string
		mfa, strong, device bool
	}{
		"MFA":                          {`"operator":"OR","builtInControls":["mfa"]`, true, false, false},
		"MFA or terms of use":          {`"operator":"OR","builtInControls":["mfa"],"termsOfUse":["t"]`, false, false, false},
		"MFA and terms of use":         {`"operator":"AND","builtInControls":["mfa"],"termsOfUse":["t"]`, true, false, false},
		"MFA or another provider":      {`"operator":"OR","builtInControls":["mfa"],"customAuthenticationFactors":["duo"]`, false, false, false},
		"MFA or an approved app":       {`"operator":"OR","builtInControls":["mfa","approvedApplication"]`, false, false, false},
		"MFA and a compliant device":   {both, true, false, true},
		"the built-in strong one":      {`"operator":"OR","builtInControls":[],` + strength(phishingResistantStrengthID, "mfa", ""), true, true, false},
		"your own, with only passkeys": {`"operator":"OR","builtInControls":[],` + strength("own", "mfa", `"fido2","windowsHelloForBusiness"`), true, true, false},
		"your own, with codes as well": {`"operator":"OR","builtInControls":[],` + strength("own", "mfa", `"fido2","password,sms"`), true, false, false},
		"your own, without MFA":        {`"operator":"OR","builtInControls":[],` + strength("own", "none", `"password"`), false, false, false},
		"passkeys or any device":       {`"operator":"OR","builtInControls":["compliantDevice"],` + strength(phishingResistantStrengthID, "mfa", ""), false, false, false},
		"hybrid joined only":           {`"operator":"OR","builtInControls":["domainJoinedDevice"]`, false, false, false},
	} {
		ca := syncTenant(t, map[string]string{caPath: policies(asking("p", tt.controls))}, nil).ConditionalAccess
		if ca.AllUsersMFAEnforced != tt.mfa || ca.PhishingResistantAdmins != tt.strong || ca.CompliantDeviceEnforced != tt.device {
			t.Errorf("%s: MFA %v, strong %v, device %v", name, ca.AllUsersMFAEnforced, ca.PhishingResistantAdmins, ca.CompliantDeviceEnforced)
		}
	}
}

// Microsoft says that old apps cannot do MFA or show that a device is managed, so a policy that asks for it stops them.
func TestOldAppsAreStoppedInMoreWaysThanOne(t *testing.T) {
	block := func(client, users string) string {
		return `{"displayName":"` + client + `","state":"enabled","conditions":{"clientAppTypes":["` + client + `"],"applications":{"includeApplications":["All"]},"users":{"includeUsers":["All"]` + users + `}},"grantControls":{"operator":"OR","builtInControls":["block"]}}`
	}
	for name, tt := range map[string]struct {
		policies, status, says string
	}{
		"MFA in every app":        {asking("MFA", `"operator":"OR","builtInControls":["mfa"]`), "pass", "Blocked for everyone"},
		"an approved app":         {asking("App", `"operator":"OR","builtInControls":["approvedApplication"]`), "fail", "No policy blocks them for everyone."},
		"nothing":                 {"", "fail", "No policy blocks them for everyone."},
		"a policy for each":       {block("exchangeActiveSync", "") + "," + block("other", ""), "pass", "Blocked for everyone"},
		"one of the two":          {block("other", ""), "fail", `The policy "other" blocks them, but it leaves out Exchange ActiveSync.`},
		"a group nobody can read": {block("exchangeActiveSync", "") + "," + block("other", `,"excludeGroups":["secret"]`), "not_assessed", `The policy "other" blocks them, except for 1 group that Numbat cannot read.`},
	} {
		snap := syncTenant(t, map[string]string{caPath: policies(tt.policies), graph1 + "groups/secret/transitiveMembers": ""}, nil)
		if f := finding(snap, "M365-CA-LEGACY-AUTH"); f.Status != tt.status || !strings.Contains(f.CurrentValue, tt.says) || snap.LegacyAuthGap() != (tt.status == "fail") {
			t.Errorf("%s: gap %v, %s: %s", name, snap.LegacyAuthGap(), f.Status, f.CurrentValue)
		}
	}
}

// Whatever a requirement leaves out for a good reason is for people to judge, and not only when it is MFA for everyone.
func TestEveryRequirementSaysWhatItCannotJudge(t *testing.T) {
	policy := func(controls string) string {
		return `{"displayName":"P","state":"enabled","conditions":{"clientAppTypes":["all"],"applications":{"includeApplications":["All"],"excludeApplications":["other-app"]},"users":{"includeUsers":["All"],"excludeUsers":["GuestsOrExternalUsers"]}},"grantControls":{"operator":"OR",` + controls + `}}`
	}
	snap := syncTenant(t, map[string]string{caPath: policies(
		policy(`"builtInControls":[],"authenticationStrength":{"id":"`+phishingResistantStrengthID+`"}`), policy(`"builtInControls":["compliantDevice"]`),
	)}, nil)
	for id, says := range map[string]string{
		"M365-CA-PRMFA-ADMINS": "requires it, except for guests and 1 app.", "M365-CA-COMPLIANT-DEVICE": "requires it, except for guests.",
	} {
		if f := finding(snap, id); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, says) {
			t.Errorf("%s: %s, %s", id, f.Status, f.CurrentValue)
		}
	}
	if snap.PhishingResistantAdminGap() || snap.CompliantDeviceGap() {
		t.Error("what nobody has judged was treated as a known weakness")
	}
	for _, tpl := range BuildConditionalAccessTemplates(snap) {
		if (tpl.ID == "CA-BASE-02" || tpl.ID == "CA-BASE-03") && (tpl.StatusInTenant != "similar" || tpl.SimilarPolicy != "P") {
			t.Errorf("%s: %s, %q", tpl.ID, tpl.StatusInTenant, tpl.SimilarPolicy)
		}
	}
}

func TestAReportOnlyPolicyHasToBeForEveryoneToCount(t *testing.T) {
	admins := func(users string) string {
		return `{"displayName":"x","state":"enabledForReportingButNotEnforced","conditions":{"clientAppTypes":["all"],"applications":{"includeApplications":["All"]},"users":` + users + `},"grantControls":{"operator":"OR","builtInControls":[],"authenticationStrength":{"id":"` + phishingResistantStrengthID + `"}}}`
	}
	for users, want := range map[string]string{
		`{"includeRoles":["` + globalAdminTemplateID + `"]}`: "it only reports", `{"includeUsers":["one-person"]}`: "No policy requires it.",
	} {
		if f := finding(syncTenant(t, map[string]string{caPath: policies(admins(users))}, nil), "M365-CA-PRMFA-ADMINS"); f.Status != "fail" || !strings.Contains(f.CurrentValue, want) {
			t.Errorf("%s: %+v", users, f)
		}
	}
}

// Policies come in any order, and the one that leaves the emergency group out first need not be the one for everyone.
func TestEmergencyAccountsAreFoundWhateverTheOrderOfPolicies(t *testing.T) {
	const ga = `"roleDefinitionId":"` + globalAdminTemplateID + `","assignmentType":"Assigned"`
	first := policy(`{"includeUsers":[],"includeRoles":["`+globalAdminTemplateID+`"],"excludeGroups":["grp"]}`, "All", `"mfa"`)
	second := policy(`{"includeUsers":["All"],"excludeGroups":["grp"]}`, "All", `"mfa"`)
	for _, list := range []string{policies(first, second), policies(second, first)} {
		snap := syncTenant(t, map[string]string{
			caPath:                                  list,
			graph1 + "groups/grp/transitiveMembers": `{"value":[{"id":"bg-1"},{"id":"bg-2"}]}`,
			graph1 + "roleManagement/directory/roleDefinitions":                 `{"value":[{"id":"` + globalAdminTemplateID + `","templateId":"` + globalAdminTemplateID + `","displayName":"Global Administrator"}]}`,
			graph1 + "roleManagement/directory/roleAssignmentScheduleInstances": `{"value":[{"principalId":"bg-1",` + ga + `,"principal":{"userPrincipalName":"em1@a"}},{"principalId":"bg-2",` + ga + `,"principal":{"userPrincipalName":"em2@a"}}]}`,
		}, nil)
		if snap.EmergencyAccounts() != 2 || snap.UnsureAdmins() != 0 || len(snap.StandingAdmins()) != 0 {
			t.Errorf("emergency %d, unsure %d, standing %v", snap.EmergencyAccounts(), snap.UnsureAdmins(), snap.StandingAdmins())
		}
	}

	// Nobody can be left out of security defaults, so there is no way to tell.
	snap := syncTenant(t, map[string]string{
		graph1 + "policies/identitySecurityDefaultsEnforcementPolicy":       `{"isEnabled":true}`,
		graph1 + "roleManagement/directory/roleDefinitions":                 `{"value":[{"id":"` + globalAdminTemplateID + `","templateId":"` + globalAdminTemplateID + `","displayName":"Global Administrator"}]}`,
		graph1 + "roleManagement/directory/roleAssignmentScheduleInstances": `{"value":[{"principalId":"bg-1",` + ga + `,"principal":{"userPrincipalName":"em1@a"}},{"principalId":"bg-2",` + ga + `,"principal":{"userPrincipalName":"em2@a"}}]}`,
	}, nil)
	for _, id := range []string{"M365-PIM-GLOBAL-ADMINS", "M365-EMERGENCY-ACCOUNTS"} {
		if f := finding(snap, id); f.Status != "not_assessed" {
			t.Errorf("%s: %+v", id, f)
		}
	}
	for _, tpl := range BuildConditionalAccessTemplates(snap) {
		if tpl.ID == "CA-BASE-01" && tpl.StatusInTenant != "missing" {
			t.Errorf("security defaults go off when policies go on, and the script would leave this one out: %s", tpl.StatusInTenant)
		}
	}
}

// What an earlier version of Numbat made of the policies may be wrong, so it is not shown.
func TestASnapshotJudgedByOlderRulesIsNotBelieved(t *testing.T) {
	c, st := tenant(t, map[string]string{caPath: policies(asking("MFA", `"operator":"OR","builtInControls":["mfa"]`))}, nil)
	snap, err := c.Sync(t.Context())
	if err != nil || finding(snap, "M365-CA-MFA-EVERYONE").Status != "pass" {
		t.Fatalf("%v, %+v", err, finding(snap, "M365-CA-MFA-EVERYONE"))
	}
	if again, err := c.Latest(t.Context()); err != nil || finding(again, "M365-CA-MFA-EVERYONE").Status != "pass" {
		t.Fatalf("%v: a current snapshot was not believed", err)
	}
	snap.Rules = 0 // as versions before this one saved it
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveM365Snapshot(t.Context(), &store.M365SnapshotRecord{TenantID: snap.TenantID, Mode: snap.Mode, SyncedAt: time.Now().UTC().Add(time.Second), SnapshotJSON: string(raw)}); err != nil {
		t.Fatal(err)
	}
	old, err := c.Latest(t.Context())
	if err != nil || old.Covers(AreaConditionalAccess) || old.Covers(AreaMFA) || !old.Covers(AreaIntune) {
		t.Fatalf("%v, %+v", err, old.Coverage)
	}
	if f := finding(old, "M365-CA-MFA-EVERYONE"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "about to read it again") {
		t.Errorf("%+v", f)
	}
}

// The page calls functions on these lists, and one that is null would take the whole tab down.
func TestNoListInASnapshotIsNull(t *testing.T) {
	snap := (&Snapshot{ServicePrincipals: []ServicePrincipalRisk{{}}, EntraMFA: EntraMFASummary{Users: []UserMFAState{{}}}}).withoutNils()
	raw, err := json.Marshal(snap)
	if err != nil || strings.Contains(string(raw), `s":null`) {
		t.Errorf("%v, %s", err, raw)
	}
}

// Each of these policies has a hole, and another one that nearly fills it. What is left has to be said, and nothing more.
func TestOnlyWhatReallyCoversAHoleFillsIt(t *testing.T) {
	policy := func(name, users, apps, conditions, control string) string {
		return `{"displayName":"` + name + `","state":"enabled","conditions":{"applications":{` + apps + `},"users":{` + users + `}` + conditions + `},"grantControls":{"operator":"OR","builtInControls":["` + control + `"]}}`
	}
	const (
		all, every = `"includeUsers":["All"]`, `"includeApplications":["All"]`
		noPhones   = `,"platforms":{"includePlatforms":["all"],"excludePlatforms":["iOS","android"]}`
		phones     = `,"platforms":{"includePlatforms":["iOS","android"]}`
		known      = `,"platforms":{"includePlatforms":["android","iOS","windows","macOS"]}`
		theRest    = `,"platforms":{"includePlatforms":["all"],"excludePlatforms":["android","iOS","windows","macOS"]}`
		office     = `,"locations":{"includeLocations":["All"],"excludeLocations":["AllTrusted"]}`
	)
	filter := func(mode, rule string) string {
		return `,"devices":{"deviceFilter":{"mode":"` + mode + `","rule":"` + rule + `"}}`
	}
	outside := func(way, kinds, tenants string) string {
		return `"` + way + `GuestsOrExternalUsers":{"guestOrExternalUserTypes":"` + kinds + `","externalTenants":{"membershipKind":"` + tenants + `"}}`
	}
	main := policy("main", all, every, noPhones, "mfa")
	left := "leaves out devices that run Android or iOS."
	for name, tt := range map[string]struct {
		policies []string
		status   string
		says     string
	}{
		"phones have their own":                   {[]string{main, policy("b", all, every, phones, "mfa")}, "pass", "Required for everyone"},
		"phones are blocked":                      {[]string{main, policy("b", all, every, phones, "block")}, "pass", "Required for everyone"},
		"what Microsoft does not know is blocked": {[]string{policy("main", all, every, known, "mfa"), policy("b", all, every, theRest, "block")}, "pass", "Required for everyone"},
		"only for some people":                    {[]string{main, policy("b", `"includeGroups":["g"]`, every, phones, "mfa")}, "fail", left},
		"not for some people":                     {[]string{main, policy("b", all+`,"excludeUsers":["x"]`, every, phones, "mfa")}, "not_assessed", "except for 1 person."},
		"not in the office":                       {[]string{main, policy("b", all, every, phones+office, "mfa")}, "fail", left},
		"not for guests":                          {[]string{main, policy("b", all+`,"excludeUsers":["GuestsOrExternalUsers"]`, every, phones, "mfa")}, "not_assessed", "except for guests."},
		"not for one app":                         {[]string{main, policy("b", all, every+`,"excludeApplications":["a"]`, phones, "mfa")}, "not_assessed", "except for 1 app."},
		"only for one app":                        {[]string{main, policy("b", all, `"includeApplications":["a"]`, phones, "mfa")}, "fail", left},
		"only browsers":                           {[]string{main, policy("b", all, every, phones+`,"clientAppTypes":["browser"]`, "mfa")}, "fail", left},
		"only for risky people":                   {[]string{main, policy("b", all, every, phones+`,"userRiskLevels":["high"]`, "mfa")}, "fail", left},
		"both leave the same person out":          {[]string{policy("main", all+`,"excludeUsers":["x"]`, every, noPhones, "mfa"), policy("b", all+`,"excludeUsers":["x"]`, every, phones, "mfa")}, "not_assessed", "except for 1 person."},
		"two holes that would hide each other": {[]string{
			policy("main", all+`,"excludeUsers":["x"]`, every, noPhones, "mfa"),
			policy("b", all+`,"excludeUsers":["x"]`, every, phones, "mfa"), // phones, but not for x
			policy("c", `"includeUsers":["x"]`, every, noPhones, "mfa"),    // x, but not on a phone
		}, "not_assessed", "except for 1 person."},
		"browsers and apps apart":                    {[]string{policy("main", all, every, `,"clientAppTypes":["browser"]`, "mfa"), policy("b", all, every, `,"clientAppTypes":["mobileAppsAndDesktopClients"]`, "mfa")}, "pass", "Required for everyone"},
		"browsers only":                              {[]string{policy("main", all, every, `,"clientAppTypes":["browser"]`, "mfa")}, "fail", "leaves out apps on computers and phones."},
		"an app of its own":                          {[]string{policy("main", all, every+`,"excludeApplications":["a","b"]`, "", "mfa"), policy("b", all, `"includeApplications":["a"]`, "", "mfa")}, "not_assessed", "except for 1 app."},
		"apps that a filter picks out":               {[]string{policy("main", all, every+`,"applicationFilter":{"mode":"exclude","rule":"r"}`, "", "mfa")}, "not_assessed", "except for apps that a filter picks out."},
		"only what a filter picks out":               {[]string{policy("main", all, every, `,"devices":{"deviceFilter":{"mode":"include","rule":"r"}}`, "mfa")}, "fail", "leaves out devices that a filter does not pick out."},
		"phones are blocked, but not for one person": {[]string{main, policy("b", all+`,"excludeUsers":["x"]`, every, phones, "block")}, "not_assessed", "except for 1 person."},
		"nor for guests, who are left out anyway": {[]string{
			policy("main", all+`,"excludeUsers":["GuestsOrExternalUsers"]`, every, noPhones, "mfa"), policy("b", all+`,"excludeUsers":["x","GuestsOrExternalUsers"]`, every, phones, "block"),
		}, "not_assessed", "except for guests and 1 person."},
		"phones are blocked, but not for a large group": {[]string{main, policy("b", all+`,"excludeGroups":["g1","g2"]`, every, phones, "block")}, "fail", left},
		"few and few are many": {[]string{
			policy("main", all+`,"excludeGroups":["g1"]`, every, noPhones, "mfa"), policy("b", all+`,"excludeGroups":["g2"]`, every, phones, "block"),
		}, "fail", "leaves out 6 people."},
		"a filter, and the rest": {[]string{policy("main", all, every, filter("include", "r"), "mfa"), policy("b", all, every, filter("exclude", "r"), "block")}, "pass", "Required for everyone"},
		"a filter, and another":  {[]string{policy("main", all, every, filter("include", "r"), "mfa"), policy("b", all, every, filter("exclude", "s"), "block")}, "fail", "leaves out devices that a filter does not pick out."},
		"guests have their own": {[]string{
			policy("main", all+`,"excludeUsers":["GuestsOrExternalUsers"]`, every, "", "mfa"), policy("b", `"includeUsers":[],`+outside("include", strings.Join(guestKinds, ","), "all"), every, "", "mfa"),
		}, "pass", "Required for everyone"},
		"guests of one organisation have their own": {[]string{
			policy("main", all+`,"excludeUsers":["GuestsOrExternalUsers"]`, every, "", "mfa"), policy("b", `"includeUsers":[],`+outside("include", strings.Join(guestKinds, ","), "enumerated"), every, "", "mfa"),
		}, "not_assessed", "except for guests."},
		"some guests have their own": {[]string{
			policy("main", all+`,"excludeUsers":["GuestsOrExternalUsers"]`, every, "", "mfa"), policy("b", `"includeUsers":[],`+outside("include", "internalGuest,b2bCollaborationGuest", "all"), every, "", "mfa"),
		}, "not_assessed", "except for some kinds of guest."},
		"service providers":        {[]string{policy("main", all+","+outside("exclude", "serviceProvider", "all"), every, "", "mfa")}, "not_assessed", "except for people from service providers."},
		"six people, four covered": {[]string{policy("main", all+`,"excludeUsers":["1","2","3","4","5","6"]`, every, "", "mfa"), policy("b", `"includeUsers":["1","2","3","4"]`, every, "", "mfa")}, "not_assessed", "except for 2 people."},
		"many small groups":        {[]string{policy("main", all+`,"excludeGroups":["g1","g2"]`, every, "", "mfa")}, "fail", "leaves out 6 people."},
		"a group inside a group":   {[]string{policy("main", all+`,"excludeGroups":["nested"]`, every, "", "mfa")}, "not_assessed", "except for a group of 5 members."},
	} {
		person := func(from, to int) string {
			var ids []string
			for i := from; i <= to; i++ {
				ids = append(ids, fmt.Sprintf(`{"@odata.type":"#microsoft.graph.user","id":"p%d"}`, i))
			}
			return strings.Join(ids, ",")
		}
		snap := syncTenant(t, map[string]string{
			caPath: policies(tt.policies...), graph1 + "groups/g1/transitiveMembers": policies(person(1, 3)), graph1 + "groups/g2/transitiveMembers": policies(person(4, 6)),
			graph1 + "groups/nested/transitiveMembers": policies(person(1, 5), `{"@odata.type":"#microsoft.graph.group","id":"inner"}`),
		}, nil)
		if f := finding(snap, "M365-CA-MFA-EVERYONE"); f.Status != tt.status || !strings.Contains(f.CurrentValue, tt.says) {
			t.Errorf("%s: %s, %s", name, f.Status, f.CurrentValue)
		}
	}
}

func TestAPolicyForAdministratorsHasToBeForAllOfThem(t *testing.T) {
	strong := `"operator":"OR","builtInControls":[],"authenticationStrength":{"id":"` + phishingResistantStrengthID + `"}`
	policy := func(users string) string {
		return `{"displayName":"P","state":"enabled","conditions":{"applications":{"includeApplications":["All"]},"users":{` + users + `}},"grantControls":{` + strong + `}}`
	}
	roles := func(ids ...string) string { return `"includeRoles":["` + strings.Join(ids, `","`) + `"]` }
	for name, tt := range map[string]struct {
		policies     []string
		status, says string
	}{
		"every role":                   {[]string{policy(roles(minimumRoles...))}, "pass", "Required for administrator roles."},
		"one role":                     {[]string{policy(roles(globalAdminTemplateID))}, "fail", "leaves out people with 13 administrator roles, such as Application Administrator."},
		"all but two":                  {[]string{policy(roles(minimumRoles[2:]...))}, "fail", "leaves out people with the Global Administrator and Application Administrator roles."},
		"in two policies":              {[]string{policy(roles(minimumRoles[2:]...)), policy(roles(minimumRoles[:2]...))}, "pass", "Required for administrator roles."},
		"a group":                      {[]string{policy(`"includeUsers":[],"includeGroups":["admins"]`)}, "not_assessed", "except for administrators who are not in the groups that it is for."},
		"a role that is none":          {[]string{policy(roles("88d8e3e3-8f55-4a1e-953a-9b9898b8876b"))}, "fail", "No policy requires it."},
		"everyone":                     {[]string{policy(`"includeUsers":["All"]`)}, "pass", "Required for administrator roles."},
		"everyone but a guest inviter": {[]string{policy(`"includeUsers":["All"],"excludeRoles":["95e79109-95c0-4d8e-aee3-d01accf2d47b"]`)}, "not_assessed", "except for administrators who also have a role that it leaves out."},
		"but another one is for them":  {[]string{policy(`"includeUsers":["All"],"excludeRoles":["95e79109-95c0-4d8e-aee3-d01accf2d47b"]`), policy(`"includeRoles":["95e79109-95c0-4d8e-aee3-d01accf2d47b"]`)}, "pass", "Required for administrator roles."},
	} {
		snap := syncTenant(t, map[string]string{caPath: policies(tt.policies...)}, nil)
		if f := finding(snap, "M365-CA-PRMFA-ADMINS"); f.Status != tt.status || !strings.Contains(f.CurrentValue, tt.says) {
			t.Errorf("%s: %s, %s", name, f.Status, f.CurrentValue)
		}
	}
	if len(minimumRoles) != 14 || len(roleNames) != 15 {
		t.Errorf("Microsoft lists 14 roles, and here are %d, with %d names", len(minimumRoles), len(roleNames))
	}
}

func TestADevicePolicyHasToCoverEmailAndFiles(t *testing.T) {
	policy := func(apps string) string {
		return `{"displayName":"P","state":"enabled","conditions":{"applications":{` + apps + `},"users":{"includeUsers":["All"]}},"grantControls":{"operator":"OR","builtInControls":["compliantDevice"]}}`
	}
	for apps, want := range map[string]string{
		`"includeApplications":["All"],"excludeApplications":["Office365"]`:                     "fail",
		`"includeApplications":["All"],"excludeApplications":["` + exchangeAppID + `"]`:         "fail",
		`"includeApplications":["All"],"excludeApplications":["something-else"]`:                "pass",
		`"includeApplications":["` + exchangeAppID + `","` + sharePointAppID + `"]`:             "pass",
		`"includeApplications":["Office365"],"applicationFilter":{"mode":"exclude","rule":"r"}`: "not_assessed",
	} {
		if f := finding(syncTenant(t, map[string]string{caPath: policies(policy(apps))}, nil), "M365-CA-COMPLIANT-DEVICE"); f.Status != want {
			t.Errorf("%s: %s, %s", apps, f.Status, f.CurrentValue)
		}
	}
}

// An administrator whom one policy happens to leave out is not an emergency account.
func TestAnEmergencyAccountIsLeftOutOfEveryPolicy(t *testing.T) {
	mfa := func(users string) string { return policy(`{"includeUsers":["All"]`+users+`}`, "All", `"mfa"`) }
	const both = `,"excludeUsers":["bg-1","bg-2"]`
	block := `{"displayName":"Device code","state":"enabled","conditions":{"applications":{"includeApplications":["All"]},"users":{"includeUsers":["All"]` + both + `},"authenticationFlows":{"transferMethods":"deviceCodeFlow"}},"grantControls":{"operator":"OR","builtInControls":["block"]}}`
	session := `{"displayName":"Browsers","state":"enabled","conditions":{"applications":{"includeApplications":["All"]},"users":{"includeUsers":["All"]}},"grantControls":null,"sessionControls":{"persistentBrowser":{"mode":"never"}}}`
	admins := `{"displayName":"Admins","state":"enabled","conditions":{"applications":{"includeApplications":["All"]},"users":{"includeRoles":["` + globalAdminTemplateID + `"]` + both + `}},"grantControls":{"operator":"OR","builtInControls":["mfa"]}}`
	some := `{"displayName":"Some","state":"enabled","conditions":{"applications":{"includeApplications":["All"]},"users":{"includeGroups":["g"]` + both + `}},"grantControls":{"operator":"OR","builtInControls":["mfa"]}}`
	for name, tt := range map[string]struct {
		policies          []string
		recognised        int
		admins, emergency string
	}{
		"every policy":                       {[]string{mfa(both), block}, 2, "pass", "pass"},
		"and one that cannot stop anybody":   {[]string{mfa(both), session}, 2, "pass", "pass"},
		"only the one for device codes":      {[]string{mfa(""), block}, 0, "not_assessed", "fail"},
		"only the one for administrators":    {[]string{mfa(""), admins}, 0, "not_assessed", "fail"},
		"administrators, and nothing else":   {[]string{admins}, 2, "pass", "pass"},
		"only one that is not for everybody": {[]string{mfa(""), some}, 0, "fail", "fail"},
	} {
		snap := syncTenant(t, withEmergency(map[string]string{caPath: policies(tt.policies...)}), nil)
		admins, emergency := finding(snap, "M365-PIM-GLOBAL-ADMINS"), finding(snap, "M365-EMERGENCY-ACCOUNTS")
		if snap.EmergencyAccounts() != tt.recognised || admins.Status != tt.admins || emergency.Status != tt.emergency {
			t.Errorf("%s: %d recognised\n%s: %s\n%s: %s", name, snap.EmergencyAccounts(), admins.Status, admins.CurrentValue, emergency.Status, emergency.CurrentValue)
		}
	}
}

func TestFiveEmergencyAccountsAreTooManyToBelieve(t *testing.T) {
	var out, held []string
	for i := range 5 {
		out = append(out, fmt.Sprintf(`"g%d"`, i))
		held = append(held, fmt.Sprintf(`{"principalId":"g%d","roleDefinitionId":%q,"assignmentType":"Assigned","principal":{"userPrincipalName":"g%d@a"}}`, i, globalAdminTemplateID, i))
	}
	routes := withEmergency(map[string]string{caPath: policies(policy(`{"includeUsers":["All"],"excludeUsers":[`+strings.Join(out, ",")+`]}`, "All", `"mfa"`))})
	routes[graph1+"roleManagement/directory/roleAssignmentScheduleInstances"] = policies(held...)
	snap := syncTenant(t, routes, nil)
	if f := finding(snap, "M365-PIM-GLOBAL-ADMINS"); f.Status != "fail" || !strings.Contains(f.CurrentValue, "2 of them may be for emergencies") {
		t.Errorf("%+v", f)
	}
	if f := finding(snap, "M365-CA-MFA-EVERYONE"); f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, "except for 5 people.") {
		t.Errorf("%+v", f)
	}
}

// Three accounts cannot all be for emergencies, and Numbat does not know which of them are.
func TestTooManyPermanentAdministratorsAreNamedWithCare(t *testing.T) {
	s := &Snapshot{Coverage: fullCoverage(), ConditionalAccess: ConditionalAccessSummary{SecurityDefaults: true}}
	for _, name := range []string{"a", "b", "c"} {
		s.PrivilegedIdentity.Assignments = append(s.PrivilegedIdentity.Assignments, PrivilegedRoleAssignment{PrincipalName: name, RoleName: "Global Administrator", AssignmentType: "permanent"})
	}
	s.Findings = evaluateM365Findings(s)
	if f := finding(s, "M365-PIM-GLOBAL-ADMINS"); f.Status != "fail" || !strings.HasSuffix(f.CurrentValue, "a, b, c. 2 of them may be for emergencies.") {
		t.Errorf("%+v", f)
	}
}

// Microsoft's stable version can leave out a policy that uses something new. Then there is a policy, and Numbat cannot judge it.
func TestAPolicyThatOnlyTheBetaVersionHasIsNotForgotten(t *testing.T) {
	stable := `{"id":"1","displayName":"Old","state":"enabled","conditions":{"applications":{"includeApplications":["a"]},"users":{"includeUsers":["All"]}}}`
	hidden := `{"id":"2",` + strings.TrimPrefix(asking("New", `"operator":"OR","builtInControls":["mfa"]`), "{")
	snap := syncTenant(t, map[string]string{caPath: policies(stable), "/beta/identity/conditionalAccess/policies": policies(stable, hidden)}, nil)
	f := finding(snap, "M365-CA-MFA-EVERYONE")
	if snap.ConditionalAccess.TotalPolicies != 2 || f.Status != "not_assessed" || !strings.Contains(f.CurrentValue, `"New" requires it, except for whatever its preview conditions leave out.`) {
		t.Errorf("%d policies, %+v", snap.ConditionalAccess.TotalPolicies, f)
	}
}

func TestConditionalAccessRiskPolicies(t *testing.T) {
	riskPolicy := func(name, state, extraCond, controls string) string {
		return `{"displayName":"` + name + `","state":"` + state + `","conditions":{"applications":{"includeApplications":["All"]},"users":{"includeUsers":["All"]}` + extraCond + `},"grantControls":{` + controls + `}}`
	}
	signInCases := []struct {
		name     string
		routes   map[string]string
		want     string
		contains string
	}{
		{"block high sign-in risk", map[string]string{caPath: policies(riskPolicy("SIR Block", "enabled", `,"signInRiskLevels":["high"]`, `"operator":"OR","builtInControls":["block"]`))}, "pass", ""},
		{"mfa medium and high sign-in risk", map[string]string{caPath: policies(riskPolicy("SIR MFA", "enabled", `,"signInRiskLevels":["medium","high"]`, `"operator":"OR","builtInControls":["mfa"]`))}, "pass", ""},
		{"medium only misses high", map[string]string{caPath: policies(riskPolicy("SIR Med", "enabled", `,"signInRiskLevels":["medium"]`, `"operator":"OR","builtInControls":["block"]`))}, "fail", "No policy"},
		{"mixed sign-in and user risk rejected", map[string]string{caPath: policies(riskPolicy("Mixed", "enabled", `,"signInRiskLevels":["high"],"userRiskLevels":["high"]`, `"operator":"OR","builtInControls":["block"]`))}, "fail", "No policy"},
		{"report-only sign-in risk", map[string]string{caPath: policies(riskPolicy("SIR RO", "enabledForReportingButNotEnforced", `,"signInRiskLevels":["high"]`, `"operator":"OR","builtInControls":["block"]`))}, "fail", "only reports"},
		{"excluded user not assessed", map[string]string{caPath: policies(`{"displayName":"SIR Excl","state":"enabled","conditions":{"applications":{"includeApplications":["All"]},"users":{"includeUsers":["All"],"excludeUsers":["alice"]},"signInRiskLevels":["high"]},"grantControls":{"operator":"OR","builtInControls":["block"]}}`)}, "not_assessed", "1 person"},
		{"security defaults do not satisfy sign-in risk", map[string]string{graph1 + "policies/identitySecurityDefaultsEnforcementPolicy": `{"isEnabled":true}`}, "fail", "No policy"},
	}
	for _, tc := range signInCases {
		t.Run("signIn/"+tc.name, func(t *testing.T) {
			snap := syncTenant(t, tc.routes, nil)
			f := finding(snap, "M365-CA-SIGNIN-RISK")
			if f.Status != tc.want || (tc.contains != "" && !strings.Contains(f.CurrentValue, tc.contains)) {
				t.Errorf("%s: got %s (%s), want %s containing %q", tc.name, f.Status, f.CurrentValue, tc.want, tc.contains)
			}
		})
	}

	userCases := []struct {
		name     string
		routes   map[string]string
		want     string
		contains string
	}{
		{"block high user risk", map[string]string{caPath: policies(riskPolicy("UR Block", "enabled", `,"userRiskLevels":["high"]`, `"operator":"OR","builtInControls":["block"]`))}, "pass", ""},
		{"mfa AND passwordChange", map[string]string{caPath: policies(riskPolicy("UR AND", "enabled", `,"userRiskLevels":["high"]`, `"operator":"AND","builtInControls":["mfa","passwordChange"]`))}, "pass", ""},
		{"mfa OR passwordChange fails", map[string]string{caPath: policies(riskPolicy("UR OR", "enabled", `,"userRiskLevels":["high"]`, `"operator":"OR","builtInControls":["mfa","passwordChange"]`))}, "fail", "No policy"},
		{"mfa alone fails", map[string]string{caPath: policies(riskPolicy("UR MFA", "enabled", `,"userRiskLevels":["high"]`, `"operator":"OR","builtInControls":["mfa"]`))}, "fail", "No policy"},
		{"mixed sign-in and user risk rejected", map[string]string{caPath: policies(riskPolicy("Mixed", "enabled", `,"signInRiskLevels":["high"],"userRiskLevels":["high"]`, `"operator":"OR","builtInControls":["block"]`))}, "fail", "No policy"},
		{"report-only user risk", map[string]string{caPath: policies(riskPolicy("UR RO", "enabledForReportingButNotEnforced", `,"userRiskLevels":["high"]`, `"operator":"OR","builtInControls":["block"]`))}, "fail", "only reports"},
		{"security defaults do not satisfy user risk", map[string]string{graph1 + "policies/identitySecurityDefaultsEnforcementPolicy": `{"isEnabled":true}`}, "fail", "No policy"},
	}
	for _, tc := range userCases {
		t.Run("user/"+tc.name, func(t *testing.T) {
			snap := syncTenant(t, tc.routes, nil)
			f := finding(snap, "M365-CA-USER-RISK")
			if f.Status != tc.want || (tc.contains != "" && !strings.Contains(f.CurrentValue, tc.contains)) {
				t.Errorf("%s: got %s (%s), want %s containing %q", tc.name, f.Status, f.CurrentValue, tc.want, tc.contains)
			}
		})
	}
}

func TestConditionalAccessAdminSessionAndSecurityInfoReg(t *testing.T) {
	adminRoles := `"` + strings.Join(minimumRoles, `","`) + `"`
	adminPolicy := func(name, state, clients, session string) string {
		return `{"displayName":"` + name + `","state":"` + state + `","conditions":{"clientAppTypes":[` + clients + `],"applications":{"includeApplications":["All"]},"users":{"includeRoles":[` + adminRoles + `]}},"sessionControls":{` + session + `}}`
	}
	sessionCases := []struct {
		name     string
		routes   map[string]string
		want     string
		contains string
	}{
		{"4h and never persistent", map[string]string{caPath: policies(adminPolicy("S", "enabled", `"all"`, `"signInFrequency":{"isEnabled":true,"type":"hours","value":4},"persistentBrowser":{"isEnabled":true,"mode":"never"}`))}, "pass", ""},
		{"everyTime and never persistent", map[string]string{caPath: policies(adminPolicy("S", "enabled", `"all"`, `"signInFrequency":{"isEnabled":true,"frequencyInterval":"everyTime"},"persistentBrowser":{"isEnabled":true,"mode":"never"}`))}, "pass", ""},
		{"split policies", map[string]string{caPath: policies(
			adminPolicy("Freq", "enabled", `"all"`, `"signInFrequency":{"isEnabled":true,"type":"days","value":1}`),
			adminPolicy("Browser", "enabled", `"browser"`, `"persistentBrowser":{"isEnabled":true,"mode":"never"}`),
		)}, "pass", ""},
		{"7 day frequency fails", map[string]string{caPath: policies(adminPolicy("S", "enabled", `"all"`, `"signInFrequency":{"isEnabled":true,"type":"days","value":7},"persistentBrowser":{"isEnabled":true,"mode":"never"}`))}, "fail", "No policy"},
		{"missing persistent browser fails", map[string]string{caPath: policies(adminPolicy("S", "enabled", `"all"`, `"signInFrequency":{"isEnabled":true,"type":"hours","value":4}`))}, "fail", "No policy"},
		{"persistent browser always fails", map[string]string{caPath: policies(adminPolicy("S", "enabled", `"all"`, `"signInFrequency":{"isEnabled":true,"type":"hours","value":4},"persistentBrowser":{"isEnabled":true,"mode":"always"}`))}, "fail", "No policy"},
		{"report-only fails with report note", map[string]string{caPath: policies(adminPolicy("S", "enabledForReportingButNotEnforced", `"all"`, `"signInFrequency":{"isEnabled":true,"type":"hours","value":4},"persistentBrowser":{"isEnabled":true,"mode":"never"}`))}, "fail", "only reports"},
		{"security defaults fail", map[string]string{graph1 + "policies/identitySecurityDefaultsEnforcementPolicy": `{"isEnabled":true}`}, "fail", "No policy"},
	}
	for _, tc := range sessionCases {
		t.Run("adminSession/"+tc.name, func(t *testing.T) {
			snap := syncTenant(t, tc.routes, nil)
			f := finding(snap, "M365-CA-ADMIN-SESSION")
			if f.Status != tc.want || (tc.contains != "" && !strings.Contains(f.CurrentValue, tc.contains)) {
				t.Errorf("%s: got %s (%s), want %s containing %q", tc.name, f.Status, f.CurrentValue, tc.want, tc.contains)
			}
		})
	}

	regPolicy := func(name, state, apps, controls string) string {
		return `{"displayName":"` + name + `","state":"` + state + `","conditions":{"clientAppTypes":["all"],"applications":{` + apps + `},"users":{"includeUsers":["All"],"excludeUsers":["GuestsOrExternalUsers"]}},"grantControls":{"operator":"OR","builtInControls":[` + controls + `]}}`
	}
	regCases := []struct {
		name     string
		routes   map[string]string
		want     string
		contains string
	}{
		{"mfa excluding guests passes", map[string]string{caPath: policies(regPolicy("Reg", "enabled", `"includeUserActions":["urn:user:registersecurityinfo"]`, `"mfa"`))}, "pass", ""},
		{"compliantDevice excluding guests passes", map[string]string{caPath: policies(regPolicy("Reg", "enabled", `"includeUserActions":["urn:user:registersecurityinfo"]`, `"compliantDevice"`))}, "pass", ""},
		{"missing includeUserActions fails", map[string]string{caPath: policies(regPolicy("Reg", "enabled", `"includeApplications":["All"]`, `"mfa"`))}, "fail", "No policy"},
		{"report-only fails with report note", map[string]string{caPath: policies(regPolicy("Reg", "enabledForReportingButNotEnforced", `"includeUserActions":["urn:user:registersecurityinfo"]`, `"mfa"`))}, "fail", "only reports"},
		{"security defaults fail", map[string]string{graph1 + "policies/identitySecurityDefaultsEnforcementPolicy": `{"isEnabled":true}`}, "fail", "No policy"},
	}
	for _, tc := range regCases {
		t.Run("regSecurityInfo/"+tc.name, func(t *testing.T) {
			snap := syncTenant(t, tc.routes, nil)
			f := finding(snap, "M365-CA-REG-SECURITY-INFO")
			if f.Status != tc.want || (tc.contains != "" && !strings.Contains(f.CurrentValue, tc.contains)) {
				t.Errorf("%s: got %s (%s), want %s containing %q", tc.name, f.Status, f.CurrentValue, tc.want, tc.contains)
			}
		})
	}

	dcfPolicy := func(name, state, flow, controls, exclude string) string {
		excl := ""
		if exclude != "" {
			excl = `,"excludeUsers":[` + exclude + `]`
		}
		return `{"displayName":"` + name + `","state":"` + state + `","conditions":{"clientAppTypes":["all"],"applications":{"includeApplications":["All"]},"authenticationFlows":{"transferMethods":"` + flow + `"},"users":{"includeUsers":["All"]` + excl + `}},"grantControls":{"operator":"OR","builtInControls":[` + controls + `]}}`
	}
	dcfCases := []struct {
		name     string
		routes   map[string]string
		want     string
		contains string
	}{
		{"deviceCodeFlow blocked passes", map[string]string{caPath: policies(dcfPolicy("DCF", "enabled", "deviceCodeFlow", `"block"`, ""))}, "pass", ""},
		{"combined transferMethods blocked passes", map[string]string{caPath: policies(dcfPolicy("DCF", "enabled", "deviceCodeFlow,authenticationTransfer", `"block"`, ""))}, "pass", ""},
		{"mfa only fails", map[string]string{caPath: policies(dcfPolicy("DCF", "enabled", "deviceCodeFlow", `"mfa"`, ""))}, "fail", "No policy"},
		{"authenticationTransfer only fails", map[string]string{caPath: policies(dcfPolicy("DCF", "enabled", "authenticationTransfer", `"block"`, ""))}, "fail", "No policy"},
		{"report-only fails with report note", map[string]string{caPath: policies(dcfPolicy("DCF", "enabledForReportingButNotEnforced", "deviceCodeFlow", `"block"`, ""))}, "fail", "only reports"},
		{"security defaults fail", map[string]string{graph1 + "policies/identitySecurityDefaultsEnforcementPolicy": `{"isEnabled":true}`}, "fail", "No policy"},
		{"excluding guests is not_assessed", map[string]string{caPath: policies(dcfPolicy("DCF", "enabled", "deviceCodeFlow", `"block"`, `"GuestsOrExternalUsers"`))}, "not_assessed", "guests"},
	}
	for _, tc := range dcfCases {
		t.Run("deviceCodeFlow/"+tc.name, func(t *testing.T) {
			snap := syncTenant(t, tc.routes, nil)
			f := finding(snap, "M365-CA-DEVICE-CODE-FLOW")
			if f.Status != tc.want || (tc.contains != "" && !strings.Contains(f.CurrentValue, tc.contains)) {
				t.Errorf("%s: got %s (%s), want %s containing %q", tc.name, f.Status, f.CurrentValue, tc.want, tc.contains)
			}
		})
	}

	tpPolicy := func(id, name, state, clients, apps, plats, enabled, exclude string) string {
		excl := ""
		if exclude != "" {
			excl = `,"excludeUsers":[` + exclude + `]`
		}
		sess := ""
		if enabled != "" {
			sess = `,"sessionControls":{"secureSignInSession":{"isEnabled":` + enabled + `}}`
		}
		return `{"id":"` + id + `","displayName":"` + name + `","state":"` + state + `","conditions":{"clientAppTypes":[` + clients + `],"applications":{"includeApplications":[` + apps + `]},"platforms":{"includePlatforms":[` + plats + `]},"users":{"includeUsers":["All"]` + excl + `}}` + sess + `}`
	}
	const (
		officeApps = `"` + exchangeAppID + `","` + sharePointAppID + `","cc15fd57-2c6c-4117-a88c-83b1d56b4bbe"`
		betaCAPath = "/beta/identity/conditionalAccess/policies"
	)
	tpCases := []struct {
		name     string
		routes   map[string]string
		want     string
		contains string
	}{
		{"windows desktop exchange sharepoint teams passes", map[string]string{caPath: policies(tpPolicy("tp-1", "TP", "enabled", `"mobileAppsAndDesktopClients"`, officeApps, `"windows"`, "true", ""))}, "pass", ""},
		{"v1.0 policy merged with beta secureSignInSession passes", map[string]string{
			caPath:     policies(tpPolicy("tp-merge", "TP", "enabled", `"mobileAppsAndDesktopClients"`, officeApps, `"windows"`, "", "")),
			betaCAPath: policies(tpPolicy("tp-merge", "TP", "enabled", `"mobileAppsAndDesktopClients"`, officeApps, `"windows"`, "true", "")),
		}, "pass", ""},
		{"beta-only policy is not_assessed citing preview conditions", map[string]string{
			caPath:     policies(),
			betaCAPath: policies(tpPolicy("tp-beta", "Beta TP", "enabled", `"mobileAppsAndDesktopClients"`, officeApps, `"windows"`, "true", "")),
		}, "not_assessed", "preview conditions"},
		{"browser only fails", map[string]string{caPath: policies(tpPolicy("tp-b", "TP Browser", "enabled", `"browser"`, officeApps, `"windows"`, "true", ""))}, "fail", "No policy"},
		{"macOS only fails", map[string]string{caPath: policies(tpPolicy("tp-m", "TP Mac", "enabled", `"mobileAppsAndDesktopClients"`, officeApps, `"macOS"`, "true", ""))}, "fail", "No policy"},
		{"exchange only without sharepoint fails", map[string]string{caPath: policies(tpPolicy("tp-e", "TP EXO", "enabled", `"mobileAppsAndDesktopClients"`, `"`+exchangeAppID+`"`, `"windows"`, "true", ""))}, "fail", "No policy"},
		{"disabled session control fails", map[string]string{caPath: policies(tpPolicy("tp-d", "TP Off", "enabled", `"mobileAppsAndDesktopClients"`, officeApps, `"windows"`, "false", ""))}, "fail", "No policy"},
		{"report-only fails with report note", map[string]string{caPath: policies(tpPolicy("tp-r", "TP RO", "enabledForReportingButNotEnforced", `"mobileAppsAndDesktopClients"`, officeApps, `"windows"`, "true", ""))}, "fail", "only reports"},
		{"security defaults fail", map[string]string{graph1 + "policies/identitySecurityDefaultsEnforcementPolicy": `{"isEnabled":true}`}, "fail", "No policy"},
		{"excluding user is not_assessed", map[string]string{caPath: policies(tpPolicy("tp-x", "TP Excl", "enabled", `"mobileAppsAndDesktopClients"`, officeApps, `"windows"`, "true", `"alice"`))}, "not_assessed", "1 person"},
	}
	for _, tc := range tpCases {
		t.Run("tokenProtection/"+tc.name, func(t *testing.T) {
			snap := syncTenant(t, tc.routes, nil)
			f := finding(snap, "M365-CA-TOKEN-PROTECTION")
			if f.Status != tc.want || (tc.contains != "" && !strings.Contains(f.CurrentValue, tc.contains)) {
				t.Errorf("%s: got %s (%s), want %s containing %q", tc.name, f.Status, f.CurrentValue, tc.want, tc.contains)
			}
		})
	}
}

func TestConditionalAccessAzureMgmtAndAdminPortalsMFA(t *testing.T) {
	portalPolicy := func(name, state, includeApps, excludeApps, excludeUsers string) string {
		exclApps := ""
		if excludeApps != "" {
			exclApps = `,"excludeApplications":[` + excludeApps + `]`
		}
		exclUsers := ""
		if excludeUsers != "" {
			exclUsers = `,"excludeUsers":[` + excludeUsers + `]`
		}
		return `{"displayName":"` + name + `","state":"` + state + `","conditions":{"clientAppTypes":["all"],"applications":{"includeApplications":[` + includeApps + `]` + exclApps + `},"users":{"includeUsers":["All"]` + exclUsers + `}},"grantControls":{"operator":"OR","builtInControls":["mfa"]}}`
	}

	cases := []struct {
		name    string
		routes  map[string]string
		wantAz  string
		wantAdm string
		azHas   string
		admHas  string
	}{
		{"all apps MFA passes both", map[string]string{caPath: policies(portalPolicy("All MFA", "enabled", `"All"`, "", ""))}, "pass", "pass", "", ""},
		{"specific Azure Mgmt app ID passes Azure Mgmt only", map[string]string{caPath: policies(portalPolicy("Az MFA", "enabled", `"`+azureMgmtAppID+`"`, "", ""))}, "pass", "fail", "", "No policy"},
		{"specific MicrosoftAdminPortals passes Admin Portals only", map[string]string{caPath: policies(portalPolicy("Adm MFA", "enabled", `"`+adminPortalsApp+`"`, "", ""))}, "fail", "pass", "No policy", ""},
		{"excluding Azure Mgmt app ID fails Azure Mgmt only", map[string]string{caPath: policies(portalPolicy("Excl Az", "enabled", `"All"`, `"`+azureMgmtAppID+`"`, ""))}, "fail", "pass", "No policy", ""},
		{"excluding unrelated app passes both", map[string]string{caPath: policies(portalPolicy("Excl Other", "enabled", `"All"`, `"some-other-app"`, ""))}, "pass", "pass", "", ""},
		{"report-only fails both with report note", map[string]string{caPath: policies(portalPolicy("RO", "enabledForReportingButNotEnforced", `"All"`, "", ""))}, "fail", "fail", "only reports", "only reports"},
		{"security defaults fail both", map[string]string{graph1 + "policies/identitySecurityDefaultsEnforcementPolicy": `{"isEnabled":true}`}, "fail", "fail", "No policy", "No policy"},
		{"excluding user marks both not_assessed", map[string]string{caPath: policies(portalPolicy("Excl User", "enabled", `"All"`, "", `"alice"`))}, "not_assessed", "not_assessed", "1 person", "1 person"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := syncTenant(t, tc.routes, nil)
			fAz := finding(snap, "M365-CA-AZURE-MGMT-MFA")
			if fAz.Status != tc.wantAz || (tc.azHas != "" && !strings.Contains(fAz.CurrentValue, tc.azHas)) {
				t.Errorf("M365-CA-AZURE-MGMT-MFA: got %s (%s), want %s containing %q", fAz.Status, fAz.CurrentValue, tc.wantAz, tc.azHas)
			}
			fAdm := finding(snap, "M365-CA-ADMIN-PORTALS-MFA")
			if fAdm.Status != tc.wantAdm || (tc.admHas != "" && !strings.Contains(fAdm.CurrentValue, tc.admHas)) {
				t.Errorf("M365-CA-ADMIN-PORTALS-MFA: got %s (%s), want %s containing %q", fAdm.Status, fAdm.CurrentValue, tc.wantAdm, tc.admHas)
			}
		})
	}
}

func TestConditionalAccessMobileAppProtectionAndUnknownPlatforms(t *testing.T) {
	mobPolicy := func(name, state, operator, controls, apps, clients, includePlatforms, excludePlatforms, excludeUsers string) string {
		plat := ""
		if includePlatforms != "" {
			excl := ""
			if excludePlatforms != "" {
				excl = `,"excludePlatforms":[` + excludePlatforms + `]`
			}
			plat = `,"platforms":{"includePlatforms":[` + includePlatforms + `]` + excl + `}`
		}
		exclU := ""
		if excludeUsers != "" {
			exclU = `,"excludeUsers":[` + excludeUsers + `]`
		}
		return `{"displayName":"` + name + `","state":"` + state + `","conditions":{"clientAppTypes":[` + clients + `],"applications":{"includeApplications":[` + apps + `]},"users":{"includeUsers":["All"]` + exclU + `}` + plat + `},"grantControls":{"operator":"` + operator + `","builtInControls":[` + controls + `]}}`
	}

	mobCases := []struct {
		name     string
		routes   map[string]string
		want     string
		contains string
	}{
		{"compliantApplication on iOS and Android passes", map[string]string{caPath: policies(mobPolicy("Mob APP", "enabled", "OR", `"compliantApplication"`, `"Office365"`, `"mobileAppsAndDesktopClients"`, `"iOS","android"`, "", ""))}, "pass", ""},
		{"approvedApplication passes", map[string]string{caPath: policies(mobPolicy("Mob Approved", "enabled", "OR", `"approvedApplication"`, `"Office365"`, `"mobileAppsAndDesktopClients"`, `"iOS","android"`, "", ""))}, "pass", ""},
		{"compliantDevice on all platforms passes", map[string]string{caPath: policies(mobPolicy("Compliant All", "enabled", "OR", `"compliantDevice"`, `"All"`, `"all"`, `"all"`, "", ""))}, "pass", ""},
		{"separate iOS and Android policies combine to pass", map[string]string{caPath: policies(
			mobPolicy("iOS APP", "enabled", "OR", `"compliantApplication"`, `"Office365"`, `"mobileAppsAndDesktopClients"`, `"iOS"`, "", ""),
			mobPolicy("Android APP", "enabled", "OR", `"compliantApplication"`, `"Office365"`, `"mobileAppsAndDesktopClients"`, `"android"`, "", ""),
		)}, "pass", ""},
		{"iOS-only fails citing Android", map[string]string{caPath: policies(mobPolicy("iOS Only", "enabled", "OR", `"compliantApplication"`, `"Office365"`, `"mobileAppsAndDesktopClients"`, `"iOS"`, "", ""))}, "fail", "Android"},
		{"OR with mfa fails", map[string]string{caPath: policies(mobPolicy("Weak OR", "enabled", "OR", `"mfa","compliantApplication"`, `"Office365"`, `"mobileAppsAndDesktopClients"`, `"iOS","android"`, "", ""))}, "fail", "No policy"},
		{"AND with mfa and compliantApplication passes", map[string]string{caPath: policies(mobPolicy("Strong AND", "enabled", "AND", `"mfa","compliantApplication"`, `"Office365"`, `"mobileAppsAndDesktopClients"`, `"iOS","android"`, "", ""))}, "pass", ""},
		{"report-only fails citing only reports", map[string]string{caPath: policies(mobPolicy("RO Mob", "enabledForReportingButNotEnforced", "OR", `"compliantApplication"`, `"Office365"`, `"mobileAppsAndDesktopClients"`, `"iOS","android"`, "", ""))}, "fail", "only reports"},
		{"security defaults fail", map[string]string{graph1 + "policies/identitySecurityDefaultsEnforcementPolicy": `{"isEnabled":true}`}, "fail", "No policy"},
		{"excluding user marks not_assessed", map[string]string{caPath: policies(mobPolicy("Excl User", "enabled", "OR", `"compliantApplication"`, `"Office365"`, `"mobileAppsAndDesktopClients"`, `"iOS","android"`, "", `"alice"`))}, "not_assessed", "1 person"},
	}
	for _, tc := range mobCases {
		t.Run("mobile/"+tc.name, func(t *testing.T) {
			snap := syncTenant(t, tc.routes, nil)
			f := finding(snap, "M365-CA-MOBILE-APP-PROTECTION")
			if f.Status != tc.want || (tc.contains != "" && !strings.Contains(f.CurrentValue, tc.contains)) {
				t.Errorf("got %s (%s), want %s containing %q", f.Status, f.CurrentValue, tc.want, tc.contains)
			}
		})
	}

	unkCases := []struct {
		name     string
		routes   map[string]string
		want     string
		contains string
	}{
		{"block all excluding known platforms passes", map[string]string{caPath: policies(mobPolicy("Block Unknown", "enabled", "OR", `"block"`, `"All"`, `"all"`, `"all"`, `"windows","macOS","iOS","android","linux"`, ""))}, "pass", ""},
		{"windows-only block fails", map[string]string{caPath: policies(mobPolicy("Block Win", "enabled", "OR", `"block"`, `"All"`, `"all"`, `"windows"`, "", ""))}, "fail", "No policy"},
		{"mfa instead of block fails", map[string]string{caPath: policies(mobPolicy("MFA Unknown", "enabled", "OR", `"mfa"`, `"All"`, `"all"`, `"all"`, `"windows","macOS","iOS","android","linux"`, ""))}, "fail", "No policy"},
		{"report-only fails citing only reports", map[string]string{caPath: policies(mobPolicy("RO Unknown", "enabledForReportingButNotEnforced", "OR", `"block"`, `"All"`, `"all"`, `"all"`, `"windows","macOS","iOS","android","linux"`, ""))}, "fail", "only reports"},
		{"security defaults fail", map[string]string{graph1 + "policies/identitySecurityDefaultsEnforcementPolicy": `{"isEnabled":true}`}, "fail", "No policy"},
		{"excluding user marks not_assessed", map[string]string{caPath: policies(mobPolicy("Excl User", "enabled", "OR", `"block"`, `"All"`, `"all"`, `"all"`, `"windows","macOS","iOS","android","linux"`, `"alice"`))}, "not_assessed", "1 person"},
	}
	for _, tc := range unkCases {
		t.Run("unknown/"+tc.name, func(t *testing.T) {
			snap := syncTenant(t, tc.routes, nil)
			f := finding(snap, "M365-CA-BLOCK-UNKNOWN-PLATFORMS")
			if f.Status != tc.want || (tc.contains != "" && !strings.Contains(f.CurrentValue, tc.contains)) {
				t.Errorf("got %s (%s), want %s containing %q", f.Status, f.CurrentValue, tc.want, tc.contains)
			}
		})
	}
}
