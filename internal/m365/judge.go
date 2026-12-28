package m365

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// JudgingRules goes up when Conditional Access or MFA is judged differently. What an earlier version concluded is then not
// shown, and the tenant is read again.
const JudgingRules = 10

// Reach is how far a requirement goes when it is not for everyone.
type Reach struct {
	// LeavesOut is what gets past it, and ToJudge is what it leaves out that may be fine. Only somebody who knows the
	// organisation can say.
	LeavesOut []string `json:"leaves_out,omitempty"`
	ToJudge   []string `json:"to_judge,omitempty"`
	// Policy is the name of the policy that goes furthest.
	Policy string `json:"policy,omitempty"`
	// ReportOnly is set when a policy that would do it only reports.
	ReportOnly bool `json:"report_only,omitempty"`
}

// which names the policy, at the start of a sentence.
func (r Reach) which() string {
	if r.Policy == "" {
		return "A policy"
	}
	return `The policy "` + r.Policy + `"`
}

// Unclear reports that nothing is known to get past, and that Numbat cannot say more than that.
func (r Reach) Unclear() bool { return len(r.LeavesOut) == 0 && len(r.ToJudge) > 0 }

// caFilter picks out devices or apps with a rule. The policy is for them, or for all others.
type caFilter struct {
	Mode string `json:"mode"` // include or exclude
	Rule string `json:"rule"`
}

func (f *caFilter) leavesOut(things string) string {
	if strings.EqualFold(f.Mode, "include") {
		return things + " that a filter does not pick out"
	}
	return things + " that a filter picks out"
}

// others stands for everything that the filter leaves out, and own for the rest. A policy with the same rule the other way
// around has them swapped, also for devices that Entra ID does not know, because the rule says the same about those.
func (f *caFilter) others() string {
	if strings.EqualFold(f.Mode, "include") {
		return "outside " + f.Rule
	}
	return "inside " + f.Rule
}

func (f *caFilter) own() string {
	if strings.EqualFold(f.Mode, "include") {
		return "inside " + f.Rule
	}
	return "outside " + f.Rule
}

// caGuests picks out kinds of guest, of every organisation or of some.
// https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessguestsorexternalusers
type caGuests struct {
	Types   string `json:"guestOrExternalUserTypes"`
	Tenants *struct {
		Kind string `json:"membershipKind"` // all or enumerated
	} `json:"externalTenants"`
}

func (g *caGuests) kinds() []string {
	if g == nil {
		return nil
	}
	return only(strings.Split(strings.ReplaceAll(g.Types, " ", ""), ","), func(k string) bool { return k != "" && !strings.EqualFold(k, "none") })
}

func (g *caGuests) everywhere() bool {
	return g.Tenants == nil || strings.EqualFold(g.Tenants.Kind, "all")
}

// caPolicy is a Conditional Access policy, as far as it matters here.
// https://learn.microsoft.com/en-us/graph/api/resources/conditionalaccessconditionset
type caPolicy struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	State       string `json:"state"`
	Conditions  struct {
		ClientAppTypes []string `json:"clientAppTypes"`
		Applications   struct {
			Include            []string  `json:"includeApplications"`
			Exclude            []string  `json:"excludeApplications"`
			IncludeUserActions []string  `json:"includeUserActions"`
			Filter             *caFilter `json:"applicationFilter"`
		} `json:"applications"`
		Users struct {
			Include       []string  `json:"includeUsers"`
			Exclude       []string  `json:"excludeUsers"`
			IncludeGroups []string  `json:"includeGroups"`
			ExcludeGroups []string  `json:"excludeGroups"`
			IncludeRoles  []string  `json:"includeRoles"`
			ExcludeRoles  []string  `json:"excludeRoles"`
			IncludeGuests *caGuests `json:"includeGuestsOrExternalUsers"`
			ExcludeGuests *caGuests `json:"excludeGuestsOrExternalUsers"`
		} `json:"users"`
		Platforms *struct {
			Include []string `json:"includePlatforms"`
			Exclude []string `json:"excludePlatforms"`
		} `json:"platforms"`
		Locations *struct {
			Include []string `json:"includeLocations"`
			Exclude []string `json:"excludeLocations"`
		} `json:"locations"`
		Devices *struct {
			Filter *caFilter `json:"deviceFilter"`
		} `json:"devices"`
		AuthenticationFlows *struct {
			TransferMethods string `json:"transferMethods"`
		} `json:"authenticationFlows"`
		InsiderRiskLevels json.RawMessage `json:"insiderRiskLevels"`
		SignInRiskLevels  []string        `json:"signInRiskLevels"`
		UserRiskLevels    []string        `json:"userRiskLevels"`
	} `json:"conditions"`
	GrantControls *struct {
		Operator        string   `json:"operator"`
		BuiltInControls []string `json:"builtInControls"`
		TermsOfUse      []string `json:"termsOfUse"`
		CustomFactors   []string `json:"customAuthenticationFactors"`
		Strength        *struct {
			ID           string   `json:"id"`
			DisplayName  string   `json:"displayName"`
			Satisfies    string   `json:"requirementsSatisfied"`
			Combinations []string `json:"allowedCombinations"`
		} `json:"authenticationStrength"`
	} `json:"grantControls"`
	SessionControls *caSessionControls `json:"sessionControls"`
	// preview is set when only the beta version of Microsoft Graph has the policy, because it uses something new. Then there
	// may be conditions in it that Numbat does not know.
	preview bool
}

type caSessionControls struct {
	SignInFrequency *struct {
		IsEnabled         bool   `json:"isEnabled"`
		Type              string `json:"type"` // hours, days
		Value             int    `json:"value"`
		FrequencyInterval string `json:"frequencyInterval"` // timeBased, everyTime
	} `json:"signInFrequency"`
	PersistentBrowser *struct {
		IsEnabled bool   `json:"isEnabled"`
		Mode      string `json:"mode"` // always, never
	} `json:"persistentBrowser"`
	SecureSignInSession *struct {
		IsEnabled bool `json:"isEnabled"`
	} `json:"secureSignInSession"`
}

const (
	// directorySyncRoleID is the role of the accounts that Microsoft Entra Connect uses. Microsoft says to leave them out:
	// https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-all-users-mfa-strength
	directorySyncRoleID = "d29b2b05-8046-44ba-8758-1e26182fcf32"

	exchangeAppID   = "00000002-0000-0ff1-ce00-000000000000"
	sharePointAppID = "00000003-0000-0ff1-ce00-000000000000"
	azureMgmtAppID  = "797f4846-ba00-4fd7-ba43-dac1f8f63013"
	adminPortalsApp = "MicrosoftAdminPortals"

	// guests is what policies call people from outside.
	guests = "GuestsOrExternalUsers"

	// maxExceptions is how many people a policy can leave out and still be for everyone else, if somebody has a reason for it.
	maxExceptions = 5
)

func has(list []string, want string) bool {
	return slices.ContainsFunc(list, func(s string) bool { return strings.EqualFold(s, want) })
}

// only returns the items of a list that keep says to keep.
func only(list []string, keep func(string) bool) []string {
	return slices.DeleteFunc(slices.Clone(list), func(s string) bool { return !keep(s) })
}

// given reports whether an optional part of a policy is there.
func given(raw []byte) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "{}"
}

// What a policy can ask for. These stand for things that are not built-in controls.
const (
	strongMFA     = "MFA that resists phishing"
	anyMFA        = "mfa"
	somethingElse = "something else"
)

// asks lists the controls of a policy.
func (p *caPolicy) asks() []string {
	g := p.GrantControls
	if g == nil {
		return nil
	}
	out := slices.Clone(g.BuiltInControls)
	for range len(g.TermsOfUse) + len(g.CustomFactors) {
		out = append(out, somethingElse)
	}
	if s := g.Strength; s != nil {
		// https://learn.microsoft.com/en-us/graph/api/resources/authenticationmethodmodes
		resists := len(s.Combinations) > 0 && !slices.ContainsFunc(s.Combinations, func(c string) bool {
			return !has([]string{"windowsHelloForBusiness", "fido2", "x509CertificateMultiFactor"}, c)
		})
		switch {
		case s.ID == phishingResistantStrengthID || resists:
			out = append(out, strongMFA)
		case s.Satisfies == "mfa" || s.Satisfies == "":
			out = append(out, anyMFA)
		default:
			out = append(out, somethingElse)
		}
	}
	return out
}

// requires reports whether nobody gets through without one of these controls. When a policy asks for one of several, each
// of them has to be good enough, because people can choose.
func (p *caPolicy) requires(controls ...string) bool {
	asks := p.asks()
	good := func(c string) bool { return has(controls, c) }
	if p.GrantControls != nil && strings.EqualFold(p.GrantControls.Operator, "AND") {
		return slices.ContainsFunc(asks, good)
	}
	return len(asks) > 0 && !slices.ContainsFunc(asks, func(c string) bool { return !good(c) })
}

// requiresManagedDevice counts hybrid joined ones, which Microsoft's own templates, and Numbat's, accept as well.
func (p *caPolicy) requiresManagedDevice() bool {
	return has(p.asks(), "compliantDevice") && p.requires("compliantDevice", "domainJoinedDevice")
}

func (p *caPolicy) requiresMobileAppProtection() bool {
	return p.requires("block", "compliantApplication", "approvedApplication", "compliantDevice")
}

func (p *caPolicy) blocks() bool { return p.requires("block") }

func (p *caPolicy) everyone() bool { return has(p.Conditions.Users.Include, "All") }

func (p *caPolicy) allApps() bool { return has(p.Conditions.Applications.Include, "All") }

// coversOffice means the policy applies to email and files.
func (p *caPolicy) coversOffice() bool {
	apps, left := p.Conditions.Applications.Include, p.Conditions.Applications.Exclude
	if has(left, "Office365") || has(left, exchangeAppID) || has(left, sharePointAppID) {
		return false
	}
	return has(apps, "All") || has(apps, "Office365") || (has(apps, exchangeAppID) && has(apps, sharePointAppID))
}

func (p *caPolicy) coversAzureMgmt() bool {
	apps, left := p.Conditions.Applications.Include, p.Conditions.Applications.Exclude
	if has(left, azureMgmtAppID) {
		return false
	}
	return has(apps, "All") || has(apps, azureMgmtAppID)
}

func (p *caPolicy) coversAdminPortals() bool {
	apps, left := p.Conditions.Applications.Include, p.Conditions.Applications.Exclude
	if has(left, adminPortalsApp) {
		return false
	}
	return has(apps, "All") || has(apps, adminPortalsApp)
}

func (p *caPolicy) coversSecurityInfoReg() bool {
	return has(p.Conditions.Applications.IncludeUserActions, "urn:user:registersecurityinfo")
}

func (p *caPolicy) limitsSignInFrequency() bool {
	if p.SessionControls == nil || p.SessionControls.SignInFrequency == nil {
		return false
	}
	sf := p.SessionControls.SignInFrequency
	if !sf.IsEnabled {
		return false
	}
	if strings.EqualFold(sf.FrequencyInterval, "everyTime") {
		return true
	}
	return (strings.EqualFold(sf.Type, "hours") && sf.Value > 0 && sf.Value <= 24) ||
		(strings.EqualFold(sf.Type, "days") && sf.Value == 1)
}

func (p *caPolicy) blocksPersistentBrowser() bool {
	if p.SessionControls == nil || p.SessionControls.PersistentBrowser == nil {
		return false
	}
	pb := p.SessionControls.PersistentBrowser
	return pb.IsEnabled && strings.EqualFold(pb.Mode, "never")
}

func (p *caPolicy) enforcesTokenProtection() bool {
	return p.SessionControls != nil && p.SessionControls.SecureSignInSession != nil && p.SessionControls.SecureSignInSession.IsEnabled
}

func (p *caPolicy) targetsDeviceCodeFlow() bool {
	if p.Conditions.AuthenticationFlows == nil {
		return false
	}
	for _, part := range strings.Split(p.Conditions.AuthenticationFlows.TransferMethods, ",") {
		if strings.EqualFold(strings.TrimSpace(part), "deviceCodeFlow") {
			return true
		}
	}
	return false
}

// special means the policy is only for unusual sign-ins, such as risky ones, so it says nothing about the others.
func (p *caPolicy) special() bool {
	c := p.Conditions
	return len(c.SignInRiskLevels) > 0 || len(c.UserRiskLevels) > 0 || given(c.InsiderRiskLevels) ||
		c.AuthenticationFlows != nil && c.AuthenticationFlows.TransferMethods != "" && c.AuthenticationFlows.TransferMethods != "none"
}

func (p *caPolicy) matchesRisk(r *requirement) bool {
	c := p.Conditions
	if given(c.InsiderRiskLevels) {
		return false
	}
	if r.deviceCodeFlow {
		return p.targetsDeviceCodeFlow() && len(c.SignInRiskLevels) == 0 && len(c.UserRiskLevels) == 0
	}
	if c.AuthenticationFlows != nil && c.AuthenticationFlows.TransferMethods != "" && c.AuthenticationFlows.TransferMethods != "none" {
		return false
	}
	switch {
	case r.signInRisk:
		return has(c.SignInRiskLevels, "high") && len(c.UserRiskLevels) == 0
	case r.userRisk:
		return has(c.UserRiskLevels, "high") && len(c.SignInRiskLevels) == 0
	default:
		return !p.special()
	}
}

// unknownPlatform stands for what Microsoft does not recognise, such as ChromeOS. Only a policy for every platform has it.
const unknownPlatform = "unknown"

var (
	guestKinds = []string{"internalGuest", "b2bCollaborationGuest", "b2bCollaborationMember", "b2bDirectConnectUser", "otherExternalUser", "serviceProvider"}

	modernClients = []string{"browser", "mobileAppsAndDesktopClients"}
	oldClients    = []string{"exchangeActiveSync", "other"}
	platforms     = []string{"android", "iOS", "windows", "macOS", "linux", unknownPlatform}

	names = map[string]string{
		"android": "Android", "windows": "Windows", "linux": "Linux", unknownPlatform: "something else",
		"browser": "browsers", "mobileAppsAndDesktopClients": "apps on computers and phones", "exchangeActiveSync": "Exchange ActiveSync", "other": "other old apps",
	}
)

func named(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = cmp.Or(names[id], id)
	}
	return out
}

// leftOver returns the items that a policy is not for.
func leftOver(all, include, exclude []string, everything string) []string {
	return only(all, func(s string) bool { return has(exclude, s) || !(has(include, everything) || has(include, s)) })
}

func (p *caPolicy) platformsLeftOut(of []string) []string {
	pl := p.Conditions.Platforms
	if pl == nil {
		return nil
	}
	return leftOver(of, pl.Include, pl.Exclude, "all")
}

func (p *caPolicy) clientsLeftOut(of []string) []string {
	if len(p.Conditions.ClientAppTypes) == 0 {
		return nil
	}
	return leftOver(of, p.Conditions.ClientAppTypes, nil, "all")
}

// guestsLeftOut lists the kinds of guest that a policy is not for, at least when they come from some organisations.
func (p *caPolicy) guestsLeftOut() []string {
	if has(p.Conditions.Users.Exclude, guests) {
		return guestKinds
	}
	return p.Conditions.Users.ExcludeGuests.kinds()
}

func (p *caPolicy) isForGuests(kind string) bool {
	u := p.Conditions.Users
	in := has(u.IncludeGuests.kinds(), kind) && u.IncludeGuests.everywhere()
	return !has(p.guestsLeftOut(), kind) && (in || p.everyone() || has(u.Include, guests))
}

func guestsInWords(left []string) (string, bool) {
	switch {
	case len(left) == len(guestKinds):
		return "guests", true
	case len(left) == 1 && strings.EqualFold(left[0], "serviceProvider"):
		return "people from service providers", true
	}
	return "some kinds of guest", true
}

// hole is something that a policy lets past, although it is for the people in question.
type hole struct {
	kind string
	// ids are what gets past, such as roles or platforms. Without them, no other policy can be known to fill the hole.
	ids []string
	// say puts what is left of it in words, and tells whether only the organisation can judge it.
	say func(left []string) (words string, judge bool)
}

func always(words string, judge bool) func([]string) (string, bool) {
	return func([]string) (string, bool) { return words, judge }
}

// tenantPolicies is everything that Numbat needs to judge the policies of a tenant.
type tenantPolicies struct {
	list []caPolicy
	// members are the people in the groups that policies leave out. A group that could not be read is not in it.
	members map[string][]string
	// emergency are the accounts that are kept for emergencies, and have to be left out.
	emergency map[string]bool
}

// peopleLeftOut lists everybody whom a policy leaves out by name or through a group, except for emergency accounts.
func (t *tenantPolicies) peopleLeftOut(p *caPolicy) []string {
	people := only(p.Conditions.Users.Exclude, func(id string) bool { return !strings.EqualFold(id, guests) })
	for _, g := range p.Conditions.Users.ExcludeGroups {
		people = append(people, t.members[g]...)
	}
	slices.Sort(people)
	return only(slices.Compact(people), func(id string) bool { return !t.emergency[id] })
}

// requirement is what a tenant should ask for, and of whom.
type requirement struct {
	met             func(*caPolicy) bool // the policy asks for it
	admins          bool                 // it is for administrators, and not for everyone
	office          bool                 // it is for email and files, and not for every app
	azureMgmt       bool                 // it is for Microsoft Azure Management
	adminPortals    bool                 // it is for Microsoft Admin Portals
	regSecurityInfo bool                 // it targets security info registration
	signInRisk      bool                 // it targets high-risk sign-ins
	userRisk        bool                 // it targets high-risk users
	deviceCodeFlow  bool                 // it targets OAuth device code sign-in flow
	clients         []string             // the kinds of app that it is for
	platforms       []string             // when set, only these platforms matter
}

func (r *requirement) targetPlatforms() []string {
	if len(r.platforms) > 0 {
		return r.platforms
	}
	return platforms
}

func (r *requirement) apps(p *caPolicy) bool {
	if r.regSecurityInfo {
		return p.coversSecurityInfoReg()
	}
	if r.office {
		return p.coversOffice()
	}
	if r.azureMgmt {
		return p.coversAzureMgmt()
	}
	if r.adminPortals {
		return p.coversAdminPortals()
	}
	return p.allApps()
}

// candidate reports whether a policy could be the one that asks for it. Its holes say how far it goes.
func (r *requirement) candidate(p *caPolicy) bool {
	u := p.Conditions.Users
	who := p.everyone() || r.admins && (slices.ContainsFunc(u.IncludeRoles, isAdminRole) || len(u.IncludeGroups) > 0)
	return who && r.apps(p) && len(p.clientsLeftOut(r.clients)) < len(r.clients) && len(p.platformsLeftOut(r.targetPlatforms())) < len(r.targetPlatforms())
}

func isAdminRole(id string) bool { return has(minimumRoles, id) }

// holes lists what a policy lets past.
func (t *tenantPolicies) holes(p *caPolicy, r *requirement) []hole {
	c, u := p.Conditions, p.Conditions.Users
	var out []hole
	if l := c.Locations; l != nil {
		if !has(l.Include, "All") {
			out = append(out, hole{"places", nil, always("sign-ins from other places than the ones it names", false)})
		}
		if len(l.Exclude) > 0 {
			out = append(out, hole{"location", l.Exclude, func(left []string) (string, bool) {
				if has(left, "AllTrusted") {
					return "trusted locations", false
				}
				return countOf(len(left), "location", "locations"), false
			}})
		}
	}
	if missing := p.platformsLeftOut(r.targetPlatforms()); len(missing) > 0 {
		out = append(out, hole{"platform", missing, func(left []string) (string, bool) {
			return "devices that run " + joined(named(left), "or"), false
		}})
	}
	if missing := p.clientsLeftOut(r.clients); len(missing) > 0 {
		out = append(out, hole{"client", missing, func(left []string) (string, bool) { return AndList(named(left)), false }})
	}
	if c.Devices != nil && c.Devices.Filter != nil {
		f := c.Devices.Filter
		out = append(out, hole{"device", []string{f.others()}, always(f.leavesOut("devices"), false)})
	}

	// Who gets past.
	roles := only(u.ExcludeRoles, func(id string) bool { return !strings.EqualFold(id, directorySyncRoleID) })
	if certain := only(roles, func(id string) bool { return !r.admins || isAdminRole(id) }); len(certain) > 0 {
		out = append(out, hole{"role", certain, rolesInWords})
	}
	// Who has another role can be an administrator as well, and is then left out too.
	if others := only(roles, func(id string) bool { return r.admins && !isAdminRole(id) }); len(others) > 0 {
		out = append(out, hole{"other role", others, always("administrators who also have a role that it leaves out", true)})
	}
	if missing := only(minimumRoles, func(id string) bool { return !has(u.IncludeRoles, id) }); r.admins && !p.everyone() && len(missing) > 0 {
		say := rolesInWords
		if len(u.IncludeGroups) > 0 {
			say = always("administrators who are not in the groups that it is for", true)
		}
		out = append(out, hole{"scope", missing, say})
	}
	if people := t.peopleLeftOut(p); len(people) > 0 {
		all := len(people)
		out = append(out, hole{"person", people, func(left []string) (string, bool) {
			if len(left) == all && len(u.ExcludeGroups) == 1 && len(t.members[u.ExcludeGroups[0]]) == all {
				return fmt.Sprintf("a group of %s", countOf(all, "member", "members")), all <= maxExceptions
			}
			return countOf(len(left), "person", "people"), len(left) <= maxExceptions
		}})
	}
	if unread := only(u.ExcludeGroups, func(id string) bool { _, read := t.members[id]; return !read }); len(unread) > 0 {
		out = append(out, hole{"group", unread, func(left []string) (string, bool) {
			return countOf(len(left), "group", "groups") + " that Numbat cannot read", true
		}})
	}
	if kinds := p.guestsLeftOut(); !r.regSecurityInfo && len(kinds) > 0 {
		out = append(out, hole{"guest", kinds, guestsInWords})
	}

	// Which apps get past. If it is about email and files, a policy that leaves those out is not here at all.
	if apps := c.Applications.Exclude; len(apps) > 0 && !r.office && !r.regSecurityInfo && !r.azureMgmt && !r.adminPortals {
		out = append(out, hole{"app", apps, func(left []string) (string, bool) { return countOf(len(left), "app", "apps"), true }})
	}
	if f := c.Applications.Filter; f != nil {
		out = append(out, hole{"apps", nil, always(f.leavesOut("apps"), true)})
	}
	if p.preview {
		out = append(out, hole{"preview", nil, always("whatever its preview conditions leave out", true)})
	}
	return out
}

// covers reports whether a policy is for one thing that another one lets past.
func (t *tenantPolicies) covers(p *caPolicy, r *requirement, kind, id string) bool {
	c, u := p.Conditions, p.Conditions.Users
	switch kind {
	case "role", "other role", "scope":
		return !has(u.ExcludeRoles, id) && (p.everyone() || has(u.IncludeRoles, id))
	case "group":
		return !has(u.ExcludeGroups, id) && (p.everyone() || has(u.IncludeGroups, id))
	case "guest":
		return p.isForGuests(id)
	case "person":
		in := slices.ContainsFunc(u.IncludeGroups, func(g string) bool { return has(t.members[g], id) })
		return !has(t.peopleLeftOut(p), id) && (p.everyone() || has(u.Include, id) || in)
	case "app":
		return r.candidateElsewhere(p) && !has(c.Applications.Exclude, id) && (p.allApps() || has(c.Applications.Include, id))
	case "platform":
		return r.candidate(p) && !has(p.platformsLeftOut(r.targetPlatforms()), id)
	case "client":
		return r.candidate(p) && !has(p.clientsLeftOut(r.clients), id)
	case "device":
		return r.candidate(p) && (c.Devices == nil || c.Devices.Filter == nil || c.Devices.Filter.own() == id)
	case "location":
		l := c.Locations
		return r.candidate(p) && (l == nil || !has(l.Exclude, id) && (has(l.Include, "All") || has(l.Include, id)))
	}
	return false
}

// candidateElsewhere is for a policy that need not be for all apps.
func (r *requirement) candidateElsewhere(p *caPolicy) bool {
	q := *p
	q.Conditions.Applications.Include, q.Conditions.Applications.Exclude = []string{"All"}, nil
	return r.candidate(&q)
}

// people are the kinds of hole that are about who somebody is. Whether a policy is for all administrators does not matter
// for those, because covers() has looked at whether it is for them.
var people = []string{"role", "other role", "scope", "group", "guest", "person"}

// harmless reports whether a hole in the policy that fills one does not matter, because it is of the same kind and covers()
// has looked at it. Two roles or groups can have the same person in them, so for those it does.
func harmless(own, filled string) bool {
	switch filled {
	case "platform", "client", "device", "app", "person", "guest":
		return own == filled
	case "location":
		return own == "places"
	}
	return false
}

// judge finds out how far a requirement goes: what gets past the policy that goes furthest, and is not taken care of by any
// other. One that blocks a sign-in takes care of it as well as one that asks for the same thing.
func (t *tenantPolicies) judge(r *requirement) (best Reach, found bool) {
	var fillers []*caPolicy
	for i := range t.list {
		p := &t.list[i]
		if p.State != "enabled" {
			continue
		}
		if (p.matchesRisk(r) && (r.met(p) || p.blocks())) || ((r.signInRisk || r.userRisk || r.deviceCodeFlow) && !p.special() && p.blocks()) {
			fillers = append(fillers, p)
		}
	}
	fewest := 0
	for _, p := range fillers {
		if !p.matchesRisk(r) || !r.met(p) || !r.candidate(p) {
			continue
		}
		open := t.holes(p, r)
		// Something certain matters more than something to judge, so what is certain is filled first.
		slices.SortStableFunc(open, func(a, b hole) int {
			_, ja := a.say(a.ids)
			_, jb := b.say(b.ids)
			return cmp.Compare(btoi(ja), btoi(jb))
		})
		// relied holds the holes that something else was filled in spite of. They stay open, or two holes could hide each other.
		relied, borrowed := map[int]bool{}, 0
		fill := func(i int, f *caPolicy, mayAdd bool) {
			if f == p || relied[i] || len(open[i].ids) == 0 {
				return
			}
			spite, added, ok := t.inSpiteOf(f, r, open, i)
			if !ok || len(added) > 0 && !mayAdd {
				return
			}
			left := only(open[i].ids, func(id string) bool { return !t.covers(f, r, open[i].kind, id) })
			if len(left) == len(open[i].ids) {
				return
			}
			if open[i].ids = left; len(left) == 0 {
				open[i].kind = ""
			}
			borrowed += len(added)
			for _, h := range added {
				at := slices.IndexFunc(open, func(o hole) bool { return o.kind == h.kind })
				if at < 0 {
					at, open = len(open), append(open, h)
				} else {
					open[at].ids = append(slices.Clone(open[at].ids), only(h.ids, func(id string) bool { return !has(open[at].ids, id) })...)
				}
				spite = append(spite, at)
			}
			for _, s := range spite {
				relied[s] = true
			}
		}
		// A policy without exceptions of its own is the better one to fill a hole, so those come first.
		for _, mayAdd := range []bool{false, true} {
			for i := range len(open) {
				for _, f := range fillers {
					fill(i, f, mayAdd)
				}
			}
		}
		reach := Reach{Policy: p.DisplayName}
		for _, h := range open {
			if h.kind == "" {
				continue
			}
			if words, judge := h.say(h.ids); judge {
				reach.ToJudge = append(reach.ToJudge, words)
			} else {
				reach.LeavesOut = append(reach.LeavesOut, words)
			}
		}
		// Of two that go equally far, the one to name is the one that has the exceptions itself.
		if !found || cmp.Or(cmp.Compare(len(reach.LeavesOut), len(best.LeavesOut)), cmp.Compare(len(reach.ToJudge), len(best.ToJudge)), cmp.Compare(borrowed, fewest)) < 0 {
			best, found, fewest = reach, true, borrowed
		}
	}
	return best, found
}

// inSpiteOf finds out whether a policy can fill one of the open holes although it has holes itself. It can if those are open
// anyway, and get reported. It can also if they are for people to judge. Those are added, so that they get reported too.
func (t *tenantPolicies) inSpiteOf(f *caPolicy, r *requirement, open []hole, filling int) (spite []int, added []hole, ok bool) {
	kind := open[filling].kind
	if kind != "app" && !r.apps(f) {
		return nil, nil, false
	}
	for _, own := range t.holes(f, r) {
		if harmless(own.kind, kind) || slices.Contains(people, kind) && own.kind == "scope" {
			continue
		}
		same := slices.IndexFunc(open, func(h hole) bool {
			return h.kind == own.kind && len(own.ids) > 0 && !slices.ContainsFunc(own.ids, func(id string) bool { return !has(h.ids, id) })
		})
		if same >= 0 && same != filling {
			spite = append(spite, same)
			continue
		}
		if _, judge := own.say(own.ids); !judge || len(own.ids) == 0 || own.kind == kind {
			return nil, nil, false
		}
		added = append(added, own)
	}
	return spite, added, true
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// judgeAll says what the policies of a tenant require, and of whom.
func (t *tenantPolicies) judgeAll(ca *ConditionalAccessSummary) {
	ask := func(r requirement) (Reach, bool) {
		reach, found := t.judge(&r)
		met := found && len(reach.LeavesOut)+len(reach.ToJudge) == 0
		if met {
			return Reach{Policy: reach.Policy}, true
		}
		reach.ReportOnly = slices.ContainsFunc(t.list, func(p caPolicy) bool {
			who := p.everyone() || r.admins && slices.ContainsFunc(p.Conditions.Users.IncludeRoles, isAdminRole)
			return p.State == "enabledForReportingButNotEnforced" && p.matchesRisk(&r) && r.met(&p) && r.candidate(&p) && who
		})
		return reach, false
	}

	mfa := func(p *caPolicy) bool { return p.requires(anyMFA, strongMFA) }
	ca.EveryoneMFA, ca.AllUsersMFAEnforced = ask(requirement{met: mfa, clients: modernClients})
	if _, met := ask(requirement{met: mfa, admins: true, clients: modernClients}); met {
		ca.AdminMFAEnforced = true
	}
	strong := func(p *caPolicy) bool { return p.requires(strongMFA) }
	ca.AdminMFA, ca.PhishingResistantAdmins = ask(requirement{met: strong, admins: true, clients: modernClients})

	ca.ManagedDevice, ca.CompliantDeviceEnforced = ask(requirement{met: (*caPolicy).requiresManagedDevice, office: true, clients: modernClients})
	ca.CompliantDevicePartly = !ca.CompliantDeviceEnforced && !ca.ManagedDevice.Unclear() && slices.ContainsFunc(t.list, func(p caPolicy) bool {
		return p.State == "enabled" && p.coversOffice() && p.requiresManagedDevice()
	})

	if ca.SecurityDefaults {
		return // they block old sign-in methods
	}
	// Old apps cannot do MFA or show that a device is managed, so a policy that requires either stops them as well:
	// https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-conditions#client-apps
	stops := func(p *caPolicy) bool {
		return p.requires("block", anyMFA, strongMFA, "compliantDevice", "domainJoinedDevice")
	}
	ca.LegacyAuth, ca.LegacyAuthBlocked = ask(requirement{met: stops, clients: oldClients})

	riskSignIn := func(p *caPolicy) bool { return p.requires("block", anyMFA, strongMFA) }
	ca.SignInRisk, ca.SignInRiskEnforced = ask(requirement{met: riskSignIn, clients: modernClients, signInRisk: true})

	riskUser := func(p *caPolicy) bool {
		return p.blocks() || (p.requires("passwordChange") && p.requires(anyMFA, strongMFA))
	}
	ca.UserRisk, ca.UserRiskEnforced = ask(requirement{met: riskUser, clients: modernClients, userRisk: true})

	freqReach, freqOK := ask(requirement{met: (*caPolicy).limitsSignInFrequency, admins: true, clients: modernClients})
	browserReach, browserOK := ask(requirement{met: (*caPolicy).blocksPersistentBrowser, admins: true, clients: []string{"browser"}})
	switch {
	case freqOK && browserOK:
		ca.AdminSession, ca.AdminSessionEnforced = Reach{Policy: cmp.Or(freqReach.Policy, browserReach.Policy)}, true
	case !freqOK:
		ca.AdminSession, ca.AdminSessionEnforced = freqReach, false
	default:
		ca.AdminSession, ca.AdminSessionEnforced = browserReach, false
	}

	protectsReg := func(p *caPolicy) bool {
		return p.requires("block", anyMFA, strongMFA, "compliantDevice", "domainJoinedDevice")
	}
	ca.RegSecurityInfo, ca.RegSecurityInfoEnforced = ask(requirement{met: protectsReg, clients: modernClients, regSecurityInfo: true})

	ca.DeviceCodeFlow, ca.DeviceCodeFlowBlocked = ask(requirement{met: (*caPolicy).blocks, clients: modernClients, deviceCodeFlow: true})

	ca.TokenProtection, ca.TokenProtectionEnforced = ask(requirement{
		met:       (*caPolicy).enforcesTokenProtection,
		office:    true,
		clients:   []string{"mobileAppsAndDesktopClients"},
		platforms: []string{"windows"},
	})

	ca.AzureMgmtMFA, ca.AzureMgmtMFAEnforced = ask(requirement{met: mfa, clients: modernClients, azureMgmt: true})
	ca.AdminPortalsMFA, ca.AdminPortalsMFAEnforced = ask(requirement{met: mfa, clients: modernClients, adminPortals: true})
	ca.MobileAppProtection, ca.MobileAppProtectionEnforced = ask(requirement{
		met:       (*caPolicy).requiresMobileAppProtection,
		office:    true,
		clients:   []string{"mobileAppsAndDesktopClients"},
		platforms: []string{"iOS", "android"},
	})
	ca.UnknownPlatforms, ca.UnknownPlatformsBlocked = ask(requirement{
		met:       (*caPolicy).blocks,
		clients:   modernClients,
		platforms: []string{unknownPlatform},
	})
}

// AndList joins words the way people do, such as "guests, 2 apps and trusted locations".
func AndList(items []string) string { return joined(items, "and") }

func joined(items []string, last string) string {
	if len(items) < 2 {
		return strings.Join(items, "")
	}
	return strings.Join(items[:len(items)-1], ", ") + " " + last + " " + items[len(items)-1]
}

// rolesInWords says who has these administrator roles.
func rolesInWords(ids []string) (string, bool) {
	known := make([]string, 0, len(ids))
	for _, id := range ids {
		if n := roleNames[strings.ToLower(id)]; n != "" {
			known = append(known, n)
		}
	}
	switch {
	case len(known) < len(ids) && len(known) == 0:
		return "people with " + countOf(len(ids), "administrator role", "administrator roles"), false
	case len(ids) == 1:
		return "people with the " + known[0] + " role", false
	case len(known) == len(ids) && len(ids) <= 3:
		return "people with the " + AndList(known) + " roles", false
	}
	return fmt.Sprintf("people with %d administrator roles, such as %s", len(ids), known[0]), false
}
