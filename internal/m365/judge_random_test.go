package m365

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
)

// signIn is one way to sign in to the pretend tenant of TestTheJudgeAgreesWithATenant.
type signIn struct {
	who, app, platform, client string
	place                      string // trusted, abroad or elsewhere
	picked                     bool   // the device is one that the rule picks out
}

// The pretend tenant. Nobody can read the group "hidden".
var (
	inviter  = "95e79109-95c0-4d8e-aee3-d01accf2d47b"
	second   = minimumRoles[1]
	rolesOf  = map[string][]string{"admin": {globalAdminTemplateID}, "both": {second, inviter}, "helper": {inviter}}
	guestsOf = map[string]string{"visitor": "b2bCollaborationGuest", "partner": "serviceProvider"}
	groupsOf = map[string][]string{"few": {"p1", "p2", "admin"}, "many": {"p1", "p2", "p3", "p4", "p5", "p6", "both"}, "hidden": {"p7", "both"}}
	everyone = []string{"p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "admin", "both", "helper", "visitor", "partner"}
)

// applies does what Entra ID does: it looks at each condition of a policy for one sign-in.
func applies(p *caPolicy, s signIn) bool {
	c, u := p.Conditions, p.Conditions.Users
	inGroup := func(ids []string) bool {
		return slices.ContainsFunc(ids, func(g string) bool { return has(groupsOf[g], s.who) })
	}
	inRole := func(ids []string) bool {
		return slices.ContainsFunc(ids, func(r string) bool { return has(rolesOf[s.who], r) })
	}
	kind := guestsOf[s.who]
	asGuest := func(ids []string, g *caGuests) bool {
		return kind != "" && (has(ids, guests) || has(g.kinds(), kind) && g.everywhere())
	}
	in := has(u.Include, "All") || has(u.Include, s.who) || inGroup(u.IncludeGroups) || inRole(u.IncludeRoles) || asGuest(u.Include, u.IncludeGuests)
	out := has(u.Exclude, s.who) || inGroup(u.ExcludeGroups) || inRole(u.ExcludeRoles) || asGuest(u.Exclude, u.ExcludeGuests)
	if !in || out || has(c.Applications.Exclude, s.app) || !has(c.Applications.Include, "All") && !has(c.Applications.Include, s.app) {
		return false
	}
	if t := c.ClientAppTypes; len(t) > 0 && !has(t, "all") && !has(t, s.client) {
		return false
	}
	if pl := c.Platforms; pl != nil && (has(pl.Exclude, s.platform) || !has(pl.Include, "all") && !has(pl.Include, s.platform)) {
		return false
	}
	if l := c.Locations; l != nil {
		names := map[string][]string{"trusted": {"AllTrusted"}, "abroad": {"abroad"}}[s.place]
		if slices.ContainsFunc(names, func(n string) bool { return has(l.Exclude, n) }) || !has(l.Include, "All") && !slices.ContainsFunc(names, func(n string) bool { return has(l.Include, n) }) {
			return false
		}
	}
	return c.Devices == nil || (c.Devices.Filter.Mode == "include") == s.picked
}

func randomPolicy(rnd *rand.Rand) caPolicy {
	chance := func(pct int) bool { return rnd.IntN(100) < pct }
	some := func(from ...string) []string {
		out := only(from, func(string) bool { return chance(50) })
		if len(out) == 0 {
			out = from[:1]
		}
		return out
	}
	p := caPolicy{State: "enabled"}
	c, u := &p.Conditions, &p.Conditions.Users
	switch {
	case chance(60):
		u.Include = []string{"All"}
	case chance(40):
		u.IncludeRoles = some(append(slices.Clone(minimumRoles[2:]), globalAdminTemplateID, second, inviter)...)
		if chance(60) {
			u.IncludeRoles = minimumRoles
		}
	case chance(30):
		u.IncludeGroups = some("few", "many", "hidden")
	case chance(50):
		u.IncludeGuests = &caGuests{Types: strings.Join(some(guestKinds...), ",")}
	default:
		u.Include = some(everyone...)
	}
	if chance(25) {
		u.Exclude = some("p8", "p7", "admin", guests)
	}
	if chance(20) {
		u.ExcludeGroups = some("few", "many", "hidden")
	}
	if chance(20) {
		u.ExcludeRoles = some(inviter, second, globalAdminTemplateID)
	}
	if chance(10) {
		u.ExcludeGuests = &caGuests{Types: strings.Join(some(guestKinds...), ",")}
	}
	c.Applications.Include = []string{"All"}
	if chance(15) {
		c.Applications.Include = some("a", "b")
	} else if chance(15) {
		c.Applications.Exclude = some("a", "b")
	}
	if chance(20) {
		c.ClientAppTypes = some(modernClients...)
	}
	if chance(35) {
		c.Platforms = &struct {
			Include []string `json:"includePlatforms"`
			Exclude []string `json:"excludePlatforms"`
		}{Include: []string{"all"}}
		if chance(50) {
			c.Platforms.Exclude = some("iOS", "android")
		} else {
			c.Platforms.Include = some("iOS", "android", "windows", "macOS", "linux")
		}
	}
	if chance(20) {
		c.Locations = &struct {
			Include []string `json:"includeLocations"`
			Exclude []string `json:"excludeLocations"`
		}{Include: []string{"All"}}
		if chance(70) {
			c.Locations.Exclude = some("AllTrusted", "abroad")
		} else {
			c.Locations.Include = some("AllTrusted", "abroad")
		}
	}
	if chance(20) {
		c.Devices = &struct {
			Filter *caFilter `json:"deviceFilter"`
		}{&caFilter{Mode: []string{"include", "exclude"}[rnd.IntN(2)], Rule: "r"}}
	}
	p.GrantControls = &struct {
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
	}{Operator: "OR", BuiltInControls: []string{anyMFA}}
	if chance(30) {
		p.GrantControls.BuiltInControls = []string{"block"}
	}
	return p
}

// The judge reasons about policies. This tries every sign-in instead, in tenants with a few policies made up at random. The
// judge must never be happier than that: what gets past has to be in what it says.
func TestTheJudgeAgreesWithATenant(t *testing.T) {
	var all []signIn
	for _, who := range everyone {
		for _, app := range []string{"a", "b", "c"} {
			for _, platform := range platforms {
				for _, client := range modernClients {
					for _, place := range []string{"trusted", "abroad", "elsewhere"} {
						all = append(all, signIn{who, app, platform, client, place, false}, signIn{who, app, platform, client, place, true})
					}
				}
			}
		}
	}
	tenants := 20_000
	if testing.Short() {
		tenants = 2_000
	}
	rnd := rand.New(rand.NewPCG(2026, 12))
	passes, fine, harsh := 0, 0, 0
	for n := range tenants {
		tp := &tenantPolicies{members: map[string][]string{"few": groupsOf["few"], "many": groupsOf["many"]}}
		for range 1 + rnd.IntN(4) {
			tp.list = append(tp.list, randomPolicy(rnd))
			tp.list[len(tp.list)-1].DisplayName = fmt.Sprint("policy ", len(tp.list))
		}
		admins := rnd.IntN(2) == 0
		reach, found := tp.judge(&requirement{met: func(p *caPolicy) bool { return p.requires(anyMFA, strongMFA) }, admins: admins, clients: modernClients})
		var past []signIn
		for _, s := range all {
			if admins && !slices.ContainsFunc(rolesOf[s.who], isAdminRole) {
				continue
			}
			if !slices.ContainsFunc(tp.list, func(p caPolicy) bool { return applies(&p, s) }) {
				past = append(past, s)
			}
		}
		passed := found && len(reach.LeavesOut)+len(reach.ToJudge) == 0
		if len(past) == 0 {
			fine++
			if !passed {
				harsh++
			}
		}
		if passed {
			passes++
		}
		if why := tooHappy(reach, found, past); why != "" {
			t.Fatalf("tenant %d, administrators %v: %s\n%+v\n%s", n, admins, why, reach, describe(tp.list))
		}
	}
	t.Logf("%d tenants, %d of them fine, and %d judged so; %d more were judged too harshly", tenants, fine, passes, harsh)
	if passes < tenants/100 {
		t.Errorf("only %d tenants pass, so this says little", passes)
	}
}

// tooHappy returns a sign-in that gets past, and that the verdict says nothing about.
func tooHappy(reach Reach, found bool, past []signIn) string {
	if !found || len(reach.LeavesOut) > 0 || len(past) == 0 {
		return ""
	}
	said := strings.Join(reach.ToJudge, ", ")
	mentions := func(s string) bool { return strings.Contains(said, s) }
	people := map[string]bool{}
	for _, s := range past {
		switch {
		case mentions("app"), mentions("guest") && guestsOf[s.who] != "", mentions("service providers") && s.who == "partner",
			mentions("cannot read") && has(groupsOf["hidden"], s.who), mentions("also have a role") && has(rolesOf[s.who], inviter),
			mentions("not in the groups"):
			continue
		}
		people[s.who] = true
	}
	if len(people) > 0 && !mentions("person") && !mentions("people") && !mentions("member") || len(people) > maxExceptions {
		return fmt.Sprintf("%d people get past, such as %+v", len(people), past[0])
	}
	return ""
}

func describe(list []caPolicy) string {
	var out []string
	for _, p := range list {
		c := p.Conditions
		line := fmt.Sprintf("%s %v: users %+v, apps %+v, clients %v", p.DisplayName, p.GrantControls.BuiltInControls, c.Users, c.Applications, c.ClientAppTypes)
		if c.Platforms != nil {
			line += fmt.Sprintf(", platforms %+v", *c.Platforms)
		}
		if c.Locations != nil {
			line += fmt.Sprintf(", places %+v", *c.Locations)
		}
		if c.Devices != nil {
			line += fmt.Sprintf(", filter %+v", *c.Devices.Filter)
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}
