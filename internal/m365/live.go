package m365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	graphAppID            = "00000003-0000-0000-c000-000000000000"
	globalAdminTemplateID = "62e90394-69f5-4237-9190-012177145e10"
	// phishingResistantStrengthID is the built-in "Phishing-resistant MFA" authentication strength.
	phishingResistantStrengthID = "00000000-0000-0000-0000-000000000004"
	maxPages                    = 200
	maxStoredUsers              = 500
)

// TXTResolver looks up DNS TXT records.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

type apiError struct {
	Status int
	Path   string
	Body   string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("GET %s returned HTTP %d", e.Path, e.Status)
}

// areaResult turns a read error into something an administrator can act on.
func areaResult(err error, permission string) AreaStatus {
	var ae *apiError
	switch {
	case err == nil:
		return AreaStatus{Status: AreaOK}
	case errors.As(err, &ae) && (ae.Status == http.StatusForbidden || ae.Status == http.StatusUnauthorized):
		return AreaStatus{Status: AreaNoPermission, Detail: "Microsoft refused this read. It needs " + permission + " with admin consent, and some reports also need the matching licence."}
	case errors.As(err, &ae):
		return AreaStatus{Status: AreaFailed, Detail: fmt.Sprintf("Microsoft returned HTTP %d.", ae.Status)}
	}
	return AreaStatus{Status: AreaFailed, Detail: "The request did not complete: " + err.Error()}
}

// syncLiveGraph reads every area of the tenant. One area failing does not stop the others, but it is
// recorded in Coverage. The sync as a whole fails only if Numbat cannot sign in.
func (c *Connector) syncLiveGraph(ctx context.Context) (*Snapshot, error) {
	token, err := c.acquireToken(ctx, strings.TrimRight(c.cfg.GraphBaseURL, "/")+"/.default")
	if err != nil {
		return nil, fmt.Errorf("sign in to Microsoft Graph: %w", err)
	}
	snap := &Snapshot{TenantID: c.cfg.TenantID, Mode: ModeLive, Rules: JudgingRules, SyncedAt: time.Now().UTC()}
	g := graph{c: c, token: token}

	domains, orgErr := g.organisation(ctx, snap)
	policies, caErr := g.conditionalAccess(ctx, snap)

	// The three Defender readers below run concurrently using this shared token and write strictly
	// disjoint fields of snap.Defender (do not replace snap.Defender as a whole struct).
	var (
		defTokenOnce sync.Once
		defToken     string
		defTokenErr  error
	)
	getDefenderToken := func() (string, error) {
		defTokenOnce.Do(func() {
			defToken, defTokenErr = c.acquireToken(ctx, defenderScope)
		})
		return defToken, defTokenErr
	}
	defBase := strings.TrimRight(c.cfg.DefenderBaseURL, "/")

	var mu sync.Mutex
	cov := map[string]AreaStatus{
		AreaConditionalAccess: areaResult(caErr, "Policy.Read.All"),
		AreaExchange:          {Status: AreaNotSupported, Detail: "Microsoft Graph does not expose Safe Links or Safe Attachments. Check them in the Defender portal."},
	}
	// Each reader fills its own part of the snapshot, so they can run at the same time.
	readers := map[string]struct {
		permission string
		read       func() error
	}{
		AreaSecureScore:         {"SecurityEvents.Read.All", func() error { return g.secureScore(ctx, snap) }},
		AreaIntune:              {"DeviceManagementManagedDevices.Read.All", func() error { return g.intune(ctx, snap) }},
		AreaIntuneSettings:      {"DeviceManagementServiceConfig.Read.All", func() error { return g.intuneSettings(ctx, snap) }},
		AreaIntuneEnrollment:    {"DeviceManagementServiceConfig.Read.All", func() error { return g.intuneEnrollment(ctx, snap) }},
		AreaMFA:                 {"AuditLog.Read.All", func() error { return g.mfaRegistration(ctx, snap) }},
		AreaPrivilegedRoles:     {"RoleManagement.Read.Directory", func() error { return g.privilegedRoles(ctx, snap, policies) }},
		AreaPIMPolicy:           {"RoleManagement.Read.Directory (or RoleManagementPolicy.Read.Directory)", func() error { return g.pimRolePolicy(ctx, snap) }},
		AreaEntraPolicies:       {"Policy.Read.All", func() error { return g.entraAuthorizationPolicy(ctx, snap) }},
		AreaTokenPolicies:       {"Policy.Read.All", func() error { return g.tokenLifetimePolicies(ctx, snap) }},
		AreaIdleTimeout:         {"Policy.Read.All", func() error { return g.activityBasedTimeoutPolicies(ctx, snap) }},
		AreaAuthFlows:           {"Policy.Read.All", func() error { return g.authenticationFlowsPolicy(ctx, snap) }},
		AreaGroupSettings:       {"GroupSettings.Read.All (or Directory.Read.All)", func() error { return g.groupSettings(ctx, snap) }},
		AreaNamedLocations:      {"Policy.Read.All", func() error { return g.namedLocations(ctx, snap) }},
		AreaDomains:             {"Domain.Read.All", func() error { return g.domainsPolicy(ctx, snap) }},
		AreaSecurityDefaults:    {"Policy.Read.All", func() error { return g.securityDefaultsPolicy(ctx, snap) }},
		AreaAdminConsent:        {"Policy.Read.All", func() error { return g.adminConsentRequestPolicy(ctx, snap) }},
		AreaAppManagement:       {"Policy.Read.All", func() error { return g.defaultAppManagementPolicy(ctx, snap) }},
		AreaDeviceRegistration:  {"Policy.Read.DeviceConfiguration", func() error { return g.deviceRegistrationPolicy(ctx, snap) }},
		AreaAuthMethods:         {"Policy.Read.All (or Policy.Read.AuthenticationMethod)", func() error { return g.entraAuthMethodsPolicy(ctx, snap) }},
		AreaCrossTenant:         {"Policy.Read.All", func() error { return g.crossTenantAccessDefault(ctx, snap) }},
		AreaCrossTenantPartners: {"Policy.Read.All", func() error { return g.crossTenantAccessPartners(ctx, snap) }},
		AreaSharePoint:          {"SharePointTenantSettings.Read.All", func() error { return g.sharePointSettings(ctx, snap) }},
		AreaAppCredentials:      {"Application.Read.All", func() error { return g.appCredentials(ctx, snap) }},
		AreaOAuthGrants:         {"Directory.Read.All", func() error { return g.oauthGrants(ctx, snap) }},
		AreaSecurityIncidents:   {"SecurityIncident.Read.All", func() error { return g.securityIncidents(ctx, snap) }},
		AreaRiskyUsers:          {"IdentityRiskyUser.Read.All", func() error { return g.riskyUsers(ctx, snap) }},
		AreaRiskyWorkloads:      {"IdentityRiskyServicePrincipal.Read.All", func() error { return g.riskyWorkloads(ctx, snap) }},
		AreaDefender: {"Vulnerability.Read.All and Score.Read.All on the Defender for Endpoint API", func() error {
			tok, err := getDefenderToken()
			if err != nil {
				return err
			}
			return c.defenderWithToken(ctx, defBase, tok, snap)
		}},
		AreaDefenderSensors: {"Machine.Read.All on the Defender for Endpoint API", func() error {
			tok, err := getDefenderToken()
			if err != nil {
				return err
			}
			return graph{c: c, token: tok}.defenderSensors(ctx, defBase, snap)
		}},
		AreaDefenderAlerts: {"Alert.Read.All on the Defender for Endpoint API", func() error {
			tok, err := getDefenderToken()
			if err != nil {
				return err
			}
			return graph{c: c, token: tok}.defenderAlerts(ctx, defBase, snap)
		}},
		AreaEmailAuth: {"Organization.Read.All", func() error {
			if orgErr != nil {
				return orgErr
			}
			return c.emailAuthentication(ctx, snap, domains)
		}},
	}
	var wg sync.WaitGroup
	for area, r := range readers {
		wg.Go(func() {
			res := areaResult(r.read(), r.permission)
			mu.Lock()
			cov[area] = res
			mu.Unlock()
		})
	}
	wg.Wait()

	if policies != nil {
		policies.judgeAll(&snap.ConditionalAccess)
	}
	snap.Coverage = cov
	snap.Findings = evaluateM365Findings(snap)
	return snap, nil
}

type graph struct {
	c     *Connector
	token string
}

func (g graph) get(ctx context.Context, path string, dst any) error {
	return g.c.graphGet(ctx, g.token, path, dst)
}

// getAll follows @odata.nextLink. Running out of pages is an error, because a partial count of
// administrators or devices would be reported as if it were complete.
func getAll[T any](ctx context.Context, g graph, path string) ([]T, error) {
	var all []T
	next := path
	for range maxPages {
		var page struct {
			Value    []T    `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := g.get(ctx, next, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		if page.NextLink == "" {
			return all, nil
		}
		if !g.c.trustedLink(page.NextLink) {
			return nil, errors.New("Microsoft Graph returned a next page on a different host")
		}
		next = page.NextLink
	}
	return nil, fmt.Errorf("stopped after %d pages", maxPages)
}

// trustedLink keeps the bearer token from following a page link to another host.
func (c *Connector) trustedLink(link string) bool {
	for _, base := range []string{c.cfg.GraphBaseURL, c.cfg.DefenderBaseURL} {
		if strings.HasPrefix(link, strings.TrimRight(base, "/")+"/") {
			return true
		}
	}
	return false
}

func (g graph) organisation(ctx context.Context, snap *Snapshot) ([]string, error) {
	var resp struct {
		Value []struct {
			DisplayName     string `json:"displayName"`
			VerifiedDomains []struct {
				Name      string `json:"name"`
				IsDefault bool   `json:"isDefault"`
			} `json:"verifiedDomains"`
		} `json:"value"`
	}
	err := g.get(ctx, "/v1.0/organization", &resp)
	var domains []string
	if err == nil && len(resp.Value) > 0 {
		snap.TenantName = resp.Value[0].DisplayName
		for _, d := range resp.Value[0].VerifiedDomains {
			if d.IsDefault {
				snap.PrimaryDomain = d.Name
			}
			// Microsoft runs onmicrosoft.com, so its DNS is not the customer's to fix.
			if !strings.HasSuffix(strings.ToLower(d.Name), ".onmicrosoft.com") {
				domains = append(domains, d.Name)
			}
		}
	}
	if snap.TenantName == "" {
		snap.TenantName = "Microsoft 365 tenant " + g.c.cfg.TenantID
	}
	return domains, err
}

const maxSecureScoreActions = 25

var (
	htmlTagPattern    = regexp.MustCompile(`<[^>]+>`)
	whitespacePattern = regexp.MustCompile(`\s+`)
)

func cleanSecureScoreText(raw string) string {
	s := htmlTagPattern.ReplaceAllString(raw, " ")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "\u2014", " - ")
	s = whitespacePattern.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

func isRawFalse(raw json.RawMessage) bool {
	s := strings.TrimSpace(strings.ToLower(string(raw)))
	return s == "false" || s == `"false"`
}

type secureScoreControlProfile struct {
	ID                  string  `json:"id"`
	Title               string  `json:"title"`
	MaxScore            float64 `json:"maxScore"`
	Remediation         string  `json:"remediation"`
	Deprecated          bool    `json:"deprecated"`
	ImplementationCost  string  `json:"implementationCost"`
	ControlCategory     string  `json:"controlCategory"`
	Service             string  `json:"service"`
	ControlStateUpdates []struct {
		State           string    `json:"state"`
		UpdatedDateTime time.Time `json:"updatedDateTime"`
	} `json:"controlStateUpdates"`
}

func (g graph) secureScore(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		Value []struct {
			CurrentScore  float64 `json:"currentScore"`
			MaxScore      float64 `json:"maxScore"`
			ControlScores []struct {
				ControlName          string          `json:"controlName"`
				ControlCategory      string          `json:"controlCategory"`
				Description          string          `json:"description"`
				ControlState         string          `json:"controlState"`
				ImplementationStatus string          `json:"implementationStatus"`
				Score                float64         `json:"score"`
				ScoreInPercentage    *float64        `json:"scoreInPercentage"`
				IsApplicable         json.RawMessage `json:"IsApplicable"`
			} `json:"controlScores"`
		} `json:"value"`
	}
	if err := g.get(ctx, "/v1.0/security/secureScores?$top=1", &resp); err != nil {
		return err
	}
	if len(resp.Value) == 0 || resp.Value[0].MaxScore <= 0 {
		return errors.New("no Secure Score has been published for this tenant yet")
	}
	snap.SecureScoreCurrent, snap.SecureScoreMax = resp.Value[0].CurrentScore, resp.Value[0].MaxScore
	snap.SecureScorePct = int(snap.SecureScoreCurrent / snap.SecureScoreMax * 100)

	// Control profiles enrich titles and remediation steps; treat failures as best-effort so Secure Score still succeeds.
	profileByID := map[string]secureScoreControlProfile{}
	if profiles, err := getAll[secureScoreControlProfile](ctx, g, "/v1.0/security/secureScoreControlProfiles?$top=999"); err == nil {
		for _, p := range profiles {
			if id := strings.ToLower(strings.TrimSpace(p.ID)); id != "" {
				profileByID[id] = p
			}
		}
	}

	actions := []SecureScoreAction{}
	for _, cs := range resp.Value[0].ControlScores {
		name := strings.TrimSpace(cs.ControlName)
		if name == "" {
			continue
		}
		profile := profileByID[strings.ToLower(name)]
		if profile.Deprecated || isRawFalse(cs.IsApplicable) {
			continue
		}
		state := strings.TrimSpace(cs.ControlState)
		if len(profile.ControlStateUpdates) > 0 {
			latest := profile.ControlStateUpdates[0]
			for _, upd := range profile.ControlStateUpdates[1:] {
				if !upd.UpdatedDateTime.Before(latest.UpdatedDateTime) {
					latest = upd
				}
			}
			if s := strings.TrimSpace(latest.State); s != "" {
				state = s
			}
		}
		switch strings.ToLower(state) {
		case "ignored", "thirdparty", "alternative", "resolved":
			continue
		}
		if cs.ScoreInPercentage != nil && *cs.ScoreInPercentage >= 99.9 {
			continue
		}
		if profile.MaxScore > 0 && cs.Score >= profile.MaxScore-1e-6 {
			continue
		}
		if cs.ScoreInPercentage == nil && profile.MaxScore <= 0 {
			continue
		}
		scoreGap := 0.0
		if profile.MaxScore > cs.Score {
			scoreGap = profile.MaxScore - cs.Score
		}
		var pctFloat float64
		if cs.ScoreInPercentage != nil {
			pctFloat = *cs.ScoreInPercentage
		} else {
			pctFloat = cs.Score / profile.MaxScore * 100
		}
		scorePct := int(math.Round(pctFloat))
		if scorePct < 0 {
			scorePct = 0
		} else if scorePct > 100 {
			scorePct = 100
		}
		title := cleanSecureScoreText(profile.Title)
		if title == "" {
			title = name
		}
		category := strings.TrimSpace(cs.ControlCategory)
		if category == "" {
			category = strings.TrimSpace(profile.ControlCategory)
		}
		remediation := cleanSecureScoreText(profile.Remediation)
		if remediation == "" {
			remediation = cleanSecureScoreText(cs.Description)
		}
		actions = append(actions, SecureScoreAction{
			ControlName:          name,
			Title:                title,
			Category:             category,
			Service:              strings.TrimSpace(profile.Service),
			Score:                cs.Score,
			MaxScore:             profile.MaxScore,
			ScoreGap:             scoreGap,
			ScorePct:             scorePct,
			ImplementationCost:   strings.TrimSpace(profile.ImplementationCost),
			ImplementationStatus: cleanSecureScoreText(cs.ImplementationStatus),
			Remediation:          remediation,
		})
	}
	slices.SortFunc(actions, func(a, b SecureScoreAction) int {
		if a.ScoreGap != b.ScoreGap {
			if a.ScoreGap > b.ScoreGap {
				return -1
			}
			return 1
		}
		if a.ScorePct != b.ScorePct {
			return a.ScorePct - b.ScorePct
		}
		return strings.Compare(a.Title, b.Title)
	})
	if len(actions) > maxSecureScoreActions {
		actions = actions[:maxSecureScoreActions]
	}
	snap.SecureScoreActions = actions
	return nil
}

func isMobileOS(osName string) bool {
	low := strings.ToLower(strings.TrimSpace(osName))
	return strings.HasPrefix(low, "ios") || strings.HasPrefix(low, "ipados") || strings.HasPrefix(low, "android")
}

func (g graph) intune(ctx context.Context, snap *Snapshot) error {
	type device struct {
		ID                string `json:"id"`
		DeviceName        string `json:"deviceName"`
		OperatingSystem   string `json:"operatingSystem"`
		OSVersion         string `json:"osVersion"`
		ComplianceState   string `json:"complianceState"`
		IsEncrypted       *bool  `json:"isEncrypted"`
		JailBroken        string `json:"jailBroken"`
		UserPrincipalName string `json:"userPrincipalName"`
		LastSyncDateTime  string `json:"lastSyncDateTime"`
	}
	devices, err := getAll[device](ctx, g, "/v1.0/deviceManagement/managedDevices?$select=id,deviceName,operatingSystem,osVersion,complianceState,isEncrypted,jailBroken,userPrincipalName,lastSyncDateTime&$top=500")
	if err != nil {
		return err
	}
	now := snap.SyncedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	in := &snap.Intune
	for _, d := range devices {
		in.TotalDevices++
		state := strings.ToLower(d.ComplianceState)
		if state == "compliant" {
			in.CompliantCount++
		} else if breaksRules(state) {
			in.NonCompliantCount++
		}
		encUnknown := d.IsEncrypted == nil
		isEncrypted := d.IsEncrypted != nil && *d.IsEncrypted
		switch {
		case encUnknown:
			in.UnknownEncryptionCount++
		case isEncrypted:
			in.EncryptedCount++
		default:
			in.UnencryptedCount++
		}
		jb := strings.ToLower(strings.TrimSpace(d.JailBroken))
		switch jb {
		case "true":
			in.JailbrokenCount++
		case "false":
		default:
			if isMobileOS(d.OperatingSystem) || strings.TrimSpace(d.OperatingSystem) == "" {
				in.UnknownJailbreakCount++
			}
		}
		rawSync := strings.TrimSpace(d.LastSyncDateTime)
		if rawSync == "" {
			in.UnknownSyncCount++
		} else if parsed, parseErr := time.Parse(time.RFC3339Nano, rawSync); parseErr != nil {
			in.UnknownSyncCount++
		} else if now.Sub(parsed) > intuneStaleMaxAge {
			in.StaleDevicesCount++
		}
		in.Devices = append(in.Devices, IntuneDeviceRecord{
			ID: d.ID, DeviceName: d.DeviceName, OS: d.OperatingSystem, OSVersion: d.OSVersion,
			ComplianceState: state, IsEncrypted: isEncrypted, EncryptionUnknown: encUnknown,
			JailbrokenState: jb, UserPrincipal: d.UserPrincipalName, LastSyncAt: d.LastSyncDateTime,
		})
	}
	if in.TotalDevices > 0 {
		in.CompliancePct = in.CompliantCount * 100 / in.TotalDevices
	}
	return nil
}

// conditionalAccess reads every policy, and who is in the groups that they leave out. They are judged later, because that
// needs to know which accounts are kept for emergencies.
func (g graph) conditionalAccess(ctx context.Context, snap *Snapshot) (*tenantPolicies, error) {
	var defaults struct {
		IsEnabled bool `json:"isEnabled"`
	}
	defaultsErr := g.get(ctx, "/v1.0/policies/identitySecurityDefaultsEnforcementPolicy", &defaults)
	policies, err := getAll[caPolicy](ctx, g, "/v1.0/identity/conditionalAccess/policies")
	if err != nil && !defaults.IsEnabled { // a tenant with security defaults may have no licence for policies
		return nil, err
	}
	if err == nil {
		// A policy that uses something new can be missing from that list. Without this one, Numbat would say that there is none.
		all, _ := getAll[caPolicy](ctx, g, "/beta/identity/conditionalAccess/policies")
		for _, p := range all {
			if idx := slices.IndexFunc(policies, func(q caPolicy) bool { return q.ID == p.ID }); idx >= 0 {
				if p.SessionControls != nil && p.SessionControls.SecureSignInSession != nil {
					if policies[idx].SessionControls == nil {
						policies[idx].SessionControls = &caSessionControls{}
					}
					policies[idx].SessionControls.SecureSignInSession = p.SessionControls.SecureSignInSession
				}
				continue
			}
			p.preview = true
			policies = append(policies, p)
		}
	}
	ca := &snap.ConditionalAccess
	if ca.SecurityDefaults = defaults.IsEnabled; ca.SecurityDefaults {
		ca.LegacyAuthBlocked, ca.AdminMFAEnforced = true, true
	} else if defaultsErr != nil && !slices.ContainsFunc(policies, func(p caPolicy) bool { return p.State == "enabled" }) {
		return nil, defaultsErr // nothing else protects this tenant, so it matters whether they are on
	}

	t := &tenantPolicies{list: policies, members: map[string][]string{}, emergency: map[string]bool{}}
	asked := map[string]bool{}
	for i := range policies {
		p := &policies[i]
		ca.TotalPolicies++
		switch p.State {
		case "enabled":
			ca.EnabledCount++
			for _, id := range p.Conditions.Users.ExcludeGroups {
				if !asked[id] {
					asked[id] = true
					if list, err := g.groupMembers(ctx, id); err == nil {
						t.members[id] = list
					}
				}
				if _, read := t.members[id]; !read && p.restrictsEveryone() {
					ca.ExclusionsUnread = true
				}
			}
		case "enabledForReportingButNotEnforced":
			ca.ReportOnlyCount++
		}
		controls := []string{}
		if p.GrantControls != nil {
			controls = append(controls, p.GrantControls.BuiltInControls...)
			if s := p.GrantControls.Strength; s != nil {
				controls = append(controls, s.DisplayName)
			}
		}
		ca.Policies = append(ca.Policies, CAPolicy{
			ID: p.ID, DisplayName: p.DisplayName, State: p.State, GrantControls: controls, ScopeSummary: p.scope(),
		})
	}
	return t, nil
}

// restrictsEveryone reports whether a policy can stop anybody from signing in.
func (p *caPolicy) restrictsEveryone() bool { return p.everyone() && len(p.asks()) > 0 }

// maxEmergency is how many emergency accounts are believable. Microsoft says to have two or more.
const maxEmergency = 4

// keptOut finds out whether a Global Administrator is left out of every policy for all users that could stop them, or only of
// some. Microsoft says to leave emergency accounts out of all of them. A big group that policies leave out is for other people,
// and an administrator who is in it need not be an emergency account:
// https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access
func (t *tenantPolicies) keptOut(id string) (always, sometimes bool) {
	if t == nil {
		return false, false
	}
	leftOut, stopped := false, false
	for i := range t.list {
		p := &t.list[i]
		u := p.Conditions.Users
		if p.State != "enabled" || len(p.asks()) == 0 || !p.everyone() && !has(u.IncludeRoles, globalAdminTemplateID) {
			continue
		}
		in := func(g string) bool { return has(t.members[g], id) }
		small := func(g string) bool { return in(g) && len(t.members[g]) <= maxExceptions }
		switch {
		case has(u.Exclude, id) || slices.ContainsFunc(u.ExcludeGroups, small):
			leftOut = true
		case slices.ContainsFunc(u.ExcludeGroups, in):
			sometimes = true
		case p.everyone():
			stopped = true
		}
	}
	return leftOut && !stopped && !sometimes, sometimes || leftOut && stopped
}

// groupMembers lists everyone in a group, and in the groups inside it.
func (g graph) groupMembers(ctx context.Context, id string) ([]string, error) {
	type member struct {
		ID   string `json:"id"`
		Type string `json:"@odata.type"`
	}
	members, err := getAll[member](ctx, g, "/v1.0/groups/"+url.PathEscape(id)+"/transitiveMembers?$select=id&$top=999")
	var api *apiError
	if errors.As(err, &api) && api.Status == http.StatusNotFound {
		return nil, nil // the group was deleted, so nobody is in it
	}
	out := make([]string, 0, len(members))
	for _, m := range members {
		if m.Type != "#microsoft.graph.group" { // the people in it are in the list as well
			out = append(out, m.ID)
		}
	}
	return out, err
}

func (p *caPolicy) scope() string {
	who := "Selected users"
	switch {
	case has(p.Conditions.Users.Include, "All"):
		who = "All users"
	case len(p.Conditions.Users.IncludeRoles) > 0:
		who = fmt.Sprintf("%d directory roles", len(p.Conditions.Users.IncludeRoles))
	}
	what := fmt.Sprintf("%d selected apps", len(p.Conditions.Applications.Include))
	if has(p.Conditions.Applications.Include, "All") {
		what = "all cloud apps"
	}
	if n := len(p.Conditions.Users.Exclude); n > 0 {
		who += fmt.Sprintf(" (%d excluded)", n)
	}
	return who + ", " + what
}

func (g graph) mfaRegistration(ctx context.Context, snap *Snapshot) error {
	type registration struct {
		UserPrincipalName string   `json:"userPrincipalName"`
		UserDisplayName   string   `json:"userDisplayName"`
		IsAdmin           bool     `json:"isAdmin"`
		IsMFARegistered   bool     `json:"isMfaRegistered"`
		MethodsRegistered []string `json:"methodsRegistered"`
		UserType          string   `json:"userType"`
	}
	users, err := getAll[registration](ctx, g, "/v1.0/reports/authenticationMethods/userRegistrationDetails?$top=999")
	if err != nil {
		return err
	}
	m := &snap.EntraMFA
	for _, u := range users {
		// A guest signs in with the methods of their own organisation, which this report does not show. One who is an
		// administrator here matters all the same.
		if strings.EqualFold(u.UserType, "guest") && !u.IsAdmin {
			m.Guests++
			continue
		}
		m.TotalUsers++
		if u.IsMFARegistered {
			m.MFARegisteredCount++
		}
		strong := hasPhishingResistantMethod(u.MethodsRegistered)
		weak := !strong && u.IsMFARegistered && hasOnlyWeakMFA(u.MethodsRegistered)
		if strong {
			m.PhishingResistantCount++
		}
		if weak {
			m.LegacySMSVoiceOnlyCount++
		}
		if u.IsAdmin && !strong {
			m.AdminsWithoutPRMFACount++
		}
		// Counts cover everyone. Only the accounts that need attention are listed by name.
		if (u.IsAdmin || weak || !u.IsMFARegistered) && len(m.Users) < maxStoredUsers {
			m.Users = append(m.Users, UserMFAState{
				UserPrincipalName: u.UserPrincipalName, DisplayName: u.UserDisplayName, IsAdmin: u.IsAdmin,
				IsMFARegistered: u.IsMFARegistered, IsPhishingResistant: strong, Methods: u.MethodsRegistered,
			})
		}
	}
	if m.TotalUsers > 0 {
		m.MFACoveragePct = m.MFARegisteredCount * 100 / m.TotalUsers
		m.PhishingResistantPct = m.PhishingResistantCount * 100 / m.TotalUsers
	}
	return nil
}

type roleAssignment struct {
	PrincipalID      string  `json:"principalId"`
	RoleDefinitionID string  `json:"roleDefinitionId"`
	AssignmentType   string  `json:"assignmentType"` // Assigned, or Activated for a PIM activation
	EndDateTime      *string `json:"endDateTime"`
	Principal        struct {
		Type              string `json:"@odata.type"`
		DisplayName       string `json:"displayName"`
		UserPrincipalName string `json:"userPrincipalName"`
		UserType          string `json:"userType"`
	} `json:"principal"`
}

// privilegedRoles reads standing and eligible directory role assignments. Tenants without PIM have no
// schedules, so the plain assignment list is used there and everything in it is permanent.
func (g graph) privilegedRoles(ctx context.Context, snap *Snapshot, policies *tenantPolicies) error {
	const expand = "?$expand=principal"
	base := "/v1.0/roleManagement/directory/"
	type roleDefinition struct {
		ID          string `json:"id"`
		TemplateID  string `json:"templateId"`
		DisplayName string `json:"displayName"`
	}
	defs, err := getAll[roleDefinition](ctx, g, base+"roleDefinitions?$select=id,templateId,displayName")
	if err != nil {
		return err
	}
	roles := make(map[string]roleDefinition, len(defs))
	for _, d := range defs {
		roles[d.ID] = d
	}
	active, err := getAll[roleAssignment](ctx, g, base+"roleAssignmentScheduleInstances"+expand)
	pim := &snap.PrivilegedIdentity
	var eligible []roleAssignment
	if err == nil {
		pim.PIMEnabled = true
		if eligible, err = getAll[roleAssignment](ctx, g, base+"roleEligibilityScheduleInstances"+expand); err != nil {
			return err
		}
	} else {
		var ae *apiError
		if !errors.As(err, &ae) || (ae.Status != http.StatusBadRequest && ae.Status != http.StatusForbidden) {
			return err
		}
		if active, err = getAll[roleAssignment](ctx, g, base+"roleAssignments"+expand); err != nil {
			return err
		}
	}

	globalAdmins, people := map[string]bool{}, map[string]bool{}
	record := func(a roleAssignment, kind string) {
		role := roles[a.RoleDefinitionID]
		isGA := a.RoleDefinitionID == globalAdminTemplateID || role.TemplateID == globalAdminTemplateID
		if isGA {
			globalAdmins[a.PrincipalID] = true
			if kind == "permanent" {
				pim.PermanentGlobalAdmins++
			}
		}
		if kind == "pim_eligible" {
			pim.EligiblePIMAssignments++
		} else {
			people[a.PrincipalID] = true
		}
		tier := "Tier1"
		if isGA || tier0Roles[role.DisplayName] {
			tier = "Tier0"
		}
		name := a.Principal.UserPrincipalName
		if name == "" {
			name = a.Principal.DisplayName
		}
		// Emergency accounts are the permanent Global Administrators that no policy can stop.
		emergency, maybe := policies.keptOut(a.PrincipalID)
		if permanent := isGA && kind == "permanent"; !permanent {
			emergency, maybe = false, false
		}
		if emergency {
			policies.emergency[a.PrincipalID] = true
		}
		isGuest := strings.EqualFold(strings.TrimSpace(a.Principal.UserType), "Guest") || strings.Contains(strings.ToUpper(a.Principal.UserPrincipalName), "#EXT#")
		if !isGuest && strings.EqualFold(strings.TrimSpace(a.Principal.Type), "#microsoft.graph.user") && strings.TrimSpace(a.Principal.UserType) == "" && strings.TrimSpace(a.Principal.UserPrincipalName) == "" {
			pim.UnknownRolePrincipalUsers++
		}
		pim.Assignments = append(pim.Assignments, PrivilegedRoleAssignment{
			PrincipalName: name, DisplayName: a.Principal.DisplayName, RoleName: role.DisplayName,
			Tier: tier, AssignmentType: kind,
			IsBreakGlass: emergency, IsGuest: isGuest, MaybeBreakGlass: maybe,
		})
	}
	for _, a := range active {
		switch {
		case a.AssignmentType == "Activated":
			record(a, "pim_active")
		case a.EndDateTime != nil:
			record(a, "time_bound")
		default:
			record(a, "permanent")
		}
	}
	for _, a := range eligible {
		record(a, "pim_eligible")
	}
	if policies != nil && len(policies.emergency) > maxEmergency { // some of them are for something else
		clear(policies.emergency)
		for i := range pim.Assignments {
			if a := &pim.Assignments[i]; a.IsBreakGlass {
				a.IsBreakGlass, a.MaybeBreakGlass = false, true
			}
		}
	}
	pim.TotalGlobalAdmins = len(globalAdmins)
	pim.ActivePrivilegedAccounts = len(people)
	return nil
}

// tier0Roles can grant themselves, or others, control of the whole tenant.
var tier0Roles = map[string]bool{
	"Global Administrator":                    true,
	"Privileged Role Administrator":           true,
	"Privileged Authentication Administrator": true,
	"Partner Tier2 Support":                   true,
}

// tier0Permissions are Graph application permissions that lead to full control of the tenant.
var tier0Permissions = map[string]bool{
	"RoleManagement.ReadWrite.Directory":                  true,
	"AppRoleAssignment.ReadWrite.All":                     true,
	"Application.ReadWrite.All":                           true,
	"UserAuthenticationMethod.ReadWrite.All":              true,
	"PrivilegedAccess.ReadWrite.AzureADGroup":             true,
	"RoleAssignmentSchedule.ReadWrite.Directory":          true,
	"RoleEligibilitySchedule.ReadWrite.Directory":         true,
	"PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup": true,
}

// appCredentials finds apps that hold a client secret together with Graph permissions that were actually
// granted, which is what an attacker with the secret could use.
func (g graph) appCredentials(ctx context.Context, snap *Snapshot) error {
	var graphSP struct {
		ID       string `json:"id"`
		AppRoles []struct {
			ID    string `json:"id"`
			Value string `json:"value"`
		} `json:"appRoles"`
	}
	if err := g.get(ctx, "/v1.0/servicePrincipals(appId='"+graphAppID+"')?$select=id,appRoles", &graphSP); err != nil {
		return err
	}
	roleName := map[string]string{}
	for _, r := range graphSP.AppRoles {
		roleName[r.ID] = r.Value
	}

	type grant struct {
		PrincipalID string `json:"principalId"`
		AppRoleID   string `json:"appRoleId"`
	}
	grants, err := getAll[grant](ctx, g, "/v1.0/servicePrincipals/"+graphSP.ID+"/appRoleAssignedTo?$top=999")
	if err != nil {
		return err
	}
	permissions := map[string][]string{}
	for _, gr := range grants {
		if name := roleName[gr.AppRoleID]; name != "" {
			permissions[gr.PrincipalID] = append(permissions[gr.PrincipalID], name)
		}
	}

	type servicePrincipal struct {
		ID    string `json:"id"`
		AppID string `json:"appId"`
	}
	sps, err := getAll[servicePrincipal](ctx, g, "/v1.0/servicePrincipals?$select=id,appId&$top=999")
	if err != nil {
		return err
	}
	byApp := map[string][]string{}
	for _, sp := range sps {
		byApp[sp.AppID] = permissions[sp.ID]
	}

	type appCredentialWindow struct {
		StartDateTime time.Time
		EndDateTime   time.Time
	}
	type application struct {
		AppID               string `json:"appId"`
		DisplayName         string `json:"displayName"`
		PasswordCredentials []struct {
			StartDateTime time.Time `json:"startDateTime"`
			EndDateTime   time.Time `json:"endDateTime"`
		} `json:"passwordCredentials"`
		KeyCredentials []struct {
			StartDateTime time.Time `json:"startDateTime"`
			EndDateTime   time.Time `json:"endDateTime"`
			Usage         string    `json:"usage"`
			Type          string    `json:"type"`
		} `json:"keyCredentials"`
	}
	apps, err := getAll[application](ctx, g, "/v1.0/applications?$select=appId,displayName,passwordCredentials,keyCredentials&$top=999")
	if err != nil {
		return err
	}
	appendCredRisk := func(appID, displayName, credType, label string, creds []appCredentialWindow) {
		var oldest time.Time
		hasUsable := false
		missingStart := false
		maxLifetimeDays := 0
		for _, cred := range creds {
			if !cred.EndDateTime.After(snap.SyncedAt) {
				continue
			}
			hasUsable = true
			if cred.StartDateTime.IsZero() {
				missingStart = true
				continue
			}
			if oldest.IsZero() || cred.StartDateTime.Before(oldest) {
				oldest = cred.StartDateTime
			}
			if cred.EndDateTime.After(cred.StartDateTime) {
				dur := cred.EndDateTime.Sub(cred.StartDateTime)
				days := int(dur / (24 * time.Hour))
				if dur%(24*time.Hour) != 0 {
					days++
				}
				if days > maxLifetimeDays {
					maxLifetimeDays = days
				}
			}
		}
		if !hasUsable {
			return // no usable credential
		}
		ageDays := 0
		if !oldest.IsZero() {
			ageDays = int(snap.SyncedAt.Sub(oldest).Hours() / 24)
		}
		risk := ServicePrincipalRisk{
			AppID: appID, DisplayName: displayName, CredentialType: credType,
			SecretAgeDays:         ageDays,
			MaxSecretLifetimeDays: maxLifetimeDays,
			SecretAgeUnknown:      missingStart,
		}
		for _, perm := range byApp[appID] {
			if tier0Permissions[perm] {
				risk.Tier0Escalation = true
			}
			if tier0Permissions[perm] || strings.Contains(perm, "ReadWrite") || strings.Contains(perm, "FullControl") || strings.HasPrefix(perm, "Mail.") {
				risk.HighPrivilegePermissions = append(risk.HighPrivilegePermissions, perm)
			}
		}
		slices.Sort(risk.HighPrivilegePermissions)
		if risk.SecretAgeUnknown && oldest.IsZero() {
			risk.RiskSummary = label + " age is unknown (startDateTime missing)."
		} else {
			risk.RiskSummary = fmt.Sprintf("%s is %d days old.", label, risk.SecretAgeDays)
			if risk.SecretAgeUnknown {
				if credType == "certificate" {
					risk.RiskSummary += " Another active certificate has an unknown start date."
				} else {
					risk.RiskSummary += " Another active secret has an unknown start date."
				}
			}
		}
		if risk.Tier0Escalation {
			risk.RiskSummary += " Anyone with it can take control of the tenant without MFA."
		} else if len(risk.HighPrivilegePermissions) > 0 {
			risk.RiskSummary += " It can change or read sensitive data across the tenant without MFA."
		}
		snap.ServicePrincipals = append(snap.ServicePrincipals, risk)
	}
	for _, app := range apps {
		pwCreds := make([]appCredentialWindow, 0, len(app.PasswordCredentials))
		for _, pc := range app.PasswordCredentials {
			pwCreds = append(pwCreds, appCredentialWindow{StartDateTime: pc.StartDateTime, EndDateTime: pc.EndDateTime})
		}
		appendCredRisk(app.AppID, app.DisplayName, "client_secret", "Client secret", pwCreds)

		keyCreds := make([]appCredentialWindow, 0, len(app.KeyCredentials))
		for _, kc := range app.KeyCredentials {
			if strings.EqualFold(strings.TrimSpace(kc.Usage), "encrypt") {
				continue
			}
			keyCreds = append(keyCreds, appCredentialWindow{StartDateTime: kc.StartDateTime, EndDateTime: kc.EndDateTime})
		}
		appendCredRisk(app.AppID, app.DisplayName, "certificate", "Certificate", keyCreds)
	}
	slices.SortFunc(snap.ServicePrincipals, func(a, b ServicePrincipalRisk) int {
		if a.Tier0Escalation != b.Tier0Escalation {
			if a.Tier0Escalation {
				return -1
			}
			return 1
		}
		return b.SecretAgeDays - a.SecretAgeDays
	})
	return nil
}

// defenderScope is what a token for Defender for Endpoint has to be for. Microsoft moved the API to another address and
// kept this one for tokens: https://learn.microsoft.com/en-us/defender-endpoint/api/exposed-apis-create-app-webapp
const defenderScope = "https://api.securitycenter.microsoft.com/.default"

// defenderPage is how many vulnerabilities to ask for at once. It is the most that Microsoft allows, because it also allows
// only 50 calls a minute, and there are hundreds of thousands to read.
const defenderPage = 8000

type defenderVulnerability struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	Severity        string  `json:"severity"`
	CVSSV3          float64 `json:"cvssV3"`
	ExposedMachines int     `json:"exposedMachines"`
	PublicExploit   bool    `json:"publicExploit"`
	ExploitVerified bool    `json:"exploitVerified"`
}

func (c *Connector) defender(ctx context.Context, snap *Snapshot) error {
	token, err := c.acquireToken(ctx, defenderScope)
	if err != nil {
		return err
	}
	return c.defenderWithToken(ctx, strings.TrimRight(c.cfg.DefenderBaseURL, "/"), token, snap)
}

func (c *Connector) defenderWithToken(ctx context.Context, base, token string, snap *Snapshot) error {
	g := graph{c: c, token: token}
	vulns, err := g.defenderVulnerabilities(ctx, base)
	if err != nil {
		return err
	}
	for _, v := range vulns {
		product := v.Name
		if strings.EqualFold(product, v.ID) {
			product = "" // the API gives the CVE as its name, and not what it is in
		}
		snap.Defender.Vulnerabilities = append(snap.Defender.Vulnerabilities, DefenderVuln{
			CVEID: v.ID, Product: product, Severity: v.Severity, CVSS: v.CVSSV3, ExposedMachines: v.ExposedMachines,
			ExploitAvailable: v.PublicExploit || v.ExploitVerified,
		})
	}
	var score struct {
		Score float64 `json:"score"`
	}
	if err := g.get(ctx, base+"/api/exposureScore", &score); err != nil {
		return err
	}
	snap.Defender.ExposureScore = int(score.Score)
	// Device Secure Score is supplementary so a missing or empty response does not fail vulnerabilities or exposure score.
	var configScore struct {
		Score *float64 `json:"score"`
	}
	if err := g.get(ctx, base+"/api/configurationScore", &configScore); err == nil && configScore.Score != nil {
		snap.Defender.DeviceSecureScore = int(*configScore.Score)
	}
	return nil
}

// defenderVulnerabilities reads the ones that some computer is exposed to. The API cannot filter on that, and it is read
// page by page until there is nothing left, because it does not say how many there are.
// https://learn.microsoft.com/en-us/defender-endpoint/api/get-all-vulnerabilities
func (g graph) defenderVulnerabilities(ctx context.Context, base string) ([]defenderVulnerability, error) {
	var exposed []defenderVulnerability
	seen := map[string]bool{}
	read := 0
	for range maxPages {
		var page struct {
			Value []defenderVulnerability `json:"value"`
		}
		if err := g.get(ctx, fmt.Sprintf("%s/api/vulnerabilities?$top=%d&$skip=%d", base, defenderPage, read), &page); err != nil {
			return nil, err
		}
		fresh := 0
		for _, v := range page.Value {
			if seen[v.ID] {
				continue
			}
			seen[v.ID] = true
			fresh++
			if v.ExposedMachines > 0 {
				exposed = append(exposed, v)
			}
		}
		if fresh == 0 {
			return exposed, nil
		}
		read += len(page.Value)
	}
	return nil, fmt.Errorf("stopped after %d pages", maxPages)
}

// emailAuthentication checks SPF, DKIM and DMARC for the tenant's own domains through DNS.
func (c *Connector) emailAuthentication(ctx context.Context, snap *Snapshot, domains []string) error {
	for _, domain := range domains {
		root, err := c.txt(ctx, domain)
		if err != nil {
			return err
		}
		dmarc, err := c.txt(ctx, "_dmarc."+domain)
		if err != nil {
			return err
		}
		post := DomainEmailPosture{Domain: domain, DKIMStatus: "fail"}
		post.SPFStatus, post.SPFRecord = parseSPF(root)
		var selectors []string
		for _, sel := range []string{"selector1", "selector2"} {
			recs, err := c.txt(ctx, sel+"._domainkey."+domain)
			if err != nil {
				return err
			}
			if slices.ContainsFunc(recs, func(r string) bool { return dkimHasKey(r) }) {
				selectors = append(selectors, sel)
			}
		}
		if len(selectors) > 0 {
			post.DKIMStatus, post.DKIMSelector = "pass", strings.Join(selectors, ", ")
		}
		post.DMARCStatus, post.DMARCPolicy, post.DMARCRecord = parseDMARC(dmarc)
		snap.ExchangeEmail.Domains = append(snap.ExchangeEmail.Domains, post)
	}
	return nil
}

// txt treats "no such record" as an answer and anything else, such as a timeout, as a failure to look.
func (c *Connector) txt(ctx context.Context, name string) ([]string, error) {
	recs, err := c.dns.LookupTXT(ctx, name)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil, nil
	}
	return recs, err
}

// dkimHasKey rejects records with an empty p= tag, which is how a revoked key is published.
func dkimHasKey(rec string) bool {
	for _, tag := range strings.Split(rec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(tag), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "p") {
			return strings.TrimSpace(v) != ""
		}
	}
	return false
}

func parseSPF(records []string) (status, record string) {
	var spf []string
	for _, rec := range records {
		t := strings.TrimSpace(rec)
		low := strings.ToLower(t)
		if low == "v=spf1" || strings.HasPrefix(low, "v=spf1 ") {
			spf = append(spf, t)
		}
	}
	if len(spf) == 0 {
		return "fail", ""
	}
	if len(spf) > 1 {
		return "fail", "multiple SPF records (" + strings.Join(spf, " | ") + ")"
	}
	if lookups := spfDNSLookups(spf[0]); lookups > 10 {
		return "fail", fmt.Sprintf("exceeds 10 DNS lookup limit (%d lookups): %s", lookups, spf[0])
	}
	for _, term := range strings.Fields(strings.ToLower(spf[0]))[1:] {
		switch term {
		case "-all":
			return "pass", spf[0]
		case "~all":
			return "warn", spf[0]
		case "all", "+all", "?all":
			return "fail", spf[0]
		}
	}
	return "fail", spf[0]
}

// spfDNSLookups counts the direct DNS-querying mechanisms and modifiers in one SPF record.
func spfDNSLookups(record string) int {
	fields := strings.Fields(strings.ToLower(record))
	if len(fields) < 2 {
		return 0
	}
	count := 0
	for _, term := range fields[1:] {
		term = strings.TrimLeft(term, "+-~?")
		switch {
		case term == "a", term == "mx", term == "ptr",
			strings.HasPrefix(term, "a:"), strings.HasPrefix(term, "a/"),
			strings.HasPrefix(term, "mx:"), strings.HasPrefix(term, "mx/"),
			strings.HasPrefix(term, "ptr:"),
			strings.HasPrefix(term, "include:"),
			strings.HasPrefix(term, "exists:"),
			strings.HasPrefix(term, "redirect="):
			count++
		}
	}
	return count
}

func parseDMARC(records []string) (status, policy, record string) {
	var dmarc []string
	for _, rec := range records {
		t := strings.TrimSpace(rec)
		if first, _, _ := strings.Cut(strings.ToLower(t), ";"); strings.TrimSpace(first) == "v=dmarc1" {
			dmarc = append(dmarc, t)
		}
	}
	if len(dmarc) == 0 {
		return DMARCMissing, "none published", ""
	}
	if len(dmarc) > 1 {
		return DMARCMonitor, "multiple DMARC records", strings.Join(dmarc, " | ")
	}
	pct, p, sp := 100, "", ""
	for _, tag := range strings.Split(dmarc[0], ";") {
		k, v, _ := strings.Cut(strings.TrimSpace(tag), "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "p":
			p = strings.ToLower(strings.TrimSpace(v))
		case "sp":
			sp = strings.ToLower(strings.TrimSpace(v))
		case "pct":
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				pct = n
			}
		}
	}
	policy = "p=" + p
	if sp != "" && sp != p {
		policy += "; sp=" + sp
	}
	if pct < 100 {
		policy += fmt.Sprintf(" for %d%% of mail", pct)
	}
	switch {
	case p == "reject" && pct >= 100 && (sp == "" || sp == "reject"):
		return DMARCEnforced, policy, dmarc[0]
	case p == "reject" && sp == "none":
		return DMARCMonitor, policy, dmarc[0]
	case p == "reject" || (p == "quarantine" && sp != "none"):
		return DMARCQuarantine, policy, dmarc[0]
	}
	return DMARCMonitor, policy, dmarc[0]
}
