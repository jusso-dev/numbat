package m365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

// GraphConfig configures live Microsoft Graph and Defender for Endpoint OAuth2 client-credentials connectivity.
type GraphConfig struct {
	TenantID        string
	ClientID        string
	ClientSecret    string
	AuthorityURL    string // defaults to https://login.microsoftonline.com
	GraphBaseURL    string // defaults to https://graph.microsoft.com
	DefenderBaseURL string // defaults to https://api.security.microsoft.com
}

// Configured reports whether live Microsoft Graph credentials are present.
func (c GraphConfig) Configured() bool {
	return c.TenantID != "" && c.ClientID != "" && c.ClientSecret != ""
}

// Connector synchronises Microsoft 365, Entra ID, Intune, Defender for Endpoint, and Exchange Online posture.
type Connector struct {
	store      *store.Store
	cfg        GraphConfig
	httpClient *http.Client
	demo       bool
	dns        TXTResolver
}

// NewConnector constructs an M365 Connector.
func NewConnector(st *store.Store, cfg GraphConfig) *Connector {
	if cfg.AuthorityURL == "" {
		cfg.AuthorityURL = "https://login.microsoftonline.com"
	}
	if cfg.GraphBaseURL == "" {
		cfg.GraphBaseURL = "https://graph.microsoft.com"
	}
	if cfg.DefenderBaseURL == "" {
		cfg.DefenderBaseURL = "https://api.security.microsoft.com"
	}
	return &Connector{
		store:      st,
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 30 * time.Second},
		dns:        net.DefaultResolver,
	}
}

// NewDemoConnector returns a connector that serves the sample tenant.
func NewDemoConnector(st *store.Store) *Connector {
	c := NewConnector(st, GraphConfig{})
	c.SetDemoMode(true)
	return c
}

// Status returns non-sensitive connector configuration metadata.
func (c *Connector) Status() map[string]any {
	return map[string]any{
		"live_graph_configured": c.cfg.Configured(),
		"tenant_id":             c.cfg.TenantID,
		"graph_base_url":        c.cfg.GraphBaseURL,
		"defender_base_url":     c.cfg.DefenderBaseURL,
		"mode":                  c.activeMode(),
	}
}

func (c *Connector) activeMode() string {
	switch {
	case c.cfg.Configured():
		return ModeLive
	case c.demo:
		return ModeDemo
	}
	return ModeNotConnected
}

// Live reports whether Microsoft Graph credentials are configured.
func (c *Connector) Live() bool {
	return c.cfg.Configured()
}

// SetDemoMode allows the sample tenant to be shown when Microsoft Graph is not configured. Production
// servers never call this, so they can never show sample data as if it were the customer's.
func (c *Connector) SetDemoMode(demo bool) {
	c.demo = demo
}

// SetTXTResolver overrides DNS lookups for email authentication records in tests.
func (c *Connector) SetTXTResolver(r TXTResolver) {
	c.dns = r
}

// Latest returns the most recent snapshot. Without one it returns an empty snapshot marked as not
// connected. Sample data saved by an earlier demo run is ignored outside demo mode.
func (c *Connector) Latest(ctx context.Context) (*Snapshot, error) {
	rec, err := c.store.LatestM365Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if rec == nil || (rec.Mode == ModeDemo && c.activeMode() != ModeDemo) {
		if c.activeMode() == ModeDemo {
			return c.Sync(ctx)
		}
		return notConnectedSnapshot(c.cfg.Configured()), nil
	}
	var snap Snapshot
	if err := json.Unmarshal([]byte(rec.SnapshotJSON), &snap); err != nil {
		return nil, err
	}
	if snap.Mode == ModeLive && snap.Rules != JudgingRules {
		// An earlier version of Numbat judged the policies, and it may have been wrong about them. The scheduler reads the
		// tenant again soon.
		for _, area := range []string{AreaConditionalAccess, AreaMFA} {
			if snap.Covers(area) {
				snap.Coverage[area] = AreaStatus{Status: AreaFailed, Detail: judgedBefore}
			}
		}
		snap.Findings = evaluateM365Findings(&snap)
	}
	return snap.withoutNils(), nil
}

// judgedBefore is shown instead of what an earlier version of Numbat concluded.
const judgedBefore = "Numbat now judges this more precisely, and is about to read it again."

// ErrNotConfigured means there are no Graph credentials to sync with.
var ErrNotConfigured = errors.New("Microsoft Graph is not configured. Set NUMBAT_GRAPH_TENANT_ID, NUMBAT_GRAPH_CLIENT_ID and NUMBAT_GRAPH_CLIENT_SECRET")

// Sync reads the tenant through Microsoft Graph and stores the result. If the sync fails the previous
// snapshot stays in place and the error is returned. It is never papered over with sample data.
func (c *Connector) Sync(ctx context.Context) (*Snapshot, error) {
	var snap *Snapshot
	switch c.activeMode() {
	case ModeLive:
		var err error
		if snap, err = c.syncLiveGraph(ctx); err != nil {
			return nil, err
		}
	case ModeDemo:
		snap = buildDemoSnapshot()
	default:
		return nil, ErrNotConfigured
	}

	raw, err := json.Marshal(snap.withoutNils())
	if err != nil {
		return nil, err
	}
	if err := c.store.SaveM365Snapshot(ctx, &store.M365SnapshotRecord{
		TenantID:     snap.TenantID,
		TenantName:   snap.TenantName,
		Mode:         snap.Mode,
		SyncedAt:     snap.SyncedAt,
		SnapshotJSON: string(raw),
	}); err != nil {
		return nil, err
	}
	return snap, nil
}

func (c *Connector) acquireToken(ctx context.Context, scope string) (string, error) {
	form := url.Values{}
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.cfg.ClientSecret)
	form.Set("scope", scope)
	form.Set("grant_type", "client_credentials")

	tokenURL := fmt.Sprintf("%s/%s/oauth2/v2.0/token", strings.TrimRight(c.cfg.AuthorityURL, "/"), url.PathEscape(c.cfg.TenantID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", fmt.Errorf("empty access_token in OAuth2 response")
	}
	return out.AccessToken, nil
}

func (c *Connector) graphGet(ctx context.Context, token, path string, dst any) error {
	targetURL := path
	if !strings.HasPrefix(path, "http://") && !strings.HasPrefix(path, "https://") {
		targetURL = strings.TrimRight(c.cfg.GraphBaseURL, "/") + path
	}
	return c.getJSONWithRetry(ctx, token, targetURL, dst)
}

func (c *Connector) getJSONWithRetry(ctx context.Context, token, targetURL string, dst any) error {
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
		} else {
			if resp.StatusCode == http.StatusOK {
				err = json.NewDecoder(resp.Body).Decode(dst)
				_ = resp.Body.Close()
				return err
			}
			retryAfter := resp.Header.Get("Retry-After")
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			_ = resp.Body.Close()
			lastErr = &apiError{Status: resp.StatusCode, Path: req.URL.Path, Body: strings.TrimSpace(string(body))}
			if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
				return lastErr
			}
			wait := time.Duration(attempt) * 50 * time.Millisecond
			if secs, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && secs > 0 && secs <= 60 {
				wait = time.Duration(secs) * time.Second
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
				continue
			}
		}
		if attempt < 3 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt) * 50 * time.Millisecond):
			}
		}
	}
	return lastErr
}

func hasPhishingResistantMethod(methods []string) bool {
	for _, m := range methods {
		l := strings.ToLower(m)
		if strings.Contains(l, "fido2") || strings.Contains(l, "windowshelloforbusiness") || strings.Contains(l, "passkey") || strings.Contains(l, "x509") ||
			strings.Contains(l, "secureenclave") || strings.Contains(l, "platformcredential") { // Platform SSO on a Mac
			return true
		}
	}
	return false
}

func hasOnlyWeakMFA(methods []string) bool {
	if len(methods) == 0 {
		return false
	}
	for _, m := range methods {
		l := strings.ToLower(m)
		if l != "mobilephone" && l != "sms" && l != "voice" && l != "email" {
			return false
		}
	}
	return true
}

// evaluateM365Findings turns a snapshot into checks. A check whose data could not be read is reported as
// not assessed, with the reason, so a missing permission never looks like a clean result.
func evaluateM365Findings(s *Snapshot) []M365Finding {
	findings := []M365Finding{}
	add := func(area string, pass bool, current string, f M365Finding) {
		switch st := s.Coverage[area]; {
		case st.Status != AreaOK:
			f.Status = "not_assessed"
			f.CurrentValue = st.Detail
			f.Remediation = "Grant the missing permission or fix the connection, then sync again."
			if s.Mode == ModeLive && s.Rules != JudgingRules && st.Detail == judgedBefore {
				f.Remediation = "Numbat does this by itself. To do it now, read Microsoft 365 again."
			}
		case pass:
			f.Status, f.CurrentValue = "pass", current
		default:
			f.Status, f.CurrentValue = "fail", current
		}
		findings = append(findings, f)
	}
	ca := s.ConditionalAccess

	// policy adds a check on what Conditional Access requires. does is what the policy does, such as "requires it".
	policy := func(met bool, r Reach, does, yes, no string, f M365Finding) {
		current := no
		switch {
		case met:
			current = yes
		case len(r.LeavesOut) > 0:
			current = r.which() + " " + does + ", but it leaves out " + AndList(r.LeavesOut) + "."
			f.Remediation = "Take those exceptions out of the policy, or cover them with another one that does the same or blocks them."
		case r.Unclear() && s.Covers(AreaConditionalAccess):
			f.Status = "not_assessed"
			f.CurrentValue = r.which() + " " + does + ", except for " + AndList(r.ToJudge) + ". Numbat cannot tell whether that is safe."
			f.Remediation = "Check that you want to leave them out. If not, change the policy."
			findings = append(findings, f)
			return
		case r.ReportOnly:
			current, f.Remediation = "There is a policy, but it only reports. It does not stop anyone.", "Check who the policy would have blocked, then turn it on."
		}
		add(AreaConditionalAccess, met, current, f)
	}

	old := "Blocked for everyone, in every app."
	if ca.SecurityDefaults {
		old = "Blocked by security defaults."
	}
	policy(ca.LegacyAuthBlocked, ca.LegacyAuth, "blocks them", old, "No policy blocks them for everyone.", M365Finding{
		CheckID: "M365-CA-LEGACY-AUTH", Domain: "Entra ID", Severity: "high",
		Title:       "Block old sign-in methods that skip MFA",
		Remediation: "Add a Conditional Access policy for all users and all apps that blocks Exchange ActiveSync and other clients. Leave out only your emergency accounts.",
		Frameworks:  []string{"CIS M365 5.2.2.3"},
	})

	nobody, advice := "No policy requires it for everyone.", "Add a Conditional Access policy for all users and all apps that requires MFA. Leave out only your emergency accounts."
	if ca.SecurityDefaults {
		nobody, advice = "Security defaults are on. They always ask administrators, and other people only when Microsoft thinks it is necessary.", "If you have Microsoft Entra ID P1, replace security defaults with Conditional Access policies that require MFA for everyone."
	}
	policy(ca.AllUsersMFAEnforced, ca.EveryoneMFA, "requires it", "Required for everyone, in every app.", nobody, M365Finding{
		CheckID: "M365-CA-MFA-EVERYONE", Domain: "Entra ID", Severity: "critical",
		Title:       "Require MFA for everyone",
		Remediation: advice,
		Frameworks:  []string{"Essential Eight: multi-factor authentication", "CIS M365 5.2.2.2"},
	})

	policy(ca.PhishingResistantAdmins, ca.AdminMFA, "requires it", "Required for administrator roles.", "No policy requires it.", M365Finding{
		CheckID: "M365-CA-PRMFA-ADMINS", Domain: "Entra ID", Severity: "critical",
		Title:       "Require administrators to use MFA that resists phishing",
		Remediation: "Add a Conditional Access policy that requires the phishing-resistant authentication strength for administrator roles.",
		Frameworks:  []string{"Essential Eight: multi-factor authentication", "CIS M365 5.2.2.5"},
	})

	var without []string
	for _, u := range s.EntraMFA.Users {
		if u.IsAdmin && !u.IsPhishingResistant {
			without = append(without, u.UserPrincipalName)
		}
	}
	missing := "Every administrator has one."
	if n := s.EntraMFA.AdminsWithoutPRMFACount; n > 0 {
		missing = fmt.Sprintf("%s none: %s.", countOf(n, "administrator has", "administrators have"), someOf(without, n))
	}
	add(AreaMFA, s.EntraMFA.AdminsWithoutPRMFACount == 0, missing, M365Finding{
		CheckID: "M365-ENTRA-PRMFA-ADMINS", Domain: "Entra ID", Severity: "high",
		Title:       "Give every administrator a sign-in method that resists phishing",
		Remediation: "Give them a passkey, a security key or Windows Hello for Business. Do this before you require it.",
		Frameworks:  []string{"Essential Eight: multi-factor authentication"},
	})

	permanent := M365Finding{
		CheckID: "M365-PIM-GLOBAL-ADMINS", Domain: "Entra ID", Severity: "high",
		Title:       "Only emergency accounts are Global Administrators all the time",
		Remediation: "Make everyone else eligible for the role in Privileged Identity Management, so they turn it on when they need it, with approval and MFA.",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges", "CIS M365 1.1.3"},
	}
	standing := s.StandingAdmins()
	if n := s.UnsureAdmins(); n > 0 && len(standing) == 0 {
		permanent.Status = "not_assessed"
		permanent.CurrentValue = countOf(n, "account is. It may be an emergency account.", "accounts are. They may be your emergency accounts.")
		if !s.unsureAll() {
			permanent.CurrentValue += " Some of your policies leave " + map[bool]string{true: "it", false: "them"}[n == 1] + " out, and others do not."
		}
		permanent.Remediation = "If they are not, make them eligible for the role in Privileged Identity Management instead."
		if ca.ExclusionsUnread {
			permanent.CurrentValue += " Your policies leave out a group that Numbat cannot read without GroupMember.Read.All."
		}
		findings = append(findings, permanent)
	} else {
		who := "Only emergency accounts are."
		if len(standing) > 0 {
			who = fmt.Sprintf("%s: %s.%s", countOf(len(standing), "other account is", "other accounts are"), someOf(standing, len(standing)), s.UnsureNote())
		}
		add(AreaPrivilegedRoles, len(standing) == 0, who, permanent)
	}
	emergency, area := s.EmergencyAccounts(), AreaPrivilegedRoles
	if s.Covers(area) {
		area = AreaConditionalAccess // which accounts are left out of the policies is how they are recognised
	}
	twoAccounts := M365Finding{
		CheckID: "M365-EMERGENCY-ACCOUNTS", Domain: "Entra ID", Severity: "high",
		Title:       "Keep two emergency accounts",
		Remediation: "Create two cloud-only Global Administrators with security keys, and leave them out of your Conditional Access policies. Without them, a mistake in a policy can lock everyone out.",
		Frameworks:  []string{"CIS M365 1.1.2"},
	}
	if ca.SecurityDefaults && emergency < 2 && s.Covers(area) {
		twoAccounts.Status = "not_assessed"
		twoAccounts.CurrentValue = "You use security defaults, which are for everyone, so Numbat cannot tell which accounts are for emergencies."
		twoAccounts.Remediation = "Check that you have two cloud-only Global Administrators with security keys that nobody uses from day to day."
		findings = append(findings, twoAccounts)
	} else if ca.ExclusionsUnread && emergency < 2 && s.Covers(area) {
		twoAccounts.Status = "not_assessed"
		twoAccounts.CurrentValue = "Your policies leave out a group, and Numbat cannot see who is in it."
		twoAccounts.Remediation = "Grant GroupMember.Read.All with admin consent, then read it again."
		findings = append(findings, twoAccounts)
	} else {
		found := countOf(emergency, "permanent Global Administrator is left out of your Conditional Access policies, the way an emergency account should be.", "permanent Global Administrators are left out of your Conditional Access policies, the way emergency accounts should be.")
		if n := s.UnsureAdmins(); n > 0 {
			found += countOf(n, " more is", " more are")[1:] + " left out of some, and not of others. An emergency account has to be left out of every policy that can stop a sign-in."
		}
		add(area, emergency >= 2, found, twoAccounts)
	}

	noDevice, require := "No policy requires it.", "Add a Conditional Access policy that requires a compliant device for Office 365. Start in report-only mode to see who it would block."
	if ca.CompliantDevicePartly {
		noDevice, require = "Required, but only for some people, apps or kinds of device.", "Check who and what the policy leaves out. Use app protection policies for phones that you do not manage."
	}
	device := ca.ManagedDevice
	device.ReportOnly = device.ReportOnly && !ca.CompliantDevicePartly
	policy(ca.CompliantDeviceEnforced, device, "requires it", "Required for Office 365.", noDevice, M365Finding{
		CheckID: "M365-CA-COMPLIANT-DEVICE", Domain: "Entra ID", Severity: "medium",
		Title:       "Require a compliant device to open email and files",
		Remediation: require,
		Frameworks:  []string{"CIS M365 5.2.2.9"},
	})

	policy(ca.SignInRiskEnforced, ca.SignInRisk, "handles them", "Blocked or requires MFA for high-risk sign-ins.", "No policy blocks or requires MFA for high-risk sign-ins.", M365Finding{
		CheckID: "M365-CA-SIGNIN-RISK", Domain: "Entra ID", Severity: "medium",
		Title:       "Block or require MFA for high-risk sign-ins",
		Remediation: "Add a Conditional Access policy for all users and all apps that blocks or requires MFA on high-risk sign-ins (requires Microsoft Entra ID P2). Leave out only your emergency accounts.",
		Frameworks:  []string{"CIS M365 5.2.2.6"},
	})

	policy(ca.UserRiskEnforced, ca.UserRisk, "handles them", "Blocked or requires MFA and password change for high-risk users.", "No policy blocks or requires a password change for high-risk users.", M365Finding{
		CheckID: "M365-CA-USER-RISK", Domain: "Entra ID", Severity: "medium",
		Title:       "Block or require password change for high-risk users",
		Remediation: "Add a Conditional Access policy for all users and all apps that blocks high-risk users or requires MFA and a password change (requires Microsoft Entra ID P2). Leave out only your emergency accounts.",
		Frameworks:  []string{"CIS M365 5.2.2.7"},
	})

	policy(ca.AdminSessionEnforced, ca.AdminSession, "enforces it", "Administrators must sign in again within 24 hours and cannot keep persistent browser sessions.", "No policy enforces both administrator sign-in frequency (24 hours or less) and non-persistent browser sessions.", M365Finding{
		CheckID: "M365-CA-ADMIN-SESSION", Domain: "Entra ID", Severity: "medium",
		Title:       "Limit administrator session length and disable persistent browser sessions",
		Remediation: "Add a Conditional Access policy for administrator roles across all apps with Sign-in frequency set to 4 hours (at most 24 hours) and Persistent browser session set to Never persistent. Leave out only your emergency accounts.",
		Frameworks:  []string{"CIS M365 5.2.2.8"},
	})

	policy(ca.RegSecurityInfoEnforced, ca.RegSecurityInfo, "protects it", "Protected for everyone registering security info.", "No policy protects security info registration.", M365Finding{
		CheckID: "M365-CA-REG-SECURITY-INFO", Domain: "Entra ID", Severity: "medium",
		Title:       "Protect security info registration with MFA or a managed device",
		Remediation: "Add a Conditional Access policy targeting the Register security information user action that requires MFA or a compliant device. Leave out only your emergency accounts and guests.",
		Frameworks:  []string{"CIS M365 5.2.2.10", "ISM-1872"},
	})

	policy(ca.DeviceCodeFlowBlocked, ca.DeviceCodeFlow, "blocks it", "Blocked for everyone.", "No policy blocks OAuth device code sign-in flow.", M365Finding{
		CheckID: "M365-CA-DEVICE-CODE-FLOW", Domain: "Entra ID", Severity: "high",
		Title:       "Block OAuth device code sign-in flow",
		Remediation: "Add a Conditional Access policy for all users and all apps targeting Authentication flows (Device code flow) with Block access. Leave out only your emergency accounts and specific device rooms that require it.",
		Frameworks:  []string{"CIS M365 5.2.2.12", "ISM-1872"},
	})

	policy(ca.TokenProtectionEnforced, ca.TokenProtection, "enforces it", "Required for Windows desktop apps accessing Exchange Online and SharePoint.", "No policy requires token protection for Windows sign-in sessions.", M365Finding{
		CheckID: "M365-CA-TOKEN-PROTECTION", Domain: "Entra ID", Severity: "medium",
		Title:       "Require token protection for Windows sign-in sessions",
		Remediation: "Add a Conditional Access policy for all users on Windows targeting mobileAppsAndDesktopClients for Exchange Online, SharePoint Online and Microsoft Teams with Require token protection for sign-in sessions enabled. Leave out only your emergency accounts and directory sync accounts.",
		Frameworks:  []string{"Essential Eight: multi-factor authentication", "CIS M365 5.2.2.16"},
	})

	policy(ca.AzureMgmtMFAEnforced, ca.AzureMgmtMFA, "requires it", "Required for everyone accessing Microsoft Azure Management.", "No policy requires MFA for Microsoft Azure Management.", M365Finding{
		CheckID: "M365-CA-AZURE-MGMT-MFA", Domain: "Entra ID", Severity: "high",
		Title:       "Require MFA for Microsoft Azure Management",
		Remediation: "Add a Conditional Access policy for all users targeting Microsoft Azure Management (797f4846-ba00-4fd7-ba43-dac1f8f63013) that requires MFA. Leave out only your emergency accounts.",
		Frameworks:  []string{"CIS M365 5.2.2.11", "ISM-1872"},
	})

	policy(ca.AdminPortalsMFAEnforced, ca.AdminPortalsMFA, "requires it", "Required for everyone accessing Microsoft Admin Portals.", "No policy requires MFA for Microsoft Admin Portals.", M365Finding{
		CheckID: "M365-CA-ADMIN-PORTALS-MFA", Domain: "Entra ID", Severity: "high",
		Title:       "Require MFA for Microsoft Admin Portals",
		Remediation: "Add a Conditional Access policy for all users targeting Microsoft Admin Portals that requires MFA. Leave out only your emergency accounts.",
		Frameworks:  []string{"CIS M365 5.2.2.4", "ISM-1872"},
	})

	policy(ca.MobileAppProtectionEnforced, ca.MobileAppProtection, "enforces it", "Required for iOS and Android mobile apps accessing Exchange Online and SharePoint.", "No policy requires an Intune App Protection Policy or compliant device for iOS and Android mobile apps.", M365Finding{
		CheckID: "M365-CA-MOBILE-APP-PROTECTION", Domain: "Entra ID", Severity: "medium",
		Title:       "Require Intune App Protection Policy or compliant device on mobile apps",
		Remediation: "Add a Conditional Access policy for all users on iOS and Android targeting mobile apps for Exchange Online and SharePoint Online that requires an app protection policy or compliant device. Leave out only your emergency accounts.",
		Frameworks:  []string{"CIS M365 5.2.2.9", "ISO 27001 A.8.1"},
	})

	policy(ca.UnknownPlatformsBlocked, ca.UnknownPlatforms, "blocks them", "Unknown or unsupported device platforms are blocked for everyone.", "No policy blocks sign-ins from unknown or unsupported device platforms.", M365Finding{
		CheckID: "M365-CA-BLOCK-UNKNOWN-PLATFORMS", Domain: "Entra ID", Severity: "medium",
		Title:       "Block sign-ins from unknown or unsupported device platforms",
		Remediation: "Add a Conditional Access policy for all users and all apps targeting all device platforms while excluding Windows, macOS, iOS, Android and Linux with Block access. Leave out only your emergency accounts.",
		Frameworks:  []string{"CIS M365 5.2.2.13", "ISM-1872"},
	})

	rules := "Every managed device does."
	if s.Intune.NonCompliantCount > 0 || s.Intune.TotalDevices == 0 {
		rules = fmt.Sprintf("%d of %d managed devices do not.", s.Intune.NonCompliantCount, s.Intune.TotalDevices)
	}
	add(AreaIntune, s.Intune.NonCompliantCount == 0 && s.Intune.TotalDevices > 0, rules, M365Finding{
		CheckID: "M365-INTUNE-COMPLIANCE", Domain: "Intune", Severity: "medium",
		Title:       "Managed devices meet your Intune rules",
		Remediation: "The Devices tab lists them. Fix what each one is missing.",
		Frameworks:  []string{"ISO 27001 A.8.1"},
	})

	if st := s.Coverage[AreaEmailAuth]; st.Status != AreaOK || len(s.ExchangeEmail.Domains) == 0 {
		add(AreaEmailAuth, false, "No email domains were found to check.", M365Finding{
			CheckID: "M365-EXO-DMARC", Domain: "Exchange Online", Severity: "high",
			Title:       "Reject fake email that uses your domains",
			Remediation: "Add your domains to Microsoft 365, then read it again.",
		})
		add(AreaEmailAuth, false, "No email domains were found to check.", M365Finding{
			CheckID: "M365-EXO-SPF", Domain: "Exchange Online", Severity: "medium",
			Title:       "Publish a strict SPF record for your domains",
			Remediation: "Add your domains to Microsoft 365, then read it again.",
			Frameworks:  []string{"CIS M365 2.1.8", "ISM-1183"},
		})
		add(AreaEmailAuth, false, "No email domains were found to check.", M365Finding{
			CheckID: "M365-EXO-DKIM", Domain: "Exchange Online", Severity: "medium",
			Title:       "Sign outgoing email with DKIM for your domains",
			Remediation: "Add your domains to Microsoft 365, then read it again.",
			Frameworks:  []string{"CIS M365 2.1.9", "ISM-0861"},
		})
	}
	for _, dom := range s.ExchangeEmail.Domains {
		add(AreaEmailAuth, dom.DMARCStatus == DMARCEnforced, dmarcText(dom), M365Finding{
			CheckID: "M365-EXO-DMARC", Domain: "Exchange Online", Severity: "high",
			Title:       "Reject fake email from " + dom.Domain,
			Remediation: "Turn on DKIM in Exchange Online and end the SPF record with -all. Set DMARC to p=quarantine and check the reports. When only fakes are caught, change it to p=reject.",
			Frameworks:  []string{"CIS M365 2.1.10", "Cyber Essentials"},
		})
		add(AreaEmailAuth, dom.SPFStatus == "pass", spfText(dom), M365Finding{
			CheckID: "M365-EXO-SPF", Domain: "Exchange Online", Severity: "medium",
			Title:       "Publish a strict SPF record for " + dom.Domain,
			Remediation: "Publish a single SPF TXT record listing your authorised mail senders and ending with -all.",
			Frameworks:  []string{"CIS M365 2.1.8", "ISM-1183"},
		})
		add(AreaEmailAuth, dom.DKIMStatus == "pass", dkimText(dom), M365Finding{
			CheckID: "M365-EXO-DKIM", Domain: "Exchange Online", Severity: "medium",
			Title:       "Sign outgoing email with DKIM for " + dom.Domain,
			Remediation: "Enable DKIM signing for this domain in Exchange Online and publish the selector1 and selector2 CNAME records in DNS.",
			Frameworks:  []string{"CIS M365 2.1.9", "ISM-0861"},
		})
	}

	for _, sp := range s.ServicePrincipals {
		if !sp.Tier0Escalation || sp.CredentialType != "client_secret" {
			continue
		}
		add(AreaAppCredentials, false, fmt.Sprintf("Its secret is %s old, and it has %s. Anyone who finds the secret can take over the tenant without MFA.", countOf(sp.SecretAgeDays, "day", "days"), strings.Join(sp.HighPrivilegePermissions, " and ")), M365Finding{
			CheckID: "M365-ENTRA-SPN-PRIV", Domain: "Entra ID", Severity: "critical",
			Title:       fmt.Sprintf("Take away what %s can do, or its secret", sp.DisplayName),
			Remediation: "Use a managed identity or workload identity federation instead of a secret, then delete the secret. Remove those permissions unless the app cannot work without them.",
			Frameworks:  []string{"Essential Eight: restrict administrative privileges"},
		})
	}
	findings = append(findings, evaluateDeepFindings(s)...)
	return findings
}

func countOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// someOf names the first few, and counts the rest.
func someOf(names []string, total int) string {
	const shown = 3
	list := names[:min(shown, len(names))]
	if total > len(list) {
		return fmt.Sprintf("%s and %d more", strings.Join(list, ", "), total-len(list))
	}
	return strings.Join(list, ", ")
}

func dmarcText(d DomainEmailPosture) string {
	if d.DMARCPolicy == "multiple DMARC records" {
		return "More than one DMARC record is published, so receiving mail servers ignore DMARC."
	}
	if d.DMARCRecord == "" {
		return "There is no DMARC record, so anyone can send email that seems to come from it."
	}
	switch d.DMARCStatus {
	case DMARCEnforced:
		return "DMARC rejects it."
	case DMARCQuarantine:
		return "DMARC sends it to junk, but does not reject it."
	}
	return "DMARC only reports on it (" + d.DMARCPolicy + "). It still arrives."
}

func spfText(d DomainEmailPosture) string {
	if strings.TrimSpace(d.SPFRecord) == "" {
		return "There is no SPF record, so receiving mail servers cannot tell which senders are authorised."
	}
	if strings.HasPrefix(d.SPFRecord, "multiple SPF records") {
		return "More than one SPF record is published, so receiving mail servers ignore SPF."
	}
	if strings.HasPrefix(d.SPFRecord, "exceeds 10 DNS lookup limit") {
		return "SPF " + d.SPFRecord + "."
	}
	switch d.SPFStatus {
	case "pass":
		return "SPF ends with -all (hard fail)."
	case "warn":
		return "SPF ends with ~all (soft fail) rather than -all."
	default:
		return "SPF does not end with -all (" + d.SPFRecord + ")."
	}
}

func dkimText(d DomainEmailPosture) string {
	if d.DKIMStatus == "pass" {
		if sel := strings.TrimSpace(d.DKIMSelector); sel != "" {
			return "DKIM signing key published (" + sel + ")."
		}
		return "DKIM signing key published."
	}
	return "No active DKIM signing key was found on selector1 or selector2."
}

func buildDemoSnapshot() *Snapshot {
	now := time.Now().UTC()
	appRegAllowed := false
	authFlowsSelfService := false
	tenantCreateAllowed := false
	secGroupsAllowed := false
	msolBlocked := true
	bitlockerKeysAllowed := false
	emailVerifiedJoin := false
	emailBasedSubs := false
	riskyConsentAllowed := false
	adminConsentEnabled := true
	appMgmtEnabled := true
	deviceRegLAPS := true
	deviceQuota := 10
	smsAllUsers := true
	voiceAllUsers := false
	authCtxOn := true
	sysPrefAll := true
	tapOnce := true
	tapMax := 60
	idleMins := 60
	spoResharing := true
	spoInvitedMatch := true
	spoLegacyAuth := false
	spoIdleEnabled := true
	spoSyncRestricted := true
	ctServiceDefault := false
	ctAllUsers := true
	ctTrustOff := false
	secDefaultsOff := false
	pimOn := true
	intuneSecureDefault := true
	intuneCheckinDays := 30
	intuneAndroidDABlocked := true
	intuneDeviceLimit := 5
	groupCreateOff := false
	groupGuestsOff := false
	bannedPwdOn := true
	lockoutTen := 10
	snap := &Snapshot{
		TenantID:           "7a8c91d4-3f2b-4c6e-9a10-550e8400e29b",
		TenantName:         "Southern Cross Civic Services",
		PrimaryDomain:      "southerncross.gov.au",
		Mode:               ModeDemo,
		SyncedAt:           now,
		SecureScoreCurrent: 318.5,
		SecureScoreMax:     435.0,
		SecureScorePct:     73,
		SecureScoreActions: []SecureScoreAction{
			{
				ControlName:          "mdo_safelinks_policies",
				Title:                "Turn on Defender for Office 365 Safe Links policies",
				Category:             "Apps",
				Service:              "MDO",
				Score:                0,
				MaxScore:             9,
				ScoreGap:             9,
				ScorePct:             0,
				ImplementationCost:   "Low",
				ImplementationStatus: "Safe Links protection is not configured for all users.",
				Remediation:          "Create and assign a Safe Links policy in the Microsoft Defender portal covering email, Teams and Office apps.",
			},
			{
				ControlName:          "mdo_safeattachments_policies",
				Title:                "Turn on Defender for Office 365 Safe Attachments policies",
				Category:             "Apps",
				Service:              "MDO",
				Score:                0,
				MaxScore:             8,
				ScoreGap:             8,
				ScorePct:             0,
				ImplementationCost:   "Low",
				ImplementationStatus: "Safe Attachments dynamic delivery is not enabled.",
				Remediation:          "Enable Safe Attachments policies with dynamic delivery in the Microsoft Defender portal.",
			},
			{
				ControlName:          "exo_external_autoforwarding",
				Title:                "Disable automatic external email forwarding in Exchange Online",
				Category:             "Data",
				Service:              "Exchange",
				Score:                1,
				MaxScore:             6,
				ScoreGap:             5,
				ScorePct:             17,
				ImplementationCost:   "Low",
				ImplementationStatus: "Outbound spam filter policy allows automatic forwarding.",
				Remediation:          "Set Automatic forwarding rules to Off in the default outbound spam filter policy.",
			},
			{
				ControlName:          "teams_external_access",
				Title:                "Restrict Microsoft Teams external access to approved domains",
				Category:             "Data",
				Service:              "Teams",
				Score:                0,
				MaxScore:             4,
				ScoreGap:             4,
				ScorePct:             0,
				ImplementationCost:   "Moderate",
				ImplementationStatus: "External federation accepts chats from all domains.",
				Remediation:          "Limit external access in the Teams admin centre to explicitly allowed partner domains.",
			},
		},
		Intune: IntuneComplianceSummary{
			TotalDevices:      6,
			CompliantCount:    4,
			NonCompliantCount: 2,
			EncryptedCount:    5,
			UnencryptedCount:  1,
			CompliancePct:     67,
			Devices: []IntuneDeviceRecord{
				{ID: "intune-8a11f020", DeviceName: "CBR-FIN-LT01", OS: "Windows 11", OSVersion: "10.0.22631.4317", ComplianceState: "compliant", IsEncrypted: true, UserPrincipal: "rachel.smith@southerncross.gov.au", LastSyncAt: now.Add(-12 * time.Minute).Format(time.RFC3339)},
				{ID: "intune-9c22b114", DeviceName: "SYD-EXEC-LT04", OS: "Windows 11", OSVersion: "10.0.22631.3880", ComplianceState: "noncompliant", IsEncrypted: false, UserPrincipal: "director.exec@southerncross.gov.au", LastSyncAt: now.Add(-25 * time.Minute).Format(time.RFC3339)},
				{ID: "intune-5d19a400", DeviceName: "MEL-OPS-WS09", OS: "Windows 11", OSVersion: "10.0.26100.2605", ComplianceState: "noncompliant", IsEncrypted: true, UserPrincipal: "ops.mel@southerncross.gov.au", LastSyncAt: now.Add(-40 * time.Minute).Format(time.RFC3339)},
				{ID: "intune-3e44c772", DeviceName: "BNE-DEV-LT12", OS: "Windows 11", OSVersion: "10.0.26100.2605", ComplianceState: "compliant", IsEncrypted: true, UserPrincipal: "dev.bne@southerncross.gov.au", LastSyncAt: now.Add(-8 * time.Minute).Format(time.RFC3339)},
				{ID: "intune-mac-7721", DeviceName: "SYD-DESIGN-MBP02", OS: "macOS", OSVersion: "15.1", ComplianceState: "compliant", IsEncrypted: true, UserPrincipal: "design.syd@southerncross.gov.au", LastSyncAt: now.Add(-15 * time.Minute).Format(time.RFC3339)},
				{ID: "intune-per-7701", DeviceName: "PER-FIELD-LT07", OS: "Windows 11", OSVersion: "10.0.22631.4460", ComplianceState: "compliant", IsEncrypted: true, UserPrincipal: "field.per@southerncross.gov.au", LastSyncAt: now.Add(-5 * time.Minute).Format(time.RFC3339)},
			},
		},
		IntuneSettings: IntuneSettingsSummary{
			SecureByDefault:                &intuneSecureDefault,
			ComplianceCheckinThresholdDays: &intuneCheckinDays,
		},
		IntuneEnrollment: IntuneEnrollmentSummary{
			DefaultPlatformPolicyFound: true,
			PersonalAllowedPlatforms:   []string{},
			UnknownPersonalPlatforms:   []string{},
			AndroidDABlocked:           &intuneAndroidDABlocked,
			DefaultDeviceLimit:         &intuneDeviceLimit,
		},
		Defender: DefenderSummary{
			ExposureScore:     44,
			DeviceSecureScore: 76,
			OnboardedDevices:  8,
			ImpairedSensors:   1,
			InactiveSensors:   0,
			ActiveAlerts:      2,
			Vulnerabilities: []DefenderVuln{
				{CVEID: "CVE-2025-0411", Product: "7-Zip", Severity: "High", CVSS: 7.0, ExposedMachines: 2, ExploitAvailable: true, Recommendation: "Upgrade 7-Zip to 24.09 via Winget Auto-Heal"},
				{CVEID: "CVE-2024-43451", Product: "Windows Server 2022", Severity: "High", CVSS: 8.1, ExposedMachines: 1, ExploitAvailable: true, Recommendation: "Apply Windows Server cumulative security update"},
				{CVEID: "CVE-2024-7971", Product: "Google Chrome", Severity: "High", CVSS: 8.8, ExposedMachines: 3, ExploitAvailable: true, Recommendation: "Update Google Chrome via Winget Canary -> Broad rollout"},
				{CVEID: "CVE-2024-9680", Product: "Mozilla Firefox", Severity: "Critical", CVSS: 9.8, ExposedMachines: 1, ExploitAvailable: true, Recommendation: "Update Mozilla Firefox to 133.0.3"},
			},
		},
		EntraMFA: EntraMFASummary{
			TotalUsers:              142,
			MFARegisteredCount:      138,
			PhishingResistantCount:  89,
			LegacySMSVoiceOnlyCount: 11,
			AdminsWithoutPRMFACount: 3,
			MFACoveragePct:          97,
			PhishingResistantPct:    63,
			Users: []UserMFAState{
				{UserPrincipalName: "claire.henderson@southerncross.gov.au", DisplayName: "Claire Henderson", IsAdmin: true, IsMFARegistered: true, IsPhishingResistant: true, Methods: []string{"fido2", "windowsHelloForBusiness", "microsoftAuthenticatorPush"}},
				{UserPrincipalName: "david.patel@southerncross.gov.au", DisplayName: "David Patel", IsAdmin: true, IsMFARegistered: true, IsPhishingResistant: true, Methods: []string{"fido2", "microsoftAuthenticatorPush"}},
				{UserPrincipalName: "legacy.admin@southerncross.gov.au", DisplayName: "Legacy Domain Admin", IsAdmin: true, IsMFARegistered: true, IsPhishingResistant: false, Methods: []string{"mobilePhone", "microsoftAuthenticatorPush"}},
				{UserPrincipalName: "svc.sharepoint.admin@southerncross.gov.au", DisplayName: "SharePoint Admin", IsAdmin: true, IsMFARegistered: true, IsPhishingResistant: false, Methods: []string{"mobilePhone"}},
				{UserPrincipalName: "director.exec@southerncross.gov.au", DisplayName: "Executive Director", IsAdmin: true, IsMFARegistered: true, IsPhishingResistant: false, Methods: []string{"microsoftAuthenticatorPush", "mobilePhone"}},
				{UserPrincipalName: "contractor.temp@southerncross.gov.au", DisplayName: "Temporary Contractor", IsAdmin: false, IsMFARegistered: false, IsPhishingResistant: false, Methods: []string{}},
			},
		},
		ConditionalAccess: ConditionalAccessSummary{
			TotalPolicies:               6,
			EnabledCount:                4,
			ReportOnlyCount:             2,
			LegacyAuthBlocked:           true,
			AdminMFAEnforced:            true,
			AllUsersMFAEnforced:         true,
			SignInRiskEnforced:          true,
			DeviceCodeFlowBlocked:       true,
			AzureMgmtMFAEnforced:        true,
			AdminPortalsMFAEnforced:     true,
			MobileAppProtectionEnforced: true,
			UnknownPlatformsBlocked:     true,
			AdminMFA:                    Reach{ReportOnly: true},
			ManagedDevice:               Reach{ReportOnly: true},
			Policies: []CAPolicy{
				{ID: "ca-001", DisplayName: "CA001: Block Legacy Authentication Protocols", State: "enabled", GrantControls: []string{"block"}, ScopeSummary: "All users, Exchange ActiveSync & Other clients"},
				{ID: "ca-002", DisplayName: "CA002: Require MFA for All Users", State: "enabled", GrantControls: []string{"mfa"}, ScopeSummary: "All users (excl. Break-Glass)"},
				{ID: "ca-003", DisplayName: "CA003: Require MFA for Administrative Portals", State: "enabled", GrantControls: []string{"mfa"}, ScopeSummary: "Directory Roles, Azure Management"},
				{ID: "ca-004", DisplayName: "CA004: Block High-Risk Sign-Ins (Entra ID Protection)", State: "enabled", GrantControls: []string{"block"}, ScopeSummary: "All users, Sign-in risk High"},
				{ID: "ca-005", DisplayName: "CA005: Require Phishing-Resistant MFA for Privileged Admins", State: "enabledForReportingButNotEnforced", GrantControls: []string{"phishingResistantMFA"}, ScopeSummary: "Report-only: Tier-0 & Tier-1 Directory Roles"},
				{ID: "ca-006", DisplayName: "CA006: Require Intune Compliant Device for M365 Data", State: "enabledForReportingButNotEnforced", GrantControls: []string{"compliantDevice"}, ScopeSummary: "Report-only: Windows & macOS"},
			},
		},
		NamedLocations: NamedLocationsSummary{
			TotalLocationCount:      2,
			TrustedLocationCount:    1,
			BroadTrustedRanges:      []string{},
			UnknownTrustedLocations: []string{},
		},
		PrivilegedIdentity: PIMSummary{
			PIMEnabled:               true,
			TotalGlobalAdmins:        5,
			PermanentGlobalAdmins:    4,
			EligiblePIMAssignments:   9,
			ActivePrivilegedAccounts: 6,
			Assignments: []PrivilegedRoleAssignment{
				{PrincipalName: "breakglass-au-01@southerncross.gov.au", DisplayName: "Break Glass 01 (FIDO2 Vault)", RoleName: "Global Administrator", Tier: "Tier0", AssignmentType: "permanent", IsBreakGlass: true},
				{PrincipalName: "breakglass-au-02@southerncross.gov.au", DisplayName: "Break Glass 02 (FIDO2 Vault)", RoleName: "Global Administrator", Tier: "Tier0", AssignmentType: "permanent", IsBreakGlass: true},
				{PrincipalName: "legacy.admin@southerncross.gov.au", DisplayName: "Legacy Domain Admin", RoleName: "Global Administrator", Tier: "Tier0", AssignmentType: "permanent", IsBreakGlass: false},
				{PrincipalName: "director.exec@southerncross.gov.au", DisplayName: "Executive Director", RoleName: "Global Administrator", Tier: "Tier0", AssignmentType: "permanent", IsBreakGlass: false},
				{PrincipalName: "claire.henderson@southerncross.gov.au", DisplayName: "Claire Henderson", RoleName: "Global Administrator", Tier: "Tier0", AssignmentType: "pim_eligible", IsBreakGlass: false},
				{PrincipalName: "liam.callaghan@southerncross.gov.au", DisplayName: "Liam Callaghan", RoleName: "Intune Administrator", Tier: "Tier1", AssignmentType: "pim_eligible", IsBreakGlass: false},
				{PrincipalName: "david.patel@southerncross.gov.au", DisplayName: "David Patel", RoleName: "Security Administrator", Tier: "Tier1", AssignmentType: "pim_eligible", IsBreakGlass: false},
			},
		},
		EntraPolicy: EntraPolicySummary{
			AllowedToCreateApps:                       &appRegAllowed,
			AllowedToCreateTenants:                    &tenantCreateAllowed,
			AllowedToCreateSecurityGroups:             &secGroupsAllowed,
			BlockMsolPowerShell:                       &msolBlocked,
			AllowedToReadBitlockerKeysForOwnedDevice:  &bitlockerKeysAllowed,
			AllowEmailVerifiedUsersToJoinOrganization: &emailVerifiedJoin,
			AllowedToSignUpEmailBasedSubscriptions:    &emailBasedSubs,
			AllowUserConsentForRiskyApps:              &riskyConsentAllowed,
			PermissionGrantPoliciesKnown:              true,
			PermissionGrantPoliciesAssigned:           []string{legacyUserConsentPolicy},
			AllowInvitesFrom:                          "adminsAndGuestInviters",
			GuestUserRoleID:                           guestRoleRestrictedID,
		},
		GroupSettings: GroupSettingsSummary{
			GroupUnifiedConfigured:    true,
			EnableGroupCreation:       &groupCreateOff,
			AllowToAddGuests:          &groupGuestsOff,
			PasswordRulesConfigured:   true,
			EnableBannedPasswordCheck: &bannedPwdOn,
			LockoutThreshold:          &lockoutTen,
		},
		Domains: DomainPasswordSummary{
			ManagedVerifiedDomains: 1,
			ExpiringDomains:        []string{},
			UnknownExpiryDomains:   []string{},
		},
		PIMPolicy: PIMRolePolicySummary{
			PolicyFound:                   true,
			ActivationMFARequired:         &pimOn,
			ActivationApprovalRequired:    &pimOn,
			ActivationExpirationRequired:  &pimOn,
			ActivationMaxDuration:         "PT8H",
			ActivationMaxHours:            8,
			ActiveAdminExpirationRequired: &pimOn,
		},
		SecurityDefaults: SecurityDefaultsSummary{IsEnabled: &secDefaultsOff},
		AdminConsent: AdminConsentSummary{
			IsEnabled:             &adminConsentEnabled,
			ReviewersKnown:        true,
			ReviewerCount:         2,
			NotifyReviewers:       &adminConsentEnabled,
			RequestDurationInDays: 30,
		},
		AppManagement: AppManagementSummary{
			IsEnabled:               &appMgmtEnabled,
			RestrictionsKnown:       true,
			PasswordLifetimeCapped:  true,
			MaxPasswordLifetime:     "P180D",
			MaxPasswordLifetimeDays: 180,
			KeyRestrictionsKnown:    true,
			KeyLifetimeCapped:       true,
			MaxKeyLifetime:          "P365D",
			MaxKeyLifetimeDays:      365,
		},
		DeviceRegistration: DeviceRegistrationSummary{
			MultiFactorAuthConfiguration: "required",
			LocalAdminPasswordEnabled:    &deviceRegLAPS,
			RegisteringUsersLocalAdmin:   "none",
			AllowedToJoin:                "selected",
			UserDeviceQuota:              &deviceQuota,
		},
		AuthMethods: AuthMethodsSummary{
			ConfiguredMethodsFound:       4,
			PolicyMigrationState:         "migrationComplete",
			SMSEnabledAllUsers:           &smsAllUsers,
			VoiceEnabledAllUsers:         &voiceAllUsers,
			WeakMethodsAllUsers:          []string{"Sms"},
			AuthenticatorState:           "enabled",
			AuthenticatorAppContext:      &authCtxOn,
			AuthenticatorLocationContext: &authCtxOn,
			Fido2State:                   "enabled",
			EmailOTPState:                "disabled",
			EmailOTPExternalState:        "disabled",
			RegistrationCampaignState:    "enabled",
			SystemPreferredState:         "enabled",
			SystemPreferredAllUsers:      &sysPrefAll,
			TAPState:                     "enabled",
			TAPUsableOnce:                &tapOnce,
			TAPMaxLifetimeMinutes:        &tapMax,
		},
		CrossTenant: CrossTenantSummary{
			IsServiceDefault:                    &ctServiceDefault,
			B2BInboundUsersAccessType:           "blocked",
			B2BInboundAllUsersTarget:            &ctAllUsers,
			B2BDirectInboundUsersAccessType:     "blocked",
			B2BDirectInboundAllUsersTarget:      &ctAllUsers,
			B2BOutboundUsersAccessType:          "blocked",
			B2BOutboundAllUsersTarget:           &ctAllUsers,
			B2BDirectOutboundUsersAccessType:    "blocked",
			B2BDirectOutboundAllUsersTarget:     &ctAllUsers,
			InboundTrustMFAAccepted:             &ctTrustOff,
			InboundTrustCompliantDeviceAccepted: &ctTrustOff,
			InboundTrustHybridDeviceAccepted:    &ctTrustOff,
		},
		SharePoint: SharePointSummary{
			SharingCapability:              "externalUserAndGuestSharing",
			ResharingByExternalUsers:       &spoResharing,
			RequireAcceptingUserMatch:      &spoInvitedMatch,
			LegacyAuthProtocolsEnabled:     &spoLegacyAuth,
			IdleSessionSignOutEnabled:      &spoIdleEnabled,
			IdleSessionWarnAfterSeconds:    300,
			IdleSessionSignOutAfterSeconds: 3600,
			UnmanagedSyncAppRestricted:     &spoSyncRestricted,
			SharingDomainRestrictionMode:   "allowList",
			SharingAllowedDomainsCount:     3,
		},
		ExchangeEmail: ExchangeEmailSummary{
			SafeLinksEnabled:       true,
			SafeAttachmentsEnabled: true,
			AuditLoggingEnabled:    true,
			Domains: []DomainEmailPosture{
				{
					Domain:       "southerncross.gov.au",
					SPFStatus:    "pass",
					SPFRecord:    "v=spf1 include:spf.protection.outlook.com -all",
					DKIMStatus:   "pass",
					DKIMSelector: "selector1, selector2 (2048-bit RSA)",
					DMARCStatus:  "monitor",
					DMARCPolicy:  "p=none",
					DMARCRecord:  "v=DMARC1; p=none; rua=mailto:dmarc@southerncross.gov.au",
				},
				{
					Domain:       "mail.southerncross.gov.au",
					SPFStatus:    "pass",
					SPFRecord:    "v=spf1 include:spf.protection.outlook.com -all",
					DKIMStatus:   "pass",
					DKIMSelector: "selector1, selector2",
					DMARCStatus:  "enforce",
					DMARCPolicy:  "p=reject",
					DMARCRecord:  "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s",
				},
			},
		},
		ServicePrincipals: []ServicePrincipalRisk{
			{
				AppID:                    "spn-91a4-legacy-hr",
				DisplayName:              "Legacy HR Sync Automation",
				CredentialType:           "client_secret",
				SecretAgeDays:            412,
				MaxSecretLifetimeDays:    730,
				HighPrivilegePermissions: []string{"RoleManagement.ReadWrite.Directory", "Application.ReadWrite.All"},
				Tier0Escalation:          true,
				OwnerEmail:               "legacy.admin@southerncross.gov.au",
				RiskSummary:              "412-day static client secret holds Tier-0 Entra directory write scopes; bypasses MFA and Conditional Access if leaked.",
			},
			{
				AppID:                    "spn-44c2-mail-relay",
				DisplayName:              "Civic Mail Notification Relay",
				CredentialType:           "client_secret",
				SecretAgeDays:            195,
				MaxSecretLifetimeDays:    365,
				HighPrivilegePermissions: []string{"Mail.Send", "Mail.ReadBasic.All"},
				Tier0Escalation:          false,
				OwnerEmail:               "platform-ops@southerncross.gov.au",
				RiskSummary:              "Static secret with broad mailbox send scope; restrict with Exchange RBAC for Applications and rotate to certificate/federation.",
			},
			{
				AppID:                    "spn-01f8-numbat-mi",
				DisplayName:              "Numbat Sovereign Posture Collector",
				CredentialType:           "managed_identity",
				SecretAgeDays:            0,
				HighPrivilegePermissions: []string{"DeviceManagementManagedDevices.Read.All", "Policy.Read.All"},
				Tier0Escalation:          false,
				OwnerEmail:               "claire.henderson@southerncross.gov.au",
				RiskSummary:              "Hardened read-only Azure Managed Identity with zero static secrets.",
			},
		},
		OAuthGrants: OAuthGrantsSummary{
			TotalAllPrincipalsGrants: 3,
			RiskyGrants:              []RiskyOAuthGrant{},
		},
		SecurityIncidents: SecurityIncidentsSummary{
			ActiveHighCount:   0,
			ActiveMediumCount: 1,
			ActiveIncidents:   []SecurityIncidentRecord{},
		},
		RiskyUsers: RiskyUsersSummary{
			ConfirmedCompromisedCount: 0,
			HighRiskCount:             0,
			MediumRiskCount:           1,
			Users:                     []RiskyUserRecord{},
		},
		RiskyWorkloads: RiskyWorkloadsSummary{
			ConfirmedCompromisedCount: 0,
			HighRiskCount:             0,
			MediumRiskCount:           0,
			Workloads:                 []RiskyWorkloadRecord{},
		},
		TokenPolicies: TokenPoliciesSummary{
			TotalPolicies:     0,
			LongLivedPolicies: []string{},
			UnknownPolicies:   []string{},
		},
		IdleTimeout: IdleTimeoutSummary{
			TotalPolicies:         1,
			DefaultTimeoutRaw:     "01:00:00",
			DefaultTimeoutMinutes: &idleMins,
			UnknownPolicies:       []string{},
		},
		AuthFlows: AuthFlowsSummary{
			SelfServiceSignUpEnabled: &authFlowsSelfService,
		},
		CrossTenantPartners: CrossTenantPartnersSummary{
			TotalPartners:        0,
			InboundTrustPartners: []string{},
			AutoConsentPartners:  []string{},
		},
	}
	snap.Coverage = fullCoverage()
	snap.Findings = evaluateM365Findings(snap)
	return snap
}
