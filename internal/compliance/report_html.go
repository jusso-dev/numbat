package compliance

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"html/template"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/brand"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

//go:embed report.html
var reportTemplate string

// silentAfter is how long an endpoint can be quiet before a report says its results may be out of date.
const silentAfter = 7 * 24 * time.Hour

var reportHTML = template.Must(template.New("report").Funcs(template.FuncMap{
	"logo":     brand.Logo,
	"date":     when.Date,
	"dateTime": when.Time,
	"join":     func(items []string) string { return strings.Join(items, ", ") },
	"level":    maturityName,
	"levelMet": func(s string) string {
		return map[string]string{LevelMet: "Met", LevelGap: "Not met"}[s] // anything else is empty, and shown as no evidence
	},
	"status": func(s Status) string {
		switch s {
		case StatusPass:
			return "Met"
		case StatusPartial:
			return "Partly met"
		case StatusNotAssessed:
			return "No evidence"
		}
		return "Not met"
	},
	"m365Status":                 m365Status,
	"intuneHealthSummary":        intuneHealthSummary,
	"intuneSettingsSummary":      intuneSettingsSummary,
	"intuneEnrollmentSummary":    intuneEnrollmentSummary,
	"sensorSummary":              sensorSummary,
	"alertSummary":               alertSummary,
	"securityIncidentsSummary":   securityIncidentsSummary,
	"riskyUsersSummary":          riskyUsersSummary,
	"riskyWorkloadsSummary":      riskyWorkloadsSummary,
	"tokenPoliciesSummary":       tokenPoliciesSummary,
	"idleTimeoutSummary":         idleTimeoutSummary,
	"authFlowsSummary":           authFlowsSummary,
	"entraPolicySummary":         entraPolicySummary,
	"groupSettingsSummary":       groupSettingsSummary,
	"namedLocationsSummary":      namedLocationsSummary,
	"domainPasswordSummary":      domainPasswordSummary,
	"adminConsentSummary":        adminConsentSummary,
	"securityDefaultsSummary":    securityDefaultsSummary,
	"pimPolicySummary":           pimPolicySummary,
	"appManagementSummary":       appManagementSummary,
	"appCertificateSummary":      appCertificateSummary,
	"oauthGrantsSummary":         oauthGrantsSummary,
	"deviceRegistrationSummary":  deviceRegistrationSummary,
	"crossTenantSummary":         crossTenantSummary,
	"crossTenantPartnersSummary": crossTenantPartnersSummary,
	"weakMethodSummary":          weakMethodSummary,
	"sharePointSummary":          sharePointSummary,
	"severity": func(s string) string {
		if s == "" {
			return ""
		}
		return strings.ToUpper(s[:1]) + s[1:]
	},
	// What an agent could not read is not an answer.
	"encrypted": func(d store.Device) string {
		return knownAs(&d, protocol.SectionEncryption, yesNo(d.SecurityPosture.DiskEncrypted))
	},
	"protected": func(d store.Device) string {
		return knownAs(&d, protocol.SectionAntivirus, yesNo(d.SecurityPosture.AVRealtimeProtection))
	},
	"missing": func(d store.Device) string {
		return knownAs(&d, protocol.SectionUpdates, strconv.Itoa(d.SecurityPosture.OSCriticalPending))
	},
	"flaws": func(d store.Device) string {
		if d.OpenVulnCount == 0 && (d.Unchecked != "" || !d.HasReported()) {
			return notKnown
		}
		return strconv.Itoa(d.OpenVulnCount)
	},
	"lastSeen": func(d store.Device) string {
		if !d.HasReported() {
			return "Not yet"
		}
		return when.Date(d.LastSeenAt)
	},
	"wrongOnes":   func(s *cloud.Snapshot) []cloud.Finding { return s.With(cloud.Fail) },
	"unknownOnes": func(s *cloud.Snapshot) []cloud.Finding { return s.With(cloud.NotKnown) },
	"goodOnes":    func(s *cloud.Snapshot) []cloud.Finding { return s.With(cloud.Pass) },
	"few":         func(n int, f []cloud.Finding) []cloud.Finding { return f[:min(n, len(f))] },
	"evidence": func(r RequirementResult) string {
		if r.Evidence == nobodySays {
			return "Nobody has attested to it."
		}
		return r.Evidence
	},
	"phase": phaseName,
	"first": func(n int, g []EssentialsGap) []EssentialsGap { return g[:min(n, len(g))] },
	"limit": func(n int, u []vuln.Update) []vuln.Update { return u[:min(n, len(u))] },
}).Parse(reportTemplate))

const (
	notKnown    = "Not known"
	notReported = "Not reported"
)

// m365Status words a Microsoft 365 check result. Anything but a clear pass or fail is no evidence.
func m365Status(s string) string {
	switch s {
	case "pass":
		return "Met"
	case "fail":
		return "Not met"
	}
	return "No evidence"
}

// intuneHealthSummary reports encryption and check-in freshness for Intune-managed devices.
func intuneHealthSummary(in m365.IntuneComplianceSummary) string {
	if in.TotalDevices == 0 {
		return "No managed devices returned."
	}
	text := fmt.Sprintf("%d managed, %d encrypted, %d unencrypted, %d stale (>30 days)", in.TotalDevices, in.EncryptedCount, in.UnencryptedCount, in.StaleDevicesCount)
	if in.UnknownEncryptionCount > 0 {
		text += fmt.Sprintf(", %d encryption not reported", in.UnknownEncryptionCount)
	}
	if in.UnknownSyncCount > 0 {
		text += fmt.Sprintf(", %d sync time not reported", in.UnknownSyncCount)
	}
	if in.JailbrokenCount > 0 {
		text += fmt.Sprintf(", %d jailbroken/rooted", in.JailbrokenCount)
	}
	if in.UnknownJailbreakCount > 0 {
		text += fmt.Sprintf(", %d jailbreak status not reported", in.UnknownJailbreakCount)
	}
	return text + "."
}

// sensorSummary is only for a tenant whose sensors were read, so a zero is a real count.
func sensorSummary(d m365.DefenderSummary) string {
	text := fmt.Sprintf("%d onboarded, %d impaired, %d inactive, %d unknown", d.OnboardedDevices, d.ImpairedSensors, d.InactiveSensors, d.UnknownSensors)
	if d.UnknownOnboardingDevices > 0 {
		text += fmt.Sprintf(", and %d with an unrecognised onboarding status", d.UnknownOnboardingDevices)
	}
	return text
}

func alertSummary(d m365.DefenderSummary) string {
	text := strconv.Itoa(d.ActiveAlerts)
	if d.UnknownSeverityAlerts > 0 {
		text += fmt.Sprintf(", and %d more with an unknown severity", d.UnknownSeverityAlerts)
	}
	return text
}

func securityIncidentsSummary(si m365.SecurityIncidentsSummary) string {
	text := fmt.Sprintf("%d high or critical, %d medium", si.ActiveHighCount, si.ActiveMediumCount)
	if si.ActiveLowInfoCount > 0 {
		text += fmt.Sprintf(", %d low or informational", si.ActiveLowInfoCount)
	}
	if si.UnknownSeverityCount > 0 {
		text += fmt.Sprintf(", %d with an unknown severity", si.UnknownSeverityCount)
	}
	if si.UnknownStatusCount > 0 {
		text += fmt.Sprintf(", %d with an unknown status", si.UnknownStatusCount)
	}
	return text
}

func riskyUsersSummary(ru m365.RiskyUsersSummary) string {
	text := fmt.Sprintf("%d confirmed compromised, %d high risk, %d medium risk", ru.ConfirmedCompromisedCount, ru.HighRiskCount, ru.MediumRiskCount)
	if ru.LowRiskCount > 0 {
		text += fmt.Sprintf(", %d low risk", ru.LowRiskCount)
	}
	if ru.UnknownRiskCount > 0 {
		text += fmt.Sprintf(", %d with an unknown risk level", ru.UnknownRiskCount)
	}
	if ru.UnknownStateCount > 0 {
		text += fmt.Sprintf(", %d with an unknown risk state", ru.UnknownStateCount)
	}
	return text
}

func riskyWorkloadsSummary(rw m365.RiskyWorkloadsSummary) string {
	text := fmt.Sprintf("%d confirmed compromised, %d high risk, %d medium risk", rw.ConfirmedCompromisedCount, rw.HighRiskCount, rw.MediumRiskCount)
	if rw.LowRiskCount > 0 {
		text += fmt.Sprintf(", %d low risk", rw.LowRiskCount)
	}
	if rw.UnknownRiskCount > 0 {
		text += fmt.Sprintf(", %d with an unknown risk level", rw.UnknownRiskCount)
	}
	if rw.UnknownStateCount > 0 {
		text += fmt.Sprintf(", %d with an unknown risk state", rw.UnknownStateCount)
	}
	return text
}

func tokenPoliciesSummary(tp m365.TokenPoliciesSummary) string {
	if len(tp.LongLivedPolicies) > 0 {
		text := fmt.Sprintf("%d extended past 1 hour (%s)", len(tp.LongLivedPolicies), strings.Join(tp.LongLivedPolicies, ", "))
		if len(tp.UnknownPolicies) > 0 {
			text += fmt.Sprintf(", %d unparsed", len(tp.UnknownPolicies))
		}
		return text
	}
	if len(tp.UnknownPolicies) > 0 {
		return fmt.Sprintf("not assessed (%s)", strings.Join(tp.UnknownPolicies, ", "))
	}
	if tp.TotalPolicies == 0 {
		return "no custom policies (default 1 hour)"
	}
	return fmt.Sprintf("%s, none extended past 1 hour", choose(tp.TotalPolicies, "1 custom policy", fmt.Sprintf("%d custom policies", tp.TotalPolicies)))
}

func idleTimeoutSummary(it m365.IdleTimeoutSummary) string {
	if it.DefaultTimeoutMinutes != nil && *it.DefaultTimeoutMinutes > 180 {
		text := fmt.Sprintf("%s (%d min)", it.DefaultTimeoutRaw, *it.DefaultTimeoutMinutes)
		if len(it.UnknownPolicies) > 0 {
			text += fmt.Sprintf(", %d unparsed", len(it.UnknownPolicies))
		}
		return text
	}
	if len(it.UnknownPolicies) > 0 {
		return fmt.Sprintf("not assessed (%s)", strings.Join(it.UnknownPolicies, ", "))
	}
	if it.DefaultTimeoutMinutes == nil {
		return "not configured"
	}
	return fmt.Sprintf("%s (%d min)", it.DefaultTimeoutRaw, *it.DefaultTimeoutMinutes)
}

func authFlowsSummary(af m365.AuthFlowsSummary) string {
	if af.SelfServiceSignUpEnabled == nil {
		return notReported
	}
	if *af.SelfServiceSignUpEnabled {
		return "enabled"
	}
	return "disabled"
}

// entraPolicySummary leaves out nothing it was not told. A field Microsoft did not return is not reported, and never safe.
func entraPolicySummary(p m365.EntraPolicySummary) string {
	apps := notReported
	if p.AllowedToCreateApps != nil {
		apps = map[bool]string{true: "users can register apps", false: "users cannot register apps"}[*p.AllowedToCreateApps]
	}
	consent := notReported
	if p.PermissionGrantPoliciesKnown {
		consent = userConsentWording(p.PermissionGrantPoliciesAssigned)
	}
	role := notReported
	if id := strings.TrimSpace(p.GuestUserRoleID); id != "" {
		role = map[string]string{
			"2af84b1e-32c8-42b7-82bc-daa82404023b": "restricted guest",
			"10dae51f-b6af-4016-8d66-8c2a99b929b3": "guest user",
			"a0b1b346-4d3e-4e8b-98f8-753987be4970": "same as members",
		}[strings.ToLower(id)]
		if role == "" {
			role = "unrecognised role"
		}
	}
	invites := notReported
	if v := strings.TrimSpace(p.AllowInvitesFrom); v != "" {
		invites = v
	}
	tenants := notReported
	if p.AllowedToCreateTenants != nil {
		tenants = map[bool]string{true: "users can create tenants", false: "users cannot create tenants"}[*p.AllowedToCreateTenants]
	}
	msol := notReported
	if p.BlockMsolPowerShell != nil {
		msol = map[bool]string{true: "blocked", false: "allowed"}[*p.BlockMsolPowerShell]
	}
	bitlocker := notReported
	if p.AllowedToReadBitlockerKeysForOwnedDevice != nil {
		bitlocker = map[bool]string{true: "allowed", false: "blocked"}[*p.AllowedToReadBitlockerKeysForOwnedDevice]
	}
	selfService := notReported
	switch {
	case (p.AllowEmailVerifiedUsersToJoinOrganization != nil && *p.AllowEmailVerifiedUsersToJoinOrganization) ||
		(p.AllowedToSignUpEmailBasedSubscriptions != nil && *p.AllowedToSignUpEmailBasedSubscriptions):
		selfService = "allowed"
	case p.AllowEmailVerifiedUsersToJoinOrganization != nil && p.AllowedToSignUpEmailBasedSubscriptions != nil:
		selfService = "blocked"
	}
	secGroups := notReported
	if p.AllowedToCreateSecurityGroups != nil {
		secGroups = map[bool]string{true: "users can create security groups", false: "users cannot create security groups"}[*p.AllowedToCreateSecurityGroups]
	}
	riskyConsent := notReported
	if p.AllowUserConsentForRiskyApps != nil {
		riskyConsent = map[bool]string{true: "allowed", false: "blocked"}[*p.AllowUserConsentForRiskyApps]
	}
	return fmt.Sprintf("App registration: %s. User consent: %s. Guest role: %s. Guest invitations: %s. Tenant creation: %s. MSOL PowerShell: %s. BitLocker recovery keys: %s. Self-service sign-up: %s. Security groups: %s. Risky app consent: %s.", apps, consent, role, invites, tenants, msol, bitlocker, selfService, secGroups, riskyConsent)
}

func userConsentWording(policies []string) string {
	if len(policies) == 0 {
		return "disabled"
	}
	limited := true
	for _, raw := range policies {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "managepermissiongrantsforself.microsoft-user-default-legacy":
			return "legacy policy allows it"
		case "managepermissiongrantsforself.microsoft-user-default-low", "managepermissiongrantsforself.microsoft-user-default-recommended":
			continue
		default:
			limited = false
		}
	}
	if limited {
		return "limited to low-impact permissions"
	}
	return "custom policy, not assessed"
}

func namedLocationsSummary(nl m365.NamedLocationsSummary) string {
	if len(nl.BroadTrustedRanges) > 0 {
		return fmt.Sprintf("overly broad (%s)", strings.Join(nl.BroadTrustedRanges, ", "))
	}
	if len(nl.UnknownTrustedLocations) > 0 {
		return notReported
	}
	if nl.TrustedLocationCount == 0 {
		return "none configured"
	}
	return fmt.Sprintf("tightly scoped (%s)", choose(nl.TrustedLocationCount, "1 trusted IP location", fmt.Sprintf("%d trusted IP locations", nl.TrustedLocationCount)))
}

func domainPasswordSummary(d m365.DomainPasswordSummary) string {
	if len(d.ExpiringDomains) > 0 {
		return fmt.Sprintf("passwords expire on %s", strings.Join(d.ExpiringDomains, ", "))
	}
	if d.ManagedVerifiedDomains == 0 && d.FederatedDomains > 0 {
		return "federated domains only"
	}
	if d.ManagedVerifiedDomains == 0 || len(d.UnknownExpiryDomains) > 0 {
		return notReported
	}
	return fmt.Sprintf("never expire (%s)", choose(d.ManagedVerifiedDomains, "1 verified cloud-managed domain", fmt.Sprintf("%d verified cloud-managed domains", d.ManagedVerifiedDomains)))
}

func adminConsentSummary(a m365.AdminConsentSummary) string {
	if a.IsEnabled == nil {
		return notReported
	}
	if !*a.IsEnabled {
		return "disabled"
	}
	if !a.ReviewersKnown {
		return "enabled, reviewers not reported"
	}
	if a.ReviewerCount == 0 {
		return "enabled with no reviewers"
	}
	return fmt.Sprintf("enabled with %s", choose(a.ReviewerCount, "1 reviewer scope", fmt.Sprintf("%d reviewer scopes", a.ReviewerCount)))
}

func securityDefaultsSummary(s *m365.Snapshot) string {
	if s.SecurityDefaults.IsEnabled == nil {
		return notReported
	}
	if *s.SecurityDefaults.IsEnabled {
		return "enabled"
	}
	if !s.Covers(m365.AreaConditionalAccess) {
		return "disabled (Conditional Access not checked)"
	}
	if s.ConditionalAccess.EnabledCount > 0 {
		return "disabled (Conditional Access active)"
	}
	return "disabled with no active Conditional Access policies"
}

func pimPolicySummary(p m365.PIMRolePolicySummary) string {
	if !p.PolicyFound {
		return notReported
	}
	mfa := notReported
	if p.ActivationMFARequired != nil {
		if *p.ActivationMFARequired {
			mfa = "required"
			if p.ActivationAuthContextClaim != "" {
				mfa = "required (auth context " + p.ActivationAuthContextClaim + ")"
			}
		} else {
			mfa = "not required"
		}
	}
	approval := notReported
	if p.ActivationApprovalRequired != nil {
		if *p.ActivationApprovalRequired {
			approval = "required"
		} else {
			approval = "not required"
		}
	}
	duration := notReported
	if p.ActivationExpirationRequired != nil {
		if !*p.ActivationExpirationRequired {
			duration = "no expiration required"
		} else if p.ActivationDurationUnclear || p.ActivationMaxHours <= 0 {
			duration = "unclear"
		} else {
			duration = p.ActivationMaxDuration
		}
	}
	activeExpiry := notReported
	if p.ActiveAdminExpirationRequired != nil {
		if *p.ActiveAdminExpirationRequired {
			activeExpiry = "required"
		} else {
			activeExpiry = "permanent allowed"
		}
	}
	return fmt.Sprintf("Activation MFA: %s. Approval: %s. Max duration: %s. Active assignment expiry: %s.", mfa, approval, duration, activeExpiry)
}

func intuneSettingsSummary(s m365.IntuneSettingsSummary) string {
	unassigned := notReported
	if s.SecureByDefault != nil {
		if *s.SecureByDefault {
			unassigned = "marked non-compliant"
		} else {
			unassigned = "marked compliant"
		}
	}
	period := notReported
	if s.ComplianceCheckinThresholdDays != nil && *s.ComplianceCheckinThresholdDays > 0 {
		period = choose(*s.ComplianceCheckinThresholdDays, "1 day", fmt.Sprintf("%d days", *s.ComplianceCheckinThresholdDays))
	}
	return fmt.Sprintf("Unassigned devices: %s. Validity period: %s.", unassigned, period)
}

func intuneEnrollmentSummary(s m365.IntuneEnrollmentSummary) string {
	personal := notReported
	if s.DefaultPlatformPolicyFound {
		switch {
		case len(s.PersonalAllowedPlatforms) > 0:
			personal = fmt.Sprintf("allowed on %s", strings.Join(s.PersonalAllowedPlatforms, ", "))
			if len(s.UnknownPersonalPlatforms) > 0 {
				personal += fmt.Sprintf(" (not reported: %s)", strings.Join(s.UnknownPersonalPlatforms, ", "))
			}
		case len(s.UnknownPersonalPlatforms) > 0:
			personal = fmt.Sprintf("not reported (%s)", strings.Join(s.UnknownPersonalPlatforms, ", "))
		default:
			personal = "blocked across Windows, macOS, iOS/iPadOS and Android Enterprise"
		}
	}
	androidDA := notReported
	if s.DefaultPlatformPolicyFound && s.AndroidDABlocked != nil {
		if *s.AndroidDABlocked {
			androidDA = "blocked"
		} else {
			androidDA = "allowed"
		}
	}
	out := fmt.Sprintf("Personal (BYOD): %s. Legacy Android Device Administrator: %s.", personal, androidDA)
	if s.DefaultDeviceLimit != nil && *s.DefaultDeviceLimit > 0 {
		out += fmt.Sprintf(" Default limit: %s.", choose(*s.DefaultDeviceLimit, "1 device", fmt.Sprintf("%d devices", *s.DefaultDeviceLimit)))
	}
	return out
}

func appManagementSummary(a m365.AppManagementSummary) string {
	if a.IsEnabled == nil {
		return notReported
	}
	if !*a.IsEnabled {
		return "disabled"
	}
	if !a.RestrictionsKnown {
		return "enabled, restrictions not reported"
	}
	if a.PasswordAdditionBlocked {
		return "new client secrets blocked"
	}
	if a.PasswordLifetimeCapped {
		return fmt.Sprintf("client secrets limited to %s", a.MaxPasswordLifetime)
	}
	if a.PolicyUnclear {
		return "enabled, unrecognised settings"
	}
	return "enabled without secret restrictions"
}

func appCertificateSummary(a m365.AppManagementSummary) string {
	if a.IsEnabled == nil {
		return notReported
	}
	if !*a.IsEnabled {
		return "disabled"
	}
	if !a.KeyRestrictionsKnown {
		return "enabled, certificate restrictions not reported"
	}
	if a.KeyLifetimeCapped {
		return fmt.Sprintf("certificates limited to %s", a.MaxKeyLifetime)
	}
	if a.KeyPolicyUnclear {
		return "enabled, unrecognised certificate settings"
	}
	return "enabled without certificate restrictions"
}

func oauthGrantsSummary(og m365.OAuthGrantsSummary) string {
	if len(og.RiskyGrants) > 0 {
		names := make([]string, 0, len(og.RiskyGrants))
		for _, g := range og.RiskyGrants {
			names = append(names, fmt.Sprintf("%s (%s)", g.DisplayName, strings.Join(g.HighRiskScopes, ", ")))
		}
		return fmt.Sprintf("risky grants on %s", strings.Join(names, "; "))
	}
	return fmt.Sprintf("no risky non-Microsoft grants (%s checked)", choose(og.TotalAllPrincipalsGrants, "1 tenant-wide grant", fmt.Sprintf("%d tenant-wide grants", og.TotalAllPrincipalsGrants)))
}

func groupSettingsSummary(gs m365.GroupSettingsSummary) string {
	creation := "allowed for all users (Microsoft default)"
	switch {
	case gs.EnableGroupCreation == nil && gs.EnableGroupCreationRaw != "":
		creation = "Unrecognised (" + gs.EnableGroupCreationRaw + ")"
	case gs.EnableGroupCreation != nil && !*gs.EnableGroupCreation:
		creation = "restricted"
	case gs.EnableGroupCreation != nil && *gs.EnableGroupCreation:
		creation = "allowed for all users"
	}
	guests := "allowed (Microsoft default)"
	switch {
	case gs.AllowToAddGuests == nil && gs.AllowToAddGuestsRaw != "":
		guests = "Unrecognised (" + gs.AllowToAddGuestsRaw + ")"
	case gs.AllowToAddGuests != nil && !*gs.AllowToAddGuests:
		guests = "blocked"
	case gs.AllowToAddGuests != nil && *gs.AllowToAddGuests:
		guests = "allowed"
	}
	banned := "disabled (Microsoft default)"
	switch {
	case gs.EnableBannedPasswordCheck == nil && gs.EnableBannedPasswordRaw != "":
		banned = "Unrecognised (" + gs.EnableBannedPasswordRaw + ")"
	case gs.EnableBannedPasswordCheck != nil && *gs.EnableBannedPasswordCheck:
		banned = "enabled"
	case gs.EnableBannedPasswordCheck != nil && !*gs.EnableBannedPasswordCheck:
		banned = "disabled"
	}
	lockout := "default (10 failed attempts)"
	switch {
	case gs.LockoutThreshold == nil && gs.LockoutThresholdRaw != "":
		lockout = "Unrecognised (" + gs.LockoutThresholdRaw + ")"
	case gs.LockoutThreshold != nil:
		lockout = choose(*gs.LockoutThreshold, "1 failed attempt", fmt.Sprintf("%d failed attempts", *gs.LockoutThreshold))
	}
	return fmt.Sprintf("Group creation: %s. External guests in groups: %s. Custom banned passwords: %s. Smart Lockout: %s.", creation, guests, banned, lockout)
}

func deviceRegistrationSummary(d m365.DeviceRegistrationSummary) string {
	mfa := notReported
	if v := strings.TrimSpace(d.MultiFactorAuthConfiguration); v != "" {
		switch strings.ToLower(v) {
		case "required":
			mfa = "required"
		case "notrequired":
			mfa = "not required"
		default:
			mfa = "Unrecognised (" + v + ")"
		}
	}
	laps := notReported
	if d.LocalAdminPasswordEnabled != nil {
		if *d.LocalAdminPasswordEnabled {
			laps = "enabled"
		} else {
			laps = "disabled"
		}
	}
	joinAdmin := notReported
	if v := strings.TrimSpace(d.RegisteringUsersLocalAdmin); v != "" {
		switch v {
		case "none":
			joinAdmin = "none"
		case "selected":
			joinAdmin = "selected users or groups"
		case "all":
			joinAdmin = "all registering users"
		default:
			joinAdmin = "Unrecognised (" + v + ")"
		}
	}
	joinScope := notReported
	if v := strings.TrimSpace(d.AllowedToJoin); v != "" {
		switch v {
		case "none":
			joinScope = "none"
		case "selected":
			joinScope = "selected users or groups"
		case "all":
			joinScope = "all users"
		default:
			joinScope = "Unrecognised (" + v + ")"
		}
	}
	quota := notReported
	if d.UserDeviceQuota != nil && *d.UserDeviceQuota >= 0 {
		quota = plural(*d.UserDeviceQuota, "device", "devices")
	}
	return fmt.Sprintf("MFA to join devices: %s. Entra LAPS: %s. Local admin on Entra join: %s. Entra join scope: %s. Device quota per user: %s.", mfa, laps, joinAdmin, joinScope, quota)
}

func weakMethodSummary(a m365.AuthMethodsSummary) string {
	state := func(b *bool) string {
		if b == nil {
			return notReported
		}
		if *b {
			return "on for all users"
		}
		return "not on for all users"
	}
	migration := notReported
	if raw := strings.TrimSpace(a.PolicyMigrationState); raw != "" {
		switch strings.ToLower(raw) {
		case "migrationcomplete":
			migration = "complete"
		case "premigration", "migrationinprogress":
			migration = "not complete (" + raw + ")"
		default:
			migration = "Unrecognised (" + raw + ")"
		}
	}
	authCtx := notReported
	if st := strings.TrimSpace(a.AuthenticatorState); st != "" {
		switch strings.ToLower(st) {
		case "disabled":
			authCtx = "Authenticator disabled"
		case "enabled":
			switch {
			case (a.AuthenticatorAppContext != nil && !*a.AuthenticatorAppContext) || (a.AuthenticatorLocationContext != nil && !*a.AuthenticatorLocationContext):
				authCtx = "not enforced for all users"
			case a.AuthenticatorAppContext != nil && *a.AuthenticatorAppContext && a.AuthenticatorLocationContext != nil && *a.AuthenticatorLocationContext:
				authCtx = "enabled for all users"
			default:
				authCtx = notReported
			}
		default:
			authCtx = "Unrecognised (" + st + ")"
		}
	}
	fido2 := notReported
	if raw := strings.TrimSpace(a.Fido2State); raw != "" {
		switch strings.ToLower(raw) {
		case "enabled":
			fido2 = "enabled"
		case "disabled":
			fido2 = "disabled"
		default:
			fido2 = "Unrecognised (" + raw + ")"
		}
	}
	emailOTP := notReported
	stRaw := strings.TrimSpace(a.EmailOTPState)
	extRaw := strings.TrimSpace(a.EmailOTPExternalState)
	st := strings.ToLower(stRaw)
	ext := strings.ToLower(extRaw)
	switch {
	case st == "enabled" || ext == "enabled" || ext == "default":
		emailOTP = "enabled"
	case st == "disabled" && ext == "disabled":
		emailOTP = "disabled"
	case st != "" && st != "disabled":
		emailOTP = "Unrecognised (" + stRaw + ")"
	case ext != "" && ext != "disabled":
		emailOTP = "Unrecognised (" + extRaw + ")"
	}
	regCampaign := notReported
	if raw := strings.TrimSpace(a.RegistrationCampaignState); raw != "" {
		switch strings.ToLower(raw) {
		case "enabled":
			regCampaign = "enabled"
		case "disabled":
			regCampaign = "disabled"
		case "default":
			regCampaign = "Microsoft-managed default"
		default:
			regCampaign = "Unrecognised (" + raw + ")"
		}
	}
	sysPref := notReported
	if raw := strings.TrimSpace(a.SystemPreferredState); raw != "" {
		switch strings.ToLower(raw) {
		case "disabled":
			sysPref = "disabled"
		case "default":
			sysPref = "Microsoft-managed default"
		case "enabled":
			switch {
			case a.SystemPreferredAllUsers == nil:
				sysPref = "enabled (incomplete targeting)"
			case *a.SystemPreferredAllUsers:
				sysPref = "enabled for all users"
			default:
				sysPref = "enabled with exclusions"
			}
		default:
			sysPref = "Unrecognised (" + raw + ")"
		}
	}
	tap := notReported
	if raw := strings.TrimSpace(a.TAPState); raw != "" {
		switch strings.ToLower(raw) {
		case "disabled":
			tap = "disabled"
		case "enabled":
			reusable := a.TAPUsableOnce != nil && !*a.TAPUsableOnce
			tooLong := a.TAPMaxLifetimeMinutes != nil && (*a.TAPMaxLifetimeMinutes > 480 || *a.TAPMaxLifetimeMinutes <= 0)
			switch {
			case reusable && tooLong:
				tap = fmt.Sprintf("allows reuse / max %d min", *a.TAPMaxLifetimeMinutes)
			case reusable:
				tap = "allows reuse"
			case tooLong:
				tap = fmt.Sprintf("max %d min", *a.TAPMaxLifetimeMinutes)
			case a.TAPUsableOnce == nil || a.TAPMaxLifetimeMinutes == nil:
				tap = "enabled (incomplete settings)"
			default:
				tap = fmt.Sprintf("one-time use (max %d min)", *a.TAPMaxLifetimeMinutes)
			}
		default:
			tap = "Unrecognised (" + raw + ")"
		}
	}
	return fmt.Sprintf("SMS: %s. Voice: %s. Unified policy migration: %s. Authenticator context: %s. FIDO2/passkeys: %s. Email OTP: %s. Registration campaign: %s. System-preferred MFA: %s. Temporary Access Pass: %s.", state(a.SMSEnabledAllUsers), state(a.VoiceEnabledAllUsers), migration, authCtx, fido2, emailOTP, regCampaign, sysPref, tap)
}

func crossTenantSettingWording(accessType string, allUsersTarget *bool, isServiceDefault *bool, defaultText string) string {
	raw := strings.TrimSpace(accessType)
	access := strings.ToLower(raw)
	switch {
	case access == "" && isServiceDefault != nil && *isServiceDefault:
		return defaultText
	case access == "blocked" && allUsersTarget != nil && *allUsersTarget:
		return "blocked for unlisted external organisations"
	case access == "allowed" && allUsersTarget != nil && *allUsersTarget:
		return "allowed for all external organisations"
	case (access == "blocked" || access == "allowed") && allUsersTarget != nil && !*allUsersTarget:
		return "Scoped (not tenant-wide)"
	case access != "" && access != "blocked" && access != "allowed":
		return "Unrecognised (" + raw + ")"
	default:
		return notReported
	}
}

func crossTenantPartnersSummary(cp m365.CrossTenantPartnersSummary) string {
	var issues []string
	if len(cp.InboundTrustPartners) > 0 {
		issues = append(issues, fmt.Sprintf("inbound trust on %s", strings.Join(cp.InboundTrustPartners, ", ")))
	}
	if len(cp.AutoConsentPartners) > 0 {
		issues = append(issues, fmt.Sprintf("auto-consent on %s", strings.Join(cp.AutoConsentPartners, ", ")))
	}
	if len(issues) > 0 {
		return strings.Join(issues, "; ")
	}
	if cp.TotalPartners == 0 {
		return "no partner overrides configured"
	}
	return fmt.Sprintf("%s checked, no inbound trust or auto-consent", choose(cp.TotalPartners, "1 partner override", fmt.Sprintf("%d partner overrides", cp.TotalPartners)))
}

func crossTenantSummary(c m365.CrossTenantSummary) string {
	collab := crossTenantSettingWording(c.B2BInboundUsersAccessType, c.B2BInboundAllUsersTarget, c.IsServiceDefault, "allowed for all external organisations (Microsoft service default)")
	direct := crossTenantSettingWording(c.B2BDirectInboundUsersAccessType, c.B2BDirectInboundAllUsersTarget, c.IsServiceDefault, "blocked for all external organisations (Microsoft service default)")
	outCollab := crossTenantSettingWording(c.B2BOutboundUsersAccessType, c.B2BOutboundAllUsersTarget, c.IsServiceDefault, "allowed for all external organisations (Microsoft service default)")
	outDirect := crossTenantSettingWording(c.B2BDirectOutboundUsersAccessType, c.B2BDirectOutboundAllUsersTarget, c.IsServiceDefault, "blocked for all external organisations (Microsoft service default)")
	var trusted []string
	missing := 0
	for _, field := range []struct {
		val   *bool
		label string
	}{
		{c.InboundTrustMFAAccepted, "MFA"},
		{c.InboundTrustCompliantDeviceAccepted, "compliant devices"},
		{c.InboundTrustHybridDeviceAccepted, "hybrid Entra-joined devices"},
	} {
		switch {
		case field.val == nil:
			missing++
		case *field.val:
			trusted = append(trusted, field.label)
		}
	}
	trust := notReported
	switch {
	case len(trusted) > 0:
		trust = "trusts " + m365.AndList(trusted)
	case missing == 3 && c.IsServiceDefault != nil && *c.IsServiceDefault:
		trust = "not trusted (Microsoft service default)"
	case missing == 0:
		trust = "not trusted for unlisted external organisations"
	}
	return fmt.Sprintf("Inbound collaboration: %s. Inbound direct connect: %s. Outbound collaboration: %s. Outbound direct connect: %s. Inbound trust: %s.", collab, direct, outCollab, outDirect, trust)
}

func sharePointSummary(p m365.SharePointSummary) string {
	sharing := notReported
	if v := strings.TrimSpace(p.SharingCapability); v != "" {
		switch strings.ToLower(v) {
		case "disabled":
			sharing = "external sharing disabled"
		case "existingexternalusersharingonly":
			sharing = "existing external users only"
		case "externalusersharingonly":
			sharing = "new and existing guests (no anonymous links)"
		case "externaluserandguestsharing":
			sharing = "anonymous links allowed"
		default:
			sharing = "Unrecognised (" + v + ")"
		}
	}
	boolWord := func(b *bool, on, off string) string {
		if b == nil {
			return notReported
		}
		if *b {
			return on
		}
		return off
	}
	reshare := boolWord(p.ResharingByExternalUsers, "allowed", "blocked")
	legacy := boolWord(p.LegacyAuthProtocolsEnabled, "allowed", "blocked")
	idle := notReported
	if p.IdleSessionSignOutEnabled != nil {
		if !*p.IdleSessionSignOutEnabled {
			idle = "disabled"
		} else if p.IdleSessionSignOutAfterSeconds > 0 {
			sec := p.IdleSessionSignOutAfterSeconds
			switch {
			case sec%3600 == 0:
				idle = fmt.Sprintf("enabled (%s)", choose(sec/3600, "1 hour", fmt.Sprintf("%d hours", sec/3600)))
			case sec%60 == 0:
				idle = fmt.Sprintf("enabled (%s)", choose(sec/60, "1 minute", fmt.Sprintf("%d minutes", sec/60)))
			default:
				idle = fmt.Sprintf("enabled (%s)", choose(sec, "1 second", fmt.Sprintf("%d seconds", sec)))
			}
		} else {
			idle = "enabled (timeout not reported)"
		}
	}
	syncApp := boolWord(p.UnmanagedSyncAppRestricted, "blocked", "allowed")
	match := boolWord(p.RequireAcceptingUserMatch, "required", "not required")
	domains := notReported
	if v := strings.TrimSpace(p.SharingDomainRestrictionMode); v != "" {
		switch strings.ToLower(v) {
		case "allowlist":
			domains = fmt.Sprintf("allowlist (%d)", p.SharingAllowedDomainsCount)
		case "blocklist":
			domains = fmt.Sprintf("blocklist (%d)", p.SharingBlockedDomainsCount)
		case "none":
			domains = "none"
		default:
			domains = "Unrecognised (" + v + ")"
		}
	}
	return fmt.Sprintf("External sharing: %s. Guest resharing: %s. Legacy auth: %s. Idle sign-out: %s. Unmanaged sync: %s. Guest invite match: %s. Domain restrictions: %s.", sharing, reshare, legacy, idle, syncApp, match, domains)
}

func knownAs(d *store.Device, section, value string) string {
	if !d.Knows(section) {
		return notKnown
	}
	return value
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func maturityName(ml string) string {
	if ml == maturityUnconfirmed {
		return "Not confirmed"
	}
	return "Maturity Level " + strings.TrimPrefix(ml, "ML")
}

// choose picks the wording for one, or for any other number.
func choose(n int, one, other string) string {
	if n == 1 {
		return one
	}
	return other
}

// Board reports whether this is the short version, for people who decide what to pay for.
func (b *ReportBundle) Board() bool { return b.Audience == "board" }

// EssentialEight is the Essential Eight result, if the report includes that framework.
func (b *ReportBundle) EssentialEight() *FrameworkScore {
	for i := range b.Compliance.Frameworks {
		if b.Compliance.Frameworks[i].FrameworkID == "essential-eight" {
			return &b.Compliance.Frameworks[i]
		}
	}
	return nil
}

// OtherFrameworks are the ones shown in the shorter table.
func (b *ReportBundle) OtherFrameworks() []FrameworkScore {
	var out []FrameworkScore
	for _, fw := range b.Compliance.Frameworks {
		if fw.FrameworkID != "essential-eight" {
			out = append(out, fw)
		}
	}
	return out
}

// CriticalPaths are the attack paths someone outside could use now.
func (b *ReportBundle) CriticalPaths() []attackpath.DiscoveredPath {
	var out []attackpath.DiscoveredPath
	for _, p := range b.AttackPaths {
		if p.Severity == "critical" {
			out = append(out, p)
		}
	}
	return out
}

// Owner names who is responsible for an attack path, if anybody is.
func (b *ReportBundle) Owner(pathID string) string {
	for _, a := range b.AttackPathAssignments {
		if a.PathID == pathID {
			return a.OwnerEmail
		}
	}
	return ""
}

// PathTitle turns the ID of an attack path into words. A path that has been closed has no title any more.
func (b *ReportBundle) PathTitle(id string) string {
	for _, p := range b.AttackPaths {
		if p.ID == id {
			return p.Title
		}
	}
	return id + " (closed)"
}

// summarise writes the report's opening: where things stand, in the order that matters.
func (b *ReportBundle) summarise(history []store.PostureSnapshot) []string {
	var out []string
	if fw := b.EssentialEight(); fw != nil {
		if ml := b.Compliance.EssentialEightOverallML; ml == maturityUnconfirmed {
			out = append(out, "The Essential Eight maturity level cannot be confirmed, because some requirements have no evidence. "+fw.Result+".")
		} else {
			out = append(out, fmt.Sprintf("The Essential Eight result is %s. %s.", maturityName(ml), fw.Result))
		}
	}
	if b.Essentials != nil {
		done, all := b.Essentials.Assessment.Assessed()
		text := fmt.Sprintf("Assessors have rated %d of the %d actions that ASD Essentials asks for across its domains.", done, all)
		if n := b.Essentials.notEffective(); n > 0 {
			text += fmt.Sprintf(" %s rated not effective.", choose(n, "1 is", fmt.Sprintf("%d are", n)))
		}
		if n := b.Essentials.overdue(); n > 0 {
			text += fmt.Sprintf(" %s past %s review date, and no longer count%s.", choose(n, "1 rating is", fmt.Sprintf("%d ratings are", n)), choose(n, "its", "their"), choose(n, "s", ""))
		}
		out = append(out, text)
	}
	if text := cloudInShort(b.Cloud); text != "" {
		out = append(out, text)
	}
	h := b.EstateHealth
	text := fmt.Sprintf("There %s on %s.", choose(h.OpenFindings, "is 1 known vulnerability", fmt.Sprintf("are %d known vulnerabilities", h.OpenFindings)), choose(h.TotalDevices, "1 endpoint", fmt.Sprintf("%d endpoints", h.TotalDevices)))
	if h.TotalDevices == 0 {
		text = "No endpoint has enrolled yet, so nothing has been checked for vulnerabilities."
	}
	if then := monthAgo(history, b.GeneratedAt); then != nil && then.OpenFindings != h.OpenFindings {
		direction := "fewer"
		change := then.OpenFindings - h.OpenFindings
		if change < 0 {
			direction, change = "more", -change
		}
		text += fmt.Sprintf(" That is %d %s than on %s.", change, direction, when.Day(then.RecordedAt))
	}
	if h.KEVFindings > 0 {
		text += fmt.Sprintf(" Attackers are known to use %d of them.", h.KEVFindings)
	}
	if n := len(h.Unchecked); n > 0 {
		text += fmt.Sprintf(" %s could not be checked: %s.", choose(n, "1 endpoint", fmt.Sprintf("%d endpoints", n)), names(h.Unchecked))
	}
	out = append(out, text)
	if late := overdueUpdates(b.Updates); late > 0 {
		out = append(out, choose(late, "1 update is past the deadline Numbat gives it.", fmt.Sprintf("%d updates are past the deadline Numbat gives them.", late)))
	}
	if n := len(b.AttackPaths); n > 0 {
		text := fmt.Sprintf("Numbat found %s an attacker could reach something important.", choose(n, "1 way", fmt.Sprintf("%d ways", n)))
		if c := len(b.CriticalPaths()); c > 0 {
			text += fmt.Sprintf(" %s critical, which means someone outside could do it today.", choose(c, "1 is", fmt.Sprintf("%d are", c)))
		}
		if f := b.Fixes; f != nil && f.TotalPathsBroken > 0 {
			text += fmt.Sprintf(" The %s below would close %s.", choose(len(f.Steps), "fix", fmt.Sprintf("%d fixes", len(f.Steps))), attackpath.OfThem(f.TotalPathsBroken, n))
		}
		out = append(out, text)
	}
	return out
}

// cloudInShort says how many settings of the cloud services are wrong.
func cloudInShort(services []cloud.Service) string {
	var names []string
	bad, critical, unknown, all := 0, 0, 0, 0
	for _, s := range services {
		if s.Snapshot == nil {
			continue
		}
		names = append(names, s.Name)
		failed := s.Snapshot.With(cloud.Fail)
		for _, f := range failed {
			if f.Severity == "critical" {
				critical++
			}
		}
		n := len(s.Snapshot.With(cloud.NotKnown))
		bad, unknown, all = bad+len(failed), unknown+n, all+len(failed)+n+len(s.Snapshot.With(cloud.Pass))
	}
	if all == 0 {
		return ""
	}
	text := fmt.Sprintf("%d of the %d settings that Numbat checked in %s need attention.", bad, all, m365.AndList(names))
	if critical > 0 {
		text += fmt.Sprintf(" %s critical.", choose(critical, "1 is", fmt.Sprintf("%d are", critical)))
	}
	if unknown > 0 {
		text += fmt.Sprintf(" %s not known.", choose(unknown, "1 is", fmt.Sprintf("%d are", unknown)))
	}
	return text
}

func overdueUpdates(updates []vuln.Update) int {
	n := 0
	for _, u := range updates {
		if u.Overdue > 0 {
			n++
		}
	}
	return n
}

// monthAgo is the snapshot closest to 30 days old, if there is one at least three weeks old.
func monthAgo(history []store.PostureSnapshot, now time.Time) *store.PostureSnapshot {
	var best *store.PostureSnapshot
	for i := range history { // oldest first
		age := now.Sub(history[i].RecordedAt)
		if age < 21*24*time.Hour {
			break
		}
		if age <= 40*24*time.Hour && (best == nil || (age-30*24*time.Hour).Abs() < (now.Sub(best.RecordedAt)-30*24*time.Hour).Abs()) {
			best = &history[i]
		}
	}
	return best
}

// limits says what the report could not take into account. Readers should not have to work that out for themselves.
func (e *Engine) limits(ctx context.Context, b *ReportBundle, devices []store.Device, snap *m365.Snapshot, services []cloud.Service) []string {
	var out []string
	if len(devices) == 0 {
		out = append(out, "No endpoint had enrolled when this was made. Where it counts nothing, that is because there was nothing to look at.")
	}
	quiet, silent := 0, len(devices)-len(store.Reported(devices))
	if silent > 0 {
		out = append(out, choose(silent, "1 endpoint has enrolled and not reported yet, so nothing is known about it.", fmt.Sprintf("%d endpoints have enrolled and not reported yet, so nothing is known about them.", silent)))
	}
	for _, d := range store.Reported(devices) {
		if b.GeneratedAt.Sub(d.LastSeenAt) > silentAfter {
			quiet++
		}
	}
	if quiet > 0 {
		out = append(out, choose(quiet, "1 endpoint has not reported for at least a week. What this report says about it may be out of date.",
			fmt.Sprintf("%d endpoints have not reported for at least a week. What this report says about them may be out of date.", quiet)))
	}
	if age, dated := e.vuln.FeedAge(ctx, b.GeneratedAt); !dated {
		out = append(out, "No vulnerability data was loaded, so vulnerabilities could not be found.")
	} else if age > vuln.StaleAfter {
		out = append(out, fmt.Sprintf("The vulnerability data was %d days old. Newer vulnerabilities are missing.", int(age.Hours()/24)))
	}
	if n, err := e.vuln.OfficeUnchecked(ctx); err == nil && n > 0 {
		out = append(out, fmt.Sprintf("Microsoft 365 Apps %s not checked for vulnerabilities, because the vulnerability data had nothing about them.", choose(n, "on 1 endpoint were", fmt.Sprintf("on %d endpoints were", n))))
	}
	if !e.m365.Live() && snap == nil {
		out = append(out, "Microsoft 365 was not connected, so nothing in Entra ID, Intune or Defender was checked.")
	} else if snap != nil {
		var unread []string
		for area, c := range snap.Coverage {
			if !snap.Covers(area) && c.Status != "" {
				unread = append(unread, strings.ReplaceAll(area, "_", " "))
			}
		}
		if len(unread) > 0 {
			out = append(out, "Some of Microsoft 365 could not be read: "+strings.Join(slices.Sorted(slices.Values(unread)), ", ")+".")
		}
	}
	if len(services) == 0 {
		out = append(out, "Azure, Azure DevOps, Jira and Confluence were not connected, so how they are set up was not checked.")
	}
	for _, s := range services {
		switch {
		case s.Snapshot == nil:
			out = append(out, fmt.Sprintf("%s is connected, and could not be read yet, so nothing is known about its settings.", s.Name))
		case s.Problem != "":
			out = append(out, fmt.Sprintf("The last reading of %s failed. What this report says about it is from %s.", s.Name, when.Date(s.Snapshot.SyncedAt)))
		}
	}
	missing := 0
	for _, fw := range b.Compliance.Frameworks {
		if fw.FrameworkID == "essential-eight" {
			for _, s := range b.Compliance.EssentialEightMatrix {
				for _, r := range s.Requirements {
					if r.Status == StatusNotAssessed {
						missing++
					}
				}
			}
		}
	}
	if missing > 0 {
		out = append(out, fmt.Sprintf("%d Essential Eight requirements have no evidence. Numbat cannot check them, and nobody has attested to them.", missing))
	}
	out = append(out,
		"Numbat only knows about endpoints that have its agent, networks and websites it has scanned, and the Microsoft 365 tenant it is connected to.",
		"This is evidence for an assessment. It is not a certification.")
	return out
}

// RenderReportHTML makes a report to read on screen, print, or save as a PDF from the browser.
func RenderReportHTML(bundle *ReportBundle) ([]byte, error) {
	var buf bytes.Buffer
	if err := reportHTML.Execute(&buf, bundle); err != nil {
		return nil, err
	}
	return withContents(buf.Bytes()), nil
}

var sectionHeading = regexp.MustCompile(`<h2>(.*?)</h2>`)

// withContents gives every section something to link to, and lists them where the report has a place for that.
func withContents(page []byte) []byte {
	var list bytes.Buffer
	n := 0
	page = sectionHeading.ReplaceAllFunc(page, func(h []byte) []byte {
		n++
		title := sectionHeading.FindSubmatch(h)[1]
		fmt.Fprintf(&list, `<li><a href="#section-%d">%s</a></li>`, n, title)
		return fmt.Appendf(nil, `<h2 id="section-%d">%s</h2>`, n, title)
	})
	return bytes.Replace(page, []byte(`<ul class="contents"></ul>`), fmt.Appendf(nil, `<ul class="contents">%s</ul>`, list.Bytes()), 1)
}
