package m365

import (
	"slices"
	"strings"
	"time"
)

// Snapshot represents a complete point-in-time Microsoft 365, Entra ID, Intune,
// Microsoft Defender for Endpoint, and Exchange Online security posture sync.
type Snapshot struct {
	TenantID      string `json:"tenant_id"`
	TenantName    string `json:"tenant_name"`
	PrimaryDomain string `json:"primary_domain"`
	Mode          string `json:"mode"`            // ModeLive, ModeDemo or ModeNotConnected
	Rules         int    `json:"rules,omitempty"` // the JudgingRules that it was read with
	// Coverage records, for each area, whether this sync could actually read it.
	Coverage            map[string]AreaStatus      `json:"coverage"`
	SyncedAt            time.Time                  `json:"synced_at"`
	SecureScoreCurrent  float64                    `json:"secure_score_current"`
	SecureScoreMax      float64                    `json:"secure_score_max"`
	SecureScorePct      int                        `json:"secure_score_pct"`
	SecureScoreActions  []SecureScoreAction        `json:"secure_score_actions"`
	Intune              IntuneComplianceSummary    `json:"intune"`
	IntuneSettings      IntuneSettingsSummary      `json:"intune_settings"`
	IntuneEnrollment    IntuneEnrollmentSummary    `json:"intune_enrollment"`
	Defender            DefenderSummary            `json:"defender"`
	SecurityIncidents   SecurityIncidentsSummary   `json:"security_incidents"`
	RiskyUsers          RiskyUsersSummary          `json:"risky_users"`
	RiskyWorkloads      RiskyWorkloadsSummary      `json:"risky_workloads"`
	EntraMFA            EntraMFASummary            `json:"entra_mfa"`
	ConditionalAccess   ConditionalAccessSummary   `json:"conditional_access"`
	NamedLocations      NamedLocationsSummary      `json:"named_locations"`
	SecurityDefaults    SecurityDefaultsSummary    `json:"security_defaults"`
	PrivilegedIdentity  PIMSummary                 `json:"privileged_identity"`
	PIMPolicy           PIMRolePolicySummary       `json:"pim_role_policy"`
	EntraPolicy         EntraPolicySummary         `json:"entra_policy"`
	TokenPolicies       TokenPoliciesSummary       `json:"token_policies"`
	IdleTimeout         IdleTimeoutSummary         `json:"idle_timeout"`
	AuthFlows           AuthFlowsSummary           `json:"auth_flows"`
	GroupSettings       GroupSettingsSummary       `json:"group_settings"`
	Domains             DomainPasswordSummary      `json:"domains"`
	AdminConsent        AdminConsentSummary        `json:"admin_consent"`
	AppManagement       AppManagementSummary       `json:"app_management"`
	DeviceRegistration  DeviceRegistrationSummary  `json:"device_registration"`
	AuthMethods         AuthMethodsSummary         `json:"auth_methods"`
	CrossTenant         CrossTenantSummary         `json:"cross_tenant"`
	CrossTenantPartners CrossTenantPartnersSummary `json:"cross_tenant_partners"`
	SharePoint          SharePointSummary          `json:"sharepoint"`
	ExchangeEmail       ExchangeEmailSummary       `json:"exchange_email"`
	ServicePrincipals   []ServicePrincipalRisk     `json:"service_principals,omitempty"`
	OAuthGrants         OAuthGrantsSummary         `json:"oauth_grants"`
	Findings            []M365Finding              `json:"findings"`
}

// Connector modes.
const (
	ModeLive         = "live_graph"
	ModeDemo         = "demo_fixture"
	ModeNotConnected = "not_connected"
)

// Areas of a tenant that a sync reads separately, because each needs its own permission or licence.
const (
	AreaSecureScore         = "secure_score"
	AreaIntune              = "intune"
	AreaIntuneSettings      = "intune_settings"
	AreaIntuneEnrollment    = "intune_enrollment"
	AreaConditionalAccess   = "conditional_access"
	AreaNamedLocations      = "named_locations"
	AreaSecurityDefaults    = "security_defaults"
	AreaMFA                 = "mfa_registration"
	AreaPrivilegedRoles     = "privileged_roles"
	AreaPIMPolicy           = "pim_role_policy"
	AreaEmailAuth           = "email_authentication"
	AreaExchange            = "exchange_protection"
	AreaDefender            = "defender"
	AreaDefenderSensors     = "defender_sensors"
	AreaDefenderAlerts      = "defender_alerts"
	AreaSecurityIncidents   = "security_incidents"
	AreaRiskyUsers          = "risky_users"
	AreaRiskyWorkloads      = "risky_workloads"
	AreaEntraPolicies       = "entra_policies"
	AreaTokenPolicies       = "token_policies"
	AreaIdleTimeout         = "idle_timeout"
	AreaAuthFlows           = "auth_flows"
	AreaGroupSettings       = "group_settings"
	AreaDomains             = "domains"
	AreaAdminConsent        = "admin_consent_policy"
	AreaAppManagement       = "app_management_policy"
	AreaDeviceRegistration  = "device_registration_policy"
	AreaAuthMethods         = "authentication_methods"
	AreaCrossTenant         = "cross_tenant_access"
	AreaCrossTenantPartners = "cross_tenant_partners"
	AreaSharePoint          = "sharepoint_settings"
	AreaAppCredentials      = "app_credentials"
	AreaOAuthGrants         = "oauth_grants"
)

// AllAreas lists every area in display order.
var AllAreas = []string{
	AreaSecureScore, AreaIntune, AreaIntuneSettings, AreaIntuneEnrollment, AreaConditionalAccess, AreaNamedLocations, AreaSecurityDefaults, AreaMFA, AreaPrivilegedRoles, AreaPIMPolicy,
	AreaEntraPolicies, AreaTokenPolicies, AreaIdleTimeout, AreaAuthFlows, AreaGroupSettings, AreaDomains, AreaAdminConsent, AreaAppManagement, AreaDeviceRegistration, AreaAuthMethods, AreaCrossTenant, AreaCrossTenantPartners, AreaSharePoint, AreaEmailAuth, AreaExchange,
	AreaDefender, AreaDefenderSensors, AreaDefenderAlerts, AreaSecurityIncidents, AreaRiskyUsers, AreaRiskyWorkloads, AreaAppCredentials, AreaOAuthGrants,
}

// Area outcomes.
const (
	AreaOK           = "ok"
	AreaNoPermission = "no_permission"
	AreaFailed       = "failed"
	AreaNotConnected = "not_connected"
	AreaNotSupported = "not_supported"
)

// AreaStatus says whether an area was read, and if not, why.
type AreaStatus struct {
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Covers reports whether the snapshot holds real data for an area. A nil snapshot covers nothing.
func (s *Snapshot) Covers(area string) bool {
	return s != nil && s.Coverage[area].Status == AreaOK
}

// The gap helpers are true only when Conditional Access was read and the protection is missing. They keep
// "we could not look" from being reported as "the tenant is exposed".

// LegacyAuthGap reports that legacy authentication is known to be allowed.
func (s *Snapshot) LegacyAuthGap() bool {
	return s.Covers(AreaConditionalAccess) && !s.ConditionalAccess.LegacyAuthBlocked && !s.ConditionalAccess.LegacyAuth.Unclear()
}

// PhishingResistantAdminGap reports that administrators are known not to need phishing-resistant MFA.
func (s *Snapshot) PhishingResistantAdminGap() bool {
	return s.Covers(AreaConditionalAccess) && !s.ConditionalAccess.PhishingResistantAdmins && !s.ConditionalAccess.AdminMFA.Unclear()
}

// CompliantDeviceGap reports that unmanaged or non-compliant devices are known to be allowed in.
func (s *Snapshot) CompliantDeviceGap() bool {
	return s.Covers(AreaConditionalAccess) && !s.ConditionalAccess.CompliantDeviceEnforced && !s.ConditionalAccess.ManagedDevice.Unclear()
}

// StandingAdmins lists the accounts that are Global Administrator all the time and are not emergency accounts.
// Microsoft recommends keeping two emergency accounts permanent, so those are not a problem. If there are more than two that
// may be for emergencies, some of them are not, and all are in the list.
func (s *Snapshot) StandingAdmins() []string {
	sure, unsure := s.permanentAdmins()
	if len(unsure) > s.emergencyMissing() {
		return append(sure, unsure...)
	}
	return sure
}

// UnsureAdmins counts accounts that are Global Administrator all the time, and may be for emergencies. Numbat cannot tell.
func (s *Snapshot) UnsureAdmins() int {
	_, unsure := s.permanentAdmins()
	return min(len(unsure), s.emergencyMissing())
}

// UnsureNote is for a list of standing administrators. It says how many of them, or besides them, may be for emergencies.
func (s *Snapshot) UnsureNote() string {
	_, unsure := s.permanentAdmins()
	switch n := s.UnsureAdmins(); {
	case n == 0:
		return ""
	case len(unsure) > n:
		return " " + countOf(n, "of them may be for emergencies.", "of them may be for emergencies.")
	default:
		return " " + countOf(n, "more may be for emergencies.", "more may be for emergencies.")
	}
}

// unsureAll reports that Numbat cannot recognise emergency accounts in this tenant. It does that by what Conditional Access
// leaves out. That may not be readable, and nobody can be left out of security defaults.
func (s *Snapshot) unsureAll() bool {
	return !s.Covers(AreaConditionalAccess) || s.ConditionalAccess.ExclusionsUnread || s.ConditionalAccess.SecurityDefaults
}

// emergencyMissing is how many of the two emergency accounts Numbat has not recognised.
func (s *Snapshot) emergencyMissing() int {
	if s.unsureAll() {
		return 2
	}
	return max(0, 2-s.EmergencyAccounts())
}

func (s *Snapshot) permanentAdmins() (sure, unsure []string) {
	if !s.Covers(AreaPrivilegedRoles) {
		return nil, nil
	}
	for _, a := range s.PrivilegedIdentity.Assignments {
		if a.RoleName != "Global Administrator" || a.AssignmentType != "permanent" || a.IsBreakGlass {
			continue
		}
		if a.MaybeBreakGlass || s.unsureAll() {
			unsure = append(unsure, a.PrincipalName)
		} else {
			sure = append(sure, a.PrincipalName)
		}
	}
	return sure, unsure
}

// WithoutStrongMFA lists administrators who are not registered for a phishing-resistant method.
func (s *Snapshot) WithoutStrongMFA() []string {
	if !s.Covers(AreaMFA) {
		return nil
	}
	var out []string
	for _, u := range s.EntraMFA.Users {
		if u.IsAdmin && !u.IsPhishingResistant {
			out = append(out, u.UserPrincipalName)
		}
	}
	return out
}

// Administers says whether an account has, or can turn on, the Global Administrator role. known is false when that
// could not be read.
func (s *Snapshot) Administers(account string) (admin, known bool) {
	if !s.Covers(AreaPrivilegedRoles) {
		return false, false
	}
	return slices.ContainsFunc(s.PrivilegedIdentity.Assignments, func(a PrivilegedRoleAssignment) bool {
		return a.RoleName == "Global Administrator" && strings.EqualFold(a.PrincipalName, account)
	}), true
}

// EmergencyAccounts counts permanent Global Administrators that Conditional Access policies leave out on purpose.
func (s *Snapshot) EmergencyAccounts() int {
	n := 0
	for _, a := range s.PrivilegedIdentity.Assignments {
		if a.IsBreakGlass {
			n++
		}
	}
	return n
}

// withoutNils replaces nil lists with empty ones, because clients expect a JSON array and not null.
func (s *Snapshot) withoutNils() *Snapshot {
	fill(&s.SecureScoreActions)
	fill(&s.Intune.Devices)
	fill(&s.IntuneEnrollment.PersonalAllowedPlatforms)
	fill(&s.IntuneEnrollment.UnknownPersonalPlatforms)
	fill(&s.Defender.Vulnerabilities)
	fill(&s.SecurityIncidents.ActiveIncidents)
	fill(&s.RiskyUsers.Users)
	fill(&s.RiskyWorkloads.Workloads)
	fill(&s.EntraMFA.Users)
	fill(&s.ConditionalAccess.Policies)
	fill(&s.NamedLocations.BroadTrustedRanges)
	fill(&s.NamedLocations.UnknownTrustedLocations)
	fill(&s.PrivilegedIdentity.Assignments)
	fill(&s.EntraPolicy.PermissionGrantPoliciesAssigned)
	fill(&s.TokenPolicies.LongLivedPolicies)
	fill(&s.TokenPolicies.UnknownPolicies)
	fill(&s.IdleTimeout.UnknownPolicies)
	fill(&s.CrossTenantPartners.InboundTrustPartners)
	fill(&s.CrossTenantPartners.AutoConsentPartners)
	fill(&s.Domains.ExpiringDomains)
	fill(&s.Domains.UnknownExpiryDomains)
	fill(&s.AuthMethods.WeakMethodsAllUsers)
	fill(&s.ExchangeEmail.Domains)
	fill(&s.ServicePrincipals)
	fill(&s.OAuthGrants.RiskyGrants)
	fill(&s.Findings)
	for i := range s.OAuthGrants.RiskyGrants {
		fill(&s.OAuthGrants.RiskyGrants[i].HighRiskScopes)
	}
	for i := range s.EntraMFA.Users {
		fill(&s.EntraMFA.Users[i].Methods)
	}
	for i := range s.ServicePrincipals {
		fill(&s.ServicePrincipals[i].HighPrivilegePermissions)
	}
	return s
}

// BreaksRules reports whether Intune says a device does not meet your rules. A device in its grace period, managed by
// Configuration Manager, or not checked yet does not.
func (d IntuneDeviceRecord) BreaksRules() bool {
	return breaksRules(strings.ToLower(d.ComplianceState))
}

func breaksRules(state string) bool {
	return state == "noncompliant" || state == "conflict" || state == "error"
}

func fill[T any](list *[]T) {
	if *list == nil {
		*list = []T{}
	}
}

func fullCoverage() map[string]AreaStatus {
	cov := make(map[string]AreaStatus, len(AllAreas))
	for _, a := range AllAreas {
		cov[a] = AreaStatus{Status: AreaOK}
	}
	return cov
}

func notConnectedSnapshot(configured bool) *Snapshot {
	detail := "Microsoft 365 is not connected."
	if configured {
		detail = "Microsoft 365 has not been synced yet."
	}
	s := &Snapshot{Mode: ModeNotConnected, Coverage: make(map[string]AreaStatus, len(AllAreas)), Findings: []M365Finding{}}
	for _, a := range AllAreas {
		s.Coverage[a] = AreaStatus{Status: AreaNotConnected, Detail: detail}
	}
	return s.withoutNils()
}

// SecureScoreAction represents an open Microsoft Secure Score improvement action from Microsoft Graph.
type SecureScoreAction struct {
	ControlName          string  `json:"control_name"`
	Title                string  `json:"title"`
	Category             string  `json:"category"`
	Service              string  `json:"service,omitempty"`
	Score                float64 `json:"score"`
	MaxScore             float64 `json:"max_score,omitempty"`
	ScoreGap             float64 `json:"score_gap,omitempty"`
	ScorePct             int     `json:"score_pct"`
	ImplementationCost   string  `json:"implementation_cost,omitempty"`
	ImplementationStatus string  `json:"implementation_status,omitempty"`
	Remediation          string  `json:"remediation,omitempty"`
}

// ServicePrincipalRisk captures an Entra ID Enterprise App or App Registration holding privileged Microsoft Graph permissions.
type ServicePrincipalRisk struct {
	AppID                    string   `json:"app_id"`
	DisplayName              string   `json:"display_name"`
	CredentialType           string   `json:"credential_type"` // client_secret, certificate, managed_identity
	SecretAgeDays            int      `json:"secret_age_days"`
	MaxSecretLifetimeDays    int      `json:"max_secret_lifetime_days,omitempty"`
	SecretAgeUnknown         bool     `json:"secret_age_unknown,omitempty"`
	HighPrivilegePermissions []string `json:"high_privilege_permissions"`
	Tier0Escalation          bool     `json:"tier0_escalation"`
	OwnerEmail               string   `json:"owner_email"`
	RiskSummary              string   `json:"risk_summary"`
}

type IntuneComplianceSummary struct {
	TotalDevices           int                  `json:"total_devices"`
	CompliantCount         int                  `json:"compliant_count"`
	NonCompliantCount      int                  `json:"non_compliant_count"`
	EncryptedCount         int                  `json:"encrypted_count"`
	UnencryptedCount       int                  `json:"unencrypted_count,omitempty"`
	UnknownEncryptionCount int                  `json:"unknown_encryption_count,omitempty"`
	StaleDevicesCount      int                  `json:"stale_devices_count,omitempty"`
	UnknownSyncCount       int                  `json:"unknown_sync_count,omitempty"`
	JailbrokenCount        int                  `json:"jailbroken_count,omitempty"`
	UnknownJailbreakCount  int                  `json:"unknown_jailbreak_count,omitempty"`
	CompliancePct          int                  `json:"compliance_pct"`
	Devices                []IntuneDeviceRecord `json:"devices"`
}

type IntuneDeviceRecord struct {
	ID                string `json:"id"`
	DeviceName        string `json:"device_name"`
	OS                string `json:"os"`
	OSVersion         string `json:"os_version"`
	ComplianceState   string `json:"compliance_state"` // compliant, noncompliant, conflict, error, ingraceperiod, configmanager, unknown
	IsEncrypted       bool   `json:"is_encrypted"`
	EncryptionUnknown bool   `json:"encryption_unknown,omitempty"`
	JailbrokenState   string `json:"jailbroken_state,omitempty"`
	UserPrincipal     string `json:"user_principal"`
	LastSyncAt        string `json:"last_sync_at"`
}

type DefenderSummary struct {
	ExposureScore            int            `json:"exposure_score"`      // lower is better (0-100)
	DeviceSecureScore        int            `json:"device_secure_score"` // Defender Secure Score for Devices (raw score from /api/configurationScore)
	OnboardedDevices         int            `json:"onboarded_devices"`
	ImpairedSensors          int            `json:"impaired_sensors,omitempty"`
	InactiveSensors          int            `json:"inactive_sensors,omitempty"`
	UnknownSensors           int            `json:"unknown_sensors,omitempty"`
	UnknownOnboardingDevices int            `json:"unknown_onboarding_devices,omitempty"`
	ActiveAlerts             int            `json:"active_alerts"`
	UnknownSeverityAlerts    int            `json:"unknown_severity_alerts,omitempty"`
	Vulnerabilities          []DefenderVuln `json:"vulnerabilities"`
}

type SecurityIncidentsSummary struct {
	ActiveHighCount      int                      `json:"active_high_count"`
	ActiveMediumCount    int                      `json:"active_medium_count"`
	ActiveLowInfoCount   int                      `json:"active_low_info_count,omitempty"`
	UnknownSeverityCount int                      `json:"unknown_severity_count,omitempty"`
	UnknownStatusCount   int                      `json:"unknown_status_count,omitempty"`
	ActiveIncidents      []SecurityIncidentRecord `json:"active_incidents"`
}

type SecurityIncidentRecord struct {
	ID              string `json:"id"`
	DisplayName     string `json:"display_name"`
	Severity        string `json:"severity"`
	Status          string `json:"status"`
	CreatedDateTime string `json:"created_date_time,omitempty"`
}

type RiskyUsersSummary struct {
	ConfirmedCompromisedCount int               `json:"confirmed_compromised_count"`
	HighRiskCount             int               `json:"high_risk_count"`
	MediumRiskCount           int               `json:"medium_risk_count"`
	LowRiskCount              int               `json:"low_risk_count,omitempty"`
	UnknownRiskCount          int               `json:"unknown_risk_count,omitempty"`
	UnknownStateCount         int               `json:"unknown_state_count,omitempty"`
	Users                     []RiskyUserRecord `json:"users"`
}

type RiskyUserRecord struct {
	ID                      string `json:"id"`
	UserPrincipalName       string `json:"user_principal_name"`
	UserDisplayName         string `json:"user_display_name,omitempty"`
	RiskLevel               string `json:"risk_level"`
	RiskState               string `json:"risk_state"`
	RiskDetail              string `json:"risk_detail,omitempty"`
	RiskLastUpdatedDateTime string `json:"risk_last_updated_date_time,omitempty"`
}

type RiskyWorkloadsSummary struct {
	ConfirmedCompromisedCount int                   `json:"confirmed_compromised_count"`
	HighRiskCount             int                   `json:"high_risk_count"`
	MediumRiskCount           int                   `json:"medium_risk_count"`
	LowRiskCount              int                   `json:"low_risk_count,omitempty"`
	UnknownRiskCount          int                   `json:"unknown_risk_count,omitempty"`
	UnknownStateCount         int                   `json:"unknown_state_count,omitempty"`
	Workloads                 []RiskyWorkloadRecord `json:"workloads"`
}

type RiskyWorkloadRecord struct {
	ID                      string `json:"id"`
	AppID                   string `json:"app_id,omitempty"`
	DisplayName             string `json:"display_name"`
	ServicePrincipalType    string `json:"service_principal_type,omitempty"`
	RiskLevel               string `json:"risk_level"`
	RiskState               string `json:"risk_state"`
	RiskDetail              string `json:"risk_detail,omitempty"`
	RiskLastUpdatedDateTime string `json:"risk_last_updated_date_time,omitempty"`
}

type TokenPoliciesSummary struct {
	TotalPolicies     int      `json:"total_policies"`
	LongLivedPolicies []string `json:"long_lived_policies"`
	UnknownPolicies   []string `json:"unknown_policies,omitempty"`
}

type IdleTimeoutSummary struct {
	TotalPolicies         int      `json:"total_policies"`
	DefaultTimeoutRaw     string   `json:"default_timeout_raw,omitempty"`
	DefaultTimeoutMinutes *int     `json:"default_timeout_minutes,omitempty"`
	UnknownPolicies       []string `json:"unknown_policies,omitempty"`
}

type AuthFlowsSummary struct {
	SelfServiceSignUpEnabled *bool `json:"self_service_sign_up_enabled,omitempty"`
}

type CrossTenantPartnersSummary struct {
	TotalPartners        int      `json:"total_partners"`
	InboundTrustPartners []string `json:"inbound_trust_partners"`
	AutoConsentPartners  []string `json:"auto_consent_partners"`
}

type DefenderVuln struct {
	CVEID            string  `json:"cve_id"`
	Product          string  `json:"product"`
	Severity         string  `json:"severity"`
	CVSS             float64 `json:"cvss"`
	ExposedMachines  int     `json:"exposed_machines"`
	ExploitAvailable bool    `json:"exploit_available"`
	Recommendation   string  `json:"recommendation"`
}

type EntraMFASummary struct {
	TotalUsers              int            `json:"total_users"`      // without guests, unless they are administrators
	Guests                  int            `json:"guests,omitempty"` // left out of every other number
	MFARegisteredCount      int            `json:"mfa_registered_count"`
	PhishingResistantCount  int            `json:"phishing_resistant_count"` // FIDO2, Windows Hello for Business, Passkey
	LegacySMSVoiceOnlyCount int            `json:"legacy_sms_voice_only_count"`
	AdminsWithoutPRMFACount int            `json:"admins_without_prmfa_count"`
	MFACoveragePct          int            `json:"mfa_coverage_pct"`
	PhishingResistantPct    int            `json:"phishing_resistant_pct"`
	Users                   []UserMFAState `json:"users"`
}

type UserMFAState struct {
	UserPrincipalName   string   `json:"user_principal_name"`
	DisplayName         string   `json:"display_name"`
	IsAdmin             bool     `json:"is_admin"`
	IsMFARegistered     bool     `json:"is_mfa_registered"`
	IsPhishingResistant bool     `json:"is_phishing_resistant"`
	Methods             []string `json:"methods"`
}

type ConditionalAccessSummary struct {
	TotalPolicies               int  `json:"total_policies"`
	EnabledCount                int  `json:"enabled_count"`
	ReportOnlyCount             int  `json:"report_only_count"`
	LegacyAuthBlocked           bool `json:"legacy_auth_blocked"`
	AllUsersMFAEnforced         bool `json:"all_users_mfa_enforced"`
	AdminMFAEnforced            bool `json:"admin_mfa_enforced"`
	PhishingResistantAdmins     bool `json:"phishing_resistant_admins"`
	CompliantDeviceEnforced     bool `json:"compliant_device_enforced"`
	SignInRiskEnforced          bool `json:"sign_in_risk_enforced"`
	UserRiskEnforced            bool `json:"user_risk_enforced"`
	AdminSessionEnforced        bool `json:"admin_session_enforced"`
	RegSecurityInfoEnforced     bool `json:"reg_security_info_enforced"`
	DeviceCodeFlowBlocked       bool `json:"device_code_flow_blocked"`
	TokenProtectionEnforced     bool `json:"token_protection_enforced"`
	AzureMgmtMFAEnforced        bool `json:"azure_mgmt_mfa_enforced"`
	AdminPortalsMFAEnforced     bool `json:"admin_portals_mfa_enforced"`
	MobileAppProtectionEnforced bool `json:"mobile_app_protection_enforced"`
	UnknownPlatformsBlocked     bool `json:"unknown_platforms_blocked"`
	// CompliantDevicePartly is set when a policy requires a managed device, but only for some people or systems.
	CompliantDevicePartly bool `json:"compliant_device_partly,omitempty"`
	// ExclusionsUnread is set when a policy leaves out a group whose members could not be read. The emergency accounts
	// may be in it.
	ExclusionsUnread bool `json:"exclusions_unread,omitempty"`
	// SecurityDefaults is Microsoft's own basic protection. It blocks old sign-in methods and always asks administrators
	// for MFA, but asks other people only when Microsoft thinks it is necessary.
	SecurityDefaults bool `json:"security_defaults,omitempty"`
	// What gets past each requirement that is not met for everyone.
	EveryoneMFA         Reach      `json:"everyone_mfa"`
	AdminMFA            Reach      `json:"admin_mfa"` // MFA that resists phishing
	LegacyAuth          Reach      `json:"legacy_auth"`
	ManagedDevice       Reach      `json:"managed_device"`
	SignInRisk          Reach      `json:"sign_in_risk"`
	UserRisk            Reach      `json:"user_risk"`
	AdminSession        Reach      `json:"admin_session"`
	RegSecurityInfo     Reach      `json:"reg_security_info"`
	DeviceCodeFlow      Reach      `json:"device_code_flow"`
	TokenProtection     Reach      `json:"token_protection"`
	AzureMgmtMFA        Reach      `json:"azure_mgmt_mfa"`
	AdminPortalsMFA     Reach      `json:"admin_portals_mfa"`
	MobileAppProtection Reach      `json:"mobile_app_protection"`
	UnknownPlatforms    Reach      `json:"unknown_platforms"`
	Policies            []CAPolicy `json:"policies"`
}

type CAPolicy struct {
	ID            string   `json:"id"`
	DisplayName   string   `json:"display_name"`
	State         string   `json:"state"` // enabled, enabledForReportingButNotEnforced, disabled
	GrantControls []string `json:"grant_controls"`
	ScopeSummary  string   `json:"scope_summary"`
}

type PIMSummary struct {
	PIMEnabled                bool                       `json:"pim_enabled"`
	TotalGlobalAdmins         int                        `json:"total_global_admins"`
	PermanentGlobalAdmins     int                        `json:"permanent_global_admins"`
	EligiblePIMAssignments    int                        `json:"eligible_pim_assignments"`
	ActivePrivilegedAccounts  int                        `json:"active_privileged_accounts"`
	UnknownRolePrincipalUsers int                        `json:"unknown_role_principal_users,omitempty"`
	Assignments               []PrivilegedRoleAssignment `json:"assignments"`
}

type PrivilegedRoleAssignment struct {
	PrincipalName  string `json:"principal_name"`
	DisplayName    string `json:"display_name"`
	RoleName       string `json:"role_name"`
	Tier           string `json:"tier"`            // Tier0, Tier1
	AssignmentType string `json:"assignment_type"` // permanent, pim_eligible, pim_active
	IsBreakGlass   bool   `json:"is_break_glass"`
	IsGuest        bool   `json:"is_guest,omitempty"`
	// MaybeBreakGlass is set when some policies leave the account out, and others do not.
	MaybeBreakGlass bool `json:"maybe_break_glass,omitempty"`
}

type ExchangeEmailSummary struct {
	SafeLinksEnabled       bool                 `json:"safe_links_enabled"`
	SafeAttachmentsEnabled bool                 `json:"safe_attachments_enabled"`
	AuditLoggingEnabled    bool                 `json:"audit_logging_enabled"`
	Domains                []DomainEmailPosture `json:"domains"`
}

type DomainEmailPosture struct {
	Domain       string `json:"domain"`
	SPFStatus    string `json:"spf_status"` // pass, warn, fail
	SPFRecord    string `json:"spf_record"`
	DKIMStatus   string `json:"dkim_status"` // pass, fail
	DKIMSelector string `json:"dkim_selector"`
	DMARCStatus  string `json:"dmarc_status"` // DMARCEnforced, DMARCQuarantine, DMARCMonitor or DMARCMissing
	DMARCPolicy  string `json:"dmarc_policy"`
	DMARCRecord  string `json:"dmarc_record"`
}

// DMARC outcomes. Only p=reject applied to all mail counts as enforced.
const (
	DMARCEnforced   = "enforce"
	DMARCQuarantine = "quarantine"
	DMARCMonitor    = "monitor"
	DMARCMissing    = "missing"
)

type M365Finding struct {
	CheckID      string   `json:"check_id"`
	Domain       string   `json:"domain"` // Entra ID, Intune, Defender, Exchange Online
	Severity     string   `json:"severity"`
	Status       string   `json:"status"` // pass, fail, not_assessed
	Title        string   `json:"title"`
	CurrentValue string   `json:"current_value"`
	Expected     string   `json:"expected"`
	Remediation  string   `json:"remediation"`
	Frameworks   []string `json:"frameworks"`
}
