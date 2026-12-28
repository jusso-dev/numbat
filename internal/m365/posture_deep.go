package m365

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	// Entra ID built-in directory role template IDs for guest users.
	// https://learn.microsoft.com/en-us/graph/api/resources/authorizationpolicy
	guestRoleUserID       = "a0b1b346-4d3e-4e8b-98f8-753987be4970"
	guestRoleGuestID      = "10dae51f-b6af-4016-8d66-8c2a99b929b3"
	guestRoleRestrictedID = "2af84b1e-32c8-42b7-82bc-daa82404023b"

	groupUnifiedTemplateID         = "62375ab9-6b52-47ed-826b-58e47e0e304b"
	passwordRuleSettingsTemplateID = "5cf42378-d67d-4f36-ba46-e8b86229381d"

	// Built-in Entra ID app user consent policies assigned via permissionGrantPoliciesAssigned.
	legacyUserConsentPolicy      = "ManagePermissionGrantsForSelf.microsoft-user-default-legacy"
	lowUserConsentPolicy         = "ManagePermissionGrantsForSelf.microsoft-user-default-low"
	recommendedUserConsentPolicy = "ManagePermissionGrantsForSelf.microsoft-user-default-recommended"

	defenderListPage = 10000

	appSecretMaxAgeDays              = 180
	appSecretMaxLifetimeDays         = 365
	appCertMaxAgeDays                = 365
	appCertMaxLifetimeDays           = 365
	pimMaxActivationHours            = 8
	spoIdleSignOutMaxSeconds         = 10800
	intuneStaleMaxAge                = 30 * 24 * time.Hour
	intuneMaxComplianceThresholdDays = 30
	domainPasswordNeverExpires       = 2147483647
)

// EntraPolicySummary holds tenant-wide Entra ID authorisation policy settings.
type EntraPolicySummary struct {
	AllowedToCreateApps                       *bool    `json:"allowed_to_create_apps,omitempty"`
	AllowedToCreateTenants                    *bool    `json:"allowed_to_create_tenants,omitempty"`
	AllowedToCreateSecurityGroups             *bool    `json:"allowed_to_create_security_groups,omitempty"`
	BlockMsolPowerShell                       *bool    `json:"block_msol_powershell,omitempty"`
	AllowedToReadBitlockerKeysForOwnedDevice  *bool    `json:"allowed_to_read_bitlocker_keys_for_owned_device,omitempty"`
	AllowEmailVerifiedUsersToJoinOrganization *bool    `json:"allow_email_verified_users_to_join_organization,omitempty"`
	AllowedToSignUpEmailBasedSubscriptions    *bool    `json:"allowed_to_sign_up_email_based_subscriptions,omitempty"`
	AllowUserConsentForRiskyApps              *bool    `json:"allow_user_consent_for_risky_apps,omitempty"`
	PermissionGrantPoliciesAssigned           []string `json:"permission_grant_policies_assigned"`
	PermissionGrantPoliciesKnown              bool     `json:"permission_grant_policies_known,omitempty"`
	AllowInvitesFrom                          string   `json:"allow_invites_from,omitempty"`
	GuestUserRoleID                           string   `json:"guest_user_role_id,omitempty"`
}

// PIMRolePolicySummary holds Global Administrator PIM role management policy rules.
type PIMRolePolicySummary struct {
	PolicyFound                   bool   `json:"policy_found,omitempty"`
	ActivationMFARequired         *bool  `json:"activation_mfa_required,omitempty"`
	ActivationAuthContextClaim    string `json:"activation_auth_context_claim,omitempty"`
	ActivationApprovalRequired    *bool  `json:"activation_approval_required,omitempty"`
	ActivationExpirationRequired  *bool  `json:"activation_expiration_required,omitempty"`
	ActivationMaxDuration         string `json:"activation_max_duration,omitempty"`
	ActivationMaxHours            int    `json:"activation_max_hours,omitempty"`
	ActivationDurationUnclear     bool   `json:"activation_duration_unclear,omitempty"`
	ActiveAdminExpirationRequired *bool  `json:"active_admin_expiration_required,omitempty"`
}

// SecurityDefaultsSummary holds the tenant-wide Entra ID Security Defaults enforcement policy.
type SecurityDefaultsSummary struct {
	IsEnabled *bool `json:"is_enabled,omitempty"`
}

// IntuneSettingsSummary holds tenant-wide Intune compliance policy defaults.
type IntuneSettingsSummary struct {
	SecureByDefault                *bool `json:"secure_by_default,omitempty"`
	ComplianceCheckinThresholdDays *int  `json:"compliance_checkin_threshold_days,omitempty"`
}

// IntuneEnrollmentSummary holds tenant-wide Intune default (priority 0) enrolment restrictions.
type IntuneEnrollmentSummary struct {
	DefaultPlatformPolicyFound bool     `json:"default_platform_policy_found,omitempty"`
	PersonalAllowedPlatforms   []string `json:"personal_allowed_platforms"`
	UnknownPersonalPlatforms   []string `json:"unknown_personal_platforms"`
	AndroidDABlocked           *bool    `json:"android_da_blocked,omitempty"`
	DefaultDeviceLimit         *int     `json:"default_device_limit,omitempty"`
}

// DomainPasswordSummary holds password expiration settings across verified cloud-managed Entra ID domains.
type DomainPasswordSummary struct {
	ManagedVerifiedDomains int      `json:"managed_verified_domains,omitempty"`
	FederatedDomains       int      `json:"federated_domains,omitempty"`
	ExpiringDomains        []string `json:"expiring_domains"`
	UnknownExpiryDomains   []string `json:"unknown_expiry_domains"`
}

// GroupSettingsSummary holds tenant-wide Group.Unified and Password Rule Settings overrides.
type GroupSettingsSummary struct {
	GroupUnifiedConfigured    bool   `json:"group_unified_configured,omitempty"`
	EnableGroupCreation       *bool  `json:"enable_group_creation,omitempty"`
	EnableGroupCreationRaw    string `json:"enable_group_creation_raw,omitempty"`
	AllowToAddGuests          *bool  `json:"allow_to_add_guests,omitempty"`
	AllowToAddGuestsRaw       string `json:"allow_to_add_guests_raw,omitempty"`
	PasswordRulesConfigured   bool   `json:"password_rules_configured,omitempty"`
	EnableBannedPasswordCheck *bool  `json:"enable_banned_password_check,omitempty"`
	EnableBannedPasswordRaw   string `json:"enable_banned_password_raw,omitempty"`
	LockoutThreshold          *int   `json:"lockout_threshold,omitempty"`
	LockoutThresholdRaw       string `json:"lockout_threshold_raw,omitempty"`
}

// NamedLocationsSummary captures Conditional Access IP and country named location posture.
type NamedLocationsSummary struct {
	TotalLocationCount      int      `json:"total_location_count,omitempty"`
	TrustedLocationCount    int      `json:"trusted_location_count,omitempty"`
	BroadTrustedRanges      []string `json:"broad_trusted_ranges"`
	UnknownTrustedLocations []string `json:"unknown_trusted_locations"`
}

// RiskyOAuthGrant captures a non-Microsoft tenant-wide delegated OAuth grant holding high-risk scopes.
type RiskyOAuthGrant struct {
	ClientID       string   `json:"client_id"`
	AppID          string   `json:"app_id,omitempty"`
	DisplayName    string   `json:"display_name"`
	HighRiskScopes []string `json:"high_risk_scopes"`
	UnknownClient  bool     `json:"unknown_client,omitempty"`
}

// OAuthGrantsSummary summarises tenant-wide (AllPrincipals) OAuth delegated permission grants.
type OAuthGrantsSummary struct {
	TotalAllPrincipalsGrants int               `json:"total_all_principals_grants,omitempty"`
	RiskyGrants              []RiskyOAuthGrant `json:"risky_grants"`
}

// AdminConsentSummary holds the Entra ID admin consent request workflow policy.
type AdminConsentSummary struct {
	IsEnabled             *bool `json:"is_enabled,omitempty"`
	ReviewersKnown        bool  `json:"reviewers_known,omitempty"`
	ReviewerCount         int   `json:"reviewer_count,omitempty"`
	NotifyReviewers       *bool `json:"notify_reviewers,omitempty"`
	RequestDurationInDays int   `json:"request_duration_in_days,omitempty"`
}

// AppManagementSummary holds tenant-wide Entra ID default app management policy settings for client secrets and certificates.
type AppManagementSummary struct {
	IsEnabled               *bool  `json:"is_enabled,omitempty"`
	RestrictionsKnown       bool   `json:"restrictions_known,omitempty"`
	PasswordAdditionBlocked bool   `json:"password_addition_blocked,omitempty"`
	PasswordLifetimeCapped  bool   `json:"password_lifetime_capped,omitempty"`
	MaxPasswordLifetime     string `json:"max_password_lifetime,omitempty"`
	MaxPasswordLifetimeDays int    `json:"max_password_lifetime_days,omitempty"`
	PolicyUnclear           bool   `json:"policy_unclear,omitempty"`
	UnclearReason           string `json:"unclear_reason,omitempty"`
	KeyRestrictionsKnown    bool   `json:"key_restrictions_known,omitempty"`
	KeyLifetimeCapped       bool   `json:"key_lifetime_capped,omitempty"`
	MaxKeyLifetime          string `json:"max_key_lifetime,omitempty"`
	MaxKeyLifetimeDays      int    `json:"max_key_lifetime_days,omitempty"`
	KeyPolicyUnclear        bool   `json:"key_policy_unclear,omitempty"`
	KeyUnclearReason        string `json:"key_unclear_reason,omitempty"`
}

// DeviceRegistrationSummary holds tenant-wide Entra ID device registration MFA, join scope, quota and Windows LAPS settings.
type DeviceRegistrationSummary struct {
	MultiFactorAuthConfiguration string `json:"multi_factor_auth_configuration,omitempty"`
	LocalAdminPasswordEnabled    *bool  `json:"local_admin_password_enabled,omitempty"`
	RegisteringUsersLocalAdmin   string `json:"registering_users_local_admin,omitempty"`
	AllowedToJoin                string `json:"allowed_to_join,omitempty"`
	UserDeviceQuota              *int   `json:"user_device_quota,omitempty"`
}

// AuthMethodsSummary holds tenant-wide Entra ID authentication method policy findings.
type AuthMethodsSummary struct {
	ConfiguredMethodsFound        int      `json:"configured_methods_found,omitempty"`
	PolicyMigrationState          string   `json:"policy_migration_state,omitempty"`
	SMSEnabledAllUsers            *bool    `json:"sms_enabled_all_users,omitempty"`
	VoiceEnabledAllUsers          *bool    `json:"voice_enabled_all_users,omitempty"`
	SMSExcludedGroups             int      `json:"sms_excluded_groups,omitempty"`
	VoiceExcludedGroups           int      `json:"voice_excluded_groups,omitempty"`
	WeakMethodsAllUsers           []string `json:"weak_methods_all_users"`
	AuthenticatorState            string   `json:"authenticator_state,omitempty"`
	AuthenticatorAppContext       *bool    `json:"authenticator_app_context,omitempty"`
	AuthenticatorLocationContext  *bool    `json:"authenticator_location_context,omitempty"`
	Fido2State                    string   `json:"fido2_state,omitempty"`
	EmailOTPState                 string   `json:"email_otp_state,omitempty"`
	EmailOTPExternalState         string   `json:"email_otp_external_state,omitempty"`
	RegistrationCampaignState     string   `json:"registration_campaign_state,omitempty"`
	SystemPreferredState          string   `json:"system_preferred_state,omitempty"`
	SystemPreferredAllUsers       *bool    `json:"system_preferred_all_users,omitempty"`
	SystemPreferredExcludedGroups int      `json:"system_preferred_excluded_groups,omitempty"`
	TAPState                      string   `json:"tap_state,omitempty"`
	TAPUsableOnce                 *bool    `json:"tap_usable_once,omitempty"`
	TAPMaxLifetimeMinutes         *int     `json:"tap_max_lifetime_minutes,omitempty"`
}

// SharePointSummary holds tenant-wide SharePoint and OneDrive sharing, legacy auth, idle sign-out and sync settings.
type SharePointSummary struct {
	SharingCapability              string `json:"sharing_capability,omitempty"`
	ResharingByExternalUsers       *bool  `json:"resharing_by_external_users,omitempty"`
	RequireAcceptingUserMatch      *bool  `json:"require_accepting_user_match,omitempty"`
	LegacyAuthProtocolsEnabled     *bool  `json:"legacy_auth_protocols_enabled,omitempty"`
	IdleSessionSignOutEnabled      *bool  `json:"idle_session_sign_out_enabled,omitempty"`
	IdleSessionWarnAfterSeconds    int    `json:"idle_session_warn_after_seconds,omitempty"`
	IdleSessionSignOutAfterSeconds int    `json:"idle_session_sign_out_after_seconds,omitempty"`
	UnmanagedSyncAppRestricted     *bool  `json:"unmanaged_sync_app_restricted,omitempty"`
	SharingDomainRestrictionMode   string `json:"sharing_domain_restriction_mode,omitempty"`
	SharingAllowedDomainsCount     int    `json:"sharing_allowed_domains_count,omitempty"`
	SharingBlockedDomainsCount     int    `json:"sharing_blocked_domains_count,omitempty"`
}

// CrossTenantSummary holds the default Entra ID cross-tenant inbound and outbound B2B collaboration, direct connect and inbound trust settings.
type CrossTenantSummary struct {
	IsServiceDefault                    *bool  `json:"is_service_default,omitempty"`
	B2BInboundUsersAccessType           string `json:"b2b_inbound_users_access_type,omitempty"`
	B2BInboundAllUsersTarget            *bool  `json:"b2b_inbound_all_users_target,omitempty"`
	B2BDirectInboundUsersAccessType     string `json:"b2b_direct_inbound_users_access_type,omitempty"`
	B2BDirectInboundAllUsersTarget      *bool  `json:"b2b_direct_inbound_all_users_target,omitempty"`
	B2BOutboundUsersAccessType          string `json:"b2b_outbound_users_access_type,omitempty"`
	B2BOutboundAllUsersTarget           *bool  `json:"b2b_outbound_all_users_target,omitempty"`
	B2BDirectOutboundUsersAccessType    string `json:"b2b_direct_outbound_users_access_type,omitempty"`
	B2BDirectOutboundAllUsersTarget     *bool  `json:"b2b_direct_outbound_all_users_target,omitempty"`
	InboundTrustMFAAccepted             *bool  `json:"inbound_trust_mfa_accepted,omitempty"`
	InboundTrustCompliantDeviceAccepted *bool  `json:"inbound_trust_compliant_device_accepted,omitempty"`
	InboundTrustHybridDeviceAccepted    *bool  `json:"inbound_trust_hybrid_device_accepted,omitempty"`
}

type crossTenantB2BSetting struct {
	UsersAndGroups *struct {
		AccessType string `json:"accessType"`
		Targets    *[]struct {
			Target     string `json:"target"`
			TargetType string `json:"targetType"`
		} `json:"targets"`
	} `json:"usersAndGroups"`
}

func parseCrossTenantUsersAndGroups(setting *crossTenantB2BSetting) (accessType string, allUsersTarget *bool) {
	if setting == nil || setting.UsersAndGroups == nil {
		return "", nil
	}
	ug := setting.UsersAndGroups
	accessType = strings.TrimSpace(ug.AccessType)
	if ug.Targets != nil {
		allUsers := false
		for _, t := range *ug.Targets {
			if strings.EqualFold(strings.TrimSpace(t.Target), "AllUsers") {
				allUsers = true
				break
			}
		}
		allUsersTarget = &allUsers
	}
	return accessType, allUsersTarget
}

func (g graph) crossTenantAccessDefault(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		IsServiceDefault         *bool                  `json:"isServiceDefault"`
		B2BCollaborationInbound  *crossTenantB2BSetting `json:"b2bCollaborationInbound"`
		B2BDirectConnectInbound  *crossTenantB2BSetting `json:"b2bDirectConnectInbound"`
		B2BCollaborationOutbound *crossTenantB2BSetting `json:"b2bCollaborationOutbound"`
		B2BDirectConnectOutbound *crossTenantB2BSetting `json:"b2bDirectConnectOutbound"`
		InboundTrust             *struct {
			IsMFAAccepted                       *bool `json:"isMfaAccepted"`
			IsCompliantDeviceAccepted           *bool `json:"isCompliantDeviceAccepted"`
			IsHybridAzureADJoinedDeviceAccepted *bool `json:"isHybridAzureADJoinedDeviceAccepted"`
		} `json:"inboundTrust"`
	}
	if err := g.get(ctx, "/v1.0/policies/crossTenantAccessPolicy/default", &resp); err != nil {
		return err
	}
	sum := CrossTenantSummary{IsServiceDefault: resp.IsServiceDefault}
	sum.B2BInboundUsersAccessType, sum.B2BInboundAllUsersTarget = parseCrossTenantUsersAndGroups(resp.B2BCollaborationInbound)
	sum.B2BDirectInboundUsersAccessType, sum.B2BDirectInboundAllUsersTarget = parseCrossTenantUsersAndGroups(resp.B2BDirectConnectInbound)
	sum.B2BOutboundUsersAccessType, sum.B2BOutboundAllUsersTarget = parseCrossTenantUsersAndGroups(resp.B2BCollaborationOutbound)
	sum.B2BDirectOutboundUsersAccessType, sum.B2BDirectOutboundAllUsersTarget = parseCrossTenantUsersAndGroups(resp.B2BDirectConnectOutbound)
	if resp.InboundTrust != nil {
		sum.InboundTrustMFAAccepted = resp.InboundTrust.IsMFAAccepted
		sum.InboundTrustCompliantDeviceAccepted = resp.InboundTrust.IsCompliantDeviceAccepted
		sum.InboundTrustHybridDeviceAccepted = resp.InboundTrust.IsHybridAzureADJoinedDeviceAccepted
	}
	snap.CrossTenant = sum
	return nil
}

func (g graph) sharePointSettings(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		SharingCapability          string `json:"sharingCapability"`
		ResharingByExternalUsers   *bool  `json:"isResharingByExternalUsersEnabled"`
		RequireAcceptingUserMatch  *bool  `json:"isRequireAcceptingUserToMatchInvitedUserEnabled"`
		LegacyAuthProtocolsEnabled *bool  `json:"isLegacyAuthProtocolsEnabled"`
		IdleSessionSignOut         *struct {
			IsEnabled             *bool `json:"isEnabled"`
			WarnAfterInSeconds    int   `json:"warnAfterInSeconds"`
			SignOutAfterInSeconds int   `json:"signOutAfterInSeconds"`
		} `json:"idleSessionSignOut"`
		UnmanagedSyncAppRestricted   *bool    `json:"isUnmanagedSyncAppForTenantRestricted"`
		SharingDomainRestrictionMode string   `json:"sharingDomainRestrictionMode"`
		SharingAllowedDomainList     []string `json:"sharingAllowedDomainList"`
		SharingBlockedDomainList     []string `json:"sharingBlockedDomainList"`
	}
	if err := g.get(ctx, "/v1.0/admin/sharepoint/settings", &resp); err != nil {
		return err
	}
	countNonEmpty := func(items []string) int {
		n := 0
		for _, item := range items {
			if strings.TrimSpace(item) != "" {
				n++
			}
		}
		return n
	}
	sum := SharePointSummary{
		SharingCapability:            strings.TrimSpace(resp.SharingCapability),
		ResharingByExternalUsers:     resp.ResharingByExternalUsers,
		RequireAcceptingUserMatch:    resp.RequireAcceptingUserMatch,
		LegacyAuthProtocolsEnabled:   resp.LegacyAuthProtocolsEnabled,
		UnmanagedSyncAppRestricted:   resp.UnmanagedSyncAppRestricted,
		SharingDomainRestrictionMode: strings.TrimSpace(resp.SharingDomainRestrictionMode),
		SharingAllowedDomainsCount:   countNonEmpty(resp.SharingAllowedDomainList),
		SharingBlockedDomainsCount:   countNonEmpty(resp.SharingBlockedDomainList),
	}
	if resp.IdleSessionSignOut != nil {
		sum.IdleSessionSignOutEnabled = resp.IdleSessionSignOut.IsEnabled
		sum.IdleSessionWarnAfterSeconds = resp.IdleSessionSignOut.WarnAfterInSeconds
		sum.IdleSessionSignOutAfterSeconds = resp.IdleSessionSignOut.SignOutAfterInSeconds
	}
	snap.SharePoint = sum
	return nil
}

func formatIdleDuration(seconds int) string {
	switch {
	case seconds%3600 == 0:
		return countOf(seconds/3600, "hour", "hours")
	case seconds%60 == 0:
		return countOf(seconds/60, "minute", "minutes")
	default:
		return countOf(seconds, "second", "seconds")
	}
}

func (g graph) entraAuthorizationPolicy(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		AllowInvitesFrom                          string `json:"allowInvitesFrom"`
		GuestUserRoleID                           string `json:"guestUserRoleId"`
		BlockMsolPowerShell                       *bool  `json:"blockMsolPowerShell"`
		AllowEmailVerifiedUsersToJoinOrganization *bool  `json:"allowEmailVerifiedUsersToJoinOrganization"`
		AllowedToSignUpEmailBasedSubscriptions    *bool  `json:"allowedToSignUpEmailBasedSubscriptions"`
		AllowUserConsentForRiskyApps              *bool  `json:"allowUserConsentForRiskyApps"`
		DefaultUserRolePermissions                *struct {
			AllowedToCreateApps                      *bool     `json:"allowedToCreateApps"`
			AllowedToCreateTenants                   *bool     `json:"allowedToCreateTenants"`
			AllowedToCreateSecurityGroups            *bool     `json:"allowedToCreateSecurityGroups"`
			AllowedToReadBitlockerKeysForOwnedDevice *bool     `json:"allowedToReadBitlockerKeysForOwnedDevice"`
			PermissionGrantPoliciesAssigned          *[]string `json:"permissionGrantPoliciesAssigned"`
		} `json:"defaultUserRolePermissions"`
	}
	if err := g.get(ctx, "/v1.0/policies/authorizationPolicy", &resp); err != nil {
		return err
	}
	p := EntraPolicySummary{
		AllowInvitesFrom:    strings.TrimSpace(resp.AllowInvitesFrom),
		GuestUserRoleID:     strings.TrimSpace(resp.GuestUserRoleID),
		BlockMsolPowerShell: resp.BlockMsolPowerShell,
		AllowEmailVerifiedUsersToJoinOrganization: resp.AllowEmailVerifiedUsersToJoinOrganization,
		AllowedToSignUpEmailBasedSubscriptions:    resp.AllowedToSignUpEmailBasedSubscriptions,
		AllowUserConsentForRiskyApps:              resp.AllowUserConsentForRiskyApps,
	}
	if d := resp.DefaultUserRolePermissions; d != nil {
		p.AllowedToCreateApps = d.AllowedToCreateApps
		p.AllowedToCreateTenants = d.AllowedToCreateTenants
		p.AllowedToCreateSecurityGroups = d.AllowedToCreateSecurityGroups
		p.AllowedToReadBitlockerKeysForOwnedDevice = d.AllowedToReadBitlockerKeysForOwnedDevice
		if d.PermissionGrantPoliciesAssigned != nil {
			p.PermissionGrantPoliciesKnown = true
			p.PermissionGrantPoliciesAssigned = slices.Clone(*d.PermissionGrantPoliciesAssigned)
		}
	}
	snap.EntraPolicy = p
	return nil
}

func (g graph) adminConsentRequestPolicy(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		IsEnabled             *bool `json:"isEnabled"`
		NotifyReviewers       *bool `json:"notifyReviewers"`
		RequestDurationInDays int   `json:"requestDurationInDays"`
		Reviewers             *[]struct {
			Query string `json:"query"`
		} `json:"reviewers"`
	}
	if err := g.get(ctx, "/v1.0/policies/adminConsentRequestPolicy", &resp); err != nil {
		return err
	}
	sum := AdminConsentSummary{
		IsEnabled:             resp.IsEnabled,
		NotifyReviewers:       resp.NotifyReviewers,
		RequestDurationInDays: resp.RequestDurationInDays,
	}
	if resp.Reviewers != nil {
		sum.ReviewersKnown = true
		for _, r := range *resp.Reviewers {
			if strings.TrimSpace(r.Query) != "" {
				sum.ReviewerCount++
			}
		}
	}
	snap.AdminConsent = sum
	return nil
}

func (g graph) pimRolePolicy(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		Value []struct {
			RoleDefinitionID string `json:"roleDefinitionId"`
			Policy           *struct {
				Rules []struct {
					ID                   string   `json:"id"`
					EnabledRules         []string `json:"enabledRules"`
					IsEnabled            *bool    `json:"isEnabled"`
					ClaimValue           string   `json:"claimValue"`
					IsExpirationRequired *bool    `json:"isExpirationRequired"`
					MaximumDuration      string   `json:"maximumDuration"`
					Setting              *struct {
						IsApprovalRequired *bool `json:"isApprovalRequired"`
					} `json:"setting"`
				} `json:"rules"`
			} `json:"policy"`
		} `json:"value"`
	}
	const path = "/v1.0/policies/roleManagementPolicyAssignments?$filter=scopeId%20eq%20'/'%20and%20scopeType%20eq%20'DirectoryRole'%20and%20roleDefinitionId%20eq%20'" + globalAdminTemplateID + "'&$expand=policy($expand=rules)"
	if err := g.get(ctx, path, &resp); err != nil {
		return err
	}
	var sum PIMRolePolicySummary
	for _, a := range resp.Value {
		if !strings.EqualFold(strings.TrimSpace(a.RoleDefinitionID), globalAdminTemplateID) || a.Policy == nil || len(a.Policy.Rules) == 0 {
			continue
		}
		sum.PolicyFound = true
		sawEnablement, hasMFA := false, false
		sawAuthCtx, hasAuthCtx := false, false
		for _, r := range a.Policy.Rules {
			switch strings.TrimSpace(r.ID) {
			case "Enablement_EndUser_Assignment":
				sawEnablement = true
				if slices.ContainsFunc(r.EnabledRules, func(v string) bool { return strings.EqualFold(strings.TrimSpace(v), "MultiFactorAuthentication") }) {
					hasMFA = true
				}
			case "AuthenticationContext_EndUser_Assignment":
				sawAuthCtx = true
				if r.IsEnabled != nil && *r.IsEnabled && strings.TrimSpace(r.ClaimValue) != "" {
					hasAuthCtx = true
					sum.ActivationAuthContextClaim = strings.TrimSpace(r.ClaimValue)
				}
			case "Approval_EndUser_Assignment":
				if r.Setting != nil && r.Setting.IsApprovalRequired != nil {
					sum.ActivationApprovalRequired = r.Setting.IsApprovalRequired
				}
			case "Expiration_EndUser_Assignment":
				if r.IsExpirationRequired != nil {
					sum.ActivationExpirationRequired = r.IsExpirationRequired
					if *r.IsExpirationRequired {
						days, ok := parseISO8601DurationDays(r.MaximumDuration)
						hours := int(math.Ceil(days*24 - 1e-9))
						if !ok || hours <= 0 {
							sum.ActivationDurationUnclear = true
						} else {
							sum.ActivationMaxDuration = strings.TrimSpace(r.MaximumDuration)
							sum.ActivationMaxHours = hours
						}
					}
				}
			case "Expiration_Admin_Assignment":
				if r.IsExpirationRequired != nil {
					sum.ActiveAdminExpirationRequired = r.IsExpirationRequired
				}
			}
		}
		if sawEnablement || sawAuthCtx {
			req := hasMFA || hasAuthCtx
			sum.ActivationMFARequired = &req
		}
		break
	}
	snap.PIMPolicy = sum
	return nil
}

func (g graph) securityDefaultsPolicy(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		IsEnabled *bool `json:"isEnabled"`
	}
	if err := g.get(ctx, "/v1.0/policies/identitySecurityDefaultsEnforcementPolicy", &resp); err != nil {
		return err
	}
	snap.SecurityDefaults = SecurityDefaultsSummary{IsEnabled: resp.IsEnabled}
	return nil
}

func (g graph) intuneSettings(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		SecureByDefault                      *bool `json:"secureByDefault"`
		DeviceComplianceCheckinThresholdDays *int  `json:"deviceComplianceCheckinThresholdDays"`
	}
	if err := g.get(ctx, "/v1.0/deviceManagement/settings", &resp); err != nil {
		return err
	}
	snap.IntuneSettings = IntuneSettingsSummary{
		SecureByDefault:                resp.SecureByDefault,
		ComplianceCheckinThresholdDays: resp.DeviceComplianceCheckinThresholdDays,
	}
	return nil
}

type graphEnrollmentPlatformRestriction struct {
	PlatformBlocked                 *bool `json:"platformBlocked"`
	PersonalDeviceEnrollmentBlocked *bool `json:"personalDeviceEnrollmentBlocked"`
}

type graphEnrollmentConfig struct {
	ODataType                 string                              `json:"@odata.type"`
	ID                        string                              `json:"id"`
	DisplayName               string                              `json:"displayName"`
	Priority                  *int                                `json:"priority"`
	Limit                     *int                                `json:"limit"`
	WindowsRestriction        *graphEnrollmentPlatformRestriction `json:"windowsRestriction"`
	MacOSRestriction          *graphEnrollmentPlatformRestriction `json:"macOSRestriction"`
	IOSRestriction            *graphEnrollmentPlatformRestriction `json:"iosRestriction"`
	AndroidForWorkRestriction *graphEnrollmentPlatformRestriction `json:"androidForWorkRestriction"`
	AndroidRestriction        *graphEnrollmentPlatformRestriction `json:"androidRestriction"`
}

func (g graph) intuneEnrollment(ctx context.Context, snap *Snapshot) error {
	configs, err := getAll[graphEnrollmentConfig](ctx, g, "/v1.0/deviceManagement/deviceEnrollmentConfigurations")
	if err != nil {
		return err
	}
	sum := IntuneEnrollmentSummary{
		PersonalAllowedPlatforms: []string{},
		UnknownPersonalPlatforms: []string{},
	}
	for _, c := range configs {
		if c.Priority == nil || *c.Priority != 0 {
			continue
		}
		typ := strings.TrimPrefix(strings.TrimSpace(c.ODataType), "#")
		switch {
		case strings.EqualFold(typ, "microsoft.graph.deviceEnrollmentPlatformRestrictionsConfiguration"):
			sum.DefaultPlatformPolicyFound = true
			platforms := []struct {
				label string
				res   *graphEnrollmentPlatformRestriction
			}{
				{"Windows", c.WindowsRestriction},
				{"macOS", c.MacOSRestriction},
				{"iOS/iPadOS", c.IOSRestriction},
				{"Android Enterprise", c.AndroidForWorkRestriction},
			}
			for _, p := range platforms {
				r := p.res
				switch {
				case r == nil:
					sum.UnknownPersonalPlatforms = append(sum.UnknownPersonalPlatforms, p.label)
				case r.PlatformBlocked != nil && *r.PlatformBlocked:
					// Entire platform is blocked, so personal enrolment is also blocked.
				case r.PersonalDeviceEnrollmentBlocked != nil && *r.PersonalDeviceEnrollmentBlocked:
					// Personal (BYOD) enrolment is explicitly blocked.
				case r.PlatformBlocked != nil && !*r.PlatformBlocked && r.PersonalDeviceEnrollmentBlocked != nil && !*r.PersonalDeviceEnrollmentBlocked:
					sum.PersonalAllowedPlatforms = append(sum.PersonalAllowedPlatforms, p.label)
				default:
					sum.UnknownPersonalPlatforms = append(sum.UnknownPersonalPlatforms, p.label)
				}
			}
			if c.AndroidRestriction != nil && c.AndroidRestriction.PlatformBlocked != nil {
				v := *c.AndroidRestriction.PlatformBlocked
				sum.AndroidDABlocked = &v
			}
		case strings.EqualFold(typ, "microsoft.graph.deviceEnrollmentLimitConfiguration"):
			if c.Limit != nil && *c.Limit > 0 {
				v := *c.Limit
				sum.DefaultDeviceLimit = &v
			}
		}
	}
	snap.IntuneEnrollment = sum
	return nil
}

type graphDomain struct {
	ID                           string `json:"id"`
	IsVerified                   bool   `json:"isVerified"`
	AuthenticationType           string `json:"authenticationType"`
	PasswordValidityPeriodInDays *int   `json:"passwordValidityPeriodInDays"`
}

func (g graph) domainsPolicy(ctx context.Context, snap *Snapshot) error {
	domains, err := getAll[graphDomain](ctx, g, "/v1.0/domains?$select=id,isVerified,authenticationType,passwordValidityPeriodInDays")
	if err != nil {
		return err
	}
	sum := DomainPasswordSummary{
		ExpiringDomains:      []string{},
		UnknownExpiryDomains: []string{},
	}
	for _, d := range domains {
		if !d.IsVerified {
			continue
		}
		authType := strings.TrimSpace(d.AuthenticationType)
		switch {
		case strings.EqualFold(authType, "Federated"):
			sum.FederatedDomains++
		case strings.EqualFold(authType, "Managed"):
			sum.ManagedVerifiedDomains++
			if d.PasswordValidityPeriodInDays == nil {
				sum.UnknownExpiryDomains = append(sum.UnknownExpiryDomains, d.ID)
			} else if *d.PasswordValidityPeriodInDays == domainPasswordNeverExpires {
				// Explicit never-expire setting.
			} else if *d.PasswordValidityPeriodInDays > 0 && *d.PasswordValidityPeriodInDays < domainPasswordNeverExpires {
				sum.ExpiringDomains = append(sum.ExpiringDomains, fmt.Sprintf("%s (%s)", d.ID, countOf(*d.PasswordValidityPeriodInDays, "day", "days")))
			} else {
				sum.UnknownExpiryDomains = append(sum.UnknownExpiryDomains, d.ID)
			}
		}
	}
	slices.Sort(sum.ExpiringDomains)
	slices.Sort(sum.UnknownExpiryDomains)
	snap.Domains = sum
	return nil
}

type graphGroupSetting struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	TemplateID  string `json:"templateId"`
	Values      []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"values"`
}

func parseSettingBool(raw string) (*bool, string) {
	s := strings.TrimSpace(raw)
	switch strings.ToLower(s) {
	case "true":
		v := true
		return &v, ""
	case "false":
		v := false
		return &v, ""
	default:
		return nil, s
	}
}

func parseSettingInt(raw string) (*int, string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, ""
	}
	n, err := strconv.Atoi(s)
	if err != nil || n <= 0 {
		return nil, s
	}
	return &n, ""
}

func (g graph) groupSettings(ctx context.Context, snap *Snapshot) error {
	settings, err := getAll[graphGroupSetting](ctx, g, "/v1.0/groupSettings")
	if err != nil {
		return err
	}
	var sum GroupSettingsSummary
	for _, st := range settings {
		tid := strings.TrimSpace(st.TemplateID)
		name := strings.TrimSpace(st.DisplayName)
		switch {
		case strings.EqualFold(tid, groupUnifiedTemplateID) || strings.EqualFold(name, "Group.Unified"):
			sum.GroupUnifiedConfigured = true
			for _, kv := range st.Values {
				switch strings.ToLower(strings.TrimSpace(kv.Name)) {
				case "enablegroupcreation":
					sum.EnableGroupCreation, sum.EnableGroupCreationRaw = parseSettingBool(kv.Value)
				case "allowtoaddguests":
					sum.AllowToAddGuests, sum.AllowToAddGuestsRaw = parseSettingBool(kv.Value)
				}
			}
		case strings.EqualFold(tid, passwordRuleSettingsTemplateID) || strings.EqualFold(name, "Password Rule Settings"):
			sum.PasswordRulesConfigured = true
			for _, kv := range st.Values {
				switch strings.ToLower(strings.TrimSpace(kv.Name)) {
				case "enablebannedpasswordcheck":
					sum.EnableBannedPasswordCheck, sum.EnableBannedPasswordRaw = parseSettingBool(kv.Value)
				case "lockoutthreshold":
					sum.LockoutThreshold, sum.LockoutThresholdRaw = parseSettingInt(kv.Value)
				}
			}
		}
	}
	snap.GroupSettings = sum
	return nil
}

type graphNamedLocation struct {
	ODataType   string `json:"@odata.type"`
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
	IsTrusted   *bool  `json:"isTrusted"`
	IPRanges    []struct {
		CIDRAddress string `json:"cidrAddress"`
	} `json:"ipRanges"`
}

func (g graph) namedLocations(ctx context.Context, snap *Snapshot) error {
	locs, err := getAll[graphNamedLocation](ctx, g, "/v1.0/identity/conditionalAccess/namedLocations")
	if err != nil {
		return err
	}
	sum := NamedLocationsSummary{
		BroadTrustedRanges:      []string{},
		UnknownTrustedLocations: []string{},
	}
	for _, loc := range locs {
		sum.TotalLocationCount++
		if !strings.EqualFold(strings.TrimPrefix(strings.TrimSpace(loc.ODataType), "#"), "microsoft.graph.ipNamedLocation") {
			continue
		}
		label := strings.TrimSpace(loc.DisplayName)
		if label == "" {
			label = loc.ID
		}
		if loc.IsTrusted == nil {
			sum.UnknownTrustedLocations = append(sum.UnknownTrustedLocations, label)
			continue
		}
		if !*loc.IsTrusted {
			continue
		}
		sum.TrustedLocationCount++
		if len(loc.IPRanges) == 0 {
			sum.UnknownTrustedLocations = append(sum.UnknownTrustedLocations, label+" (no IP ranges returned)")
			continue
		}
		for _, rng := range loc.IPRanges {
			cidr := strings.TrimSpace(rng.CIDRAddress)
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				if cidr == "" {
					sum.UnknownTrustedLocations = append(sum.UnknownTrustedLocations, label+" (invalid CIDR)")
				} else {
					sum.UnknownTrustedLocations = append(sum.UnknownTrustedLocations, fmt.Sprintf("%s (%s)", label, cidr))
				}
				continue
			}
			if (p.Addr().Is4() && p.Bits() < 16) || (p.Addr().Is6() && p.Bits() < 32) {
				sum.BroadTrustedRanges = append(sum.BroadTrustedRanges, fmt.Sprintf("%s (%s)", label, cidr))
			}
		}
	}
	slices.Sort(sum.BroadTrustedRanges)
	slices.Sort(sum.UnknownTrustedLocations)
	snap.NamedLocations = sum
	return nil
}

var microsoftFirstPartyTenants = map[string]bool{
	"f8cdef31-a31e-4b4a-93e4-5f571e91255a": true, // Microsoft Services
	"72f988bf-86f1-41af-91ab-2d7cd011db47": true, // Microsoft Corp
	"33e01921-4d64-4f8c-a055-5bdaffd5e33d": true, // Microsoft First Party
}

var highRiskOAuthScopes = map[string]bool{
	"directory.readwrite.all":            true,
	"directory.accessasuser.all":         true,
	"rolemanagement.readwrite.directory": true,
	"approleassignment.readwrite.all":    true,
	"application.readwrite.all":          true,
	"mail.readwrite":                     true,
	"mail.read":                          true,
	"mail.send":                          true,
	"mailboxsettings.readwrite":          true,
	"files.readwrite.all":                true,
	"sites.fullcontrol.all":              true,
	"sites.readwrite.all":                true,
	"user.readwrite.all":                 true,
	"group.readwrite.all":                true,
	"full_access_as_app":                 true,
	"ews.accessasuser.all":               true,
}

type graphOAuthGrant struct {
	ID          string `json:"id"`
	ClientID    string `json:"clientId"`
	ConsentType string `json:"consentType"`
	Scope       string `json:"scope"`
}

type graphGrantSP struct {
	ID                     string `json:"id"`
	AppID                  string `json:"appId"`
	DisplayName            string `json:"displayName"`
	AppOwnerOrganizationID string `json:"appOwnerOrganizationId"`
}

func (g graph) oauthGrants(ctx context.Context, snap *Snapshot) error {
	grants, err := getAll[graphOAuthGrant](ctx, g, "/v1.0/oauth2PermissionGrants?$select=id,clientId,consentType,scope&$top=999")
	if err != nil {
		return err
	}
	sps, err := getAll[graphGrantSP](ctx, g, "/v1.0/servicePrincipals?$select=id,appId,displayName,appOwnerOrganizationId&$top=999")
	if err != nil {
		return err
	}
	spByID := make(map[string]graphGrantSP, len(sps))
	for _, sp := range sps {
		if id := strings.ToLower(strings.TrimSpace(sp.ID)); id != "" {
			spByID[id] = sp
		}
	}
	type agg struct {
		clientID      string
		appID         string
		displayName   string
		unknownClient bool
		scopes        map[string]string
	}
	byClient := map[string]*agg{}
	sum := OAuthGrantsSummary{RiskyGrants: []RiskyOAuthGrant{}}
	for _, gr := range grants {
		if !strings.EqualFold(strings.TrimSpace(gr.ConsentType), "AllPrincipals") {
			continue
		}
		sum.TotalAllPrincipalsGrants++
		cid := strings.TrimSpace(gr.ClientID)
		key := strings.ToLower(cid)
		sp, found := spByID[key]
		if found && microsoftFirstPartyTenants[strings.ToLower(strings.TrimSpace(sp.AppOwnerOrganizationID))] {
			continue
		}
		var foundHigh []string
		for _, tok := range strings.Fields(gr.Scope) {
			low := strings.ToLower(strings.TrimSpace(tok))
			if highRiskOAuthScopes[low] {
				foundHigh = append(foundHigh, tok)
			}
		}
		if len(foundHigh) == 0 {
			continue
		}
		entry, exists := byClient[key]
		if !exists {
			name := cid
			appID := ""
			if found {
				if dn := strings.TrimSpace(sp.DisplayName); dn != "" {
					name = dn
				}
				appID = strings.TrimSpace(sp.AppID)
			}
			entry = &agg{
				clientID:      cid,
				appID:         appID,
				displayName:   name,
				unknownClient: !found,
				scopes:        map[string]string{},
			}
			byClient[key] = entry
		}
		for _, sc := range foundHigh {
			entry.scopes[strings.ToLower(sc)] = sc
		}
	}
	for _, entry := range byClient {
		scopes := make([]string, 0, len(entry.scopes))
		for _, sc := range entry.scopes {
			scopes = append(scopes, sc)
		}
		slices.Sort(scopes)
		sum.RiskyGrants = append(sum.RiskyGrants, RiskyOAuthGrant{
			ClientID:       entry.clientID,
			AppID:          entry.appID,
			DisplayName:    entry.displayName,
			HighRiskScopes: scopes,
			UnknownClient:  entry.unknownClient,
		})
	}
	slices.SortFunc(sum.RiskyGrants, func(a, b RiskyOAuthGrant) int {
		if len(a.HighRiskScopes) != len(b.HighRiskScopes) {
			return len(b.HighRiskScopes) - len(a.HighRiskScopes)
		}
		return strings.Compare(a.DisplayName, b.DisplayName)
	})
	snap.OAuthGrants = sum
	return nil
}

// parseISO8601DurationDays parses a positive ISO 8601 duration string such as P180D, P1Y or PT24H into days.
func parseISO8601DurationDays(raw string) (float64, bool) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	if !strings.HasPrefix(s, "P") || len(s) < 2 {
		return 0, false
	}
	s = s[1:]
	if strings.Count(s, "T") > 1 {
		return 0, false
	}
	datePart, timePart, hasTime := strings.Cut(s, "T")
	if hasTime && timePart == "" {
		return 0, false
	}
	parseSection := func(part string, order string, mult map[byte]float64) (float64, bool, bool) {
		if part == "" {
			return 0, false, true
		}
		var total float64
		seenAny := false
		lastIdx := -1
		for i := 0; i < len(part); {
			start := i
			for i < len(part) && part[i] >= '0' && part[i] <= '9' {
				i++
			}
			if i == start || i >= len(part) {
				return 0, false, false
			}
			n, err := strconv.ParseUint(part[start:i], 10, 32)
			if err != nil {
				return 0, false, false
			}
			unit := part[i]
			idx := strings.IndexByte(order, unit)
			if idx <= lastIdx {
				return 0, false, false
			}
			lastIdx = idx
			total += float64(n) * mult[unit]
			seenAny = true
			i++
		}
		return total, seenAny, true
	}
	dateDays, dateSeen, ok := parseSection(datePart, "YMWD", map[byte]float64{
		'Y': 365, 'M': 30, 'W': 7, 'D': 1,
	})
	if !ok {
		return 0, false
	}
	timeDays, timeSeen, ok := parseSection(timePart, "HMS", map[byte]float64{
		'H': 1.0 / 24.0, 'M': 1.0 / 1440.0, 'S': 1.0 / 86400.0,
	})
	if !ok {
		return 0, false
	}
	total := dateDays + timeDays
	if (!dateSeen && !timeSeen) || total <= 0 {
		return 0, false
	}
	return total, true
}

func (g graph) defaultAppManagementPolicy(ctx context.Context, snap *Snapshot) error {
	type appCredRestriction struct {
		RestrictionType                     string `json:"restrictionType"`
		State                               string `json:"state"`
		MaxLifetime                         string `json:"maxLifetime"`
		RestrictForAppsCreatedAfterDateTime string `json:"restrictForAppsCreatedAfterDateTime"`
	}
	var resp struct {
		IsEnabled               *bool `json:"isEnabled"`
		ApplicationRestrictions *struct {
			PasswordCredentials *[]appCredRestriction `json:"passwordCredentials"`
			KeyCredentials      *[]appCredRestriction `json:"keyCredentials"`
		} `json:"applicationRestrictions"`
	}
	if err := g.get(ctx, "/v1.0/policies/defaultAppManagementPolicy", &resp); err != nil {
		return err
	}
	sum := AppManagementSummary{IsEnabled: resp.IsEnabled}
	if resp.ApplicationRestrictions != nil && resp.ApplicationRestrictions.PasswordCredentials != nil {
		sum.RestrictionsKnown = true
		for _, entry := range *resp.ApplicationRestrictions.PasswordCredentials {
			if rawDate := strings.TrimSpace(entry.RestrictForAppsCreatedAfterDateTime); rawDate != "" {
				cutoff, err := time.Parse(time.RFC3339Nano, rawDate)
				if err != nil {
					sum.PolicyUnclear = true
					if sum.UnclearReason == "" {
						sum.UnclearReason = "unrecognised restrictForAppsCreatedAfterDateTime"
					}
					continue
				}
				if cutoff.After(snap.SyncedAt) {
					continue
				}
			}
			rt := strings.ToLower(strings.TrimSpace(entry.RestrictionType))
			state := strings.ToLower(strings.TrimSpace(entry.State))
			switch rt {
			case "passwordaddition":
				switch state {
				case "enabled":
					sum.PasswordAdditionBlocked = true
				case "disabled":
				default:
					sum.PolicyUnclear = true
					if sum.UnclearReason == "" {
						sum.UnclearReason = "unrecognised passwordAddition state"
					}
				}
			case "passwordlifetime":
				switch state {
				case "enabled":
					days, ok := parseISO8601DurationDays(entry.MaxLifetime)
					if !ok {
						sum.PolicyUnclear = true
						if sum.UnclearReason == "" {
							sum.UnclearReason = "unrecognised maxLifetime duration"
						}
						continue
					}
					rounded := int(math.Ceil(days))
					if !sum.PasswordLifetimeCapped || rounded < sum.MaxPasswordLifetimeDays {
						sum.PasswordLifetimeCapped = true
						sum.MaxPasswordLifetime = strings.TrimSpace(entry.MaxLifetime)
						sum.MaxPasswordLifetimeDays = rounded
					}
				case "disabled":
				default:
					sum.PolicyUnclear = true
					if sum.UnclearReason == "" {
						sum.UnclearReason = "unrecognised passwordLifetime state"
					}
				}
			}
		}
	}
	if resp.ApplicationRestrictions != nil && resp.ApplicationRestrictions.KeyCredentials != nil {
		sum.KeyRestrictionsKnown = true
		for _, entry := range *resp.ApplicationRestrictions.KeyCredentials {
			if rawDate := strings.TrimSpace(entry.RestrictForAppsCreatedAfterDateTime); rawDate != "" {
				cutoff, err := time.Parse(time.RFC3339Nano, rawDate)
				if err != nil {
					sum.KeyPolicyUnclear = true
					if sum.KeyUnclearReason == "" {
						sum.KeyUnclearReason = "unrecognised restrictForAppsCreatedAfterDateTime"
					}
					continue
				}
				if cutoff.After(snap.SyncedAt) {
					continue
				}
			}
			rt := strings.ToLower(strings.TrimSpace(entry.RestrictionType))
			state := strings.ToLower(strings.TrimSpace(entry.State))
			if rt != "asymmetrickeylifetime" {
				continue
			}
			switch state {
			case "enabled":
				days, ok := parseISO8601DurationDays(entry.MaxLifetime)
				if !ok {
					sum.KeyPolicyUnclear = true
					if sum.KeyUnclearReason == "" {
						sum.KeyUnclearReason = "unrecognised maxLifetime duration"
					}
					continue
				}
				rounded := int(math.Ceil(days))
				if !sum.KeyLifetimeCapped || rounded < sum.MaxKeyLifetimeDays {
					sum.KeyLifetimeCapped = true
					sum.MaxKeyLifetime = strings.TrimSpace(entry.MaxLifetime)
					sum.MaxKeyLifetimeDays = rounded
				}
			case "disabled":
			default:
				sum.KeyPolicyUnclear = true
				if sum.KeyUnclearReason == "" {
					sum.KeyUnclearReason = "unrecognised asymmetricKeyLifetime state"
				}
			}
		}
	}
	snap.AppManagement = sum
	return nil
}

func parseDeviceMembership(odataType string) string {
	raw := strings.TrimPrefix(strings.TrimSpace(odataType), "#")
	switch strings.ToLower(raw) {
	case "":
		return ""
	case "microsoft.graph.nodeviceregistrationmembership":
		return "none"
	case "microsoft.graph.enumerateddeviceregistrationmembership":
		return "selected"
	case "microsoft.graph.alldeviceregistrationmembership":
		return "all"
	default:
		return raw
	}
}

func (g graph) deviceRegistrationPolicy(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		MultiFactorAuthConfiguration string `json:"multiFactorAuthConfiguration"`
		UserDeviceQuota              *int   `json:"userDeviceQuota"`
		LocalAdminPassword           *struct {
			IsEnabled *bool `json:"isEnabled"`
		} `json:"localAdminPassword"`
		AzureADJoin *struct {
			AllowedToJoin *struct {
				ODataType string `json:"@odata.type"`
			} `json:"allowedToJoin"`
			LocalAdmins *struct {
				RegisteringUsers *struct {
					ODataType string `json:"@odata.type"`
				} `json:"registeringUsers"`
			} `json:"localAdmins"`
		} `json:"azureADJoin"`
	}
	if err := g.get(ctx, "/v1.0/policies/deviceRegistrationPolicy", &resp); err != nil {
		return err
	}
	sum := DeviceRegistrationSummary{
		MultiFactorAuthConfiguration: strings.TrimSpace(resp.MultiFactorAuthConfiguration),
		UserDeviceQuota:              resp.UserDeviceQuota,
	}
	if resp.LocalAdminPassword != nil {
		sum.LocalAdminPasswordEnabled = resp.LocalAdminPassword.IsEnabled
	}
	if resp.AzureADJoin != nil {
		if resp.AzureADJoin.AllowedToJoin != nil {
			sum.AllowedToJoin = parseDeviceMembership(resp.AzureADJoin.AllowedToJoin.ODataType)
		}
		if resp.AzureADJoin.LocalAdmins != nil && resp.AzureADJoin.LocalAdmins.RegisteringUsers != nil {
			sum.RegisteringUsersLocalAdmin = parseDeviceMembership(resp.AzureADJoin.LocalAdmins.RegisteringUsers.ODataType)
		}
	}
	snap.DeviceRegistration = sum
	return nil
}

type authMethodFeatureConfig struct {
	State         string `json:"state"`
	IncludeTarget *struct {
		ID string `json:"id"`
	} `json:"includeTarget"`
	ExcludeTarget *struct {
		ID string `json:"id"`
	} `json:"excludeTarget"`
}

func judgeAuthFeatureAllUsers(cfg *authMethodFeatureConfig) *bool {
	if cfg == nil {
		return nil
	}
	switch strings.ToLower(strings.TrimSpace(cfg.State)) {
	case "disabled", "default":
		off := false
		return &off
	case "enabled":
		if cfg.IncludeTarget == nil || strings.TrimSpace(cfg.IncludeTarget.ID) == "" {
			return nil
		}
		allIncluded := strings.EqualFold(strings.TrimSpace(cfg.IncludeTarget.ID), "all_users")
		exclID := ""
		if cfg.ExcludeTarget != nil {
			exclID = strings.TrimSpace(cfg.ExcludeTarget.ID)
		}
		hasExclusion := exclID != "" && exclID != "00000000-0000-0000-0000-000000000000"
		ok := allIncluded && !hasExclusion
		return &ok
	default:
		return nil
	}
}

func (g graph) entraAuthMethodsPolicy(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		PolicyMigrationState    string `json:"policyMigrationState"`
		RegistrationEnforcement *struct {
			AuthenticationMethodsRegistrationCampaign *struct {
				State string `json:"state"`
			} `json:"authenticationMethodsRegistrationCampaign"`
		} `json:"registrationEnforcement"`
		SystemCredentialPreferences *struct {
			State          string `json:"state"`
			IncludeTargets *[]struct {
				ID         string `json:"id"`
				TargetType string `json:"targetType"`
			} `json:"includeTargets"`
			ExcludeTargets []struct {
				ID         string `json:"id"`
				TargetType string `json:"targetType"`
			} `json:"excludeTargets"`
		} `json:"systemCredentialPreferences"`
		AuthenticationMethodConfigurations []struct {
			ID             string `json:"id"`
			State          string `json:"state"`
			IncludeTargets *[]struct {
				ID         string `json:"id"`
				TargetType string `json:"targetType"`
			} `json:"includeTargets"`
			ExcludeTargets []struct {
				ID         string `json:"id"`
				TargetType string `json:"targetType"`
			} `json:"excludeTargets"`
			FeatureSettings *struct {
				DisplayAppInformationRequiredState      *authMethodFeatureConfig `json:"displayAppInformationRequiredState"`
				DisplayLocationInformationRequiredState *authMethodFeatureConfig `json:"displayLocationInformationRequiredState"`
			} `json:"featureSettings"`
			AllowExternalIdToUseEmailOtp string `json:"allowExternalIdToUseEmailOtp"`
			IsUsableOnce                 *bool  `json:"isUsableOnce"`
			MaximumLifetimeInMinutes     *int   `json:"maximumLifetimeInMinutes"`
		} `json:"authenticationMethodConfigurations"`
	}
	if err := g.get(ctx, "/v1.0/policies/authenticationMethodsPolicy", &resp); err != nil {
		return err
	}
	sum := AuthMethodsSummary{
		ConfiguredMethodsFound: len(resp.AuthenticationMethodConfigurations),
		PolicyMigrationState:   strings.TrimSpace(resp.PolicyMigrationState),
	}
	if resp.RegistrationEnforcement != nil && resp.RegistrationEnforcement.AuthenticationMethodsRegistrationCampaign != nil {
		sum.RegistrationCampaignState = strings.TrimSpace(resp.RegistrationEnforcement.AuthenticationMethodsRegistrationCampaign.State)
	}
	if sp := resp.SystemCredentialPreferences; sp != nil {
		sum.SystemPreferredState = strings.TrimSpace(sp.State)
		if strings.EqualFold(sum.SystemPreferredState, "enabled") && sp.IncludeTargets != nil {
			allUsersIncluded := false
			for _, t := range *sp.IncludeTargets {
				if strings.EqualFold(strings.TrimSpace(t.ID), "all_users") {
					allUsersIncluded = true
					break
				}
			}
			allUsersExcluded := false
			excludedGroups := 0
			for _, t := range sp.ExcludeTargets {
				tid := strings.TrimSpace(t.ID)
				if tid == "" || tid == "00000000-0000-0000-0000-000000000000" {
					continue
				}
				if strings.EqualFold(tid, "all_users") {
					allUsersExcluded = true
					continue
				}
				excludedGroups++
			}
			allUsers := allUsersIncluded && !allUsersExcluded && excludedGroups == 0
			sum.SystemPreferredAllUsers = &allUsers
			sum.SystemPreferredExcludedGroups = excludedGroups
		}
	}
	for _, cfg := range resp.AuthenticationMethodConfigurations {
		id := strings.ToLower(strings.TrimSpace(cfg.ID))
		if id == "microsoftauthenticator" {
			sum.AuthenticatorState = strings.TrimSpace(cfg.State)
			if cfg.FeatureSettings != nil {
				sum.AuthenticatorAppContext = judgeAuthFeatureAllUsers(cfg.FeatureSettings.DisplayAppInformationRequiredState)
				sum.AuthenticatorLocationContext = judgeAuthFeatureAllUsers(cfg.FeatureSettings.DisplayLocationInformationRequiredState)
			}
			continue
		}
		if id == "fido2" {
			sum.Fido2State = strings.TrimSpace(cfg.State)
			continue
		}
		if id == "email" {
			sum.EmailOTPState = strings.TrimSpace(cfg.State)
			sum.EmailOTPExternalState = strings.TrimSpace(cfg.AllowExternalIdToUseEmailOtp)
			continue
		}
		if id == "temporaryaccesspass" {
			sum.TAPState = strings.TrimSpace(cfg.State)
			sum.TAPUsableOnce = cfg.IsUsableOnce
			sum.TAPMaxLifetimeMinutes = cfg.MaximumLifetimeInMinutes
			continue
		}
		if id != "sms" && id != "voice" {
			continue
		}
		var enabledAll bool
		excludedGroups := 0
		switch strings.ToLower(strings.TrimSpace(cfg.State)) {
		case "enabled":
			if cfg.IncludeTargets == nil {
				// Without includeTargets we cannot tell whether all_users is enabled.
				continue
			}
			allUsersIncluded := false
			for _, t := range *cfg.IncludeTargets {
				if strings.EqualFold(strings.TrimSpace(t.ID), "all_users") {
					allUsersIncluded = true
					break
				}
			}
			allUsersExcluded := false
			for _, t := range cfg.ExcludeTargets {
				if strings.EqualFold(strings.TrimSpace(t.ID), "all_users") {
					allUsersExcluded = true
					continue
				}
				excludedGroups++
			}
			enabledAll = allUsersIncluded && !allUsersExcluded
		case "disabled":
			enabledAll = false
		default:
			// Missing or unrecognised state must stay nil (not_assessed), never false.
			continue
		}
		switch id {
		case "sms":
			sum.SMSEnabledAllUsers = &enabledAll
			sum.SMSExcludedGroups = excludedGroups
			if enabledAll {
				sum.WeakMethodsAllUsers = append(sum.WeakMethodsAllUsers, "Sms")
			}
		case "voice":
			sum.VoiceEnabledAllUsers = &enabledAll
			sum.VoiceExcludedGroups = excludedGroups
			if enabledAll {
				sum.WeakMethodsAllUsers = append(sum.WeakMethodsAllUsers, "Voice")
			}
		}
	}
	snap.AuthMethods = sum
	return nil
}

type defenderMachine struct {
	ID               string `json:"id"`
	OnboardingStatus string `json:"onboardingStatus"`
	HealthStatus     string `json:"healthStatus"`
}

func (g graph) defenderSensors(ctx context.Context, base string, snap *Snapshot) error {
	machines, err := getDefenderList[defenderMachine](ctx, g, base+"/api/machines")
	if err != nil {
		return err
	}
	onboarded, impaired, inactive, unknown, unknownOnboarding := 0, 0, 0, 0, 0
	for _, m := range machines {
		switch strings.ToLower(strings.TrimSpace(m.OnboardingStatus)) {
		case "onboarded":
			onboarded++
			switch strings.ToLower(strings.TrimSpace(m.HealthStatus)) {
			case "active":
				// Healthy sensor.
			case "inactive":
				inactive++
			case "impairedcommunication", "nosensordata", "nosensordataimpairedcommunication":
				impaired++
			default:
				unknown++
			}
		case "canbeonboarded", "unsupported", "insufficientinfo":
			continue
		default:
			unknownOnboarding++
		}
	}
	snap.Defender.OnboardedDevices = onboarded
	snap.Defender.ImpairedSensors = impaired
	snap.Defender.InactiveSensors = inactive
	snap.Defender.UnknownSensors = unknown
	snap.Defender.UnknownOnboardingDevices = unknownOnboarding
	return nil
}

type defenderAlert struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
}

func (g graph) defenderAlerts(ctx context.Context, base string, snap *Snapshot) error {
	alerts, err := getDefenderList[defenderAlert](ctx, g, base+"/api/alerts")
	if err != nil {
		return err
	}
	active, unknownSeverity := 0, 0
	for _, a := range alerts {
		if strings.EqualFold(strings.TrimSpace(a.Status), "resolved") {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(a.Severity)) {
		case "high", "critical":
			active++
		case "informational", "low", "medium":
			// Known lower-severity alert.
		default:
			unknownSeverity++
		}
	}
	snap.Defender.ActiveAlerts = active
	snap.Defender.UnknownSeverityAlerts = unknownSeverity
	return nil
}

const maxActiveIncidents = 25

type graphSecurityIncident struct {
	ID              string `json:"id"`
	DisplayName     string `json:"displayName"`
	Severity        string `json:"severity"`
	Status          string `json:"status"`
	CreatedDateTime string `json:"createdDateTime"`
}

func (g graph) securityIncidents(ctx context.Context, snap *Snapshot) error {
	next := "/v1.0/security/incidents?$filter=status%20ne%20'resolved'%20and%20status%20ne%20'redirected'&$top=50"
	seen := map[string]bool{}
	var all []graphSecurityIncident
	for range maxPages {
		var page struct {
			Value    *[]graphSecurityIncident `json:"value"`
			NextLink string                   `json:"@odata.nextLink"`
		}
		if err := g.get(ctx, next, &page); err != nil {
			return err
		}
		if page.Value == nil {
			return errors.New("Microsoft Graph security incidents response did not include a value list")
		}
		for _, inc := range *page.Value {
			if id := strings.ToLower(strings.TrimSpace(inc.ID)); id != "" {
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			all = append(all, inc)
		}
		if page.NextLink == "" {
			snap.SecurityIncidents = buildSecurityIncidentsSummary(all)
			return nil
		}
		if !g.c.trustedLink(page.NextLink) {
			return errors.New("Microsoft Graph returned a next page on a different host")
		}
		next = page.NextLink
	}
	return fmt.Errorf("stopped after %d pages", maxPages)
}

func buildSecurityIncidentsSummary(all []graphSecurityIncident) SecurityIncidentsSummary {
	sum := SecurityIncidentsSummary{ActiveIncidents: []SecurityIncidentRecord{}}
	var activeHigh []SecurityIncidentRecord
	for _, inc := range all {
		status := strings.ToLower(strings.TrimSpace(inc.Status))
		switch status {
		case "resolved", "redirected":
			continue
		case "active", "inprogress", "awaitingaction":
		default:
			sum.UnknownStatusCount++
			continue
		}
		sev := strings.ToLower(strings.TrimSpace(inc.Severity))
		switch sev {
		case "high", "critical":
			sum.ActiveHighCount++
			name := strings.TrimSpace(inc.DisplayName)
			if name == "" {
				name = strings.TrimSpace(inc.ID)
			}
			activeHigh = append(activeHigh, SecurityIncidentRecord{
				ID:              strings.TrimSpace(inc.ID),
				DisplayName:     name,
				Severity:        sev,
				Status:          strings.TrimSpace(inc.Status),
				CreatedDateTime: strings.TrimSpace(inc.CreatedDateTime),
			})
		case "medium":
			sum.ActiveMediumCount++
		case "low", "informational":
			sum.ActiveLowInfoCount++
		default:
			sum.UnknownSeverityCount++
		}
	}
	slices.SortFunc(activeHigh, func(a, b SecurityIncidentRecord) int {
		rank := func(s string) int {
			if s == "critical" {
				return 0
			}
			return 1
		}
		if ra, rb := rank(a.Severity), rank(b.Severity); ra != rb {
			return ra - rb
		}
		if a.CreatedDateTime != b.CreatedDateTime {
			return strings.Compare(b.CreatedDateTime, a.CreatedDateTime)
		}
		return strings.Compare(a.DisplayName, b.DisplayName)
	})
	if len(activeHigh) > maxActiveIncidents {
		activeHigh = activeHigh[:maxActiveIncidents]
	}
	if activeHigh != nil {
		sum.ActiveIncidents = activeHigh
	}
	return sum
}

const maxRiskyUsers = 25

type graphRiskyUser struct {
	ID                      string `json:"id"`
	UserPrincipalName       string `json:"userPrincipalName"`
	UserDisplayName         string `json:"userDisplayName"`
	RiskLevel               string `json:"riskLevel"`
	RiskState               string `json:"riskState"`
	RiskDetail              string `json:"riskDetail"`
	RiskLastUpdatedDateTime string `json:"riskLastUpdatedDateTime"`
}

func (g graph) riskyUsers(ctx context.Context, snap *Snapshot) error {
	next := "/v1.0/identityProtection/riskyUsers?$filter=riskState%20eq%20'atRisk'%20or%20riskState%20eq%20'confirmedCompromised'&$top=50"
	seen := map[string]bool{}
	var all []graphRiskyUser
	for range maxPages {
		var page struct {
			Value    *[]graphRiskyUser `json:"value"`
			NextLink string            `json:"@odata.nextLink"`
		}
		if err := g.get(ctx, next, &page); err != nil {
			return err
		}
		if page.Value == nil {
			return errors.New("Microsoft Graph risky users response did not include a value list")
		}
		for _, u := range *page.Value {
			if id := strings.ToLower(strings.TrimSpace(u.ID)); id != "" {
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			all = append(all, u)
		}
		if page.NextLink == "" {
			snap.RiskyUsers = buildRiskyUsersSummary(all)
			return nil
		}
		if !g.c.trustedLink(page.NextLink) {
			return errors.New("Microsoft Graph returned a next page on a different host")
		}
		next = page.NextLink
	}
	return fmt.Errorf("stopped after %d pages", maxPages)
}

func buildRiskyUsersSummary(all []graphRiskyUser) RiskyUsersSummary {
	sum := RiskyUsersSummary{Users: []RiskyUserRecord{}}
	var flagged []RiskyUserRecord
	labelFor := func(u graphRiskyUser) string {
		if v := strings.TrimSpace(u.UserPrincipalName); v != "" {
			return v
		}
		if v := strings.TrimSpace(u.UserDisplayName); v != "" {
			return v
		}
		return strings.TrimSpace(u.ID)
	}
	for _, u := range all {
		state := strings.ToLower(strings.TrimSpace(u.RiskState))
		switch state {
		case "none", "confirmedsafe", "remediated", "dismissed":
			continue
		case "confirmedcompromised":
			sum.ConfirmedCompromisedCount++
			flagged = append(flagged, RiskyUserRecord{
				ID:                      strings.TrimSpace(u.ID),
				UserPrincipalName:       labelFor(u),
				UserDisplayName:         strings.TrimSpace(u.UserDisplayName),
				RiskLevel:               strings.ToLower(strings.TrimSpace(u.RiskLevel)),
				RiskState:               strings.TrimSpace(u.RiskState),
				RiskDetail:              strings.TrimSpace(u.RiskDetail),
				RiskLastUpdatedDateTime: strings.TrimSpace(u.RiskLastUpdatedDateTime),
			})
		case "atrisk":
			switch level := strings.ToLower(strings.TrimSpace(u.RiskLevel)); level {
			case "high":
				sum.HighRiskCount++
				flagged = append(flagged, RiskyUserRecord{
					ID:                      strings.TrimSpace(u.ID),
					UserPrincipalName:       labelFor(u),
					UserDisplayName:         strings.TrimSpace(u.UserDisplayName),
					RiskLevel:               level,
					RiskState:               strings.TrimSpace(u.RiskState),
					RiskDetail:              strings.TrimSpace(u.RiskDetail),
					RiskLastUpdatedDateTime: strings.TrimSpace(u.RiskLastUpdatedDateTime),
				})
			case "medium":
				sum.MediumRiskCount++
			case "low", "none":
				sum.LowRiskCount++
			default:
				sum.UnknownRiskCount++
			}
		default:
			sum.UnknownStateCount++
		}
	}
	slices.SortFunc(flagged, func(a, b RiskyUserRecord) int {
		rank := func(s string) int {
			if strings.EqualFold(s, "confirmedCompromised") {
				return 0
			}
			return 1
		}
		if ra, rb := rank(a.RiskState), rank(b.RiskState); ra != rb {
			return ra - rb
		}
		if a.RiskLastUpdatedDateTime != b.RiskLastUpdatedDateTime {
			return strings.Compare(b.RiskLastUpdatedDateTime, a.RiskLastUpdatedDateTime)
		}
		return strings.Compare(a.UserPrincipalName, b.UserPrincipalName)
	})
	if len(flagged) > maxRiskyUsers {
		flagged = flagged[:maxRiskyUsers]
	}
	if flagged != nil {
		sum.Users = flagged
	}
	return sum
}

const maxRiskyWorkloads = 25

type graphRiskyWorkload struct {
	ID                      string `json:"id"`
	AppID                   string `json:"appId"`
	DisplayName             string `json:"displayName"`
	ServicePrincipalType    string `json:"servicePrincipalType"`
	RiskLevel               string `json:"riskLevel"`
	RiskState               string `json:"riskState"`
	RiskDetail              string `json:"riskDetail"`
	RiskLastUpdatedDateTime string `json:"riskLastUpdatedDateTime"`
}

func (g graph) riskyWorkloads(ctx context.Context, snap *Snapshot) error {
	next := "/v1.0/identityProtection/riskyServicePrincipals?$filter=riskState%20eq%20'atRisk'%20or%20riskState%20eq%20'confirmedCompromised'&$top=50"
	seen := map[string]bool{}
	var all []graphRiskyWorkload
	for range maxPages {
		var page struct {
			Value    *[]graphRiskyWorkload `json:"value"`
			NextLink string                `json:"@odata.nextLink"`
		}
		if err := g.get(ctx, next, &page); err != nil {
			return err
		}
		if page.Value == nil {
			return errors.New("Microsoft Graph risky service principals response did not include a value list")
		}
		for _, w := range *page.Value {
			if id := strings.ToLower(strings.TrimSpace(w.ID)); id != "" {
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			all = append(all, w)
		}
		if page.NextLink == "" {
			snap.RiskyWorkloads = buildRiskyWorkloadsSummary(all)
			return nil
		}
		if !g.c.trustedLink(page.NextLink) {
			return errors.New("Microsoft Graph returned a next page on a different host")
		}
		next = page.NextLink
	}
	return fmt.Errorf("stopped after %d pages", maxPages)
}

func buildRiskyWorkloadsSummary(all []graphRiskyWorkload) RiskyWorkloadsSummary {
	sum := RiskyWorkloadsSummary{Workloads: []RiskyWorkloadRecord{}}
	var flagged []RiskyWorkloadRecord
	labelFor := func(w graphRiskyWorkload) string {
		if v := strings.TrimSpace(w.DisplayName); v != "" {
			return v
		}
		if v := strings.TrimSpace(w.AppID); v != "" {
			return v
		}
		return strings.TrimSpace(w.ID)
	}
	for _, w := range all {
		state := strings.ToLower(strings.TrimSpace(w.RiskState))
		switch state {
		case "none", "confirmedsafe", "remediated", "dismissed":
			continue
		case "confirmedcompromised":
			sum.ConfirmedCompromisedCount++
			flagged = append(flagged, RiskyWorkloadRecord{
				ID:                      strings.TrimSpace(w.ID),
				AppID:                   strings.TrimSpace(w.AppID),
				DisplayName:             labelFor(w),
				ServicePrincipalType:    strings.TrimSpace(w.ServicePrincipalType),
				RiskLevel:               strings.ToLower(strings.TrimSpace(w.RiskLevel)),
				RiskState:               strings.TrimSpace(w.RiskState),
				RiskDetail:              strings.TrimSpace(w.RiskDetail),
				RiskLastUpdatedDateTime: strings.TrimSpace(w.RiskLastUpdatedDateTime),
			})
		case "atrisk":
			switch level := strings.ToLower(strings.TrimSpace(w.RiskLevel)); level {
			case "high":
				sum.HighRiskCount++
				flagged = append(flagged, RiskyWorkloadRecord{
					ID:                      strings.TrimSpace(w.ID),
					AppID:                   strings.TrimSpace(w.AppID),
					DisplayName:             labelFor(w),
					ServicePrincipalType:    strings.TrimSpace(w.ServicePrincipalType),
					RiskLevel:               level,
					RiskState:               strings.TrimSpace(w.RiskState),
					RiskDetail:              strings.TrimSpace(w.RiskDetail),
					RiskLastUpdatedDateTime: strings.TrimSpace(w.RiskLastUpdatedDateTime),
				})
			case "medium":
				sum.MediumRiskCount++
			case "low", "none":
				sum.LowRiskCount++
			default:
				sum.UnknownRiskCount++
			}
		default:
			sum.UnknownStateCount++
		}
	}
	slices.SortFunc(flagged, func(a, b RiskyWorkloadRecord) int {
		rank := func(s string) int {
			if strings.EqualFold(s, "confirmedCompromised") {
				return 0
			}
			return 1
		}
		if ra, rb := rank(a.RiskState), rank(b.RiskState); ra != rb {
			return ra - rb
		}
		if a.RiskLastUpdatedDateTime != b.RiskLastUpdatedDateTime {
			return strings.Compare(b.RiskLastUpdatedDateTime, a.RiskLastUpdatedDateTime)
		}
		return strings.Compare(a.DisplayName, b.DisplayName)
	})
	if len(flagged) > maxRiskyWorkloads {
		flagged = flagged[:maxRiskyWorkloads]
	}
	if flagged != nil {
		sum.Workloads = flagged
	}
	return sum
}

type graphTokenLifetimePolicy struct {
	ID                    string   `json:"id"`
	DisplayName           string   `json:"displayName"`
	IsOrganizationDefault *bool    `json:"isOrganizationDefault"`
	Definition            []string `json:"definition"`
}

func (g graph) tokenLifetimePolicies(ctx context.Context, snap *Snapshot) error {
	next := "/v1.0/policies/tokenLifetimePolicies"
	seen := map[string]bool{}
	var all []graphTokenLifetimePolicy
	for range maxPages {
		var page struct {
			Value    *[]graphTokenLifetimePolicy `json:"value"`
			NextLink string                      `json:"@odata.nextLink"`
		}
		if err := g.get(ctx, next, &page); err != nil {
			return err
		}
		if page.Value == nil {
			return errors.New("Microsoft Graph token lifetime policies response did not include a value list")
		}
		for _, p := range *page.Value {
			if id := strings.ToLower(strings.TrimSpace(p.ID)); id != "" {
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			all = append(all, p)
		}
		if page.NextLink == "" {
			snap.TokenPolicies = buildTokenPoliciesSummary(all)
			return nil
		}
		if !g.c.trustedLink(page.NextLink) {
			return errors.New("Microsoft Graph returned a next page on a different host")
		}
		next = page.NextLink
	}
	return fmt.Errorf("stopped after %d pages", maxPages)
}

func buildTokenPoliciesSummary(all []graphTokenLifetimePolicy) TokenPoliciesSummary {
	sum := TokenPoliciesSummary{
		TotalPolicies:     len(all),
		LongLivedPolicies: []string{},
		UnknownPolicies:   []string{},
	}
	for _, p := range all {
		label := strings.TrimSpace(p.DisplayName)
		if label == "" {
			label = strings.TrimSpace(p.ID)
		}
		if label == "" {
			label = "unnamed policy"
		}
		if p.IsOrganizationDefault != nil && *p.IsOrganizationDefault {
			label += " (org default)"
		}
		if len(p.Definition) == 0 {
			if !slices.Contains(sum.UnknownPolicies, label) {
				sum.UnknownPolicies = append(sum.UnknownPolicies, label)
			}
			continue
		}
		policyUnknown := false
		for _, raw := range p.Definition {
			var def struct {
				TokenLifetimePolicy *struct {
					AccessTokenLifetime *string `json:"AccessTokenLifetime"`
				} `json:"TokenLifetimePolicy"`
			}
			if err := json.Unmarshal([]byte(raw), &def); err != nil || def.TokenLifetimePolicy == nil {
				if !policyUnknown && !slices.Contains(sum.UnknownPolicies, label) {
					sum.UnknownPolicies = append(sum.UnknownPolicies, label)
				}
				policyUnknown = true
				continue
			}
			if def.TokenLifetimePolicy.AccessTokenLifetime == nil {
				continue
			}
			rawLife := strings.TrimSpace(*def.TokenLifetimePolicy.AccessTokenLifetime)
			if rawLife == "" {
				continue
			}
			mins, ok := parseDotNetTimeSpanMinutes(rawLife)
			if !ok {
				if !policyUnknown && !slices.Contains(sum.UnknownPolicies, label) {
					sum.UnknownPolicies = append(sum.UnknownPolicies, label)
				}
				policyUnknown = true
				continue
			}
			if mins > 60.0 {
				entry := fmt.Sprintf("%s (%s)", label, rawLife)
				if !slices.Contains(sum.LongLivedPolicies, entry) {
					sum.LongLivedPolicies = append(sum.LongLivedPolicies, entry)
				}
			}
		}
	}
	slices.Sort(sum.LongLivedPolicies)
	slices.Sort(sum.UnknownPolicies)
	return sum
}

func (g graph) activityBasedTimeoutPolicies(ctx context.Context, snap *Snapshot) error {
	next := "/v1.0/policies/activityBasedTimeoutPolicies"
	seen := map[string]bool{}
	var all []graphTokenLifetimePolicy
	for range maxPages {
		var page struct {
			Value    *[]graphTokenLifetimePolicy `json:"value"`
			NextLink string                      `json:"@odata.nextLink"`
		}
		if err := g.get(ctx, next, &page); err != nil {
			return err
		}
		if page.Value == nil {
			return errors.New("Microsoft Graph activity-based timeout policies response did not include a value list")
		}
		for _, p := range *page.Value {
			if id := strings.ToLower(strings.TrimSpace(p.ID)); id != "" {
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			all = append(all, p)
		}
		if page.NextLink == "" {
			snap.IdleTimeout = summarizeIdleTimeoutPolicies(all)
			return nil
		}
		if !g.c.trustedLink(page.NextLink) {
			return errors.New("Microsoft Graph returned a next page on a different host")
		}
		next = page.NextLink
	}
	return fmt.Errorf("stopped after %d pages", maxPages)
}

func summarizeIdleTimeoutPolicies(list []graphTokenLifetimePolicy) IdleTimeoutSummary {
	sum := IdleTimeoutSummary{
		TotalPolicies:   len(list),
		UnknownPolicies: []string{},
	}
	addUnknown := func(label string) {
		if !slices.Contains(sum.UnknownPolicies, label) {
			sum.UnknownPolicies = append(sum.UnknownPolicies, label)
		}
	}
	for _, p := range list {
		if p.IsOrganizationDefault == nil || !*p.IsOrganizationDefault {
			continue
		}
		label := strings.TrimSpace(p.DisplayName)
		if label == "" {
			label = strings.TrimSpace(p.ID)
		}
		if label == "" {
			label = "unnamed policy"
		}
		if len(p.Definition) == 0 {
			addUnknown(label)
			continue
		}
		for _, raw := range p.Definition {
			var def struct {
				ActivityBasedTimeoutPolicy *struct {
					ApplicationPolicies []struct {
						ApplicationID         string `json:"ApplicationId"`
						WebSessionIdleTimeout string `json:"WebSessionIdleTimeout"`
					} `json:"ApplicationPolicies"`
				} `json:"ActivityBasedTimeoutPolicy"`
			}
			if err := json.Unmarshal([]byte(raw), &def); err != nil || def.ActivityBasedTimeoutPolicy == nil {
				addUnknown(label)
				continue
			}
			for _, ap := range def.ActivityBasedTimeoutPolicy.ApplicationPolicies {
				if !strings.EqualFold(strings.TrimSpace(ap.ApplicationID), "default") {
					continue
				}
				rawTimeout := strings.TrimSpace(ap.WebSessionIdleTimeout)
				mins, ok := parseDotNetTimeSpanMinutes(rawTimeout)
				if !ok || mins <= 0 {
					addUnknown(label)
					continue
				}
				rounded := int(math.Ceil(mins))
				if sum.DefaultTimeoutMinutes == nil || rounded > *sum.DefaultTimeoutMinutes {
					sum.DefaultTimeoutMinutes = &rounded
					sum.DefaultTimeoutRaw = rawTimeout
				}
			}
		}
	}
	slices.Sort(sum.UnknownPolicies)
	return sum
}

// parseDotNetTimeSpanMinutes parses a non-negative .NET TimeSpan string in the forms
// "d" or "[d.]hh:mm:ss[.fffffff]" and returns its duration in minutes.
func parseDotNetTimeSpanMinutes(raw string) (float64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		return 0, false
	}
	if !strings.Contains(s, ":") {
		days, err := strconv.Atoi(s)
		if err != nil || days < 0 {
			return 0, false
		}
		return float64(days) * 1440.0, true
	}
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return 0, false
	}
	dayHour, minStr, secFrac := parts[0], parts[1], parts[2]
	if dayHour == "" || minStr == "" || secFrac == "" {
		return 0, false
	}
	days, hours := 0, 0
	if dayStr, hourStr, hasDot := strings.Cut(dayHour, "."); hasDot {
		if strings.Contains(hourStr, ".") || dayStr == "" || hourStr == "" {
			return 0, false
		}
		d, err := strconv.Atoi(dayStr)
		if err != nil || d < 0 {
			return 0, false
		}
		h, err := strconv.Atoi(hourStr)
		if err != nil || h < 0 || h > 23 {
			return 0, false
		}
		days, hours = d, h
	} else {
		h, err := strconv.Atoi(dayHour)
		if err != nil || h < 0 || h > 23 {
			return 0, false
		}
		hours = h
	}
	mins, err := strconv.Atoi(minStr)
	if err != nil || mins < 0 || mins > 59 {
		return 0, false
	}
	secs := 0
	fracSec := 0.0
	if secStr, fracStr, hasFrac := strings.Cut(secFrac, "."); hasFrac {
		if secStr == "" || fracStr == "" || strings.Contains(fracStr, ".") {
			return 0, false
		}
		for i := range len(fracStr) {
			if fracStr[i] < '0' || fracStr[i] > '9' {
				return 0, false
			}
		}
		sc, err := strconv.Atoi(secStr)
		if err != nil || sc < 0 || sc > 59 {
			return 0, false
		}
		f, err := strconv.ParseFloat("0."+fracStr, 64)
		if err != nil {
			return 0, false
		}
		secs, fracSec = sc, f
	} else {
		sc, err := strconv.Atoi(secFrac)
		if err != nil || sc < 0 || sc > 59 {
			return 0, false
		}
		secs = sc
	}
	return float64(days*1440+hours*60+mins) + (float64(secs)+fracSec)/60.0, true
}

func (g graph) authenticationFlowsPolicy(ctx context.Context, snap *Snapshot) error {
	var resp struct {
		SelfServiceSignUp *struct {
			IsEnabled *bool `json:"isEnabled"`
		} `json:"selfServiceSignUp"`
	}
	if err := g.get(ctx, "/v1.0/policies/authenticationFlowsPolicy", &resp); err != nil {
		return err
	}
	if resp.SelfServiceSignUp != nil && resp.SelfServiceSignUp.IsEnabled != nil {
		v := *resp.SelfServiceSignUp.IsEnabled
		snap.AuthFlows.SelfServiceSignUpEnabled = &v
	}
	return nil
}

type graphCrossTenantPartner struct {
	TenantID     string `json:"tenantId"`
	InboundTrust *struct {
		IsMfaAccepted                       *bool `json:"isMfaAccepted"`
		IsCompliantDeviceAccepted           *bool `json:"isCompliantDeviceAccepted"`
		IsHybridAzureADJoinedDeviceAccepted *bool `json:"isHybridAzureADJoinedDeviceAccepted"`
		IsCompliantNetworkAccepted          *bool `json:"isCompliantNetworkAccepted"`
	} `json:"inboundTrust"`
	AutomaticUserConsentSettings *struct {
		InboundAllowed *bool `json:"inboundAllowed"`
	} `json:"automaticUserConsentSettings"`
}

func (g graph) crossTenantAccessPartners(ctx context.Context, snap *Snapshot) error {
	next := "/v1.0/policies/crossTenantAccessPolicy/partners"
	seen := map[string]bool{}
	var all []graphCrossTenantPartner
	for range maxPages {
		var page struct {
			Value    *[]graphCrossTenantPartner `json:"value"`
			NextLink string                     `json:"@odata.nextLink"`
		}
		if err := g.get(ctx, next, &page); err != nil {
			return err
		}
		if page.Value == nil {
			return errors.New("Microsoft Graph cross-tenant partner policies response did not include a value list")
		}
		for _, p := range *page.Value {
			if id := strings.ToLower(strings.TrimSpace(p.TenantID)); id != "" {
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			all = append(all, p)
		}
		if page.NextLink == "" {
			snap.CrossTenantPartners = buildCrossTenantPartnersSummary(all)
			return nil
		}
		if !g.c.trustedLink(page.NextLink) {
			return errors.New("Microsoft Graph returned a next page on a different host")
		}
		next = page.NextLink
	}
	return fmt.Errorf("stopped after %d pages", maxPages)
}

func buildCrossTenantPartnersSummary(all []graphCrossTenantPartner) CrossTenantPartnersSummary {
	sum := CrossTenantPartnersSummary{
		TotalPartners:        len(all),
		InboundTrustPartners: []string{},
		AutoConsentPartners:  []string{},
	}
	for _, p := range all {
		label := strings.TrimSpace(p.TenantID)
		if label == "" {
			label = "unnamed partner"
		}
		if p.InboundTrust != nil {
			var claims []string
			if p.InboundTrust.IsMfaAccepted != nil && *p.InboundTrust.IsMfaAccepted {
				claims = append(claims, "MFA")
			}
			if p.InboundTrust.IsCompliantDeviceAccepted != nil && *p.InboundTrust.IsCompliantDeviceAccepted {
				claims = append(claims, "compliant device")
			}
			if p.InboundTrust.IsHybridAzureADJoinedDeviceAccepted != nil && *p.InboundTrust.IsHybridAzureADJoinedDeviceAccepted {
				claims = append(claims, "hybrid joined device")
			}
			if p.InboundTrust.IsCompliantNetworkAccepted != nil && *p.InboundTrust.IsCompliantNetworkAccepted {
				claims = append(claims, "compliant network")
			}
			if len(claims) > 0 {
				entry := fmt.Sprintf("%s (%s)", label, strings.Join(claims, ", "))
				if !slices.Contains(sum.InboundTrustPartners, entry) {
					sum.InboundTrustPartners = append(sum.InboundTrustPartners, entry)
				}
			}
		}
		if p.AutomaticUserConsentSettings != nil && p.AutomaticUserConsentSettings.InboundAllowed != nil && *p.AutomaticUserConsentSettings.InboundAllowed {
			if !slices.Contains(sum.AutoConsentPartners, label) {
				sum.AutoConsentPartners = append(sum.AutoConsentPartners, label)
			}
		}
	}
	slices.Sort(sum.InboundTrustPartners)
	slices.Sort(sum.AutoConsentPartners)
	return sum
}

// getDefenderList reads all pages from a Defender for Endpoint collection endpoint using $top/$skip
// or @odata.nextLink. A missing or null "value" array returns an error so unreadable payloads are
// never reported as empty clean results.
func getDefenderList[T any](ctx context.Context, g graph, endpoint string) ([]T, error) {
	var all []T
	seen := map[string]bool{}
	skip := 0
	next := ""
	for range maxPages {
		target := next
		if target == "" {
			target = fmt.Sprintf("%s?$top=%d&$skip=%d", endpoint, defenderListPage, skip)
		}
		var page struct {
			Value    *[]T   `json:"value"`
			NextLink string `json:"@odata.nextLink"`
		}
		if err := g.get(ctx, target, &page); err != nil {
			return nil, err
		}
		if page.Value == nil {
			return nil, errors.New("Defender response did not include a value list")
		}
		rows := *page.Value
		if len(rows) == 0 {
			return all, nil
		}
		fresh := 0
		for _, row := range rows {
			id := itemID(row)
			if id != "" {
				if seen[id] {
					continue
				}
				seen[id] = true
			}
			all = append(all, row)
			fresh++
		}
		if fresh == 0 {
			return all, nil
		}
		if page.NextLink != "" {
			if !g.c.trustedLink(page.NextLink) {
				return nil, errors.New("Defender returned a next page on a different host")
			}
			next = page.NextLink
			continue
		}
		if len(rows) < defenderListPage {
			return all, nil
		}
		next = ""
		skip += len(rows)
	}
	return nil, fmt.Errorf("stopped after %d pages", maxPages)
}

func itemID(v any) string {
	switch x := v.(type) {
	case defenderMachine:
		return x.ID
	case defenderAlert:
		return x.ID
	default:
		return ""
	}
}

func evaluateDeepFindings(s *Snapshot) []M365Finding {
	var findings []M365Finding
	notAssessed := func(area string, f M365Finding) M365Finding {
		f.Status = "not_assessed"
		f.CurrentValue = s.Coverage[area].Detail
		if f.CurrentValue == "" {
			f.CurrentValue = "This area has not been read yet."
		}
		f.Remediation = "Grant the missing permission or fix the connection, then sync again."
		if s.Mode == ModeLive && s.Rules != JudgingRules && s.Coverage[area].Detail == judgedBefore {
			f.Remediation = "Numbat does this by itself. To do it now, read Microsoft 365 again."
		}
		return f
	}
	addWithState := func(area string, status, current string, f M365Finding) {
		if s.Coverage[area].Status != AreaOK {
			findings = append(findings, notAssessed(area, f))
			return
		}
		f.Status = status
		f.CurrentValue = current
		findings = append(findings, f)
	}

	// 1a. Standard users registering Entra ID applications.
	appReg := M365Finding{
		CheckID:     "M365-ENTRA-USER-APP-REG",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Stop standard users from registering Entra ID apps",
		Remediation: "In Microsoft Entra admin centre, under User settings, set Users can register applications to No.",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges", "CIS M365"},
	}
	switch {
	case s.Coverage[AreaEntraPolicies].Status != AreaOK:
		findings = append(findings, notAssessed(AreaEntraPolicies, appReg))
	case s.EntraPolicy.AllowedToCreateApps == nil:
		appReg.Status = "not_assessed"
		appReg.CurrentValue = "Microsoft Graph did not return allowedToCreateApps in the authorisation policy."
		appReg.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, appReg)
	case !*s.EntraPolicy.AllowedToCreateApps:
		addWithState(AreaEntraPolicies, "pass", "Standard users cannot register Entra ID applications.", appReg)
	default:
		addWithState(AreaEntraPolicies, "fail", "Standard users can register Entra ID applications.", appReg)
	}

	// 1a-ii. Standard users creating Entra ID tenants.
	tenantCreate := M365Finding{
		CheckID:     "M365-ENTRA-TENANT-CREATE",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Stop standard users from creating Entra ID tenants",
		Remediation: "In Microsoft Entra admin centre, under User settings, set Restrict non-admin users from creating tenants to Yes.",
		Frameworks:  []string{"CIS M365 5.1.2.1"},
	}
	switch {
	case s.Coverage[AreaEntraPolicies].Status != AreaOK:
		findings = append(findings, notAssessed(AreaEntraPolicies, tenantCreate))
	case s.EntraPolicy.AllowedToCreateTenants == nil:
		tenantCreate.Status = "not_assessed"
		tenantCreate.CurrentValue = "Microsoft Graph did not return allowedToCreateTenants in the authorisation policy."
		tenantCreate.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, tenantCreate)
	case !*s.EntraPolicy.AllowedToCreateTenants:
		addWithState(AreaEntraPolicies, "pass", "Standard users cannot create Entra ID tenants.", tenantCreate)
	default:
		addWithState(AreaEntraPolicies, "fail", "Standard users can create new Entra ID tenants.", tenantCreate)
	}

	// 1a-ii-b. Standard users creating Entra ID security groups.
	secGroups := M365Finding{
		CheckID:     "M365-ENTRA-SECURITY-GROUPS",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Stop standard users from creating Entra ID security groups",
		Remediation: "In Microsoft Entra admin centre, under Groups > Settings > General, set Users can create security groups in Azure portals, API or PowerShell to No.",
		Frameworks:  []string{"CIS M365 5.1.2.2"},
	}
	switch {
	case s.Coverage[AreaEntraPolicies].Status != AreaOK:
		findings = append(findings, notAssessed(AreaEntraPolicies, secGroups))
	case s.EntraPolicy.AllowedToCreateSecurityGroups == nil:
		secGroups.Status = "not_assessed"
		secGroups.CurrentValue = "Microsoft Graph did not return allowedToCreateSecurityGroups in the authorisation policy."
		secGroups.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, secGroups)
	case !*s.EntraPolicy.AllowedToCreateSecurityGroups:
		addWithState(AreaEntraPolicies, "pass", "Standard users cannot create Entra ID security groups.", secGroups)
	default:
		addWithState(AreaEntraPolicies, "fail", "Standard users can create Entra ID security groups.", secGroups)
	}

	// 1a-ii-c. User consent for risky applications.
	riskyConsent := M365Finding{
		CheckID:     "M365-ENTRA-RISKY-CONSENT",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Block user consent to applications Microsoft flags as risky",
		Remediation: "Set allowUserConsentForRiskyApps to false in Entra ID authorisation policy.",
		Frameworks:  []string{"CIS M365 5.1.2.4", "ISM-1508"},
	}
	switch {
	case s.Coverage[AreaEntraPolicies].Status != AreaOK:
		findings = append(findings, notAssessed(AreaEntraPolicies, riskyConsent))
	case s.EntraPolicy.AllowUserConsentForRiskyApps == nil:
		riskyConsent.Status = "not_assessed"
		riskyConsent.CurrentValue = "Microsoft Graph did not return allowUserConsentForRiskyApps."
		riskyConsent.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, riskyConsent)
	case *s.EntraPolicy.AllowUserConsentForRiskyApps:
		addWithState(AreaEntraPolicies, "fail", "Users are allowed to consent to applications Microsoft flags as risky.", riskyConsent)
	default:
		addWithState(AreaEntraPolicies, "pass", "User consent for risky applications is blocked.", riskyConsent)
	}

	// 1a-iii. Legacy MSOnline PowerShell module access.
	msolBlock := M365Finding{
		CheckID:     "M365-ENTRA-MSOL-BLOCK",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Block legacy MSOnline PowerShell module access",
		Remediation: "Set blockMsolPowerShell to true in the Entra ID authorisation policy and migrate scripts to Microsoft Graph PowerShell.",
		Frameworks:  []string{"CIS M365"},
	}
	switch {
	case s.Coverage[AreaEntraPolicies].Status != AreaOK:
		findings = append(findings, notAssessed(AreaEntraPolicies, msolBlock))
	case s.EntraPolicy.BlockMsolPowerShell == nil:
		msolBlock.Status = "not_assessed"
		msolBlock.CurrentValue = "Microsoft Graph did not return blockMsolPowerShell in the authorisation policy."
		msolBlock.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, msolBlock)
	case *s.EntraPolicy.BlockMsolPowerShell:
		addWithState(AreaEntraPolicies, "pass", "Legacy MSOnline PowerShell module access is blocked.", msolBlock)
	default:
		addWithState(AreaEntraPolicies, "fail", "Legacy MSOnline PowerShell module access is allowed.", msolBlock)
	}

	// 1a-iv. Standard users reading BitLocker recovery keys for owned devices.
	bitlockerKeys := M365Finding{
		CheckID:     "M365-ENTRA-BITLOCKER-KEYS",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Block standard users from reading BitLocker recovery keys",
		Remediation: "Set defaultUserRolePermissions.allowedToReadBitlockerKeysForOwnedDevice to false in the Entra ID authorisation policy so only authorised administrators can retrieve BitLocker recovery keys.",
		Frameworks:  []string{"CIS M365 5.1.2.4"},
	}
	switch {
	case s.Coverage[AreaEntraPolicies].Status != AreaOK:
		findings = append(findings, notAssessed(AreaEntraPolicies, bitlockerKeys))
	case s.EntraPolicy.AllowedToReadBitlockerKeysForOwnedDevice == nil:
		bitlockerKeys.Status = "not_assessed"
		bitlockerKeys.CurrentValue = "Microsoft Graph did not return allowedToReadBitlockerKeysForOwnedDevice in the authorisation policy."
		bitlockerKeys.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, bitlockerKeys)
	case !*s.EntraPolicy.AllowedToReadBitlockerKeysForOwnedDevice:
		addWithState(AreaEntraPolicies, "pass", "Standard users cannot retrieve BitLocker recovery keys for owned devices.", bitlockerKeys)
	default:
		addWithState(AreaEntraPolicies, "fail", "Standard users can retrieve BitLocker recovery keys for owned devices.", bitlockerKeys)
	}

	// 1a-v. Unmanaged email-verified tenant join and viral email-based subscriptions.
	selfService := M365Finding{
		CheckID:     "M365-ENTRA-SELF-SERVICE-SIGNUP",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Block unmanaged email-verified tenant join and viral subscriptions",
		Remediation: "Set allowEmailVerifiedUsersToJoinOrganization and allowedToSignUpEmailBasedSubscriptions to false in the Entra ID authorisation policy.",
		Frameworks:  []string{"CIS M365"},
	}
	if s.Coverage[AreaEntraPolicies].Status != AreaOK {
		findings = append(findings, notAssessed(AreaEntraPolicies, selfService))
	} else {
		join := s.EntraPolicy.AllowEmailVerifiedUsersToJoinOrganization
		subs := s.EntraPolicy.AllowedToSignUpEmailBasedSubscriptions
		var enabled, missing []string
		if join == nil {
			missing = append(missing, "allowEmailVerifiedUsersToJoinOrganization")
		} else if *join {
			enabled = append(enabled, "email-verified tenant join")
		}
		if subs == nil {
			missing = append(missing, "allowedToSignUpEmailBasedSubscriptions")
		} else if *subs {
			enabled = append(enabled, "email-based viral subscriptions")
		}
		switch {
		case len(enabled) > 0:
			msg := "Unmanaged sign-up is allowed for " + AndList(enabled) + "."
			if len(missing) > 0 {
				msg += " Microsoft Graph did not return " + AndList(missing) + "."
			}
			addWithState(AreaEntraPolicies, "fail", msg, selfService)
		case len(missing) > 0:
			selfService.Status = "not_assessed"
			selfService.CurrentValue = "Microsoft Graph did not return " + AndList(missing) + " in the authorisation policy."
			selfService.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
			findings = append(findings, selfService)
		default:
			addWithState(AreaEntraPolicies, "pass", "Email-verified self-service tenant join and email-based viral subscriptions are blocked.", selfService)
		}
	}

	// 1b. Standard users consenting to unverified apps.
	userConsent := M365Finding{
		CheckID:     "M365-ENTRA-USER-CONSENT",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Stop standard users from consenting to unverified apps",
		Remediation: "Disable user consent for apps, or restrict it to verified publishers and low-impact permissions (microsoft-user-default-low or microsoft-user-default-recommended), and enable the admin consent workflow.",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges", "CIS M365"},
	}
	switch {
	case s.Coverage[AreaEntraPolicies].Status != AreaOK:
		findings = append(findings, notAssessed(AreaEntraPolicies, userConsent))
	case !s.EntraPolicy.PermissionGrantPoliciesKnown:
		userConsent.Status = "not_assessed"
		userConsent.CurrentValue = "Microsoft Graph did not return permissionGrantPoliciesAssigned in the authorisation policy."
		userConsent.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, userConsent)
	default:
		status, current := judgeUserConsent(s.EntraPolicy.PermissionGrantPoliciesAssigned)
		addWithState(AreaEntraPolicies, status, current, userConsent)
	}

	// 1d. Entra ID admin consent request workflow.
	adminConsent := M365Finding{
		CheckID:     "M365-ENTRA-ADMIN-CONSENT",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Enable the Entra ID admin consent workflow with reviewers",
		Remediation: "In Microsoft Entra admin centre, under Enterprise applications > Consent and permissions > Admin consent settings, enable the admin consent workflow and assign at least one reviewer.",
		Frameworks:  []string{"CIS M365 5.1.2.5"},
	}
	switch {
	case s.Coverage[AreaAdminConsent].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAdminConsent, adminConsent))
	case s.AdminConsent.IsEnabled == nil:
		adminConsent.Status = "not_assessed"
		adminConsent.CurrentValue = "Microsoft Graph did not return isEnabled in the admin consent request policy."
		adminConsent.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, adminConsent)
	case !*s.AdminConsent.IsEnabled:
		addWithState(AreaAdminConsent, "fail", "The Entra ID admin consent workflow is disabled.", adminConsent)
	case !s.AdminConsent.ReviewersKnown:
		adminConsent.Status = "not_assessed"
		adminConsent.CurrentValue = "Microsoft Graph did not return reviewers in the admin consent request policy."
		adminConsent.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, adminConsent)
	case s.AdminConsent.ReviewerCount == 0:
		addWithState(AreaAdminConsent, "fail", "The Entra ID admin consent workflow is enabled, but no reviewers are assigned.", adminConsent)
	default:
		addWithState(AreaAdminConsent, "pass", fmt.Sprintf("The Entra ID admin consent workflow is enabled with %s.", countOf(s.AdminConsent.ReviewerCount, "reviewer scope", "reviewer scopes")), adminConsent)
	}

	// 1e. Entra ID default app management policy for client secrets.
	appMgmt := M365Finding{
		CheckID:     "M365-ENTRA-APP-CRED-POLICY",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Enforce tenant-wide limits on Entra ID app client secrets",
		Remediation: "Enable the default Entra ID app management policy to block new client secrets or cap maxLifetime to 365 days or less.",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges", "CIS M365"},
	}
	switch {
	case s.Coverage[AreaAppManagement].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAppManagement, appMgmt))
	case s.AppManagement.IsEnabled == nil:
		appMgmt.Status = "not_assessed"
		appMgmt.CurrentValue = "Microsoft Graph did not return isEnabled in the default app management policy."
		appMgmt.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, appMgmt)
	case !*s.AppManagement.IsEnabled:
		addWithState(AreaAppManagement, "fail", "The tenant default app management policy is disabled, so apps have no tenant-wide limit on client secret lifetimes.", appMgmt)
	case !s.AppManagement.RestrictionsKnown:
		appMgmt.Status = "not_assessed"
		appMgmt.CurrentValue = "Microsoft Graph did not return applicationRestrictions.passwordCredentials in the default app management policy."
		appMgmt.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, appMgmt)
	case s.AppManagement.PasswordAdditionBlocked:
		addWithState(AreaAppManagement, "pass", "The tenant default app management policy blocks adding new client secrets to applications.", appMgmt)
	case s.AppManagement.PasswordLifetimeCapped && s.AppManagement.MaxPasswordLifetimeDays > 0 && s.AppManagement.MaxPasswordLifetimeDays <= appSecretMaxLifetimeDays:
		addWithState(AreaAppManagement, "pass", fmt.Sprintf("The tenant default app management policy limits application client secrets to %s (%s).", s.AppManagement.MaxPasswordLifetime, countOf(s.AppManagement.MaxPasswordLifetimeDays, "day", "days")), appMgmt)
	case s.AppManagement.PasswordLifetimeCapped && s.AppManagement.MaxPasswordLifetimeDays > appSecretMaxLifetimeDays:
		addWithState(AreaAppManagement, "fail", fmt.Sprintf("The tenant default app management policy allows application client secrets longer than %d days (%s).", appSecretMaxLifetimeDays, s.AppManagement.MaxPasswordLifetime), appMgmt)
	case s.AppManagement.PolicyUnclear:
		appMgmt.Status = "not_assessed"
		appMgmt.CurrentValue = "Microsoft Graph returned an incomplete or unrecognised default app management policy (" + s.AppManagement.UnclearReason + ")."
		appMgmt.Remediation = "Review the tenant default app management policy in Entra ID, then sync again."
		findings = append(findings, appMgmt)
	default:
		addWithState(AreaAppManagement, "fail", "The tenant default app management policy is enabled, but does not block new client secrets or cap their lifetime.", appMgmt)
	}

	// 1e-ii. Entra ID default app management policy for certificates.
	appCertMgmt := M365Finding{
		CheckID:     "M365-ENTRA-APP-CERT-POLICY",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Enforce tenant-wide lifetime limits on Entra ID app certificates",
		Remediation: "Enable the default Entra ID app management policy to cap asymmetricKeyLifetime for application certificates to 365 days or less.",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges", "CIS M365"},
	}
	switch {
	case s.Coverage[AreaAppManagement].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAppManagement, appCertMgmt))
	case s.AppManagement.IsEnabled == nil:
		appCertMgmt.Status = "not_assessed"
		appCertMgmt.CurrentValue = "Microsoft Graph did not return isEnabled in the default app management policy."
		appCertMgmt.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, appCertMgmt)
	case !*s.AppManagement.IsEnabled:
		addWithState(AreaAppManagement, "fail", "The tenant default app management policy is disabled, so apps have no tenant-wide limit on certificate lifetimes.", appCertMgmt)
	case !s.AppManagement.KeyRestrictionsKnown:
		appCertMgmt.Status = "not_assessed"
		appCertMgmt.CurrentValue = "Microsoft Graph did not return applicationRestrictions.keyCredentials in the default app management policy."
		appCertMgmt.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, appCertMgmt)
	case s.AppManagement.KeyLifetimeCapped && s.AppManagement.MaxKeyLifetimeDays > 0 && s.AppManagement.MaxKeyLifetimeDays <= appCertMaxLifetimeDays:
		addWithState(AreaAppManagement, "pass", fmt.Sprintf("The tenant default app management policy limits application certificates to %s (%s).", s.AppManagement.MaxKeyLifetime, countOf(s.AppManagement.MaxKeyLifetimeDays, "day", "days")), appCertMgmt)
	case s.AppManagement.KeyLifetimeCapped && s.AppManagement.MaxKeyLifetimeDays > appCertMaxLifetimeDays:
		addWithState(AreaAppManagement, "fail", fmt.Sprintf("The tenant default app management policy allows application certificates longer than %d days (%s).", appCertMaxLifetimeDays, s.AppManagement.MaxKeyLifetime), appCertMgmt)
	case s.AppManagement.KeyPolicyUnclear:
		appCertMgmt.Status = "not_assessed"
		appCertMgmt.CurrentValue = "Microsoft Graph returned an incomplete or unrecognised default app management certificate policy (" + s.AppManagement.KeyUnclearReason + ")."
		appCertMgmt.Remediation = "Review the tenant default app management policy in Entra ID, then sync again."
		findings = append(findings, appCertMgmt)
	default:
		addWithState(AreaAppManagement, "fail", "The tenant default app management policy is enabled, but does not cap application certificate lifetimes.", appCertMgmt)
	}

	// 1f. Entra ID device registration MFA and Windows LAPS.
	joinMFA := M365Finding{
		CheckID:     "M365-ENTRA-DEVICE-JOIN-MFA",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Require MFA to register or join devices in Entra ID",
		Remediation: "In Microsoft Entra admin centre, under Devices > Device settings, turn on Require Multifactor Authentication to register or join devices with Microsoft Entra.",
		Frameworks:  []string{"Essential Eight: multi-factor authentication", "CIS M365 5.1.4.2"},
	}
	switch {
	case s.Coverage[AreaDeviceRegistration].Status != AreaOK:
		findings = append(findings, notAssessed(AreaDeviceRegistration, joinMFA))
	case strings.TrimSpace(s.DeviceRegistration.MultiFactorAuthConfiguration) == "":
		joinMFA.Status = "not_assessed"
		joinMFA.CurrentValue = "Microsoft Graph did not return multiFactorAuthConfiguration in the device registration policy."
		joinMFA.Remediation = "Verify the app has Policy.Read.DeviceConfiguration with admin consent, then sync again."
		findings = append(findings, joinMFA)
	default:
		val := strings.TrimSpace(s.DeviceRegistration.MultiFactorAuthConfiguration)
		switch strings.ToLower(val) {
		case "required":
			addWithState(AreaDeviceRegistration, "pass", "MFA is required when registering or joining devices to Entra ID.", joinMFA)
		case "notrequired":
			addWithState(AreaDeviceRegistration, "fail", "Users can register or join devices to Entra ID without completing MFA.", joinMFA)
		default:
			joinMFA.Status = "not_assessed"
			joinMFA.CurrentValue = fmt.Sprintf("Microsoft Graph returned an unrecognised multiFactorAuthConfiguration value (%s).", val)
			joinMFA.Remediation = "Review device registration settings in Microsoft Entra admin centre, then sync again."
			findings = append(findings, joinMFA)
		}
	}

	entraLAPS := M365Finding{
		CheckID:     "M365-ENTRA-LAPS",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Enable Microsoft Entra ID Windows LAPS",
		Remediation: "In Microsoft Entra admin centre, under Devices > Device settings, turn on Enable Microsoft Entra Local Administrator Password Solution (LAPS).",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges", "CIS M365"},
	}
	switch {
	case s.Coverage[AreaDeviceRegistration].Status != AreaOK:
		findings = append(findings, notAssessed(AreaDeviceRegistration, entraLAPS))
	case s.DeviceRegistration.LocalAdminPasswordEnabled == nil:
		entraLAPS.Status = "not_assessed"
		entraLAPS.CurrentValue = "Microsoft Graph did not return localAdminPassword.isEnabled in the device registration policy."
		entraLAPS.Remediation = "Verify the app has Policy.Read.DeviceConfiguration with admin consent, then sync again."
		findings = append(findings, entraLAPS)
	case *s.DeviceRegistration.LocalAdminPasswordEnabled:
		addWithState(AreaDeviceRegistration, "pass", "Microsoft Entra ID Windows LAPS is enabled for the tenant.", entraLAPS)
	default:
		addWithState(AreaDeviceRegistration, "fail", "Microsoft Entra ID Windows LAPS is disabled for the tenant.", entraLAPS)
	}

	joinLocalAdmin := M365Finding{
		CheckID:     "M365-ENTRA-JOIN-LOCAL-ADMIN",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Do not make every user a local administrator when joining devices to Entra ID",
		Remediation: "In Microsoft Entra admin centre, under Devices > Device settings > Manage Additional local administrators on all Microsoft Entra joined devices, restrict registering users to None or Selected rather than All.",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges", "CIS M365 5.1.4.4"},
	}
	switch {
	case s.Coverage[AreaDeviceRegistration].Status != AreaOK:
		findings = append(findings, notAssessed(AreaDeviceRegistration, joinLocalAdmin))
	case s.DeviceRegistration.RegisteringUsersLocalAdmin == "none":
		addWithState(AreaDeviceRegistration, "pass", "Registering users are not granted local administrator rights when joining devices to Entra ID.", joinLocalAdmin)
	case s.DeviceRegistration.RegisteringUsersLocalAdmin == "selected":
		addWithState(AreaDeviceRegistration, "pass", "Local administrator rights on Entra-joined devices are restricted to selected users or groups.", joinLocalAdmin)
	case s.DeviceRegistration.RegisteringUsersLocalAdmin == "all":
		addWithState(AreaDeviceRegistration, "fail", "Every user who joins a device to Entra ID is automatically made a local administrator.", joinLocalAdmin)
	default:
		joinLocalAdmin.Status = "not_assessed"
		joinLocalAdmin.CurrentValue = "Microsoft Graph did not return a recognised azureADJoin.localAdmins.registeringUsers setting."
		joinLocalAdmin.Remediation = "Verify the app has Policy.Read.DeviceConfiguration with admin consent, then sync again."
		findings = append(findings, joinLocalAdmin)
	}

	joinScope := M365Finding{
		CheckID:     "M365-ENTRA-JOIN-SCOPE",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Restrict which users can join devices to Entra ID",
		Remediation: "In Microsoft Entra admin centre, under Devices > Device settings, set Users may join devices to Microsoft Entra to Selected or None.",
		Frameworks:  []string{"CIS M365 5.1.4.1"},
	}
	switch {
	case s.Coverage[AreaDeviceRegistration].Status != AreaOK:
		findings = append(findings, notAssessed(AreaDeviceRegistration, joinScope))
	case s.DeviceRegistration.AllowedToJoin == "none":
		addWithState(AreaDeviceRegistration, "pass", "Standard users cannot join devices to Entra ID.", joinScope)
	case s.DeviceRegistration.AllowedToJoin == "selected":
		addWithState(AreaDeviceRegistration, "pass", "Microsoft Entra join is restricted to selected users or groups.", joinScope)
	case s.DeviceRegistration.AllowedToJoin == "all":
		addWithState(AreaDeviceRegistration, "fail", "Every user in the tenant can join devices to Entra ID.", joinScope)
	default:
		joinScope.Status = "not_assessed"
		joinScope.CurrentValue = "Microsoft Graph did not return a recognised azureADJoin.allowedToJoin setting."
		joinScope.Remediation = "Verify the app has Policy.Read.DeviceConfiguration with admin consent, then sync again."
		findings = append(findings, joinScope)
	}

	deviceQuota := M365Finding{
		CheckID:     "M365-ENTRA-DEVICE-QUOTA",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Limit the maximum number of Entra ID devices per user",
		Remediation: "In Microsoft Entra admin centre, under Devices > Device settings, set Maximum number of devices per user to 20 or fewer.",
		Frameworks:  []string{"CIS M365 5.1.4.3"},
	}
	switch q := s.DeviceRegistration.UserDeviceQuota; {
	case s.Coverage[AreaDeviceRegistration].Status != AreaOK:
		findings = append(findings, notAssessed(AreaDeviceRegistration, deviceQuota))
	case q == nil || *q < 0:
		deviceQuota.Status = "not_assessed"
		deviceQuota.CurrentValue = "Microsoft Graph did not return a valid userDeviceQuota in the device registration policy."
		deviceQuota.Remediation = "Verify the app has Policy.Read.DeviceConfiguration with admin consent, then sync again."
		findings = append(findings, deviceQuota)
	case *q == 0:
		addWithState(AreaDeviceRegistration, "pass", "Users cannot register or join new devices in Entra ID (quota is 0).", deviceQuota)
	case *q <= 20:
		addWithState(AreaDeviceRegistration, "pass", fmt.Sprintf("Each user is limited to at most %s in Entra ID.", countOf(*q, "device", "devices")), deviceQuota)
	default:
		addWithState(AreaDeviceRegistration, "fail", fmt.Sprintf("Each user can register or join up to %d devices in Entra ID (recommended maximum is 20).", *q), deviceQuota)
	}

	// 1c. Guest user directory role and invite restrictions.
	guestAccess := M365Finding{
		CheckID:     "M365-ENTRA-GUEST-ACCESS",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Restrict guest directory access and guest invitations",
		Remediation: "In External Identities settings, set Guest user access to the most restricted level (2af84b1e-32c8-42b7-82bc-daa82404023b) and restrict invitations to adminsAndGuestInviters or none.",
		Frameworks:  []string{"CIS M365"},
	}
	switch {
	case s.Coverage[AreaEntraPolicies].Status != AreaOK:
		findings = append(findings, notAssessed(AreaEntraPolicies, guestAccess))
	case s.EntraPolicy.GuestUserRoleID == "" || s.EntraPolicy.AllowInvitesFrom == "":
		var missing []string
		if s.EntraPolicy.GuestUserRoleID == "" {
			missing = append(missing, "guestUserRoleId")
		}
		if s.EntraPolicy.AllowInvitesFrom == "" {
			missing = append(missing, "allowInvitesFrom")
		}
		guestAccess.Status = "not_assessed"
		guestAccess.CurrentValue = "Microsoft Graph did not return " + AndList(missing) + " in the authorisation policy."
		guestAccess.Remediation = "Verify the app has Policy.Read.All with admin consent, then sync again."
		findings = append(findings, guestAccess)
	default:
		status, current := judgeGuestAccess(s.EntraPolicy.GuestUserRoleID, s.EntraPolicy.AllowInvitesFrom)
		addWithState(AreaEntraPolicies, status, current, guestAccess)
	}

	// 2. Weak MFA methods (SMS / Voice) enabled for all users.
	weakMFA := M365Finding{
		CheckID:     "M365-ENTRA-WEAK-MFA-METHODS",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Disable SMS and Voice MFA for all users",
		Remediation: "In Entra ID Authentication methods, disable SMS and Voice for all users (or scope them strictly to temporary migration groups) and require phishing-resistant methods.",
		Frameworks:  []string{"Essential Eight: multi-factor authentication", "CIS M365"},
	}
	switch {
	case s.Coverage[AreaAuthMethods].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAuthMethods, weakMFA))
	case s.AuthMethods.ConfiguredMethodsFound == 0:
		weakMFA.Status = "not_assessed"
		weakMFA.CurrentValue = "Microsoft Graph returned no authentication method configurations."
		weakMFA.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
		findings = append(findings, weakMFA)
	default:
		status, current := judgeWeakMFAMethods(s.AuthMethods)
		addWithState(AreaAuthMethods, status, current, weakMFA)
	}

	// 2b. Unified authentication methods policy migration state (top-level field).
	authMigration := M365Finding{
		CheckID:     "M365-ENTRA-AUTH-MIGRATION",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Complete migration to the unified Entra ID authentication methods policy",
		Remediation: "In Microsoft Entra admin centre, under Protection > Authentication methods > Policies, finish migrating legacy MFA and SSPR policies and set the state to Migration complete.",
		Frameworks:  []string{"CIS M365 5.2.3"},
	}
	switch {
	case s.Coverage[AreaAuthMethods].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAuthMethods, authMigration))
	case strings.TrimSpace(s.AuthMethods.PolicyMigrationState) == "":
		authMigration.Status = "not_assessed"
		authMigration.CurrentValue = "Microsoft Graph did not return policyMigrationState in the authentication methods policy."
		authMigration.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
		findings = append(findings, authMigration)
	default:
		val := strings.TrimSpace(s.AuthMethods.PolicyMigrationState)
		switch strings.ToLower(val) {
		case "migrationcomplete":
			addWithState(AreaAuthMethods, "pass", "Migration to the unified authentication methods policy is complete; legacy MFA and SSPR policies are ignored.", authMigration)
		case "premigration", "migrationinprogress":
			addWithState(AreaAuthMethods, "fail", fmt.Sprintf("Migration to the unified authentication methods policy is not complete (%s), so legacy MFA or SSPR policies remain active.", val), authMigration)
		default:
			authMigration.Status = "not_assessed"
			authMigration.CurrentValue = fmt.Sprintf("Microsoft Graph returned an unrecognised policyMigrationState value (%s).", val)
			authMigration.Remediation = "Review authentication methods migration status in Microsoft Entra admin centre, then sync again."
			findings = append(findings, authMigration)
		}
	}

	// 2c. Microsoft Authenticator push notification app and location context.
	authContext := M365Finding{
		CheckID:     "M365-ENTRA-AUTH-CONTEXT",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Show app name and location in Microsoft Authenticator notifications",
		Remediation: "In Microsoft Entra admin centre, under Protection > Authentication methods > Microsoft Authenticator > Configure, set Show application name and Show geographic location to Enabled for All users.",
		Frameworks:  []string{"Essential Eight: multi-factor authentication", "CIS M365 5.2.3"},
	}
	switch {
	case s.Coverage[AreaAuthMethods].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAuthMethods, authContext))
	case strings.TrimSpace(s.AuthMethods.AuthenticatorState) == "":
		authContext.Status = "not_assessed"
		authContext.CurrentValue = "Microsoft Graph did not return the Microsoft Authenticator method configuration."
		authContext.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
		findings = append(findings, authContext)
	case strings.EqualFold(strings.TrimSpace(s.AuthMethods.AuthenticatorState), "disabled"):
		addWithState(AreaAuthMethods, "pass", "Microsoft Authenticator is disabled, so push notification context is not required.", authContext)
	case !strings.EqualFold(strings.TrimSpace(s.AuthMethods.AuthenticatorState), "enabled"):
		authContext.Status = "not_assessed"
		authContext.CurrentValue = fmt.Sprintf("Microsoft Graph returned an unrecognised Microsoft Authenticator state (%s).", strings.TrimSpace(s.AuthMethods.AuthenticatorState))
		authContext.Remediation = "Review the Microsoft Authenticator policy in Microsoft Entra admin centre, then sync again."
		findings = append(findings, authContext)
	case (s.AuthMethods.AuthenticatorAppContext != nil && !*s.AuthMethods.AuthenticatorAppContext) || (s.AuthMethods.AuthenticatorLocationContext != nil && !*s.AuthMethods.AuthenticatorLocationContext):
		var missingCtx []string
		if s.AuthMethods.AuthenticatorAppContext != nil && !*s.AuthMethods.AuthenticatorAppContext {
			missingCtx = append(missingCtx, "application name")
		}
		if s.AuthMethods.AuthenticatorLocationContext != nil && !*s.AuthMethods.AuthenticatorLocationContext {
			missingCtx = append(missingCtx, "geographic location")
		}
		addWithState(AreaAuthMethods, "fail", "Microsoft Authenticator does not enforce "+AndList(missingCtx)+" context for all users.", authContext)
	case s.AuthMethods.AuthenticatorAppContext == nil || s.AuthMethods.AuthenticatorLocationContext == nil:
		authContext.Status = "not_assessed"
		authContext.CurrentValue = "Microsoft Graph did not return complete Microsoft Authenticator featureSettings targeting."
		authContext.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
		findings = append(findings, authContext)
	default:
		addWithState(AreaAuthMethods, "pass", "Microsoft Authenticator shows application name and geographic location context for all users.", authContext)
	}

	// 2c-ii. FIDO2 security keys and passkeys enabled in unified policy.
	fido2 := M365Finding{
		CheckID:     "M365-ENTRA-FIDO2-ENABLED",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Enable FIDO2 security keys and passkeys in Entra ID",
		Remediation: "In Microsoft Entra admin centre, under Protection > Authentication methods > Passkey (FIDO2), enable the method so administrators and staff can enrol phishing-resistant passkeys or hardware security keys.",
		Frameworks:  []string{"Essential Eight: multi-factor authentication", "CIS M365 5.2.3"},
	}
	switch {
	case s.Coverage[AreaAuthMethods].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAuthMethods, fido2))
	default:
		switch strings.ToLower(strings.TrimSpace(s.AuthMethods.Fido2State)) {
		case "enabled":
			addWithState(AreaAuthMethods, "pass", "FIDO2 security keys and passkeys are enabled in the authentication methods policy.", fido2)
		case "disabled":
			addWithState(AreaAuthMethods, "fail", "FIDO2 security keys and passkeys are disabled in the authentication methods policy.", fido2)
		default:
			fido2.Status = "not_assessed"
			fido2.CurrentValue = "Microsoft Graph did not return a recognised Fido2 authentication method state."
			fido2.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
			findings = append(findings, fido2)
		}
	}

	// 2c-iii. Email one-time passcode authentication disabled for internal and external users.
	emailOTP := M365Finding{
		CheckID:     "M365-ENTRA-EMAIL-OTP",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Disable email one-time passcode authentication in Entra ID",
		Remediation: "In Microsoft Entra admin centre, under Protection > Authentication methods > Email OTP, disable email OTP and set allowExternalIdToUseEmailOtp to disabled so sign-in codes are not sent over email.",
		Frameworks:  []string{"CIS M365 5.2.3"},
	}
	switch {
	case s.Coverage[AreaAuthMethods].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAuthMethods, emailOTP))
	default:
		st := strings.ToLower(strings.TrimSpace(s.AuthMethods.EmailOTPState))
		extRaw := strings.TrimSpace(s.AuthMethods.EmailOTPExternalState)
		ext := strings.ToLower(extRaw)
		extEnabled := ext == "enabled" || ext == "default"
		switch {
		case st == "enabled" && extEnabled:
			addWithState(AreaAuthMethods, "fail", fmt.Sprintf("Email one-time passcode authentication is enabled, and external ID email one-time passcodes are enabled (allowExternalIdToUseEmailOtp is %s).", extRaw), emailOTP)
		case st == "enabled":
			addWithState(AreaAuthMethods, "fail", "Email one-time passcode authentication is enabled.", emailOTP)
		case extEnabled:
			addWithState(AreaAuthMethods, "fail", fmt.Sprintf("External ID email one-time passcodes are enabled (allowExternalIdToUseEmailOtp is %s).", extRaw), emailOTP)
		case st == "disabled" && ext == "disabled":
			addWithState(AreaAuthMethods, "pass", "Email one-time passcode authentication is disabled for internal and external users.", emailOTP)
		default:
			emailOTP.Status = "not_assessed"
			emailOTP.CurrentValue = "Microsoft Graph did not return a recognised Email OTP state and allowExternalIdToUseEmailOtp setting."
			emailOTP.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
			findings = append(findings, emailOTP)
		}
	}

	// 2c-iv. Microsoft Authenticator registration campaign.
	regCampaign := M365Finding{
		CheckID:     "M365-ENTRA-REG-CAMPAIGN",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Enable the Microsoft Authenticator registration campaign",
		Remediation: "Enable the Microsoft Authenticator registration campaign in Entra ID Authentication methods to nudge staff off SMS and Voice.",
		Frameworks:  []string{"CIS M365 5.2.3"},
	}
	switch {
	case s.Coverage[AreaAuthMethods].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAuthMethods, regCampaign))
	default:
		raw := strings.TrimSpace(s.AuthMethods.RegistrationCampaignState)
		switch strings.ToLower(raw) {
		case "enabled":
			addWithState(AreaAuthMethods, "pass", "Microsoft Authenticator registration campaign is enabled.", regCampaign)
		case "disabled":
			addWithState(AreaAuthMethods, "fail", "Microsoft Authenticator registration campaign is disabled.", regCampaign)
		case "default":
			regCampaign.Status = "not_assessed"
			regCampaign.CurrentValue = "Registration campaign is set to Microsoft-managed default rather than explicitly enabled or disabled."
			regCampaign.Remediation = "Explicitly enable the Microsoft Authenticator registration campaign so your setting does not depend on Microsoft defaults."
			findings = append(findings, regCampaign)
		case "":
			regCampaign.Status = "not_assessed"
			regCampaign.CurrentValue = "Microsoft Graph did not return registrationEnforcement.authenticationMethodsRegistrationCampaign.state."
			regCampaign.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
			findings = append(findings, regCampaign)
		default:
			regCampaign.Status = "not_assessed"
			regCampaign.CurrentValue = fmt.Sprintf("Microsoft Graph returned an unrecognised registration campaign state (%s).", raw)
			regCampaign.Remediation = "Check the Microsoft Authenticator registration campaign setting in Entra ID Authentication methods."
			findings = append(findings, regCampaign)
		}
	}

	// 2c-v. System-preferred multifactor authentication enabled for all users.
	sysPref := M365Finding{
		CheckID:     "M365-ENTRA-SYSTEM-PREFERRED-MFA",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Enable system-preferred MFA for all users",
		Remediation: "In Microsoft Entra admin centre, under Protection > Authentication methods > Settings, set System-preferred multifactor authentication to Enabled targeting All users with no exclusions.",
		Frameworks:  []string{"Essential Eight: multi-factor authentication", "CIS M365 5.2.3"},
	}
	switch {
	case s.Coverage[AreaAuthMethods].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAuthMethods, sysPref))
	default:
		raw := strings.TrimSpace(s.AuthMethods.SystemPreferredState)
		switch strings.ToLower(raw) {
		case "disabled":
			addWithState(AreaAuthMethods, "fail", "System-preferred MFA is disabled, so users with strong methods can still be prompted with weaker defaults.", sysPref)
		case "enabled":
			switch {
			case s.AuthMethods.SystemPreferredAllUsers == nil:
				sysPref.Status = "not_assessed"
				sysPref.CurrentValue = "System-preferred MFA is enabled, but Microsoft Graph did not return includeTargets."
				sysPref.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
				findings = append(findings, sysPref)
			case !*s.AuthMethods.SystemPreferredAllUsers:
				msg := "System-preferred MFA is enabled, but does not target all users."
				if n := s.AuthMethods.SystemPreferredExcludedGroups; n > 0 {
					msg = fmt.Sprintf("System-preferred MFA is enabled, but leaves out %s.", countOf(n, "group", "groups"))
				}
				addWithState(AreaAuthMethods, "fail", msg, sysPref)
			default:
				addWithState(AreaAuthMethods, "pass", "System-preferred MFA is explicitly enabled for all users.", sysPref)
			}
		case "default":
			sysPref.Status = "not_assessed"
			sysPref.CurrentValue = "System-preferred MFA is set to Microsoft-managed default rather than explicitly enabled for all users."
			sysPref.Remediation = "Explicitly enable system-preferred MFA for all users so your setting does not depend on Microsoft defaults."
			findings = append(findings, sysPref)
		case "":
			sysPref.Status = "not_assessed"
			sysPref.CurrentValue = "Microsoft Graph did not return systemCredentialPreferences.state."
			sysPref.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
			findings = append(findings, sysPref)
		default:
			sysPref.Status = "not_assessed"
			sysPref.CurrentValue = fmt.Sprintf("Microsoft Graph returned an unrecognised system-preferred MFA state (%s).", raw)
			sysPref.Remediation = "Review system-preferred MFA in Entra ID Authentication methods settings."
			findings = append(findings, sysPref)
		}
	}

	// 2c-vi. Temporary Access Pass restricted to one-time use and 480 minutes or less.
	tap := M365Finding{
		CheckID:     "M365-ENTRA-TAP-POLICY",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Restrict Temporary Access Pass to one-time use and 8 hours or less",
		Remediation: "In Microsoft Entra admin centre, under Protection > Authentication methods > Temporary Access Pass, set One-time to Yes and Maximum lifetime to 480 minutes (8 hours) or less, or disable TAP if not needed.",
		Frameworks:  []string{"CIS M365 5.2.3", "ISM-1872"},
	}
	switch {
	case s.Coverage[AreaAuthMethods].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAuthMethods, tap))
	default:
		raw := strings.TrimSpace(s.AuthMethods.TAPState)
		switch strings.ToLower(raw) {
		case "disabled":
			addWithState(AreaAuthMethods, "pass", "Temporary Access Pass is disabled in the authentication methods policy.", tap)
		case "enabled":
			reusable := s.AuthMethods.TAPUsableOnce != nil && !*s.AuthMethods.TAPUsableOnce
			tooLong := s.AuthMethods.TAPMaxLifetimeMinutes != nil && (*s.AuthMethods.TAPMaxLifetimeMinutes > 480 || *s.AuthMethods.TAPMaxLifetimeMinutes <= 0)
			switch {
			case reusable && tooLong:
				addWithState(AreaAuthMethods, "fail", fmt.Sprintf("Temporary Access Pass allows reuse and has a maximum lifetime of %d minutes (recommended: one-time use, 480 minutes or less).", *s.AuthMethods.TAPMaxLifetimeMinutes), tap)
			case reusable:
				addWithState(AreaAuthMethods, "fail", "Temporary Access Pass allows multiple uses instead of being restricted to one-time use.", tap)
			case tooLong:
				addWithState(AreaAuthMethods, "fail", fmt.Sprintf("Temporary Access Pass maximum lifetime is %d minutes (recommended: 480 minutes or less).", *s.AuthMethods.TAPMaxLifetimeMinutes), tap)
			case s.AuthMethods.TAPUsableOnce == nil || s.AuthMethods.TAPMaxLifetimeMinutes == nil:
				tap.Status = "not_assessed"
				tap.CurrentValue = "Temporary Access Pass is enabled, but Microsoft Graph did not return complete one-time use and maximum lifetime settings."
				tap.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
				findings = append(findings, tap)
			default:
				addWithState(AreaAuthMethods, "pass", fmt.Sprintf("Temporary Access Pass is restricted to one-time use with a maximum lifetime of %d minutes.", *s.AuthMethods.TAPMaxLifetimeMinutes), tap)
			}
		case "":
			tap.Status = "not_assessed"
			tap.CurrentValue = "Microsoft Graph did not return a TemporaryAccessPass authentication method state."
			tap.Remediation = "Verify the app has Policy.Read.All (or Policy.Read.AuthenticationMethod) with admin consent, then sync again."
			findings = append(findings, tap)
		default:
			tap.Status = "not_assessed"
			tap.CurrentValue = fmt.Sprintf("Microsoft Graph returned an unrecognised Temporary Access Pass state (%s).", raw)
			tap.Remediation = "Review Temporary Access Pass in Entra ID Authentication methods."
			findings = append(findings, tap)
		}
	}

	// 2d. Guest accounts holding Entra ID directory roles.
	guestAdmins := M365Finding{
		CheckID:     "M365-ENTRA-GUEST-ADMINS",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Keep guest accounts out of Entra ID administrator roles",
		Remediation: "Remove guest accounts from Entra ID directory roles and use dedicated cloud-only member accounts protected by phishing-resistant MFA and PIM.",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges", "CIS M365"},
	}
	if s.Coverage[AreaPrivilegedRoles].Status != AreaOK {
		findings = append(findings, notAssessed(AreaPrivilegedRoles, guestAdmins))
	} else {
		var guests []string
		for _, a := range s.PrivilegedIdentity.Assignments {
			if a.IsGuest || strings.Contains(strings.ToUpper(a.PrincipalName), "#EXT#") {
				who := strings.TrimSpace(a.PrincipalName)
				if who == "" {
					who = strings.TrimSpace(a.DisplayName)
				}
				guests = append(guests, fmt.Sprintf("%s (%s)", who, a.RoleName))
			}
		}
		switch {
		case len(guests) > 0:
			addWithState(AreaPrivilegedRoles, "fail", fmt.Sprintf("%s assigned to guest accounts: %s.", countOf(len(guests), "directory role assignment is", "directory role assignments are"), someOf(guests, len(guests))), guestAdmins)
		case s.PrivilegedIdentity.UnknownRolePrincipalUsers > 0:
			guestAdmins.Status = "not_assessed"
			guestAdmins.CurrentValue = countOf(s.PrivilegedIdentity.UnknownRolePrincipalUsers, "role holder is missing userType and userPrincipalName.", "role holders are missing userType and userPrincipalName.")
			guestAdmins.Remediation = "Review Entra ID directory role assignments in the Microsoft Entra admin centre, then sync again."
			findings = append(findings, guestAdmins)
		default:
			addWithState(AreaPrivilegedRoles, "pass", "No guest account holds a standing or eligible Entra ID directory role.", guestAdmins)
		}
	}

	// 3a. Defender for Endpoint sensor health.
	sensors := M365Finding{
		CheckID:     "M365-DEFENDER-SENSORS",
		Domain:      "Defender",
		Severity:    "high",
		Title:       "Keep Defender for Endpoint sensors healthy on onboarded devices",
		Remediation: "Investigate inactive or impaired devices in the Microsoft Defender portal and ensure every managed endpoint is onboarded and reporting sensor telemetry.",
		Frameworks:  []string{"CIS Controls", "ISO 27001 A.8.7"},
	}
	switch {
	case s.Coverage[AreaDefenderSensors].Status != AreaOK:
		findings = append(findings, notAssessed(AreaDefenderSensors, sensors))
	case s.Defender.OnboardedDevices == 0 && s.Defender.UnknownOnboardingDevices > 0:
		sensors.Status = "not_assessed"
		sensors.CurrentValue = countOf(s.Defender.UnknownOnboardingDevices, "device returned without a recognised onboardingStatus.", "devices returned without a recognised onboardingStatus.")
		sensors.Remediation = "Verify the Defender for Endpoint machines API response and onboarding status values, then sync again."
		findings = append(findings, sensors)
	case s.Defender.OnboardedDevices == 0:
		addWithState(AreaDefenderSensors, "fail", "No devices are onboarded to Defender for Endpoint.", sensors)
	case s.Defender.ImpairedSensors > 0 || s.Defender.InactiveSensors > 0:
		unhealthy := s.Defender.ImpairedSensors + s.Defender.InactiveSensors
		total := unhealthy + s.Defender.UnknownSensors
		verb := "have"
		if total == 1 {
			verb = "has"
		}
		msg := fmt.Sprintf("%d of %d onboarded devices %s sensor issues (%d impaired, %d inactive).", total, s.Defender.OnboardedDevices, verb, s.Defender.ImpairedSensors, s.Defender.InactiveSensors)
		if s.Defender.UnknownSensors > 0 {
			msg = fmt.Sprintf("%d of %d onboarded devices %s sensor issues (%d impaired, %d inactive, %d unknown).", total, s.Defender.OnboardedDevices, verb, s.Defender.ImpairedSensors, s.Defender.InactiveSensors, s.Defender.UnknownSensors)
		}
		addWithState(AreaDefenderSensors, "fail", msg, sensors)
	case s.Defender.UnknownSensors > 0:
		sensors.Status = "not_assessed"
		sensors.CurrentValue = fmt.Sprintf("%d of %d onboarded devices reported an unknown or missing sensor healthStatus.", s.Defender.UnknownSensors, s.Defender.OnboardedDevices)
		sensors.Remediation = "Investigate devices reporting unknown sensor health in the Microsoft Defender portal, then sync again."
		findings = append(findings, sensors)
	case s.Defender.UnknownOnboardingDevices > 0:
		sensors.Status = "not_assessed"
		sensors.CurrentValue = countOf(s.Defender.UnknownOnboardingDevices, "device returned without a recognised onboardingStatus.", "devices returned without a recognised onboardingStatus.")
		sensors.Remediation = "Verify the Defender for Endpoint machines API response and onboarding status values, then sync again."
		findings = append(findings, sensors)
	default:
		addWithState(AreaDefenderSensors, "pass", fmt.Sprintf("All %d onboarded devices have active Defender sensors.", s.Defender.OnboardedDevices), sensors)
	}

	// 3b. Active High/Critical Defender alerts.
	alerts := M365Finding{
		CheckID:     "M365-DEFENDER-ALERTS",
		Domain:      "Defender",
		Severity:    "high",
		Title:       "Resolve active High and Critical Defender alerts",
		Remediation: "Triage, contain and resolve open High and Critical alerts in the Microsoft Defender portal.",
		Frameworks:  []string{"ISO 27001 A.8.16"},
	}
	switch {
	case s.Coverage[AreaDefenderAlerts].Status != AreaOK:
		findings = append(findings, notAssessed(AreaDefenderAlerts, alerts))
	case s.Defender.ActiveAlerts > 0:
		addWithState(AreaDefenderAlerts, "fail", countOf(s.Defender.ActiveAlerts, "unresolved High or Critical Defender alert is active.", "unresolved High or Critical Defender alerts are active."), alerts)
	case s.Defender.UnknownSeverityAlerts > 0:
		alerts.Status = "not_assessed"
		alerts.CurrentValue = countOf(s.Defender.UnknownSeverityAlerts, "unresolved Defender alert has an unknown or missing severity.", "unresolved Defender alerts have an unknown or missing severity.")
		alerts.Remediation = "Review the alert severity values in the Microsoft Defender portal, then sync again."
		findings = append(findings, alerts)
	default:
		addWithState(AreaDefenderAlerts, "pass", "No unresolved High or Critical Defender alerts are active.", alerts)
	}

	xdrIncidents := M365Finding{
		CheckID:     "M365-DEFENDER-XDR-INCIDENTS",
		Domain:      "Defender",
		Severity:    "high",
		Title:       "Triage and resolve active High Microsoft Defender XDR incidents",
		Remediation: "Investigate, contain and resolve open High and Critical incidents in the Microsoft Defender XDR portal across Entra ID, Exchange Online, Defender for Endpoint and Cloud Apps.",
		Frameworks:  []string{"ISO 27001 A.8.16", "NIST CSF DE.CM-09"},
	}
	si := s.SecurityIncidents
	switch {
	case s.Coverage[AreaSecurityIncidents].Status != AreaOK:
		findings = append(findings, notAssessed(AreaSecurityIncidents, xdrIncidents))
	case si.ActiveHighCount > 0:
		names := make([]string, 0, len(si.ActiveIncidents))
		for _, inc := range si.ActiveIncidents {
			if strings.TrimSpace(inc.DisplayName) != "" {
				names = append(names, inc.DisplayName)
			}
		}
		msg := countOf(si.ActiveHighCount, "active High or Critical Defender XDR incident is open.", "active High or Critical Defender XDR incidents are open.")
		if len(names) > 0 {
			msg = fmt.Sprintf("%s: %s.", countOf(si.ActiveHighCount, "active High or Critical Defender XDR incident is open", "active High or Critical Defender XDR incidents are open"), someOf(names, 3))
		}
		if si.UnknownSeverityCount > 0 {
			msg += " " + countOf(si.UnknownSeverityCount, "additional open incident has an unknown severity.", "additional open incidents have an unknown severity.")
		}
		if si.UnknownStatusCount > 0 {
			msg += " " + countOf(si.UnknownStatusCount, "additional incident has an unknown status.", "additional incidents have an unknown status.")
		}
		addWithState(AreaSecurityIncidents, "fail", msg, xdrIncidents)
	case si.UnknownSeverityCount > 0 || si.UnknownStatusCount > 0:
		var parts []string
		if si.UnknownSeverityCount > 0 {
			parts = append(parts, countOf(si.UnknownSeverityCount, "open incident has an unknown or missing severity", "open incidents have an unknown or missing severity"))
		}
		if si.UnknownStatusCount > 0 {
			parts = append(parts, countOf(si.UnknownStatusCount, "incident has an unknown or missing status", "incidents have an unknown or missing status"))
		}
		xdrIncidents.Status = "not_assessed"
		xdrIncidents.CurrentValue = "Microsoft Graph returned incomplete Defender XDR incident data: " + strings.Join(parts, "; ") + "."
		xdrIncidents.Remediation = "Review open incidents in the Microsoft Defender XDR portal, then sync again."
		findings = append(findings, xdrIncidents)
	default:
		msg := "No active High or Critical Microsoft Defender XDR incidents are open."
		if si.ActiveMediumCount > 0 {
			msg += " " + countOf(si.ActiveMediumCount, "open Medium incident requires routine triage.", "open Medium incidents require routine triage.")
		}
		addWithState(AreaSecurityIncidents, "pass", msg, xdrIncidents)
	}

	riskyUsersFinding := M365Finding{
		CheckID:     "M365-ENTRA-RISKY-USERS",
		Domain:      "Entra ID",
		Severity:    "critical",
		Title:       "Remediate confirmed compromised and high-risk Entra ID users",
		Remediation: "Revoke active sessions, require phishing-resistant MFA re-registration and reset credentials for confirmed compromised or high-risk users in Microsoft Entra ID Protection.",
		Frameworks:  []string{"CIS M365 5.2.2.7", "ISO 27001 A.8.16", "NIST CSF DE.CM-09"},
	}
	ru := s.RiskyUsers
	switch {
	case s.Coverage[AreaRiskyUsers].Status != AreaOK:
		findings = append(findings, notAssessed(AreaRiskyUsers, riskyUsersFinding))
	case ru.ConfirmedCompromisedCount > 0 || ru.HighRiskCount > 0:
		var counts []string
		if ru.ConfirmedCompromisedCount > 0 {
			counts = append(counts, countOf(ru.ConfirmedCompromisedCount, "confirmed compromised user", "confirmed compromised users"))
		}
		if ru.HighRiskCount > 0 {
			counts = append(counts, countOf(ru.HighRiskCount, "high-risk user", "high-risk users"))
		}
		upns := make([]string, 0, len(ru.Users))
		for _, u := range ru.Users {
			if strings.TrimSpace(u.UserPrincipalName) != "" {
				upns = append(upns, u.UserPrincipalName)
			}
		}
		msg := fmt.Sprintf("Entra ID Protection flags %s", strings.Join(counts, " and "))
		if len(upns) > 0 {
			msg += ": " + someOf(upns, 3) + "."
		} else {
			msg += "."
		}
		if ru.UnknownRiskCount > 0 {
			msg += " " + countOf(ru.UnknownRiskCount, "additional at-risk user has an unknown or hidden risk level.", "additional at-risk users have an unknown or hidden risk level.")
		}
		if ru.UnknownStateCount > 0 {
			msg += " " + countOf(ru.UnknownStateCount, "additional user has an unknown risk state.", "additional users have an unknown risk state.")
		}
		addWithState(AreaRiskyUsers, "fail", msg, riskyUsersFinding)
	case ru.UnknownRiskCount > 0 || ru.UnknownStateCount > 0:
		var parts []string
		if ru.UnknownRiskCount > 0 {
			parts = append(parts, countOf(ru.UnknownRiskCount, "at-risk user has an unknown or hidden risk level", "at-risk users have an unknown or hidden risk level"))
		}
		if ru.UnknownStateCount > 0 {
			parts = append(parts, countOf(ru.UnknownStateCount, "user has an unknown or missing risk state", "users have an unknown or missing risk state"))
		}
		riskyUsersFinding.Status = "not_assessed"
		riskyUsersFinding.CurrentValue = "Microsoft Graph returned incomplete Entra ID Protection risky user data: " + strings.Join(parts, "; ") + "."
		riskyUsersFinding.Remediation = "Review flagged accounts in Microsoft Entra ID Protection, then sync again."
		findings = append(findings, riskyUsersFinding)
	default:
		msg := "No confirmed compromised or high-risk Entra ID users are currently flagged."
		if ru.MediumRiskCount > 0 {
			msg += " " + countOf(ru.MediumRiskCount, "medium-risk user requires routine review.", "medium-risk users require routine review.")
		}
		addWithState(AreaRiskyUsers, "pass", msg, riskyUsersFinding)
	}

	riskyWorkloadsFinding := M365Finding{
		CheckID:     "M365-ENTRA-RISKY-WORKLOADS",
		Domain:      "Entra ID",
		Severity:    "critical",
		Title:       "Remediate confirmed compromised and high-risk Entra ID workload identities",
		Remediation: "Disable or revoke credentials for confirmed compromised or high-risk service principals in Microsoft Entra ID Protection, review recent sign-ins and rotate affected secrets or certificates.",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges", "ISO 27001 A.8.16", "NIST CSF DE.CM-09"},
	}
	rw := s.RiskyWorkloads
	switch {
	case s.Coverage[AreaRiskyWorkloads].Status != AreaOK:
		findings = append(findings, notAssessed(AreaRiskyWorkloads, riskyWorkloadsFinding))
	case rw.ConfirmedCompromisedCount > 0 || rw.HighRiskCount > 0:
		var counts []string
		if rw.ConfirmedCompromisedCount > 0 {
			counts = append(counts, countOf(rw.ConfirmedCompromisedCount, "confirmed compromised workload identity", "confirmed compromised workload identities"))
		}
		if rw.HighRiskCount > 0 {
			counts = append(counts, countOf(rw.HighRiskCount, "high-risk workload identity", "high-risk workload identities"))
		}
		names := make([]string, 0, len(rw.Workloads))
		for _, w := range rw.Workloads {
			if strings.TrimSpace(w.DisplayName) != "" {
				names = append(names, w.DisplayName)
			}
		}
		msg := fmt.Sprintf("Entra ID Protection flags %s", strings.Join(counts, " and "))
		if len(names) > 0 {
			msg += ": " + someOf(names, 3) + "."
		} else {
			msg += "."
		}
		if rw.UnknownRiskCount > 0 {
			msg += " " + countOf(rw.UnknownRiskCount, "additional at-risk workload identity has an unknown or hidden risk level.", "additional at-risk workload identities have an unknown or hidden risk level.")
		}
		if rw.UnknownStateCount > 0 {
			msg += " " + countOf(rw.UnknownStateCount, "additional workload identity has an unknown risk state.", "additional workload identities have an unknown risk state.")
		}
		addWithState(AreaRiskyWorkloads, "fail", msg, riskyWorkloadsFinding)
	case rw.UnknownRiskCount > 0 || rw.UnknownStateCount > 0:
		var parts []string
		if rw.UnknownRiskCount > 0 {
			parts = append(parts, countOf(rw.UnknownRiskCount, "at-risk workload identity has an unknown or hidden risk level", "at-risk workload identities have an unknown or hidden risk level"))
		}
		if rw.UnknownStateCount > 0 {
			parts = append(parts, countOf(rw.UnknownStateCount, "workload identity has an unknown or missing risk state", "workload identities have an unknown or missing risk state"))
		}
		riskyWorkloadsFinding.Status = "not_assessed"
		riskyWorkloadsFinding.CurrentValue = "Microsoft Graph returned incomplete Entra ID Protection risky workload identity data: " + strings.Join(parts, "; ") + "."
		riskyWorkloadsFinding.Remediation = "Review flagged workload identities in Microsoft Entra ID Protection, then sync again."
		findings = append(findings, riskyWorkloadsFinding)
	default:
		msg := "No confirmed compromised or high-risk Entra ID workload identities are currently flagged."
		if rw.MediumRiskCount > 0 {
			msg += " " + countOf(rw.MediumRiskCount, "medium-risk workload identity requires routine review.", "medium-risk workload identities require routine review.")
		}
		addWithState(AreaRiskyWorkloads, "pass", msg, riskyWorkloadsFinding)
	}

	// 4. App credential hygiene: stale or long-lived client secrets on privileged apps.
	secretAge := M365Finding{
		CheckID:     "M365-ENTRA-APP-SECRET-AGE",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Rotate stale or long-lived secrets on privileged apps",
		Remediation: "Move privileged apps to managed identity or workload identity federation. Where a secret is still required, keep lifetimes at 365 days or less and rotate before 180 days.",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges"},
	}
	if s.Coverage[AreaAppCredentials].Status != AreaOK {
		findings = append(findings, notAssessed(AreaAppCredentials, secretAge))
	} else {
		var flagged, unknownAge []string
		for _, sp := range s.ServicePrincipals {
			if sp.CredentialType != "client_secret" {
				continue
			}
			if !sp.Tier0Escalation && len(sp.HighPrivilegePermissions) == 0 {
				continue
			}
			detail := sp.DisplayName
			if detail == "" {
				detail = sp.AppID
			}
			if sp.SecretAgeDays > appSecretMaxAgeDays || sp.MaxSecretLifetimeDays > appSecretMaxLifetimeDays {
				var reasons []string
				if sp.SecretAgeDays > appSecretMaxAgeDays {
					reasons = append(reasons, fmt.Sprintf("%dd old", sp.SecretAgeDays))
				}
				if sp.MaxSecretLifetimeDays > appSecretMaxLifetimeDays {
					reasons = append(reasons, fmt.Sprintf("%dd lifetime", sp.MaxSecretLifetimeDays))
				}
				flagged = append(flagged, fmt.Sprintf("%s (%s)", detail, strings.Join(reasons, ", ")))
			} else if sp.SecretAgeUnknown {
				unknownAge = append(unknownAge, detail)
			}
		}
		switch {
		case len(flagged) > 0:
			addWithState(AreaAppCredentials, "fail", fmt.Sprintf("%s with high-privilege permissions hold stale or long-lived client secrets: %s.", countOf(len(flagged), "app", "apps"), someOf(flagged, len(flagged))), secretAge)
		case len(unknownAge) > 0:
			secretAge.Status = "not_assessed"
			secretAge.CurrentValue = fmt.Sprintf("%s with high-privilege permissions hold active client secrets with a missing start date: %s.", countOf(len(unknownAge), "app", "apps"), someOf(unknownAge, len(unknownAge)))
			secretAge.Remediation = "Verify passwordCredentials startDateTime values in Entra ID, or move these apps to managed identity or workload identity federation."
			findings = append(findings, secretAge)
		default:
			addWithState(AreaAppCredentials, "pass", "No high-privilege app holds a client secret older than 180 days or with a lifetime over 365 days.", secretAge)
		}
	}

	// 4b. App certificate hygiene: stale or long-lived certificates on privileged apps.
	certAge := M365Finding{
		CheckID:     "M365-ENTRA-APP-CERT-AGE",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Rotate stale or long-lived certificates on privileged apps",
		Remediation: "Move privileged apps to managed identity or workload identity federation. Where an X.509 certificate is required, keep lifetimes at 365 days or less and rotate before expiry.",
		Frameworks:  []string{"Essential Eight: restrict administrative privileges"},
	}
	if s.Coverage[AreaAppCredentials].Status != AreaOK {
		findings = append(findings, notAssessed(AreaAppCredentials, certAge))
	} else {
		var flagged, unknownAge []string
		for _, sp := range s.ServicePrincipals {
			if sp.CredentialType != "certificate" {
				continue
			}
			if !sp.Tier0Escalation && len(sp.HighPrivilegePermissions) == 0 {
				continue
			}
			detail := sp.DisplayName
			if detail == "" {
				detail = sp.AppID
			}
			if sp.SecretAgeDays > appCertMaxAgeDays || sp.MaxSecretLifetimeDays > appCertMaxLifetimeDays {
				var reasons []string
				if sp.SecretAgeDays > appCertMaxAgeDays {
					reasons = append(reasons, fmt.Sprintf("%dd old", sp.SecretAgeDays))
				}
				if sp.MaxSecretLifetimeDays > appCertMaxLifetimeDays {
					reasons = append(reasons, fmt.Sprintf("%dd lifetime", sp.MaxSecretLifetimeDays))
				}
				flagged = append(flagged, fmt.Sprintf("%s (%s)", detail, strings.Join(reasons, ", ")))
			} else if sp.SecretAgeUnknown {
				unknownAge = append(unknownAge, detail)
			}
		}
		switch {
		case len(flagged) > 0:
			addWithState(AreaAppCredentials, "fail", fmt.Sprintf("%s with high-privilege permissions hold stale or long-lived certificates: %s.", countOf(len(flagged), "app", "apps"), someOf(flagged, len(flagged))), certAge)
		case len(unknownAge) > 0:
			certAge.Status = "not_assessed"
			certAge.CurrentValue = fmt.Sprintf("%s with high-privilege permissions hold active certificates with a missing start date: %s.", countOf(len(unknownAge), "app", "apps"), someOf(unknownAge, len(unknownAge)))
			certAge.Remediation = "Verify keyCredentials startDateTime values in Entra ID, or move these apps to managed identity or workload identity federation."
			findings = append(findings, certAge)
		default:
			addWithState(AreaAppCredentials, "pass", "No high-privilege app holds a certificate older than 365 days or with a lifetime over 365 days.", certAge)
		}
	}

	// 5. SharePoint and OneDrive external sharing, guest resharing, and legacy auth.
	spoAnon := M365Finding{
		CheckID:     "M365-SPO-ANONYMOUS-LINKS",
		Domain:      "SharePoint & OneDrive",
		Severity:    "high",
		Title:       "Turn off anonymous sharing links in SharePoint and OneDrive",
		Remediation: "In the SharePoint admin centre, under Policies > Sharing, limit external sharing to New and existing guests or less.",
		Frameworks:  []string{"CIS M365 7.2.3"},
	}
	switch {
	case s.Coverage[AreaSharePoint].Status != AreaOK:
		findings = append(findings, notAssessed(AreaSharePoint, spoAnon))
	case s.SharePoint.SharingCapability == "":
		spoAnon.Status = "not_assessed"
		spoAnon.CurrentValue = "Microsoft Graph did not return sharingCapability in the SharePoint tenant settings."
		spoAnon.Remediation = "Verify the app has SharePointTenantSettings.Read.All with admin consent, then sync again."
		findings = append(findings, spoAnon)
	default:
		switch strings.ToLower(strings.TrimSpace(s.SharePoint.SharingCapability)) {
		case "externaluserandguestsharing":
			addWithState(AreaSharePoint, "fail", "Anonymous \"Anyone\" sharing links are enabled (externalUserAndGuestSharing).", spoAnon)
		case "disabled", "existingexternalusersharingonly", "externalusersharingonly":
			addWithState(AreaSharePoint, "pass", fmt.Sprintf("Anonymous sharing links are turned off (%s).", s.SharePoint.SharingCapability), spoAnon)
		default:
			spoAnon.Status = "not_assessed"
			spoAnon.CurrentValue = fmt.Sprintf("Microsoft Graph returned an unrecognised sharingCapability value (%s).", s.SharePoint.SharingCapability)
			spoAnon.Remediation = "Review external sharing settings in the SharePoint admin centre, then sync again."
			findings = append(findings, spoAnon)
		}
	}

	spoReshare := M365Finding{
		CheckID:     "M365-SPO-GUEST-RESHARING",
		Domain:      "SharePoint & OneDrive",
		Severity:    "medium",
		Title:       "Stop guests from resharing files they do not own",
		Remediation: "In the SharePoint admin centre, under Policies > Sharing > More external sharing settings, turn off Allow guests to share items they don't own.",
		Frameworks:  []string{"CIS M365 7.2.4"},
	}
	switch {
	case s.Coverage[AreaSharePoint].Status != AreaOK:
		findings = append(findings, notAssessed(AreaSharePoint, spoReshare))
	case s.SharePoint.ResharingByExternalUsers == nil:
		spoReshare.Status = "not_assessed"
		spoReshare.CurrentValue = "Microsoft Graph did not return isResharingByExternalUsersEnabled in the SharePoint tenant settings."
		spoReshare.Remediation = "Verify the app has SharePointTenantSettings.Read.All with admin consent, then sync again."
		findings = append(findings, spoReshare)
	case *s.SharePoint.ResharingByExternalUsers:
		addWithState(AreaSharePoint, "fail", "External users and guests can reshare files and folders they do not own.", spoReshare)
	default:
		addWithState(AreaSharePoint, "pass", "External users and guests cannot reshare items they do not own.", spoReshare)
	}

	spoMatch := M365Finding{
		CheckID:     "M365-SPO-INVITED-USER-MATCH",
		Domain:      "SharePoint & OneDrive",
		Severity:    "medium",
		Title:       "Require guests to sign in with the exact invited account",
		Remediation: "In the SharePoint admin centre, under Policies > Sharing > More external sharing settings, turn on Guests must sign in using the same account to which sharing invitations are sent.",
		Frameworks:  []string{"CIS M365 7.2.5"},
	}
	switch {
	case s.Coverage[AreaSharePoint].Status != AreaOK:
		findings = append(findings, notAssessed(AreaSharePoint, spoMatch))
	case s.SharePoint.RequireAcceptingUserMatch == nil:
		spoMatch.Status = "not_assessed"
		spoMatch.CurrentValue = "Microsoft Graph did not return isRequireAcceptingUserToMatchInvitedUserEnabled in the SharePoint tenant settings."
		spoMatch.Remediation = "Verify the app has SharePointTenantSettings.Read.All with admin consent, then sync again."
		findings = append(findings, spoMatch)
	case *s.SharePoint.RequireAcceptingUserMatch:
		addWithState(AreaSharePoint, "pass", "Guests must sign in with the exact account that received the sharing invitation.", spoMatch)
	default:
		addWithState(AreaSharePoint, "fail", "Sharing invitations can be redeemed by a different account than the one invited.", spoMatch)
	}

	spoDomains := M365Finding{
		CheckID:     "M365-SPO-DOMAIN-RESTRICTION",
		Domain:      "SharePoint & OneDrive",
		Severity:    "medium",
		Title:       "Restrict SharePoint external sharing by domain",
		Remediation: "In the SharePoint admin centre, under Policies > Sharing > More external sharing settings, limit external sharing by domain using an allowlist or blocklist.",
		Frameworks:  []string{"CIS M365 7.2.4"},
	}
	switch {
	case s.Coverage[AreaSharePoint].Status != AreaOK:
		findings = append(findings, notAssessed(AreaSharePoint, spoDomains))
	case strings.EqualFold(strings.TrimSpace(s.SharePoint.SharingCapability), "disabled"):
		addWithState(AreaSharePoint, "pass", "External sharing is disabled across the tenant, so domain restrictions are not needed.", spoDomains)
	default:
		mode := strings.ToLower(strings.TrimSpace(s.SharePoint.SharingDomainRestrictionMode))
		switch mode {
		case "allowlist":
			if n := s.SharePoint.SharingAllowedDomainsCount; n > 0 {
				addWithState(AreaSharePoint, "pass", fmt.Sprintf("External sharing is restricted to an allowlist of %s.", countOf(n, "domain", "domains")), spoDomains)
			} else {
				addWithState(AreaSharePoint, "fail", "Domain allowlist mode is set, but no allowed domains are listed.", spoDomains)
			}
		case "blocklist":
			if n := s.SharePoint.SharingBlockedDomainsCount; n > 0 {
				addWithState(AreaSharePoint, "pass", fmt.Sprintf("External sharing blocks %s.", countOf(n, "domain", "domains")), spoDomains)
			} else {
				addWithState(AreaSharePoint, "fail", "Domain blocklist mode is set, but no blocked domains are listed.", spoDomains)
			}
		case "none":
			addWithState(AreaSharePoint, "fail", "External sharing is not restricted by a domain allowlist or blocklist.", spoDomains)
		default:
			spoDomains.Status = "not_assessed"
			spoDomains.CurrentValue = "Microsoft Graph did not return a recognised sharingDomainRestrictionMode in the SharePoint tenant settings."
			spoDomains.Remediation = "Verify the app has SharePointTenantSettings.Read.All with admin consent, then sync again."
			findings = append(findings, spoDomains)
		}
	}

	spoLegacy := M365Finding{
		CheckID:     "M365-SPO-LEGACY-AUTH",
		Domain:      "SharePoint & OneDrive",
		Severity:    "high",
		Title:       "Block legacy authentication in SharePoint and OneDrive",
		Remediation: "In the SharePoint admin centre, under Policies > Access control > Apps that don't use modern authentication, block access.",
		Frameworks:  []string{"CIS M365 7.2.1"},
	}
	switch {
	case s.Coverage[AreaSharePoint].Status != AreaOK:
		findings = append(findings, notAssessed(AreaSharePoint, spoLegacy))
	case s.SharePoint.LegacyAuthProtocolsEnabled == nil:
		spoLegacy.Status = "not_assessed"
		spoLegacy.CurrentValue = "Microsoft Graph did not return isLegacyAuthProtocolsEnabled in the SharePoint tenant settings."
		spoLegacy.Remediation = "Verify the app has SharePointTenantSettings.Read.All with admin consent, then sync again."
		findings = append(findings, spoLegacy)
	case *s.SharePoint.LegacyAuthProtocolsEnabled:
		addWithState(AreaSharePoint, "fail", "SharePoint and OneDrive accept legacy authentication protocols.", spoLegacy)
	default:
		addWithState(AreaSharePoint, "pass", "SharePoint and OneDrive block legacy authentication protocols.", spoLegacy)
	}

	spoIdle := M365Finding{
		CheckID:     "M365-SPO-IDLE-SIGNOUT",
		Domain:      "SharePoint & OneDrive",
		Severity:    "medium",
		Title:       "Sign out idle SharePoint and OneDrive web sessions",
		Remediation: "In the SharePoint admin centre, under Policies > Access control > Idle session sign-out, turn on automatic sign-out for inactive users after 3 hours or less.",
		Frameworks:  []string{"CIS M365 7.2.10"},
	}
	switch {
	case s.Coverage[AreaSharePoint].Status != AreaOK:
		findings = append(findings, notAssessed(AreaSharePoint, spoIdle))
	case s.SharePoint.IdleSessionSignOutEnabled == nil:
		spoIdle.Status = "not_assessed"
		spoIdle.CurrentValue = "Microsoft Graph did not return idleSessionSignOut.isEnabled in the SharePoint tenant settings."
		spoIdle.Remediation = "Verify the app has SharePointTenantSettings.Read.All with admin consent, then sync again."
		findings = append(findings, spoIdle)
	case !*s.SharePoint.IdleSessionSignOutEnabled:
		addWithState(AreaSharePoint, "fail", "Idle session sign-out is disabled for SharePoint and OneDrive web sessions.", spoIdle)
	case s.SharePoint.IdleSessionSignOutAfterSeconds <= 0:
		spoIdle.Status = "not_assessed"
		spoIdle.CurrentValue = "Idle session sign-out is enabled, but Microsoft Graph did not return a valid signOutAfterInSeconds timeout."
		spoIdle.Remediation = "Review idle session sign-out settings in the SharePoint admin centre, then sync again."
		findings = append(findings, spoIdle)
	case s.SharePoint.IdleSessionSignOutAfterSeconds > spoIdleSignOutMaxSeconds:
		addWithState(AreaSharePoint, "fail", fmt.Sprintf("Idle session sign-out is set to %s, longer than the 3-hour limit.", formatIdleDuration(s.SharePoint.IdleSessionSignOutAfterSeconds)), spoIdle)
	default:
		addWithState(AreaSharePoint, "pass", fmt.Sprintf("Idle SharePoint and OneDrive sessions sign out after %s.", formatIdleDuration(s.SharePoint.IdleSessionSignOutAfterSeconds)), spoIdle)
	}

	spoSync := M365Finding{
		CheckID:     "M365-SPO-UNMANAGED-SYNC",
		Domain:      "SharePoint & OneDrive",
		Severity:    "medium",
		Title:       "Restrict SharePoint and OneDrive sync to domain-joined devices",
		Remediation: "In the SharePoint admin centre, under Settings > OneDrive Sync, allow syncing only on PCs joined to specific domains.",
		Frameworks:  []string{"CIS M365 7.2.11"},
	}
	switch {
	case s.Coverage[AreaSharePoint].Status != AreaOK:
		findings = append(findings, notAssessed(AreaSharePoint, spoSync))
	case s.SharePoint.UnmanagedSyncAppRestricted == nil:
		spoSync.Status = "not_assessed"
		spoSync.CurrentValue = "Microsoft Graph did not return isUnmanagedSyncAppForTenantRestricted in the SharePoint tenant settings."
		spoSync.Remediation = "Verify the app has SharePointTenantSettings.Read.All with admin consent, then sync again."
		findings = append(findings, spoSync)
	case *s.SharePoint.UnmanagedSyncAppRestricted:
		addWithState(AreaSharePoint, "pass", "SharePoint and OneDrive sync is restricted to domain-joined devices.", spoSync)
	default:
		addWithState(AreaSharePoint, "fail", "Unmanaged devices can sync SharePoint and OneDrive libraries.", spoSync)
	}

	// 6. Entra ID default cross-tenant inbound B2B collaboration and direct connect policies.
	crossTenant := M365Finding{
		CheckID:     "M365-ENTRA-CROSS-TENANT-B2B",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Block default inbound B2B collaboration from unlisted external organisations",
		Remediation: "In Entra ID under External Identities > Cross-tenant access settings > Default settings, block inbound B2B collaboration access for all users and approve partner organisations individually.",
		Frameworks:  []string{"CIS M365 5.1.6"},
	}
	switch {
	case s.Coverage[AreaCrossTenant].Status != AreaOK:
		findings = append(findings, notAssessed(AreaCrossTenant, crossTenant))
	case s.CrossTenant.B2BInboundUsersAccessType == "" && s.CrossTenant.IsServiceDefault != nil && *s.CrossTenant.IsServiceDefault:
		addWithState(AreaCrossTenant, "fail", "Cross-tenant access uses the Microsoft service default, which allows inbound B2B collaboration from all external organisations.", crossTenant)
	case strings.EqualFold(s.CrossTenant.B2BInboundUsersAccessType, "blocked") && s.CrossTenant.B2BInboundAllUsersTarget != nil && *s.CrossTenant.B2BInboundAllUsersTarget:
		addWithState(AreaCrossTenant, "pass", "Default cross-tenant access blocks inbound B2B collaboration from unlisted external organisations.", crossTenant)
	case strings.EqualFold(s.CrossTenant.B2BInboundUsersAccessType, "allowed") && s.CrossTenant.B2BInboundAllUsersTarget != nil && *s.CrossTenant.B2BInboundAllUsersTarget:
		addWithState(AreaCrossTenant, "fail", "Default cross-tenant access allows inbound B2B collaboration from all external organisations.", crossTenant)
	default:
		crossTenant.Status = "not_assessed"
		crossTenant.CurrentValue = "Microsoft Graph did not return a clear tenant-wide default inbound B2B collaboration policy."
		crossTenant.Remediation = "Verify the app has Policy.Read.All with admin consent and review Cross-tenant access default settings in Entra ID, then sync again."
		findings = append(findings, crossTenant)
	}

	crossTenantDirect := M365Finding{
		CheckID:     "M365-ENTRA-CROSS-TENANT-DIRECT",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Block default inbound B2B direct connect from unlisted external organisations",
		Remediation: "In Entra ID under External Identities > Cross-tenant access settings > Default settings, block inbound B2B direct connect access for all users and approve partner organisations individually.",
		Frameworks:  []string{"CIS M365 5.1.6"},
	}
	switch {
	case s.Coverage[AreaCrossTenant].Status != AreaOK:
		findings = append(findings, notAssessed(AreaCrossTenant, crossTenantDirect))
	case s.CrossTenant.B2BDirectInboundUsersAccessType == "" && s.CrossTenant.IsServiceDefault != nil && *s.CrossTenant.IsServiceDefault:
		addWithState(AreaCrossTenant, "pass", "Cross-tenant access uses the Microsoft service default, which blocks inbound B2B direct connect from external organisations.", crossTenantDirect)
	case strings.EqualFold(s.CrossTenant.B2BDirectInboundUsersAccessType, "blocked") && s.CrossTenant.B2BDirectInboundAllUsersTarget != nil && *s.CrossTenant.B2BDirectInboundAllUsersTarget:
		addWithState(AreaCrossTenant, "pass", "Default cross-tenant access blocks inbound B2B direct connect from unlisted external organisations.", crossTenantDirect)
	case strings.EqualFold(s.CrossTenant.B2BDirectInboundUsersAccessType, "allowed") && s.CrossTenant.B2BDirectInboundAllUsersTarget != nil && *s.CrossTenant.B2BDirectInboundAllUsersTarget:
		addWithState(AreaCrossTenant, "fail", "Default cross-tenant access allows inbound B2B direct connect from all external organisations.", crossTenantDirect)
	default:
		crossTenantDirect.Status = "not_assessed"
		crossTenantDirect.CurrentValue = "Microsoft Graph did not return a clear tenant-wide default inbound B2B direct connect policy."
		crossTenantDirect.Remediation = "Verify the app has Policy.Read.All with admin consent and review Cross-tenant access default settings in Entra ID, then sync again."
		findings = append(findings, crossTenantDirect)
	}

	crossTenantOutbound := M365Finding{
		CheckID:     "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Block default outbound B2B collaboration to unlisted external organisations",
		Remediation: "In Entra ID under External Identities > Cross-tenant access settings > Default settings, block outbound B2B collaboration access for all users and approve partner organisations individually.",
		Frameworks:  []string{"CIS M365 5.1.6"},
	}
	switch {
	case s.Coverage[AreaCrossTenant].Status != AreaOK:
		findings = append(findings, notAssessed(AreaCrossTenant, crossTenantOutbound))
	case s.CrossTenant.B2BOutboundUsersAccessType == "" && s.CrossTenant.IsServiceDefault != nil && *s.CrossTenant.IsServiceDefault:
		addWithState(AreaCrossTenant, "fail", "Cross-tenant access uses the Microsoft service default, which allows outbound B2B collaboration to all external organisations.", crossTenantOutbound)
	case strings.EqualFold(s.CrossTenant.B2BOutboundUsersAccessType, "blocked") && s.CrossTenant.B2BOutboundAllUsersTarget != nil && *s.CrossTenant.B2BOutboundAllUsersTarget:
		addWithState(AreaCrossTenant, "pass", "Default cross-tenant access blocks outbound B2B collaboration to unlisted external organisations.", crossTenantOutbound)
	case strings.EqualFold(s.CrossTenant.B2BOutboundUsersAccessType, "allowed") && s.CrossTenant.B2BOutboundAllUsersTarget != nil && *s.CrossTenant.B2BOutboundAllUsersTarget:
		addWithState(AreaCrossTenant, "fail", "Default cross-tenant access allows outbound B2B collaboration to all external organisations.", crossTenantOutbound)
	default:
		crossTenantOutbound.Status = "not_assessed"
		crossTenantOutbound.CurrentValue = "Microsoft Graph did not return a clear tenant-wide default outbound B2B collaboration policy."
		crossTenantOutbound.Remediation = "Verify the app has Policy.Read.All with admin consent and review Cross-tenant access default settings in Entra ID, then sync again."
		findings = append(findings, crossTenantOutbound)
	}

	crossTenantDirectOutbound := M365Finding{
		CheckID:     "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Block default outbound B2B direct connect to unlisted external organisations",
		Remediation: "In Entra ID under External Identities > Cross-tenant access settings > Default settings, block outbound B2B direct connect access for all users and approve partner organisations individually.",
		Frameworks:  []string{"CIS M365 5.1.6"},
	}
	switch {
	case s.Coverage[AreaCrossTenant].Status != AreaOK:
		findings = append(findings, notAssessed(AreaCrossTenant, crossTenantDirectOutbound))
	case s.CrossTenant.B2BDirectOutboundUsersAccessType == "" && s.CrossTenant.IsServiceDefault != nil && *s.CrossTenant.IsServiceDefault:
		addWithState(AreaCrossTenant, "pass", "Cross-tenant access uses the Microsoft service default, which blocks outbound B2B direct connect to external organisations.", crossTenantDirectOutbound)
	case strings.EqualFold(s.CrossTenant.B2BDirectOutboundUsersAccessType, "blocked") && s.CrossTenant.B2BDirectOutboundAllUsersTarget != nil && *s.CrossTenant.B2BDirectOutboundAllUsersTarget:
		addWithState(AreaCrossTenant, "pass", "Default cross-tenant access blocks outbound B2B direct connect to unlisted external organisations.", crossTenantDirectOutbound)
	case strings.EqualFold(s.CrossTenant.B2BDirectOutboundUsersAccessType, "allowed") && s.CrossTenant.B2BDirectOutboundAllUsersTarget != nil && *s.CrossTenant.B2BDirectOutboundAllUsersTarget:
		addWithState(AreaCrossTenant, "fail", "Default cross-tenant access allows outbound B2B direct connect to all external organisations.", crossTenantDirectOutbound)
	default:
		crossTenantDirectOutbound.Status = "not_assessed"
		crossTenantDirectOutbound.CurrentValue = "Microsoft Graph did not return a clear tenant-wide default outbound B2B direct connect policy."
		crossTenantDirectOutbound.Remediation = "Verify the app has Policy.Read.All with admin consent and review Cross-tenant access default settings in Entra ID, then sync again."
		findings = append(findings, crossTenantDirectOutbound)
	}

	crossTenantTrust := M365Finding{
		CheckID:     "M365-ENTRA-CROSS-TENANT-TRUST",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Do not trust external MFA or device claims by default across tenants",
		Remediation: "In Entra ID under External Identities > Cross-tenant access settings > Default settings > Trust settings, clear Trust multifactor authentication, Trust compliant devices and Trust Microsoft Entra hybrid joined devices, and trust only approved partner organisations individually.",
		Frameworks:  []string{"CIS M365 5.1.6"},
	}
	if s.Coverage[AreaCrossTenant].Status != AreaOK {
		findings = append(findings, notAssessed(AreaCrossTenant, crossTenantTrust))
	} else {
		var trusted, missing []string
		for _, field := range []struct {
			val   *bool
			label string
			key   string
		}{
			{s.CrossTenant.InboundTrustMFAAccepted, "MFA", "isMfaAccepted"},
			{s.CrossTenant.InboundTrustCompliantDeviceAccepted, "compliant devices", "isCompliantDeviceAccepted"},
			{s.CrossTenant.InboundTrustHybridDeviceAccepted, "hybrid Entra-joined devices", "isHybridAzureADJoinedDeviceAccepted"},
		} {
			switch {
			case field.val == nil:
				missing = append(missing, field.key)
			case *field.val:
				trusted = append(trusted, field.label)
			}
		}
		switch {
		case len(trusted) > 0:
			msg := "Default cross-tenant access trusts " + AndList(trusted) + " from any external organisation."
			if len(missing) > 0 {
				msg += " Microsoft Graph did not return " + AndList(missing) + "."
			}
			addWithState(AreaCrossTenant, "fail", msg, crossTenantTrust)
		case len(missing) == 3 && s.CrossTenant.IsServiceDefault != nil && *s.CrossTenant.IsServiceDefault:
			addWithState(AreaCrossTenant, "pass", "Cross-tenant access uses the Microsoft service default, which does not trust external MFA or device claims.", crossTenantTrust)
		case len(missing) > 0:
			crossTenantTrust.Status = "not_assessed"
			crossTenantTrust.CurrentValue = "Microsoft Graph did not return " + AndList(missing) + " in the default cross-tenant inbound trust settings."
			crossTenantTrust.Remediation = "Verify the app has Policy.Read.All with admin consent and review Cross-tenant access default settings in Entra ID, then sync again."
			findings = append(findings, crossTenantTrust)
		default:
			addWithState(AreaCrossTenant, "pass", "Default cross-tenant access does not trust inbound MFA or device claims from unlisted external organisations.", crossTenantTrust)
		}
	}

	// 7. Intune managed device disk encryption and stale check-ins.
	deviceLabel := func(d IntuneDeviceRecord) string {
		if name := strings.TrimSpace(d.DeviceName); name != "" {
			return name
		}
		return d.ID
	}

	intuneEnc := M365Finding{
		CheckID:     "M365-INTUNE-ENCRYPTION",
		Domain:      "Intune",
		Severity:    "high",
		Title:       "Encrypt all Intune-managed devices",
		Remediation: "Enable BitLocker or FileVault encryption policies in Intune and remediate unencrypted devices listed on the Devices tab.",
		Frameworks:  []string{"Essential Eight", "ISO 27001 A.8.1", "CIS M365"},
	}
	switch {
	case s.Coverage[AreaIntune].Status != AreaOK:
		findings = append(findings, notAssessed(AreaIntune, intuneEnc))
	case s.Intune.TotalDevices == 0:
		intuneEnc.Status = "not_assessed"
		intuneEnc.CurrentValue = "No Intune-managed devices were returned to check encryption."
		intuneEnc.Remediation = "Verify devices are enrolled in Intune and the app has DeviceManagementManagedDevices.Read.All, then sync again."
		findings = append(findings, intuneEnc)
	case s.Intune.UnencryptedCount > 0:
		var unencrypted []string
		for _, d := range s.Intune.Devices {
			if !d.IsEncrypted && !d.EncryptionUnknown {
				unencrypted = append(unencrypted, deviceLabel(d))
			}
		}
		verb := "are"
		if s.Intune.UnencryptedCount == 1 {
			verb = "is"
		}
		msg := fmt.Sprintf("%d of %d managed devices %s not encrypted", s.Intune.UnencryptedCount, s.Intune.TotalDevices, verb)
		if len(unencrypted) > 0 {
			msg += ": " + someOf(unencrypted, s.Intune.UnencryptedCount)
		}
		msg += "."
		if s.Intune.UnknownEncryptionCount > 0 {
			msg += " " + countOf(s.Intune.UnknownEncryptionCount, "additional device did not report encryption status.", "additional devices did not report encryption status.")
		}
		addWithState(AreaIntune, "fail", msg, intuneEnc)
	case s.Intune.UnknownEncryptionCount > 0:
		intuneEnc.Status = "not_assessed"
		intuneEnc.CurrentValue = fmt.Sprintf("%d of %d managed devices did not report disk encryption status.", s.Intune.UnknownEncryptionCount, s.Intune.TotalDevices)
		intuneEnc.Remediation = "Verify the app has DeviceManagementManagedDevices.Read.All and check device encryption reporting in Intune, then sync again."
		findings = append(findings, intuneEnc)
	default:
		addWithState(AreaIntune, "pass", fmt.Sprintf("All %d Intune-managed devices report disk encryption enabled.", s.Intune.TotalDevices), intuneEnc)
	}

	intuneStale := M365Finding{
		CheckID:     "M365-INTUNE-STALE",
		Domain:      "Intune",
		Severity:    "medium",
		Title:       "Keep Intune-managed devices syncing within 30 days",
		Remediation: "Investigate stale devices in Intune, confirm whether they are still active, and retire lost or decommissioned endpoints.",
		Frameworks:  []string{"CIS M365", "ISO 27001 A.8.1"},
	}
	switch {
	case s.Coverage[AreaIntune].Status != AreaOK:
		findings = append(findings, notAssessed(AreaIntune, intuneStale))
	case s.Intune.TotalDevices == 0:
		intuneStale.Status = "not_assessed"
		intuneStale.CurrentValue = "No Intune-managed devices were returned to check sync age."
		intuneStale.Remediation = "Verify devices are enrolled in Intune and the app has DeviceManagementManagedDevices.Read.All, then sync again."
		findings = append(findings, intuneStale)
	case s.Intune.StaleDevicesCount > 0:
		ref := s.SyncedAt
		if ref.IsZero() {
			ref = time.Now().UTC()
		}
		var stale []string
		for _, d := range s.Intune.Devices {
			rawSync := strings.TrimSpace(d.LastSyncAt)
			if rawSync == "" {
				continue
			}
			parsed, err := time.Parse(time.RFC3339Nano, rawSync)
			if err == nil && ref.Sub(parsed) > intuneStaleMaxAge {
				stale = append(stale, deviceLabel(d))
			}
		}
		verb := "have"
		if s.Intune.StaleDevicesCount == 1 {
			verb = "has"
		}
		msg := fmt.Sprintf("%d of %d managed devices %s not synced with Intune in over 30 days", s.Intune.StaleDevicesCount, s.Intune.TotalDevices, verb)
		if len(stale) > 0 {
			msg += ": " + someOf(stale, s.Intune.StaleDevicesCount)
		}
		msg += "."
		if s.Intune.UnknownSyncCount > 0 {
			msg += " " + countOf(s.Intune.UnknownSyncCount, "additional device did not report a valid last sync timestamp.", "additional devices did not report a valid last sync timestamp.")
		}
		addWithState(AreaIntune, "fail", msg, intuneStale)
	case s.Intune.UnknownSyncCount > 0:
		intuneStale.Status = "not_assessed"
		intuneStale.CurrentValue = fmt.Sprintf("%d of %d managed devices did not report a valid last sync timestamp.", s.Intune.UnknownSyncCount, s.Intune.TotalDevices)
		intuneStale.Remediation = "Check device check-in telemetry in Intune and ensure the app has DeviceManagementManagedDevices.Read.All, then sync again."
		findings = append(findings, intuneStale)
	default:
		addWithState(AreaIntune, "pass", fmt.Sprintf("All %d Intune-managed devices synced within the last 30 days.", s.Intune.TotalDevices), intuneStale)
	}

	intuneJB := M365Finding{
		CheckID:     "M365-INTUNE-JAILBROKEN",
		Domain:      "Intune",
		Severity:    "high",
		Title:       "Block jailbroken or rooted devices in Intune",
		Remediation: "Configure Intune compliance policies to mark jailbroken or rooted devices as non-compliant and block their access with Conditional Access, then wipe or retire affected devices.",
		Frameworks:  []string{"CIS M365", "ISO 27001 A.8.1"},
	}
	switch {
	case s.Coverage[AreaIntune].Status != AreaOK:
		findings = append(findings, notAssessed(AreaIntune, intuneJB))
	case s.Intune.TotalDevices == 0:
		intuneJB.Status = "not_assessed"
		intuneJB.CurrentValue = "No Intune-managed devices were returned to check jailbreak or root status."
		intuneJB.Remediation = "Verify devices are enrolled in Intune and the app has DeviceManagementManagedDevices.Read.All, then sync again."
		findings = append(findings, intuneJB)
	case s.Intune.JailbrokenCount > 0:
		var jbDevices []string
		for _, d := range s.Intune.Devices {
			if strings.EqualFold(strings.TrimSpace(d.JailbrokenState), "true") {
				jbDevices = append(jbDevices, deviceLabel(d))
			}
		}
		verb := "is"
		if s.Intune.JailbrokenCount > 1 {
			verb = "are"
		}
		msg := fmt.Sprintf("%d of %d managed devices %s jailbroken or rooted", s.Intune.JailbrokenCount, s.Intune.TotalDevices, verb)
		if len(jbDevices) > 0 {
			msg += ": " + someOf(jbDevices, s.Intune.JailbrokenCount)
		}
		msg += "."
		if s.Intune.UnknownJailbreakCount > 0 {
			msg += " " + countOf(s.Intune.UnknownJailbreakCount, "additional device did not report jailbreak or root status.", "additional devices did not report jailbreak or root status.")
		}
		addWithState(AreaIntune, "fail", msg, intuneJB)
	case s.Intune.UnknownJailbreakCount > 0:
		intuneJB.Status = "not_assessed"
		intuneJB.CurrentValue = fmt.Sprintf("%d of %d managed devices did not report jailbreak or root status.", s.Intune.UnknownJailbreakCount, s.Intune.TotalDevices)
		intuneJB.Remediation = "Check mobile device compliance reporting in Intune and ensure the app has DeviceManagementManagedDevices.Read.All, then sync again."
		findings = append(findings, intuneJB)
	default:
		addWithState(AreaIntune, "pass", fmt.Sprintf("No jailbroken or rooted devices detected across %d Intune-managed devices.", s.Intune.TotalDevices), intuneJB)
	}

	secDefaults := M365Finding{
		CheckID:     "M365-ENTRA-SECURITY-DEFAULTS",
		Domain:      "Entra ID",
		Severity:    "critical",
		Title:       "Enforce Entra ID Security Defaults or Conditional Access",
		Remediation: "Turn on Entra ID Security Defaults for baseline MFA and legacy authentication blocking, or enable Conditional Access policies if your tenant has Entra ID P1 or P2.",
		Frameworks:  []string{"CIS Azure 5.1.1", "Essential Eight: multi-factor authentication"},
	}
	switch {
	case s.Coverage[AreaSecurityDefaults].Status != AreaOK:
		findings = append(findings, notAssessed(AreaSecurityDefaults, secDefaults))
	case s.SecurityDefaults.IsEnabled == nil:
		secDefaults.Status = "not_assessed"
		secDefaults.CurrentValue = "Microsoft did not report whether Security Defaults is enabled."
		secDefaults.Remediation = "Grant Policy.Read.All and sync again."
		findings = append(findings, secDefaults)
	case *s.SecurityDefaults.IsEnabled:
		addWithState(AreaSecurityDefaults, "pass", "Entra ID Security Defaults is enabled to enforce baseline MFA and block legacy authentication.", secDefaults)
	case !s.Covers(AreaConditionalAccess):
		secDefaults.Status = "not_assessed"
		secDefaults.CurrentValue = "Security Defaults is disabled, and Conditional Access could not be read to confirm whether policies replace it."
		secDefaults.Remediation = "Grant Policy.Read.All to read Conditional Access policies and sync again."
		findings = append(findings, secDefaults)
	case s.ConditionalAccess.EnabledCount > 0:
		addWithState(AreaSecurityDefaults, "pass", fmt.Sprintf("Security Defaults is disabled because %s active.", countOf(s.ConditionalAccess.EnabledCount, "Conditional Access policy is", "Conditional Access policies are")), secDefaults)
	default:
		addWithState(AreaSecurityDefaults, "fail", "Security Defaults is disabled and no Conditional Access policy is enabled, leaving the tenant without baseline MFA or legacy authentication enforcement.", secDefaults)
	}

	pimMFA := M365Finding{
		CheckID:     "M365-ENTRA-PIM-GA-MFA",
		Domain:      "Entra ID",
		Severity:    "critical",
		Title:       "Require MFA or authentication context on Global Administrator PIM activation",
		Remediation: "In Microsoft Entra PIM role settings for Global Administrator, require Azure MFA or a Conditional Access authentication context on activation.",
		Frameworks:  []string{"CIS M365 5.3", "Essential Eight: restrict administrative privileges"},
	}
	switch {
	case s.Coverage[AreaPIMPolicy].Status != AreaOK:
		findings = append(findings, notAssessed(AreaPIMPolicy, pimMFA))
	case !s.PIMPolicy.PolicyFound || s.PIMPolicy.ActivationMFARequired == nil:
		pimMFA.Status = "not_assessed"
		pimMFA.CurrentValue = "Microsoft Graph did not return Global Administrator PIM activation MFA settings."
		pimMFA.Remediation = "Grant RoleManagement.Read.Directory or RoleManagementPolicy.Read.Directory and sync again."
		findings = append(findings, pimMFA)
	case *s.PIMPolicy.ActivationMFARequired:
		if s.PIMPolicy.ActivationAuthContextClaim != "" {
			addWithState(AreaPIMPolicy, "pass", fmt.Sprintf("Global Administrator PIM activation enforces Conditional Access authentication context %s.", s.PIMPolicy.ActivationAuthContextClaim), pimMFA)
		} else {
			addWithState(AreaPIMPolicy, "pass", "Global Administrator PIM activation requires Azure MFA.", pimMFA)
		}
	default:
		addWithState(AreaPIMPolicy, "fail", "Global Administrator PIM activation does not require Azure MFA or a Conditional Access authentication context.", pimMFA)
	}

	pimApproval := M365Finding{
		CheckID:     "M365-ENTRA-PIM-GA-APPROVAL",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Require approval for Global Administrator PIM activation",
		Remediation: "In Microsoft Entra PIM role settings for Global Administrator, turn on Require approval to activate and assign designated approvers.",
		Frameworks:  []string{"CIS M365 5.3", "Essential Eight: restrict administrative privileges"},
	}
	switch {
	case s.Coverage[AreaPIMPolicy].Status != AreaOK:
		findings = append(findings, notAssessed(AreaPIMPolicy, pimApproval))
	case !s.PIMPolicy.PolicyFound || s.PIMPolicy.ActivationApprovalRequired == nil:
		pimApproval.Status = "not_assessed"
		pimApproval.CurrentValue = "Microsoft Graph did not return Global Administrator PIM activation approval settings."
		pimApproval.Remediation = "Grant RoleManagement.Read.Directory or RoleManagementPolicy.Read.Directory and sync again."
		findings = append(findings, pimApproval)
	case *s.PIMPolicy.ActivationApprovalRequired:
		addWithState(AreaPIMPolicy, "pass", "Global Administrator PIM activation requires approval.", pimApproval)
	default:
		addWithState(AreaPIMPolicy, "fail", "Global Administrator PIM activation does not require approval.", pimApproval)
	}

	pimDuration := M365Finding{
		CheckID:     "M365-ENTRA-PIM-GA-DURATION",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       fmt.Sprintf("Limit Global Administrator PIM activation duration to %d hours or less", pimMaxActivationHours),
		Remediation: fmt.Sprintf("In Microsoft Entra PIM role settings for Global Administrator, require expiration and cap maximum activation duration at %d hours or less.", pimMaxActivationHours),
		Frameworks:  []string{"CIS M365 5.3", "Essential Eight: restrict administrative privileges"},
	}
	switch {
	case s.Coverage[AreaPIMPolicy].Status != AreaOK:
		findings = append(findings, notAssessed(AreaPIMPolicy, pimDuration))
	case !s.PIMPolicy.PolicyFound || s.PIMPolicy.ActivationExpirationRequired == nil:
		pimDuration.Status = "not_assessed"
		pimDuration.CurrentValue = "Microsoft Graph did not return Global Administrator PIM activation expiration settings."
		pimDuration.Remediation = "Grant RoleManagement.Read.Directory or RoleManagementPolicy.Read.Directory and sync again."
		findings = append(findings, pimDuration)
	case !*s.PIMPolicy.ActivationExpirationRequired:
		addWithState(AreaPIMPolicy, "fail", "Global Administrator PIM activations do not require expiration.", pimDuration)
	case s.PIMPolicy.ActivationDurationUnclear || s.PIMPolicy.ActivationMaxHours <= 0:
		pimDuration.Status = "not_assessed"
		pimDuration.CurrentValue = "Microsoft Graph returned an unrecognised Global Administrator PIM activation duration."
		pimDuration.Remediation = "Review the maximum activation duration in Microsoft Entra PIM and sync again."
		findings = append(findings, pimDuration)
	case s.PIMPolicy.ActivationMaxHours <= pimMaxActivationHours:
		addWithState(AreaPIMPolicy, "pass", fmt.Sprintf("Global Administrator PIM activation is capped at %s (%s).", s.PIMPolicy.ActivationMaxDuration, countOf(s.PIMPolicy.ActivationMaxHours, "hour", "hours")), pimDuration)
	default:
		addWithState(AreaPIMPolicy, "fail", fmt.Sprintf("Global Administrator PIM activation allows %s (%s), above the %d-hour limit.", s.PIMPolicy.ActivationMaxDuration, countOf(s.PIMPolicy.ActivationMaxHours, "hour", "hours"), pimMaxActivationHours), pimDuration)
	}

	pimNoPerm := M365Finding{
		CheckID:     "M365-ENTRA-PIM-GA-NO-PERM",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Require expiration on active Global Administrator assignments in PIM",
		Remediation: "In Microsoft Entra PIM role settings for Global Administrator, disable permanent active assignments so active grants must expire.",
		Frameworks:  []string{"CIS M365 5.3", "Essential Eight: restrict administrative privileges"},
	}
	switch {
	case s.Coverage[AreaPIMPolicy].Status != AreaOK:
		findings = append(findings, notAssessed(AreaPIMPolicy, pimNoPerm))
	case !s.PIMPolicy.PolicyFound || s.PIMPolicy.ActiveAdminExpirationRequired == nil:
		pimNoPerm.Status = "not_assessed"
		pimNoPerm.CurrentValue = "Microsoft Graph did not return Global Administrator active assignment expiration settings."
		pimNoPerm.Remediation = "Grant RoleManagement.Read.Directory or RoleManagementPolicy.Read.Directory and sync again."
		findings = append(findings, pimNoPerm)
	case *s.PIMPolicy.ActiveAdminExpirationRequired:
		addWithState(AreaPIMPolicy, "pass", "Active Global Administrator assignments in PIM require expiration.", pimNoPerm)
	default:
		addWithState(AreaPIMPolicy, "fail", "Active Global Administrator assignments in PIM can be made permanent without expiring.", pimNoPerm)
	}

	intuneDefault := M365Finding{
		CheckID:     "M365-INTUNE-SECURE-BY-DEFAULT",
		Domain:      "Intune",
		Severity:    "high",
		Title:       "Mark devices with no Intune compliance policy assigned as non-compliant",
		Remediation: "In Microsoft Intune, under Tenant administration, Compliance policy settings, set 'Mark devices with no compliance policy assigned as' to Not compliant (secureByDefault = true).",
		Frameworks:  []string{"CIS M365", "ISO 27001 A.8.1"},
	}
	switch {
	case s.Coverage[AreaIntuneSettings].Status != AreaOK:
		findings = append(findings, notAssessed(AreaIntuneSettings, intuneDefault))
	case s.IntuneSettings.SecureByDefault == nil:
		intuneDefault.Status = "not_assessed"
		intuneDefault.CurrentValue = "Microsoft Graph did not report Intune's default compliance setting (secureByDefault)."
		intuneDefault.Remediation = "Grant DeviceManagementServiceConfig.Read.All and sync again."
		findings = append(findings, intuneDefault)
	case *s.IntuneSettings.SecureByDefault:
		addWithState(AreaIntuneSettings, "pass", "Devices with no Intune compliance policy assigned are marked non-compliant by default.", intuneDefault)
	default:
		addWithState(AreaIntuneSettings, "fail", "Devices with no Intune compliance policy assigned are marked compliant by default, letting unassigned endpoints bypass Conditional Access compliant-device rules.", intuneDefault)
	}

	intuneThreshold := M365Finding{
		CheckID:     "M365-INTUNE-CHECKIN-THRESHOLD",
		Domain:      "Intune",
		Severity:    "medium",
		Title:       "Keep Intune compliance validity period at 30 days or less",
		Remediation: "In Microsoft Intune, under Tenant administration, Compliance policy settings, set 'Compliance status validity period (days)' to 30 days or fewer.",
		Frameworks:  []string{"CIS M365", "ISO 27001 A.8.1"},
	}
	switch {
	case s.Coverage[AreaIntuneSettings].Status != AreaOK:
		findings = append(findings, notAssessed(AreaIntuneSettings, intuneThreshold))
	case s.IntuneSettings.ComplianceCheckinThresholdDays == nil || *s.IntuneSettings.ComplianceCheckinThresholdDays <= 0:
		intuneThreshold.Status = "not_assessed"
		intuneThreshold.CurrentValue = "Microsoft Graph did not report a valid Intune compliance status validity period."
		intuneThreshold.Remediation = "Grant DeviceManagementServiceConfig.Read.All and sync again."
		findings = append(findings, intuneThreshold)
	case *s.IntuneSettings.ComplianceCheckinThresholdDays <= intuneMaxComplianceThresholdDays:
		addWithState(AreaIntuneSettings, "pass", fmt.Sprintf("Intune marks devices non-compliant if they have not checked in within %s.", countOf(*s.IntuneSettings.ComplianceCheckinThresholdDays, "day", "days")), intuneThreshold)
	default:
		addWithState(AreaIntuneSettings, "fail", fmt.Sprintf("Intune compliance status validity period is %s, above the %d-day limit.", countOf(*s.IntuneSettings.ComplianceCheckinThresholdDays, "day", "days"), intuneMaxComplianceThresholdDays), intuneThreshold)
	}

	pwdExpiry := M365Finding{
		CheckID:     "M365-ENTRA-PASSWORD-EXPIRY",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Set cloud-managed Entra ID passwords not to expire",
		Remediation: "Set passwords to never expire (passwordValidityPeriodInDays = 2147483647) for verified cloud-managed domains in the Microsoft 365 admin center, and rely on MFA and banned-password protection instead of periodic forced resets.",
		Frameworks:  []string{"CIS M365 1.3.2", "ISM-1557"},
	}
	switch {
	case s.Coverage[AreaDomains].Status != AreaOK:
		findings = append(findings, notAssessed(AreaDomains, pwdExpiry))
	case len(s.Domains.ExpiringDomains) > 0:
		msg := fmt.Sprintf("Periodic password expiration is enforced on %s: %s.", countOf(len(s.Domains.ExpiringDomains), "verified cloud-managed domain", "verified cloud-managed domains"), someOf(s.Domains.ExpiringDomains, len(s.Domains.ExpiringDomains)))
		if len(s.Domains.UnknownExpiryDomains) > 0 {
			msg += fmt.Sprintf(" %s did not return an explicit passwordValidityPeriodInDays value.", countOf(len(s.Domains.UnknownExpiryDomains), "additional domain", "additional domains"))
		}
		addWithState(AreaDomains, "fail", msg, pwdExpiry)
	case s.Domains.ManagedVerifiedDomains == 0:
		pwdExpiry.Status = "not_assessed"
		if s.Domains.FederatedDomains > 0 {
			pwdExpiry.CurrentValue = "All verified domains are federated, so password expiration is managed by the external identity provider."
			pwdExpiry.Remediation = "Verify password expiration policy in your federated identity provider."
		} else {
			pwdExpiry.CurrentValue = "Microsoft Graph did not return any verified cloud-managed domains."
			pwdExpiry.Remediation = "Grant Domain.Read.All and verify domain settings in Microsoft Entra ID, then sync again."
		}
		findings = append(findings, pwdExpiry)
	case len(s.Domains.UnknownExpiryDomains) > 0:
		pwdExpiry.Status = "not_assessed"
		pwdExpiry.CurrentValue = fmt.Sprintf("Microsoft Graph did not explicitly return passwordValidityPeriodInDays for %s (%s), so Numbat cannot tell whether the tenant default expires passwords.", countOf(len(s.Domains.UnknownExpiryDomains), "verified cloud-managed domain", "verified cloud-managed domains"), someOf(s.Domains.UnknownExpiryDomains, len(s.Domains.UnknownExpiryDomains)))
		pwdExpiry.Remediation = "Confirm password expiration is set to never expire in the Microsoft 365 admin center, then sync again."
		findings = append(findings, pwdExpiry)
	default:
		addWithState(AreaDomains, "pass", fmt.Sprintf("All %s are configured so passwords do not expire periodically.", countOf(s.Domains.ManagedVerifiedDomains, "verified cloud-managed domain", "verified cloud-managed domains")), pwdExpiry)
	}

	namedLocs := M365Finding{
		CheckID:     "M365-CA-NAMED-LOCATIONS-BROAD",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Keep trusted Conditional Access IP named locations tightly scoped",
		Remediation: "In Microsoft Entra ID, under Protection, Conditional Access, Named locations, tighten trusted IP ranges to explicit corporate egress CIDRs (/16 or narrower for IPv4, /32 or narrower for IPv6) or turn off Mark as trusted location.",
		Frameworks:  []string{"CIS M365 5.2", "ISM-1508"},
	}
	switch {
	case s.Coverage[AreaNamedLocations].Status != AreaOK:
		findings = append(findings, notAssessed(AreaNamedLocations, namedLocs))
	case len(s.NamedLocations.BroadTrustedRanges) > 0:
		msg := fmt.Sprintf("Trusted Conditional Access IP named locations include overly broad CIDR ranges: %s.", someOf(s.NamedLocations.BroadTrustedRanges, len(s.NamedLocations.BroadTrustedRanges)))
		if len(s.NamedLocations.UnknownTrustedLocations) > 0 {
			msg += fmt.Sprintf(" %s could not be assessed.", countOf(len(s.NamedLocations.UnknownTrustedLocations), "additional location", "additional locations"))
		}
		addWithState(AreaNamedLocations, "fail", msg, namedLocs)
	case len(s.NamedLocations.UnknownTrustedLocations) > 0:
		namedLocs.Status = "not_assessed"
		namedLocs.CurrentValue = fmt.Sprintf("Microsoft Graph returned incomplete trust or CIDR data for %s.", someOf(s.NamedLocations.UnknownTrustedLocations, len(s.NamedLocations.UnknownTrustedLocations)))
		namedLocs.Remediation = "Verify trusted IP named locations and CIDR ranges in Microsoft Entra ID, then sync again."
		findings = append(findings, namedLocs)
	case s.NamedLocations.TrustedLocationCount == 0:
		addWithState(AreaNamedLocations, "pass", "No trusted IP named locations are configured, so no broad IP ranges weaken Conditional Access or sign-in risk detection.", namedLocs)
	default:
		addWithState(AreaNamedLocations, "pass", fmt.Sprintf("All %s use tightly scoped CIDR ranges (/16 or narrower for IPv4, /32 or narrower for IPv6).", countOf(s.NamedLocations.TrustedLocationCount, "trusted IP named location", "trusted IP named locations")), namedLocs)
	}

	oauthRisky := M365Finding{
		CheckID:     "M365-ENTRA-OAUTH-RISKY-GRANTS",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Review and remove overly broad tenant-wide OAuth delegated permission grants",
		Remediation: "In Microsoft Entra ID, under Enterprise applications, review each listed application's Permissions, revoke unneeded tenant-wide admin consent grants, and scope remaining integrations to least privilege.",
		Frameworks:  []string{"CIS M365 5.1.2", "Essential Eight: restrict administrative privileges"},
	}
	switch {
	case s.Coverage[AreaOAuthGrants].Status != AreaOK:
		findings = append(findings, notAssessed(AreaOAuthGrants, oauthRisky))
	case len(s.OAuthGrants.RiskyGrants) > 0:
		labels := make([]string, 0, len(s.OAuthGrants.RiskyGrants))
		for _, g := range s.OAuthGrants.RiskyGrants {
			labels = append(labels, fmt.Sprintf("%s (%s)", g.DisplayName, strings.Join(g.HighRiskScopes, ", ")))
		}
		addWithState(AreaOAuthGrants, "fail", fmt.Sprintf("%s hold tenant-wide high-risk OAuth delegated grants: %s.", countOf(len(s.OAuthGrants.RiskyGrants), "non-Microsoft app", "non-Microsoft apps"), someOf(labels, len(labels))), oauthRisky)
	default:
		addWithState(AreaOAuthGrants, "pass", fmt.Sprintf("No non-Microsoft tenant-wide OAuth delegated grants hold high-risk mail, file or directory scopes (%s checked).", countOf(s.OAuthGrants.TotalAllPrincipalsGrants, "tenant-wide grant", "tenant-wide grants")), oauthRisky)
	}

	personalEnrol := M365Finding{
		CheckID:     "M365-INTUNE-PERSONAL-ENROL",
		Domain:      "Intune",
		Severity:    "high",
		Title:       "Block personal (BYOD) device enrolment in Intune default restrictions",
		Remediation: "In Microsoft Intune admin centre, under Devices > Enrolment > Device platform restrictions, edit the default (priority 0) restriction and block personally owned devices for Windows, macOS, iOS/iPadOS and Android Enterprise (or block the platform entirely).",
		Frameworks:  []string{"ISO 27001 A.8.1", "CIS M365"},
	}
	switch {
	case s.Coverage[AreaIntuneEnrollment].Status != AreaOK:
		findings = append(findings, notAssessed(AreaIntuneEnrollment, personalEnrol))
	case !s.IntuneEnrollment.DefaultPlatformPolicyFound:
		personalEnrol.Status = "not_assessed"
		personalEnrol.CurrentValue = "Microsoft Graph did not return a default (priority 0) Intune platform enrolment restriction configuration."
		personalEnrol.Remediation = "Verify the app has DeviceManagementServiceConfig.Read.All with admin consent, then sync again."
		findings = append(findings, personalEnrol)
	case len(s.IntuneEnrollment.PersonalAllowedPlatforms) > 0:
		msg := fmt.Sprintf("Default Intune enrolment restriction allows personal (BYOD) enrolment on: %s.", strings.Join(s.IntuneEnrollment.PersonalAllowedPlatforms, ", "))
		if len(s.IntuneEnrollment.UnknownPersonalPlatforms) > 0 {
			msg += fmt.Sprintf(" Missing restriction settings for: %s.", strings.Join(s.IntuneEnrollment.UnknownPersonalPlatforms, ", "))
		}
		addWithState(AreaIntuneEnrollment, "fail", msg, personalEnrol)
	case len(s.IntuneEnrollment.UnknownPersonalPlatforms) > 0:
		personalEnrol.Status = "not_assessed"
		personalEnrol.CurrentValue = fmt.Sprintf("Default Intune enrolment restriction is missing platform restriction fields for: %s.", strings.Join(s.IntuneEnrollment.UnknownPersonalPlatforms, ", "))
		personalEnrol.Remediation = "Review the default platform enrolment restriction in Microsoft Intune admin centre, then sync again."
		findings = append(findings, personalEnrol)
	default:
		addWithState(AreaIntuneEnrollment, "pass", "Default Intune enrolment restriction blocks personal (BYOD) device enrolment across Windows, macOS, iOS/iPadOS and Android Enterprise.", personalEnrol)
	}

	androidDA := M365Finding{
		CheckID:     "M365-INTUNE-ANDROID-DA",
		Domain:      "Intune",
		Severity:    "medium",
		Title:       "Block legacy Android Device Administrator enrolment in Intune",
		Remediation: "In Microsoft Intune admin centre, under Devices > Enrolment > Device platform restrictions, edit the default (priority 0) restriction and block Android device administrator enrolment.",
		Frameworks:  []string{"ISO 27001 A.8.1", "CIS M365"},
	}
	switch {
	case s.Coverage[AreaIntuneEnrollment].Status != AreaOK:
		findings = append(findings, notAssessed(AreaIntuneEnrollment, androidDA))
	case !s.IntuneEnrollment.DefaultPlatformPolicyFound || s.IntuneEnrollment.AndroidDABlocked == nil:
		androidDA.Status = "not_assessed"
		androidDA.CurrentValue = "Microsoft Graph did not return the default (priority 0) Android Device Administrator restriction setting."
		androidDA.Remediation = "Review the default platform enrolment restriction in Microsoft Intune admin centre, then sync again."
		findings = append(findings, androidDA)
	case !*s.IntuneEnrollment.AndroidDABlocked:
		addWithState(AreaIntuneEnrollment, "fail", "Default Intune enrolment restriction still allows legacy Android Device Administrator enrolment.", androidDA)
	default:
		addWithState(AreaIntuneEnrollment, "pass", "Default Intune enrolment restriction blocks legacy Android Device Administrator enrolment.", androidDA)
	}

	deviceLimit := M365Finding{
		CheckID:     "M365-INTUNE-DEVICE-LIMIT",
		Domain:      "Intune",
		Severity:    "medium",
		Title:       "Limit the default number of Intune-enrolled devices per user",
		Remediation: "In Microsoft Intune admin centre, under Devices > Enrolment > Device limit restrictions, edit the default (priority 0) restriction and set the device limit to 10 or fewer.",
		Frameworks:  []string{"ISO 27001 A.8.1", "CIS M365"},
	}
	switch {
	case s.Coverage[AreaIntuneEnrollment].Status != AreaOK:
		findings = append(findings, notAssessed(AreaIntuneEnrollment, deviceLimit))
	case s.IntuneEnrollment.DefaultDeviceLimit == nil || *s.IntuneEnrollment.DefaultDeviceLimit <= 0:
		deviceLimit.Status = "not_assessed"
		deviceLimit.CurrentValue = "Microsoft Graph did not return a default (priority 0) Intune device enrolment limit configuration."
		deviceLimit.Remediation = "Verify the app has DeviceManagementServiceConfig.Read.All with admin consent, then sync again."
		findings = append(findings, deviceLimit)
	case *s.IntuneEnrollment.DefaultDeviceLimit > 10:
		addWithState(AreaIntuneEnrollment, "fail", fmt.Sprintf("Default Intune device enrolment limit allows %d devices per user (recommended: 10 or fewer).", *s.IntuneEnrollment.DefaultDeviceLimit), deviceLimit)
	default:
		addWithState(AreaIntuneEnrollment, "pass", fmt.Sprintf("Default Intune device enrolment limit is set to %s per user.", countOf(*s.IntuneEnrollment.DefaultDeviceLimit, "device", "devices")), deviceLimit)
	}

	groupCreation := M365Finding{
		CheckID:     "M365-ENTRA-GROUP-CREATION",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Restrict who can create Microsoft 365 groups and Teams",
		Remediation: "In Microsoft Entra ID, set EnableGroupCreation to false in the Group.Unified directory setting and specify a GroupCreationAllowedGroupId security group.",
		Frameworks:  []string{"CIS M365 5.1.2"},
	}
	switch {
	case s.Coverage[AreaGroupSettings].Status != AreaOK:
		findings = append(findings, notAssessed(AreaGroupSettings, groupCreation))
	case s.GroupSettings.EnableGroupCreation == nil && s.GroupSettings.EnableGroupCreationRaw != "":
		groupCreation.Status = "not_assessed"
		groupCreation.CurrentValue = fmt.Sprintf("Microsoft Graph returned an unrecognised EnableGroupCreation value (%s).", s.GroupSettings.EnableGroupCreationRaw)
		groupCreation.Remediation = "Review the Group.Unified directory setting in Microsoft Entra ID, then sync again."
		findings = append(findings, groupCreation)
	case s.GroupSettings.EnableGroupCreation != nil && !*s.GroupSettings.EnableGroupCreation:
		addWithState(AreaGroupSettings, "pass", "Microsoft 365 group creation is restricted (EnableGroupCreation is false).", groupCreation)
	case s.GroupSettings.EnableGroupCreation != nil && *s.GroupSettings.EnableGroupCreation:
		addWithState(AreaGroupSettings, "fail", "All users can create Microsoft 365 groups and Teams (EnableGroupCreation is true).", groupCreation)
	default:
		addWithState(AreaGroupSettings, "fail", "No Group.Unified override restricts group creation, so Microsoft's default allows all users to create Microsoft 365 groups and Teams.", groupCreation)
	}

	groupGuests := M365Finding{
		CheckID:     "M365-ENTRA-GROUP-GUESTS",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Restrict group owners from adding external guests to Microsoft 365 groups",
		Remediation: "In Microsoft Entra ID, set AllowToAddGuests to false in the Group.Unified directory setting unless guest access is managed through an approved workflow.",
		Frameworks:  []string{"CIS M365 5.1.6"},
	}
	switch {
	case s.Coverage[AreaGroupSettings].Status != AreaOK:
		findings = append(findings, notAssessed(AreaGroupSettings, groupGuests))
	case s.GroupSettings.AllowToAddGuests == nil && s.GroupSettings.AllowToAddGuestsRaw != "":
		groupGuests.Status = "not_assessed"
		groupGuests.CurrentValue = fmt.Sprintf("Microsoft Graph returned an unrecognised AllowToAddGuests value (%s).", s.GroupSettings.AllowToAddGuestsRaw)
		groupGuests.Remediation = "Review the Group.Unified directory setting in Microsoft Entra ID, then sync again."
		findings = append(findings, groupGuests)
	case s.GroupSettings.AllowToAddGuests != nil && !*s.GroupSettings.AllowToAddGuests:
		addWithState(AreaGroupSettings, "pass", "Group owners cannot add external guests to Microsoft 365 groups (AllowToAddGuests is false).", groupGuests)
	case s.GroupSettings.AllowToAddGuests != nil && *s.GroupSettings.AllowToAddGuests:
		addWithState(AreaGroupSettings, "fail", "Group owners can add external guests to Microsoft 365 groups (AllowToAddGuests is true).", groupGuests)
	default:
		addWithState(AreaGroupSettings, "fail", "No Group.Unified override disables guest additions, so Microsoft's default allows group owners to add external guests.", groupGuests)
	}

	pwdProtect := M365Finding{
		CheckID:     "M365-ENTRA-PASSWORD-PROTECTION",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Enable custom banned password protection and keep Smart Lockout at 10 or fewer attempts",
		Remediation: "In Microsoft Entra admin centre, under Protection > Authentication methods > Password protection, enable the custom banned password list and set Lockout threshold to 10 or fewer failed attempts.",
		Frameworks:  []string{"CIS M365 1.3.2"},
	}
	if s.Coverage[AreaGroupSettings].Status != AreaOK {
		findings = append(findings, notAssessed(AreaGroupSettings, pwdProtect))
	} else {
		var fails, unknowns []string
		gs := s.GroupSettings
		if gs.LockoutThresholdRaw != "" && gs.LockoutThreshold == nil {
			unknowns = append(unknowns, fmt.Sprintf("unrecognised LockoutThreshold value (%s)", gs.LockoutThresholdRaw))
		} else if gs.LockoutThreshold != nil && *gs.LockoutThreshold > 10 {
			fails = append(fails, fmt.Sprintf("Smart Lockout threshold is %d (recommended 10 or fewer)", *gs.LockoutThreshold))
		}
		if gs.EnableBannedPasswordRaw != "" && gs.EnableBannedPasswordCheck == nil {
			unknowns = append(unknowns, fmt.Sprintf("unrecognised EnableBannedPasswordCheck value (%s)", gs.EnableBannedPasswordRaw))
		} else if gs.EnableBannedPasswordCheck == nil || !*gs.EnableBannedPasswordCheck {
			fails = append(fails, "Custom banned password protection is not enabled")
		}
		switch {
		case len(fails) > 0:
			msg := strings.Join(fails, "; ") + "."
			if len(unknowns) > 0 {
				msg += " Also unable to parse: " + strings.Join(unknowns, "; ") + "."
			}
			addWithState(AreaGroupSettings, "fail", msg, pwdProtect)
		case len(unknowns) > 0:
			pwdProtect.Status = "not_assessed"
			pwdProtect.CurrentValue = "Microsoft Graph returned incomplete or unrecognised password protection settings: " + strings.Join(unknowns, "; ") + "."
			pwdProtect.Remediation = "Review Password Rule Settings in Microsoft Entra ID, then sync again."
			findings = append(findings, pwdProtect)
		default:
			lockMsg := "default 10"
			if gs.LockoutThreshold != nil {
				lockMsg = strconv.Itoa(*gs.LockoutThreshold)
			}
			addWithState(AreaGroupSettings, "pass", fmt.Sprintf("Custom banned password protection is enabled (EnableBannedPasswordCheck is true) and Smart Lockout threshold is %s failed attempts.", lockMsg), pwdProtect)
		}
	}

	tokenLifetime := M365Finding{
		CheckID:     "M365-ENTRA-TOKEN-LIFETIME",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Do not extend Entra ID access token lifetime past 1 hour",
		Remediation: "Remove or shorten custom Entra ID tokenLifetimePolicies so access tokens expire within 1 hour (01:00:00), and use Conditional Access session controls instead.",
		Frameworks:  []string{"CIS M365 5.2.2.8"},
	}
	tp := s.TokenPolicies
	switch {
	case s.Coverage[AreaTokenPolicies].Status != AreaOK:
		findings = append(findings, notAssessed(AreaTokenPolicies, tokenLifetime))
	case len(tp.LongLivedPolicies) > 0:
		msg := fmt.Sprintf("%s access token lifetime past 1 hour: %s.", countOf(len(tp.LongLivedPolicies), "custom token lifetime policy extends", "custom token lifetime policies extend"), someOf(tp.LongLivedPolicies, len(tp.LongLivedPolicies)))
		if len(tp.UnknownPolicies) > 0 {
			msg += fmt.Sprintf(" Could not parse: %s.", someOf(tp.UnknownPolicies, len(tp.UnknownPolicies)))
		}
		addWithState(AreaTokenPolicies, "fail", msg, tokenLifetime)
	case len(tp.UnknownPolicies) > 0:
		tokenLifetime.Status = "not_assessed"
		tokenLifetime.CurrentValue = fmt.Sprintf("Microsoft Graph returned unrecognised or incomplete token lifetime policy definitions: %s.", someOf(tp.UnknownPolicies, len(tp.UnknownPolicies)))
		tokenLifetime.Remediation = "Review custom token lifetime policies in Microsoft Entra ID, then sync again."
		findings = append(findings, tokenLifetime)
	case tp.TotalPolicies == 0:
		addWithState(AreaTokenPolicies, "pass", "No custom token lifetime policies extend access token lifetime past 1 hour.", tokenLifetime)
	default:
		addWithState(AreaTokenPolicies, "pass", fmt.Sprintf("%s checked; none extends access token lifetime past 1 hour.", countOf(tp.TotalPolicies, "custom token lifetime policy", "custom token lifetime policies")), tokenLifetime)
	}

	idleTimeout := M365Finding{
		CheckID:     "M365-ENTRA-IDLE-TIMEOUT",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Set Entra ID web idle session timeout to 3 hours or less",
		Remediation: "Create or update an organisation-default Entra ID activityBasedTimeoutPolicy with WebSessionIdleTimeout set to 03:00:00 (180 minutes) or less for ApplicationId default.",
		Frameworks:  []string{"CIS M365 5.2.2.8", "ISM-0428"},
	}
	it := s.IdleTimeout
	switch {
	case s.Coverage[AreaIdleTimeout].Status != AreaOK:
		findings = append(findings, notAssessed(AreaIdleTimeout, idleTimeout))
	case it.DefaultTimeoutMinutes != nil && *it.DefaultTimeoutMinutes > 180:
		msg := fmt.Sprintf("Organisation-default web idle session timeout is %s (%d minutes; recommended: 180 minutes or less).", it.DefaultTimeoutRaw, *it.DefaultTimeoutMinutes)
		if len(it.UnknownPolicies) > 0 {
			msg += fmt.Sprintf(" Could not parse: %s.", someOf(it.UnknownPolicies, len(it.UnknownPolicies)))
		}
		addWithState(AreaIdleTimeout, "fail", msg, idleTimeout)
	case len(it.UnknownPolicies) > 0:
		idleTimeout.Status = "not_assessed"
		idleTimeout.CurrentValue = fmt.Sprintf("Microsoft Graph returned unrecognised or incomplete web idle session timeout policy definitions: %s.", someOf(it.UnknownPolicies, len(it.UnknownPolicies)))
		idleTimeout.Remediation = "Review activity-based timeout policies in Microsoft Entra ID, then sync again."
		findings = append(findings, idleTimeout)
	case it.DefaultTimeoutMinutes == nil:
		addWithState(AreaIdleTimeout, "fail", "No organisation-default Entra ID web idle session timeout policy is configured.", idleTimeout)
	default:
		addWithState(AreaIdleTimeout, "pass", fmt.Sprintf("Organisation-default web idle session timeout is set to %s (%d minutes).", it.DefaultTimeoutRaw, *it.DefaultTimeoutMinutes), idleTimeout)
	}

	extSelfService := M365Finding{
		CheckID:     "M365-ENTRA-EXT-SELFSERVICE",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Disable External Identities self-service guest sign-up flows",
		Remediation: "In Microsoft Entra admin centre, under External Identities > External collaboration settings, disable Enable guest self-service sign up via user flows (authenticationFlowsPolicy.selfServiceSignUp.isEnabled = false).",
		Frameworks:  []string{"CIS M365 5.1.6"},
	}
	switch {
	case s.Coverage[AreaAuthFlows].Status != AreaOK:
		findings = append(findings, notAssessed(AreaAuthFlows, extSelfService))
	case s.AuthFlows.SelfServiceSignUpEnabled == nil:
		extSelfService.Status = "not_assessed"
		extSelfService.CurrentValue = "Microsoft Graph did not return authenticationFlowsPolicy.selfServiceSignUp.isEnabled."
		extSelfService.Remediation = "Review External Identities self-service sign-up settings in Microsoft Entra ID, then sync again."
		findings = append(findings, extSelfService)
	case *s.AuthFlows.SelfServiceSignUpEnabled:
		addWithState(AreaAuthFlows, "fail", "External Identities self-service guest sign-up via user flows is enabled.", extSelfService)
	default:
		addWithState(AreaAuthFlows, "pass", "External Identities self-service guest sign-up via user flows is disabled.", extSelfService)
	}

	partnerTrust := M365Finding{
		CheckID:     "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST",
		Domain:      "Entra ID",
		Severity:    "high",
		Title:       "Do not trust external MFA or device claims in cross-tenant partner overrides",
		Remediation: "In Microsoft Entra admin centre, under External Identities > Cross-tenant access settings > Organizational settings, disable inbound MFA, compliant device, hybrid joined device and compliant network trust unless formally approved for a sister tenant.",
		Frameworks:  []string{"CIS M365 5.1.6"},
	}
	cp := s.CrossTenantPartners
	switch {
	case s.Coverage[AreaCrossTenantPartners].Status != AreaOK:
		findings = append(findings, notAssessed(AreaCrossTenantPartners, partnerTrust))
	case len(cp.InboundTrustPartners) > 0:
		msg := fmt.Sprintf("%s inbound MFA or device claims: %s.", countOf(len(cp.InboundTrustPartners), "cross-tenant partner override trusts", "cross-tenant partner overrides trust"), someOf(cp.InboundTrustPartners, len(cp.InboundTrustPartners)))
		addWithState(AreaCrossTenantPartners, "fail", msg, partnerTrust)
	case cp.TotalPartners == 0:
		addWithState(AreaCrossTenantPartners, "pass", "No cross-tenant partner overrides trust inbound MFA or device claims.", partnerTrust)
	default:
		addWithState(AreaCrossTenantPartners, "pass", fmt.Sprintf("%s checked; none trusts inbound MFA or device claims.", countOf(cp.TotalPartners, "cross-tenant partner override", "cross-tenant partner overrides")), partnerTrust)
	}

	partnerAutoConsent := M365Finding{
		CheckID:     "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT",
		Domain:      "Entra ID",
		Severity:    "medium",
		Title:       "Disable automatic inbound user consent in cross-tenant partner overrides",
		Remediation: "In Microsoft Entra admin centre, under External Identities > Cross-tenant access settings > Organizational settings, turn off automatic inbound redemption (automaticUserConsentSettings.inboundAllowed = false) on external partner tenants.",
		Frameworks:  []string{"CIS M365 5.1.6"},
	}
	switch {
	case s.Coverage[AreaCrossTenantPartners].Status != AreaOK:
		findings = append(findings, notAssessed(AreaCrossTenantPartners, partnerAutoConsent))
	case len(cp.AutoConsentPartners) > 0:
		msg := fmt.Sprintf("%s automatic inbound user consent: %s.", countOf(len(cp.AutoConsentPartners), "cross-tenant partner override allows", "cross-tenant partner overrides allow"), someOf(cp.AutoConsentPartners, len(cp.AutoConsentPartners)))
		addWithState(AreaCrossTenantPartners, "fail", msg, partnerAutoConsent)
	case cp.TotalPartners == 0:
		addWithState(AreaCrossTenantPartners, "pass", "No cross-tenant partner overrides allow automatic inbound user consent.", partnerAutoConsent)
	default:
		addWithState(AreaCrossTenantPartners, "pass", fmt.Sprintf("%s checked; none allows automatic inbound user consent.", countOf(cp.TotalPartners, "cross-tenant partner override", "cross-tenant partner overrides")), partnerAutoConsent)
	}

	return findings
}

func judgeUserConsent(policies []string) (status, current string) {
	if len(policies) == 0 {
		return "pass", "User consent is disabled; administrators must approve app consent requests."
	}
	var unknown []string
	for _, raw := range policies {
		pol := strings.TrimSpace(raw)
		switch {
		case strings.EqualFold(pol, legacyUserConsentPolicy):
			return "fail", "Standard users can grant unverified apps access under the legacy policy (" + legacyUserConsentPolicy + ")."
		case strings.EqualFold(pol, lowUserConsentPolicy), strings.EqualFold(pol, recommendedUserConsentPolicy):
			continue
		default:
			unknown = append(unknown, pol)
		}
	}
	if len(unknown) > 0 {
		return "not_assessed", "A custom or unrecognised user consent policy is assigned (" + someOf(unknown, len(unknown)) + "). Numbat cannot tell whether it blocks unverified apps."
	}
	return "pass", "User consent is restricted to verified, low-impact app permissions (" + strings.Join(policies, ", ") + ")."
}

func judgeGuestAccess(roleID, invitesFrom string) (status, current string) {
	roleOK := strings.EqualFold(roleID, guestRoleRestrictedID)
	roleKnown := roleOK || strings.EqualFold(roleID, guestRoleUserID) || strings.EqualFold(roleID, guestRoleGuestID)
	invitesLower := strings.ToLower(invitesFrom)
	var invitesOK bool
	switch invitesLower {
	case "adminsandguestinviters", "none":
		invitesOK = true
	case "adminsguestinvitersandallmembers", "everyone":
		invitesOK = false
	default:
		return "not_assessed", fmt.Sprintf("Microsoft Graph returned an unrecognised allowInvitesFrom value (%s).", invitesFrom)
	}
	if roleOK && invitesOK {
		return "pass", fmt.Sprintf("Guest accounts use the restricted guest role and invitations are limited to %s.", invitesFrom)
	}
	if !roleKnown && invitesOK {
		return "not_assessed", fmt.Sprintf("Microsoft Graph returned an unrecognised guestUserRoleId (%s).", roleID)
	}
	var issues []string
	if !roleOK {
		issues = append(issues, "guest user role is "+guestRoleLabel(roleID))
	}
	if !invitesOK {
		issues = append(issues, "allowInvitesFrom is "+invitesFrom)
	}
	return "fail", "Guest access is broader than recommended: " + strings.Join(issues, "; ") + "."
}

func guestRoleLabel(id string) string {
	switch {
	case strings.EqualFold(id, guestRoleUserID):
		return "User (" + id + ")"
	case strings.EqualFold(id, guestRoleGuestID):
		return "Guest User (" + id + ")"
	case strings.EqualFold(id, guestRoleRestrictedID):
		return "Restricted Guest User (" + id + ")"
	default:
		return id
	}
}

func judgeWeakMFAMethods(sum AuthMethodsSummary) (status, current string) {
	var enabled []string
	if sum.SMSEnabledAllUsers != nil && *sum.SMSEnabledAllUsers {
		label := "SMS"
		if sum.SMSExcludedGroups > 0 {
			label += fmt.Sprintf(" (%s excluded)", countOf(sum.SMSExcludedGroups, "group", "groups"))
		}
		enabled = append(enabled, label)
	}
	if sum.VoiceEnabledAllUsers != nil && *sum.VoiceEnabledAllUsers {
		label := "Voice"
		if sum.VoiceExcludedGroups > 0 {
			label += fmt.Sprintf(" (%s excluded)", countOf(sum.VoiceExcludedGroups, "group", "groups"))
		}
		enabled = append(enabled, label)
	}
	if len(enabled) > 0 {
		return "fail", AndList(enabled) + " MFA enabled for all users."
	}
	var missing []string
	if sum.SMSEnabledAllUsers == nil {
		missing = append(missing, "SMS")
	}
	if sum.VoiceEnabledAllUsers == nil {
		missing = append(missing, "Voice")
	}
	if len(missing) > 0 {
		return "not_assessed", "Microsoft Graph did not return configuration for " + AndList(missing) + " authentication methods."
	}
	return "pass", "SMS and Voice MFA are not enabled for all users."
}
