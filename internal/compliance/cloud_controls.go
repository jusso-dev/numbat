package compliance

import (
	"fmt"
	"slices"
	"strings"

	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/m365"
)

type m365CheckSpec struct {
	area    string
	checkID string
	label   string
}

func uniqueStrings(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, it := range items {
		if it == "" || seen[it] {
			continue
		}
		seen[it] = true
		out = append(out, it)
	}
	return out
}

func ensurePeriod(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if strings.HasSuffix(s, ".") || strings.HasSuffix(s, "!") || strings.HasSuffix(s, "?") {
		return s
	}
	return s + "."
}

func m365Finding(snap *m365.Snapshot, id string) (m365.M365Finding, bool) {
	if snap == nil {
		return m365.M365Finding{}, false
	}
	var match m365.M365Finding
	found := false
	// Keep the worst outcome if a snapshot holds duplicate check IDs.
	rank := map[string]int{"pass": 0, "not_assessed": 1, "fail": 2}
	statusRank := func(s string) int {
		if r, ok := rank[s]; ok {
			return r
		}
		return rank["not_assessed"]
	}
	for _, fd := range snap.Findings {
		if fd.CheckID != id {
			continue
		}
		if !found || statusRank(fd.Status) > statusRank(match.Status) {
			match = fd
			found = true
		}
	}
	return match, found
}

func checkM365Findings(f *facts, specs []m365CheckSpec, passEvidence string) assessment {
	var failed, failActions, unknown, unknownActions []string
	passed := 0
	for _, sp := range specs {
		if !f.m365.Covers(sp.area) {
			unknown = append(unknown, ensurePeriod(f.m365Reason(sp.area)))
			continue
		}
		fd, ok := m365Finding(f.m365, sp.checkID)
		if !ok {
			unknown = append(unknown, fmt.Sprintf("%s (%s) was not returned by Microsoft 365.", sp.label, sp.checkID))
			continue
		}
		switch fd.Status {
		case "fail":
			msg := firstOf(strings.TrimSpace(fd.CurrentValue), strings.TrimSpace(fd.Title), sp.label+" failed.")
			failed = append(failed, ensurePeriod(msg))
			if act := strings.TrimSpace(fd.Remediation); act != "" {
				failActions = append(failActions, ensurePeriod(act))
			}
		case "pass":
			passed++
		default:
			msg := firstOf(strings.TrimSpace(fd.CurrentValue), sp.label+" could not be assessed.")
			unknown = append(unknown, ensurePeriod(msg))
			if act := strings.TrimSpace(fd.Remediation); act != "" {
				unknownActions = append(unknownActions, ensurePeriod(act))
			}
		}
	}
	if len(failed) > 0 {
		ev := strings.Join(uniqueStrings(failed), " ")
		if u := uniqueStrings(unknown); len(u) > 0 {
			ev += " " + strings.Join(u, " ")
		}
		return assessment{
			Status:   StatusFail,
			Evidence: ev,
			Action:   strings.Join(uniqueStrings(failActions), " "),
		}
	}
	if len(unknown) > 0 || passed < len(specs) {
		ev := strings.Join(uniqueStrings(unknown), " ")
		if ev == "" {
			ev = "Microsoft 365 did not return enough evidence to assess this control."
		}
		return assessment{
			Status:   StatusNotAssessed,
			Evidence: ev,
			Action:   strings.Join(uniqueStrings(unknownActions), " "),
		}
	}
	return assessment{Status: StatusPass, Evidence: passEvidence}
}

func entraAppConsentAndReg(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaEntraPolicies, checkID: "M365-ENTRA-USER-APP-REG", label: "Standard user app registration"},
		{area: m365.AreaEntraPolicies, checkID: "M365-ENTRA-USER-CONSENT", label: "User consent for unverified apps"},
		{area: m365.AreaEntraPolicies, checkID: "M365-ENTRA-RISKY-CONSENT", label: "User consent for risky applications"},
		{area: m365.AreaEntraPolicies, checkID: "M365-ENTRA-TENANT-CREATE", label: "Standard user tenant creation"},
		{area: m365.AreaEntraPolicies, checkID: "M365-ENTRA-SECURITY-GROUPS", label: "Standard user security group creation"},
		{area: m365.AreaEntraPolicies, checkID: "M365-ENTRA-BITLOCKER-KEYS", label: "Standard user BitLocker recovery key access"},
		{area: m365.AreaAdminConsent, checkID: "M365-ENTRA-ADMIN-CONSENT", label: "Admin consent request workflow"},
	}, "Microsoft Entra ID: standard users cannot register applications, create tenants or security groups, or read BitLocker recovery keys, user consent is disabled or restricted to verified low-impact permissions (with risky app consent blocked), and the admin consent workflow is enabled with reviewers.")
}

func entraGuestRestrictions(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaEntraPolicies, checkID: "M365-ENTRA-GUEST-ACCESS", label: "Guest access restrictions"},
		{area: m365.AreaCrossTenant, checkID: "M365-ENTRA-CROSS-TENANT-B2B", label: "Default inbound cross-tenant B2B collaboration"},
		{area: m365.AreaCrossTenant, checkID: "M365-ENTRA-CROSS-TENANT-DIRECT", label: "Default inbound cross-tenant B2B direct connect"},
		{area: m365.AreaCrossTenant, checkID: "M365-ENTRA-CROSS-TENANT-TRUST", label: "Default cross-tenant inbound trust settings"},
		{area: m365.AreaPrivilegedRoles, checkID: "M365-ENTRA-GUEST-ADMINS", label: "Guest accounts in Entra ID directory roles"},
	}, "Microsoft Entra ID: guest accounts use the restricted guest role, invitations are limited to administrators and guest inviters or turned off, default inbound B2B collaboration and direct connect are blocked, inbound MFA and device claims from unlisted tenants are not trusted, and no guest holds an Entra ID directory role.")
}

func entraDeviceJoinMFA(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaDeviceRegistration, checkID: "M365-ENTRA-DEVICE-JOIN-MFA", label: "MFA required to register or join devices"},
	}, "Microsoft Entra ID: MFA is required when registering or joining devices.")
}

func entraSignInRiskPolicy(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaConditionalAccess, checkID: "M365-CA-SIGNIN-RISK", label: "Conditional Access sign-in risk policy"},
	}, "Microsoft Entra ID: Conditional Access blocks or requires MFA for high-risk sign-ins.")
}

func entraUserRiskPolicy(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaConditionalAccess, checkID: "M365-CA-USER-RISK", label: "Conditional Access user risk policy"},
	}, "Microsoft Entra ID: Conditional Access blocks or requires MFA and password change for high-risk users.")
}

func entraAdminSessionLimits(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaConditionalAccess, checkID: "M365-CA-ADMIN-SESSION", label: "Conditional Access administrator session controls"},
	}, "Microsoft Entra ID: Conditional Access limits administrator sign-in frequency to 24 hours or less and disables persistent browser sessions.")
}

func entraRegSecurityInfo(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaConditionalAccess, checkID: "M365-CA-REG-SECURITY-INFO", label: "Conditional Access security info registration protection"},
	}, "Microsoft Entra ID: Conditional Access protects security info registration with MFA or a managed device.")
}

func entraDeviceCodeFlowBlocked(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaConditionalAccess, checkID: "M365-CA-DEVICE-CODE-FLOW", label: "Conditional Access device code flow blocking"},
	}, "Microsoft Entra ID: Conditional Access blocks OAuth device code sign-in flow.")
}

func entraSecurityDefaults(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaSecurityDefaults, checkID: "M365-ENTRA-SECURITY-DEFAULTS", label: "Entra ID Security Defaults"},
	}, "Microsoft Entra ID: Security Defaults is enabled, or Conditional Access policies are active.")
}

func entraPasswordExpiry(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaDomains, checkID: "M365-ENTRA-PASSWORD-EXPIRY", label: "Cloud-managed domain password expiration"},
	}, "Microsoft Entra ID: verified cloud-managed domains are configured so passwords do not expire periodically.")
}

func intuneSecureByDefault(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaIntuneSettings, checkID: "M365-INTUNE-SECURE-BY-DEFAULT", label: "Intune default compliance setting for unassigned devices"},
		{area: m365.AreaIntuneSettings, checkID: "M365-INTUNE-CHECKIN-THRESHOLD", label: "Intune compliance validity period"},
	}, "Microsoft Intune: unassigned devices are marked non-compliant by default and compliance status expires within 30 days.")
}

func entraOAuthRiskyGrants(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaOAuthGrants, checkID: "M365-ENTRA-OAUTH-RISKY-GRANTS", label: "Non-Microsoft tenant-wide OAuth delegated grants"},
	}, "Microsoft Entra ID: no non-Microsoft application holds tenant-wide high-risk OAuth delegated consent.")
}

func intuneEnrollmentRestrictions(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaIntuneEnrollment, checkID: "M365-INTUNE-PERSONAL-ENROL", label: "Intune default personal (BYOD) enrolment restriction"},
		{area: m365.AreaIntuneEnrollment, checkID: "M365-INTUNE-ANDROID-DA", label: "Intune legacy Android Device Administrator restriction"},
		{area: m365.AreaIntuneEnrollment, checkID: "M365-INTUNE-DEVICE-LIMIT", label: "Intune default device enrolment limit"},
	}, "Microsoft Intune: default enrolment restrictions block personal (BYOD) devices, block legacy Android Device Administrator enrolment and cap enrolled devices per user.")
}

func entraGroupCreationRestricted(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaGroupSettings, checkID: "M365-ENTRA-GROUP-CREATION", label: "Microsoft 365 group creation restriction"},
	}, "Microsoft Entra ID: Microsoft 365 group and Team creation is restricted (EnableGroupCreation is false).")
}

func entraGroupGuestsRestricted(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaGroupSettings, checkID: "M365-ENTRA-GROUP-GUESTS", label: "Microsoft 365 group guest addition restriction"},
	}, "Microsoft Entra ID: group owners cannot add external guests to Microsoft 365 groups (AllowToAddGuests is false).")
}

func entraPasswordProtection(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaGroupSettings, checkID: "M365-ENTRA-PASSWORD-PROTECTION", label: "Custom banned password protection and Smart Lockout threshold"},
	}, "Microsoft Entra ID: custom banned password protection is enabled and Smart Lockout threshold is 10 or fewer failed attempts.")
}

func entraPIMRolePolicy(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaPIMPolicy, checkID: "M365-ENTRA-PIM-GA-MFA", label: "Global Administrator PIM activation MFA"},
		{area: m365.AreaPIMPolicy, checkID: "M365-ENTRA-PIM-GA-APPROVAL", label: "Global Administrator PIM activation approval"},
		{area: m365.AreaPIMPolicy, checkID: "M365-ENTRA-PIM-GA-DURATION", label: "Global Administrator PIM activation duration"},
		{area: m365.AreaPIMPolicy, checkID: "M365-ENTRA-PIM-GA-NO-PERM", label: "Global Administrator PIM active assignment expiry"},
	}, "Microsoft Entra PIM: Global Administrator activation requires MFA or authentication context, requires approval, is limited to 8 hours or less, and active assignments require expiration.")
}

func entraTokenProtection(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaConditionalAccess, checkID: "M365-CA-TOKEN-PROTECTION", label: "Conditional Access token protection"},
	}, "Microsoft Entra ID: Conditional Access requires token protection for Windows desktop sign-in sessions accessing Exchange Online and SharePoint.")
}

func entraAdminPortalsMFA(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaConditionalAccess, checkID: "M365-CA-ADMIN-PORTALS-MFA", label: "Conditional Access MFA for Microsoft Admin Portals"},
	}, "Microsoft Entra ID: Conditional Access requires MFA for all users accessing Microsoft Admin Portals.")
}

func entraAzureMgmtMFA(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaConditionalAccess, checkID: "M365-CA-AZURE-MGMT-MFA", label: "Conditional Access MFA for Microsoft Azure Management"},
	}, "Microsoft Entra ID: Conditional Access requires MFA for all users accessing Microsoft Azure Management.")
}

func entraMobileAppProtection(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaConditionalAccess, checkID: "M365-CA-MOBILE-APP-PROTECTION", label: "Conditional Access mobile app protection policy"},
	}, "Microsoft Entra ID: Conditional Access requires an Intune App Protection Policy or compliant device for iOS and Android mobile apps.")
}

func entraUnknownPlatformsBlocked(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaConditionalAccess, checkID: "M365-CA-BLOCK-UNKNOWN-PLATFORMS", label: "Conditional Access block unknown device platforms"},
	}, "Microsoft Entra ID: Conditional Access blocks sign-ins from unknown or unsupported device platforms.")
}

func entraJoinLocalAdmin(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaDeviceRegistration, checkID: "M365-ENTRA-JOIN-LOCAL-ADMIN", label: "Local administrator assignment on Entra ID join"},
	}, "Microsoft Entra ID: standard users are not automatically added as local administrators when joining devices to Entra ID.")
}

func entraJoinScope(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaDeviceRegistration, checkID: "M365-ENTRA-JOIN-SCOPE", label: "Users allowed to join devices to Entra ID"},
	}, "Microsoft Entra ID: Entra ID device join is restricted to selected users or groups, or disabled.")
}

func entraDeviceQuota(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaDeviceRegistration, checkID: "M365-ENTRA-DEVICE-QUOTA", label: "Maximum number of Entra ID devices per user"},
	}, "Microsoft Entra ID: each user is limited to 20 or fewer registered or joined devices.")
}

func intuneNoJailbroken(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaIntune, checkID: "M365-INTUNE-JAILBROKEN", label: "Intune jailbroken or rooted mobile devices"},
	}, "Microsoft Intune: no managed mobile devices are reported as jailbroken or rooted.")
}

func entraNoWeakMFAMethods(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaAuthMethods, checkID: "M365-ENTRA-WEAK-MFA-METHODS", label: "Weak MFA methods (SMS and Voice)"},
		{area: m365.AreaAuthMethods, checkID: "M365-ENTRA-AUTH-MIGRATION", label: "Unified authentication methods policy migration"},
		{area: m365.AreaAuthMethods, checkID: "M365-ENTRA-AUTH-CONTEXT", label: "Microsoft Authenticator app and location context"},
		{area: m365.AreaAuthMethods, checkID: "M365-ENTRA-FIDO2-ENABLED", label: "FIDO2 security keys and passkeys"},
		{area: m365.AreaAuthMethods, checkID: "M365-ENTRA-EMAIL-OTP", label: "Email one-time passcode authentication"},
		{area: m365.AreaAuthMethods, checkID: "M365-ENTRA-REG-CAMPAIGN", label: "Microsoft Authenticator registration campaign"},
		{area: m365.AreaAuthMethods, checkID: "M365-ENTRA-SYSTEM-PREFERRED-MFA", label: "System-preferred MFA"},
		{area: m365.AreaAuthMethods, checkID: "M365-ENTRA-TAP-POLICY", label: "Temporary Access Pass hardening"},
	}, "Microsoft Entra ID: SMS and Voice MFA are not enabled for all users, migration to the unified authentication methods policy is complete, Microsoft Authenticator displays app name and location context for all users with the registration campaign enabled, system-preferred MFA is enabled for all users, Temporary Access Pass is disabled or restricted to one-time use and 480 minutes or less, FIDO2 security keys and passkeys are enabled, and email one-time passcodes are disabled.")
}

func defenderSensorsAndAlerts(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaDefenderSensors, checkID: "M365-DEFENDER-SENSORS", label: "Defender sensor health"},
		{area: m365.AreaDefenderAlerts, checkID: "M365-DEFENDER-ALERTS", label: "Active High and Critical Defender alerts"},
	}, "Microsoft Defender for Endpoint: all onboarded devices have active sensors, and no unresolved High or Critical alerts are active.")
}

func defenderXDRIncidents(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaSecurityIncidents, checkID: "M365-DEFENDER-XDR-INCIDENTS", label: "Active High Microsoft Defender XDR incidents"},
	}, "Microsoft Defender XDR: no active High or Critical incidents are open.")
}

func entraRiskyUsers(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaRiskyUsers, checkID: "M365-ENTRA-RISKY-USERS", label: "Confirmed compromised and high-risk Entra ID users"},
	}, "Microsoft Entra ID Protection: no confirmed compromised or high-risk users are currently flagged.")
}

func entraRiskyWorkloads(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaRiskyWorkloads, checkID: "M365-ENTRA-RISKY-WORKLOADS", label: "Confirmed compromised and high-risk Entra ID workload identities"},
	}, "Microsoft Entra ID Protection: no confirmed compromised or high-risk workload identities are currently flagged.")
}

func entraTokenLifetime(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaTokenPolicies, checkID: "M365-ENTRA-TOKEN-LIFETIME", label: "Entra ID access token lifetime policy"},
	}, "Microsoft Entra ID: no custom token lifetime policies extend access token lifetime past 1 hour.")
}

func entraIdleTimeout(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaIdleTimeout, checkID: "M365-ENTRA-IDLE-TIMEOUT", label: "Entra ID web idle session timeout policy"},
	}, "Microsoft Entra ID: organisation-default web idle session timeout is 3 hours or less.")
}

func entraExtSelfServiceSignUp(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaAuthFlows, checkID: "M365-ENTRA-EXT-SELFSERVICE", label: "External Identities self-service guest sign-up flows"},
	}, "Microsoft Entra ID: External Identities self-service guest sign-up via user flows is disabled.")
}

func entraCrossTenantOutbound(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaCrossTenant, checkID: "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND", label: "Default outbound cross-tenant B2B collaboration"},
		{area: m365.AreaCrossTenant, checkID: "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND", label: "Default outbound cross-tenant B2B direct connect"},
	}, "Microsoft Entra ID: default outbound B2B collaboration and direct connect to unlisted external organisations are blocked.")
}

func entraCrossTenantPartners(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaCrossTenantPartners, checkID: "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST", label: "Cross-tenant partner inbound MFA and device claim trust"},
		{area: m365.AreaCrossTenantPartners, checkID: "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT", label: "Cross-tenant partner automatic inbound user consent"},
	}, "Microsoft Entra ID: no cross-tenant partner overrides trust external MFA or device claims or allow automatic inbound user consent.")
}

func sharePointSharingAndLegacyAuth(f *facts) assessment {
	return checkM365Findings(f, []m365CheckSpec{
		{area: m365.AreaSharePoint, checkID: "M365-SPO-ANONYMOUS-LINKS", label: "SharePoint and OneDrive anonymous links"},
		{area: m365.AreaSharePoint, checkID: "M365-SPO-GUEST-RESHARING", label: "SharePoint and OneDrive guest resharing"},
		{area: m365.AreaSharePoint, checkID: "M365-SPO-INVITED-USER-MATCH", label: "SharePoint guest invitation account match"},
		{area: m365.AreaSharePoint, checkID: "M365-SPO-DOMAIN-RESTRICTION", label: "SharePoint external sharing domain restrictions"},
		{area: m365.AreaSharePoint, checkID: "M365-SPO-LEGACY-AUTH", label: "SharePoint and OneDrive legacy authentication"},
		{area: m365.AreaSharePoint, checkID: "M365-SPO-IDLE-SIGNOUT", label: "SharePoint and OneDrive idle session sign-out"},
		{area: m365.AreaSharePoint, checkID: "M365-SPO-UNMANAGED-SYNC", label: "SharePoint and OneDrive unmanaged device sync"},
	}, "SharePoint and OneDrive: anonymous sharing links are disabled, guests cannot reshare items they do not own and must sign in with the invited account, external sharing is restricted by domain, legacy authentication is blocked, idle web sessions sign out within 3 hours, and syncing is restricted to domain-joined devices.")
}

func connectedCloudService(f *facts, id string) (*cloud.Service, bool) {
	for i := range f.cloud {
		if f.cloud[i].ID == id && f.cloud[i].Connected {
			return &f.cloud[i], true
		}
	}
	return nil, false
}

func cloudFinding(snap *cloud.Snapshot, id string) (cloud.Finding, bool) {
	if snap == nil {
		return cloud.Finding{}, false
	}
	var match cloud.Finding
	found := false
	rank := map[string]int{cloud.Nothing: 0, cloud.Pass: 1, cloud.NotKnown: 2, cloud.Fail: 3}
	statusRank := func(s string) int {
		if r, ok := rank[s]; ok {
			return r
		}
		return rank[cloud.NotKnown]
	}
	for _, fd := range snap.Findings {
		if fd.ID != id {
			continue
		}
		if !found || statusRank(fd.Status) > statusRank(match.Status) {
			match = fd
			found = true
		}
	}
	return match, found
}

func formatCloudFinding(servicePrefix string, fd cloud.Finding) string {
	label := firstOf(strings.TrimSpace(fd.Title), strings.TrimSpace(fd.Problem), fd.ID)
	if fd.Status == cloud.Fail {
		label = firstOf(strings.TrimSpace(fd.Problem), strings.TrimSpace(fd.Title), fd.ID)
	}
	msg := label
	if servicePrefix != "" {
		msg = servicePrefix + ": " + msg
	}
	if detail := strings.TrimSpace(fd.Found); detail != "" {
		msg = ensurePeriod(msg) + " " + ensurePeriod(detail)
	} else {
		msg = ensurePeriod(msg)
	}
	if list := fd.Names(3); list != "" {
		msg = strings.TrimSuffix(msg, ".") + " (" + list + ")."
	}
	return ensurePeriod(msg)
}

func formatCloudUnknown(servicePrefix string, fd cloud.Finding) string {
	msg := firstOf(strings.TrimSpace(fd.Found), fmt.Sprintf("%s could not be assessed.", fd.ID))
	if servicePrefix != "" {
		msg = servicePrefix + " " + fd.ID + ": " + msg
	} else {
		msg = fd.ID + ": " + msg
	}
	if list := fd.Names(3); list != "" {
		msg = strings.TrimSuffix(ensurePeriod(msg), ".") + " (" + list + ")."
	}
	return ensurePeriod(msg)
}

func checkAzureFindings(f *facts, ids []string, topic, passEvidence string) assessment {
	return checkCloudServiceFindings(f, cloud.Azure, "Azure", ids, topic, passEvidence)
}

func checkCloudServiceFindings(f *facts, serviceID, serviceLabel string, ids []string, topic, passEvidence string) assessment {
	svc, ok := connectedCloudService(f, serviceID)
	if !ok {
		return notAssessed(serviceLabel + " is not connected.")
	}
	if svc.Snapshot == nil {
		ev := serviceLabel + " is connected, but has not been read yet."
		if p := strings.TrimSpace(svc.Problem); p != "" {
			ev += " " + ensurePeriod(p)
		}
		return notAssessed(ev)
	}
	var failed, failActions, unknown []string
	passed, notApplicable := 0, 0
	for _, id := range ids {
		fd, exists := cloudFinding(svc.Snapshot, id)
		if !exists {
			unknown = append(unknown, fmt.Sprintf("%s check %s was not returned.", serviceLabel, id))
			continue
		}
		switch fd.Status {
		case cloud.Fail:
			failed = append(failed, formatCloudFinding(serviceLabel, fd))
			if act := strings.TrimSpace(fd.Fix); act != "" {
				failActions = append(failActions, ensurePeriod(act))
			}
		case cloud.Pass:
			passed++
		case cloud.Nothing:
			notApplicable++
		default:
			unknown = append(unknown, formatCloudUnknown(serviceLabel, fd))
		}
	}
	if len(failed) > 0 {
		ev := strings.Join(uniqueStrings(failed), " ")
		if u := uniqueStrings(unknown); len(u) > 0 {
			ev += " " + strings.Join(u, " ")
		}
		return assessment{
			Status:   StatusFail,
			Evidence: ev,
			Action:   strings.Join(uniqueStrings(failActions), " "),
		}
	}
	if len(unknown) > 0 {
		return notAssessed(strings.Join(uniqueStrings(unknown), " "))
	}
	if passed == 0 {
		return notAssessed(fmt.Sprintf("%s has no applicable resources for %s.", serviceLabel, topic))
	}
	if notApplicable > 0 {
		return assessment{
			Status:   StatusPass,
			Evidence: fmt.Sprintf("%s (%s passed, %d not applicable).", strings.TrimSuffix(passEvidence, "."), plural(passed, "check", "checks"), notApplicable),
		}
	}
	return assessment{Status: StatusPass, Evidence: passEvidence}
}

func azurePerimeterAndPublicData(f *facts) assessment {
	return checkAzureFindings(f,
		[]string{"AZ-NETWORK-REMOTE", "AZ-NETWORK-DATABASE", "AZ-NETWORK-NO-NSG", "AZ-SUBNET-NO-NSG", "AZ-APPGW-WAF", "AZ-FRONTDOOR-WAF", "AZ-BASTION-SHAREABLE-LINK", "AZ-STORAGE-PUBLIC", "AZ-REGISTRY-ANONYMOUS", "AZ-AKS-API-ACCESS", "AZ-AKS-NODE-PUBLIC-IP", "AZ-AKS-HTTP-ROUTING", "AZ-DISK-PUBLIC", "AZ-SNAPSHOT-PUBLIC", "AZ-WEB-REMOTE-DEBUG", "AZ-WEB-CORS", "AZ-SQL-FIREWALL", "AZ-SQL-OUTBOUND", "AZ-LOGICAPP-TRIGGERS", "AZ-OSSDB-FIREWALL", "AZ-ACI-PUBLIC"},
		"Azure perimeter and public data",
		"Azure: no open remote access or database rules, broad SQL, PostgreSQL or MySQL firewall rules, unrestricted SQL outbound access, unrestricted Logic App HTTP triggers, unprotected public interfaces or workload subnets without network security groups, Application Gateways or Front Door WAF policies without blocking WAF rules, Bastion shareable links, anonymous storage access, anonymous container registry pulls, open AKS API servers, AKS node pools with public IP addresses, AKS clusters with legacy HTTP application routing enabled, public Container Instances, public managed disks, public disk snapshots, web apps with remote debugging or web apps with wildcard CORS origins were found.",
	)
}

func cloudEncryptionInTransit(f *facts) assessment {
	return checkAzureFindings(f,
		[]string{"AZ-APPGW-TLS", "AZ-STORAGE-HTTPS", "AZ-STORAGE-TLS", "AZ-SQL-TLS", "AZ-SQLMI-TLS", "AZ-REDIS-SSL", "AZ-REDIS-TLS", "AZ-REDISENT-TLS", "AZ-MESSAGING-TLS", "AZ-CONTAINERAPP-HTTPS", "AZ-WEB-HTTPS", "AZ-WEB-TLS", "AZ-WEB-SCM-TLS", "AZ-WEB-FTPS", "AZ-IOTHUB-TLS", "AZ-APIM-TLS", "AZ-APIM-CIPHERS", "AZ-COSMOS-TLS"},
		"encryption in transit",
		"Azure: Application Gateways, storage accounts, SQL servers, SQL Managed Instances, Cosmos DB accounts, Redis caches, Redis Enterprise clusters, messaging namespaces, container apps, web apps and SCM endpoints, IoT hubs and API Management services (including disabling 3DES and backend SSL 3.0) require encrypted HTTPS, FTPS or SSL connections with TLS 1.2 or newer.",
	)
}

func azureBackupProtection(f *facts) assessment {
	return checkAzureFindings(f,
		[]string{"AZ-BACKUP-SOFTDELETE", "AZ-BACKUP-IMMUTABLE", "AZ-BACKUPVAULT-SOFTDELETE", "AZ-BACKUPVAULT-IMMUTABLE", "AZ-PGMYSQL-BACKUP", "AZ-OSSDB-GEO-BACKUP", "AZ-SQL-DB-GEO-BACKUP", "AZ-COSMOS-CONTINUOUS-BACKUP", "AZ-REGISTRY-SOFTDELETE"},
		"Azure backup protection",
		"Azure: Recovery Services vaults and Backup vaults keep soft delete turned on and enable backup immutability, PostgreSQL and MySQL flexible servers retain backups for at least 14 days with geo-redundant backups enabled, Azure SQL databases use geo-redundant backup storage, Cosmos DB accounts enable continuous point-in-time backup, and container registries enable soft delete protection.",
	)
}

func azureKeyVaultSecurity(f *facts) assessment {
	return checkAzureFindings(f,
		[]string{"AZ-VAULT-SOFTDELETE", "AZ-VAULT-RETENTION", "AZ-VAULT-PURGE", "AZ-VAULT-RBAC", "AZ-VAULT-NETWORK"},
		"Azure Key Vault security",
		"Azure: Key Vaults turn on soft delete with at least 90-day retention and purge protection, use Azure RBAC for access and restrict network access.",
	)
}

func azureDefenderForCloud(f *facts) assessment {
	return checkAzureFindings(f,
		[]string{"AZ-DEFENDER-PLANS", "AZ-DEFENDER-ARM", "AZ-DEFENDER-CSPM", "AZ-DEFENDER-CONTACTS", "AZ-DEFENDER-MDE", "AZ-DEFENDER-MDA"},
		"Microsoft Defender for Cloud",
		"Azure: Microsoft Defender for Cloud workload plans, Defender for Resource Manager, Defender CSPM, security contact email notifications, and Defender for Endpoint and Cloud Apps integrations are enabled on every subscription.",
	)
}

func azureSubscriptionAccess(f *facts) assessment {
	return checkAzureFindings(f,
		[]string{"AZ-ACCESS-OWNERS", "AZ-ACCESS-APPS"},
		"Azure subscription access",
		"Azure: subscriptions have no more than three owners and no app holds the Owner role.",
	)
}

func azureComputeAndAKSHardening(f *facts) assessment {
	return checkAzureFindings(f,
		[]string{"AZ-VM-SSH-PASSWORD", "AZ-VMSS-SSH-PASSWORD", "AZ-VM-PATCH-MODE", "AZ-VM-LINUX-PATCH-MODE", "AZ-VM-MANAGED-DISK", "AZ-VMSS-AUTO-UPGRADE", "AZ-DISK-ENTRA-AUTH", "AZ-SNAPSHOT-ENTRA-AUTH", "AZ-AKS-RBAC", "AZ-AKS-AZURE-RBAC", "AZ-AKS-LOCAL-ACCOUNTS", "AZ-AKS-RUN-COMMAND", "AZ-AKS-NODE-OS-UPGRADE", "AZ-AKS-NET-POLICY", "AZ-AKS-AZURE-POLICY"},
		"Azure compute and AKS hardening",
		"Azure: Linux virtual machines and scale sets disable SSH password authentication, Linux and Windows virtual machines enable automatic OS patching, virtual machines use managed OS disks, virtual machine scale sets enable automatic OS image upgrades, managed disks and disk snapshots require Entra ID authorisation, and AKS clusters enable RBAC, Azure RBAC, managed node OS security upgrades, network policies and the Azure Policy add-on while disabling local admin accounts and API server Run Command.",
	)
}

func azureLoggingSecurity(f *facts) assessment {
	return checkAzureFindings(f,
		[]string{"AZ-LOGS-RETENTION", "AZ-LOGS-AUTH", "AZ-ACTIVITY-ALERTS"},
		"Azure Log Analytics security",
		"Azure: Log Analytics workspaces retain logs for at least 90 days and disable local key authentication, and Activity Log alerts monitor critical policy, network, security and SQL firewall changes.",
	)
}

func azureEntraOnlyAuth(f *facts) assessment {
	return checkAzureFindings(f,
		[]string{
			"AZ-STORAGE-KEYS", "AZ-STORAGE-OAUTH", "AZ-STORAGE-COPY-SCOPE", "AZ-STORAGE-SFTP", "AZ-STORAGE-SAS-POLICY", "AZ-STORAGE-KEY-ROTATION",
			"AZ-SQL-ENTRA", "AZ-SQLMI-ENTRA", "AZ-PG-ENTRA-ONLY",
			"AZ-COSMOS-KEYS", "AZ-COSMOS-META-WRITE", "AZ-REDIS-AUTH",
			"AZ-MESSAGING-AUTH", "AZ-EVENTGRID-AUTH", "AZ-SIGNALR-AUTH", "AZ-WEBPUBSUB-AUTH", "AZ-ACS-AUTH",
			"AZ-REGISTRY-ADMIN", "AZ-WEB-BASIC-AUTH", "AZ-APPCONFIG-AUTH", "AZ-AUTOMATION-AUTH",
			"AZ-AI-AUTH", "AZ-BOT-AUTH", "AZ-SEARCH-AUTH", "AZ-SYNAPSE-ENTRA", "AZ-MAPS-AUTH",
			"AZ-BATCH-AUTH", "AZ-APPINSIGHTS-AUTH", "AZ-GRAFANA-APIKEY", "AZ-IOTHUB-AUTH",
		},
		"Azure Entra ID authentication",
		"Azure: storage (including SAS expiration and key rotation reminders where shared keys remain enabled), databases, messaging, registries, AI, data, automation, monitoring and IoT services disable local access keys and shared secrets in favour of Entra ID authentication.",
	)
}

func devOpsSecureDelivery(f *facts) assessment {
	return checkCloudServiceFindings(f, cloud.DevOps, "Azure DevOps",
		[]string{
			"DO-PROJECT-PUBLIC", "DO-REPO-REVIEW", "DO-REPO-LAST-PUSH", "DO-REPO-RESET-VOTES", "DO-REPO-BUILD",
			"DO-CONNECTION-OPEN", "DO-CONNECTION-CHECKS", "DO-CONNECTION-SECRET",
			"DO-QUEUE-OPEN", "DO-QUEUE-CHECKS", "DO-VARIABLES-SECRET", "DO-VARIABLES-OPEN", "DO-VARIABLES-CHECKS",
			"DO-ENV-OPEN", "DO-ENV-CHECKS", "DO-SECUREFILE-OPEN", "DO-SECUREFILE-CHECKS",
			"DO-PIPELINE-FORKS", "DO-PIPELINE-FORK-APPROVAL", "DO-PIPELINE-SCOPE", "DO-PIPELINE-INPUTS", "DO-PIPELINE-CLASSIC",
		},
		"secure software delivery",
		"Azure DevOps: projects are private, default branches enforce reviewed merges and build checks, service connections, agent pools, variable groups, environments and secure files restrict pipelines and enforce approvals or branch checks, secrets stay locked or federated, and pipeline hardening settings are enabled.",
	)
}

func isKnownCloudService(id string) bool {
	return id == cloud.Azure || id == cloud.DevOps || id == cloud.Atlassian
}

func cloudServicesPosture(f *facts) assessment {
	var withSnap []cloud.Service
	var unreadNames []string
	for _, s := range f.cloud {
		if !s.Connected || !isKnownCloudService(s.ID) {
			continue
		}
		if s.Snapshot == nil {
			unreadNames = append(unreadNames, firstOf(strings.TrimSpace(s.Name), s.ID))
			continue
		}
		withSnap = append(withSnap, s)
	}
	slices.Sort(unreadNames)
	if len(withSnap) == 0 {
		if len(unreadNames) > 0 {
			return notAssessed(fmt.Sprintf("Connected cloud services have not been read yet: %s.", strings.Join(unreadNames, ", ")))
		}
		return notAssessed("No cloud service is connected.")
	}
	slices.SortStableFunc(withSnap, func(a, b cloud.Service) int {
		return strings.Compare(firstOf(strings.TrimSpace(a.Name), a.ID), firstOf(strings.TrimSpace(b.Name), b.ID))
	})
	var serviceNames, failed, failActions, unknown []string
	passed, notApplicable := 0, 0
	for _, s := range withSnap {
		label := firstOf(strings.TrimSpace(s.Name), s.ID)
		serviceNames = append(serviceNames, label)
		for _, fd := range s.Snapshot.Findings {
			sev := strings.ToLower(strings.TrimSpace(fd.Severity))
			if sev != "critical" && sev != "high" {
				continue
			}
			switch fd.Status {
			case cloud.Fail:
				failed = append(failed, formatCloudFinding(label, fd))
				if act := strings.TrimSpace(fd.Fix); act != "" {
					failActions = append(failActions, ensurePeriod(act))
				}
			case cloud.Pass:
				passed++
			case cloud.Nothing:
				notApplicable++
			default:
				unknown = append(unknown, formatCloudUnknown(label, fd))
			}
		}
	}
	if len(failed) > 0 {
		ev := strings.Join(uniqueStrings(failed), " ")
		if u := uniqueStrings(unknown); len(u) > 0 {
			ev += " " + strings.Join(u, " ")
		}
		return assessment{
			Status:   StatusFail,
			Evidence: ev,
			Action:   strings.Join(uniqueStrings(failActions), " "),
		}
	}
	if len(unknown) > 0 {
		return notAssessed(strings.Join(uniqueStrings(unknown), " "))
	}
	if len(unreadNames) > 0 {
		return notAssessed(fmt.Sprintf("Connected cloud services have not been read yet: %s.", strings.Join(unreadNames, ", ")))
	}
	if passed == 0 {
		return notAssessed(fmt.Sprintf("No critical or high cloud checks had applicable resources across %s.", strings.Join(serviceNames, ", ")))
	}
	ev := fmt.Sprintf("No critical or high findings failed across %s (%s passed).", strings.Join(serviceNames, ", "), plural(passed, "check", "checks"))
	if notApplicable > 0 {
		ev = fmt.Sprintf("No critical or high findings failed across %s (%s passed, %d not applicable).", strings.Join(serviceNames, ", "), plural(passed, "check", "checks"), notApplicable)
	}
	return assessment{Status: StatusPass, Evidence: ev}
}
