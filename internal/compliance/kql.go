package compliance

import (
	"cmp"
	"context"
	"fmt"
	"github.com/jusso-dev/numbat/internal/store"
	"sort"
	"strings"
)

// KQLHuntingQuery represents a tailored Microsoft Defender XDR or Sentinel hunting query
// generated dynamically from Numbat's live open estate findings.
type KQLHuntingQuery struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Target      string `json:"target"` // Defender XDR | Microsoft Sentinel
	Description string `json:"description"`
	KQL         string `json:"kql"`
}

// BuildKQLHuntingPack produces tailored Defender XDR and Sentinel KQL queries
// targeting the organisation's live KEV/ARTEX CVEs, internet-facing hosts, and standing Entra admins.
func (e *Engine) BuildKQLHuntingPack(ctx context.Context) ([]KQLHuntingQuery, error) {
	vulns, err := e.store.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false)
	if err != nil {
		return nil, err
	}
	devices, err := e.store.ListDevices(ctx, false)
	if err != nil {
		return nil, err
	}
	m365Snap, _ := e.m365.Latest(ctx)

	// A list that comes out empty is left empty. Each query then searches the whole tenant, rather than
	// hunting for hosts and accounts that do not exist there.
	kevSet := map[string]bool{}
	artexSet := map[string]bool{}
	for _, v := range vulns {
		if v.InKEV {
			kevSet[v.CVEID] = true
		}
		if v.ArtexExploited {
			artexSet[v.CVEID] = true
		}
	}
	kevCVEs := sortedKeys(kevSet)
	artexCVEs := sortedKeys(artexSet)

	exposedHosts := []string{}
	for _, d := range devices {
		if d.InternetFacing {
			exposedHosts = append(exposedHosts, strings.ToLower(d.Hostname))
		}
	}
	sort.Strings(exposedHosts)

	standingAdminSet := map[string]bool{}
	tier0SPNSet := map[string]bool{}
	if m365Snap != nil {
		for _, a := range m365Snap.PrivilegedIdentity.Assignments {
			if a.AssignmentType == "permanent" && !a.IsBreakGlass {
				standingAdminSet[a.PrincipalName] = true
			}
		}
		for _, sp := range m365Snap.ServicePrincipals {
			if sp.Tier0Escalation || sp.CredentialType == "client_secret" || sp.CredentialType == "certificate" {
				tier0SPNSet[sp.DisplayName] = true
			}
		}
	}
	standingAdmins := sortedKeys(standingAdminSet)
	tier0SPNs := sortedKeys(tier0SPNSet)

	dbSocketHosts := []string{}
	hwOrAdminHosts := []string{}
	ransomwareGapHosts := []string{}
	for _, d := range devices {
		for _, lp := range d.SecurityPosture.ListeningPorts {
			if lp.Port == 5432 || lp.Port == 1433 || lp.Port == 3306 || lp.Port == 6379 || lp.Port == 3389 || lp.Port == 445 {
				dbSocketHosts = append(dbSocketHosts, strings.ToLower(d.Hostname))
				break
			}
		}
		if !d.Hardware.SecureBoot || !d.SecurityPosture.DiskEncrypted || len(d.LocalAdmins) > 2 {
			hwOrAdminHosts = append(hwOrAdminHosts, strings.ToLower(d.Hostname))
		}
		if d.OS == "windows" && !d.SecurityPosture.ControlledFolderAccess && (d.SecurityPosture.ASRRulesCount < 5 || !d.SecurityPosture.OfficeMacrosRestricted) {
			ransomwareGapHosts = append(ransomwareGapHosts, strings.ToLower(d.Hostname))
		}
	}
	sort.Strings(dbSocketHosts)
	sort.Strings(hwOrAdminHosts)
	sort.Strings(ransomwareGapHosts)

	weakMFAUsers := []string{}
	if m365Snap != nil {
		for _, u := range m365Snap.EntraMFA.Users {
			if !u.IsMFARegistered || !u.IsPhishingResistant {
				weakMFAUsers = append(weakMFAUsers, u.UserPrincipalName)
			}
		}
	}
	sort.Strings(weakMFAUsers)

	q1 := fmt.Sprintf(`// Numbat: Endpoints with flaws that attackers use
// Looks for the open vulnerabilities in Numbat that are known to be used in attacks.
let PriorityCVEs = dynamic([%s]);
DeviceTvmSoftwareVulnerabilities
| where array_length(PriorityCVEs) == 0 or CveId in (PriorityCVEs)
| summarize
    AffectedDevices = dcount(DeviceName),
    Devices = make_set(DeviceName, 25),
    Software = make_set(SoftwareName, 10)
  by CveId, VulnerabilitySeverityLevel
| join kind=leftouter (DeviceTvmSoftwareVulnerabilitiesKB | project CveId, Cvss = toreal(CvssScore), IsExploitAvailable) on CveId
| project CveId, Cvss, VulnerabilitySeverityLevel, IsExploitAvailable, AffectedDevices, Devices, Software
| order by Cvss desc, AffectedDevices desc`, quoteList(kevCVEs))

	q2 := fmt.Sprintf(`// Numbat: Signs of a break-in on internet-facing servers
// Looks at the servers with vulnerabilities used in attacks (%s).
let ExposedHosts = dynamic([%s]);
union isfuzzy=true DeviceProcessEvents, DeviceNetworkEvents
| where Timestamp > ago(14d)
| where array_length(ExposedHosts) == 0 or tolower(DeviceName) has_any (ExposedHosts)
| where ProcessCommandLine has_any ("python", "curl", "wget", "powershell", "validate/code", "psql")
   or RemoteUrl has_any ("/api/v1/validate/code", "/swagger.json", "/.env")
| project Timestamp, DeviceName, ActionType, FileName, ProcessCommandLine, RemoteIP, RemoteUrl
| order by Timestamp desc`, cmp.Or(strings.Join(artexCVEs, ", "), "none open"), quoteList(exposedHosts))

	q3 := fmt.Sprintf(`// Numbat: Administrator sign-ins, and sign-ins that skip MFA
// Looks at accounts that are Global Administrator all the time, and at old sign-in methods.
let StandingAdmins = dynamic([%s]);
SigninLogs
| where TimeGenerated > ago(30d)
| where UserPrincipalName in~ (StandingAdmins)
   or (isnotempty(ClientAppUsed) and ClientAppUsed !in~ ("Browser", "Mobile Apps and Desktop clients"))
| project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, IPAddress, ResultType, AuthenticationRequirement, AuthenticationDetails
| order by TimeGenerated desc`, quoteList(standingAdmins))

	q4 := fmt.Sprintf(`// Numbat: Apps with powerful secrets or certificates, and where they sign in from
// A new address can mean that someone has obtained the secret or certificate.
let RiskyApps = dynamic([%s]);
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(30d)
| where array_length(RiskyApps) == 0 or ServicePrincipalName in~ (RiskyApps)
| summarize
    SignInCount = count(),
    DistinctIPs = dcount(IPAddress),
    SourceIPs = make_set(IPAddress, 20),
    Resources = make_set(ResourceDisplayName, 10)
  by ServicePrincipalName, AppId, ResultType
| order by DistinctIPs desc, SignInCount desc`, quoteList(tier0SPNs))

	q5 := fmt.Sprintf(`// Numbat: Connections to databases and remote access
// Who has connected to databases, file sharing and Remote Desktop on your endpoints.
let SocketHosts = dynamic([%s]);
DeviceNetworkEvents
| where Timestamp > ago(14d)
| where array_length(SocketHosts) == 0 or tolower(DeviceName) has_any (SocketHosts)
| where LocalPort in (5432, 1433, 3306, 6379, 445, 3389)
| where ActionType in ("InboundConnectionAccepted", "ConnectionSuccess")
| summarize
    Sessions = count(),
    RemoteSources = make_set(RemoteIP, 20),
    Processes = make_set(InitiatingProcessFileName, 10)
  by DeviceName, LocalPort
| order by Sessions desc`, quoteList(dbSocketHosts))

	q6 := fmt.Sprintf(`// Numbat: New administrators, and protection being turned off
// Accounts added to local Administrators, BitLocker turned off, and attempts to read passwords from memory.
let PriorityEndpoints = dynamic([%s]);
union isfuzzy=true DeviceEvents, DeviceProcessEvents
| where Timestamp > ago(30d)
| where array_length(PriorityEndpoints) == 0 or tolower(DeviceName) has_any (PriorityEndpoints)
| where ActionType in ("UserAccountAddedToLocalGroup", "UserAccountCreated", "AsrLsassCredentialTheftAudited", "AsrLsassCredentialTheftBlocked")
   or ProcessCommandLine has "Disable-BitLocker"
   or (ProcessCommandLine has "manage-bde" and ProcessCommandLine has "off")
| project Timestamp, DeviceName, ActionType, AccountName, ProcessCommandLine, InitiatingProcessAccountName, InitiatingProcessCommandLine
| order by Timestamp desc`, quoteList(hwOrAdminHosts))

	q7 := fmt.Sprintf(`// Numbat: Stolen sessions
// Risky sign-ins from devices you do not manage, by people whose MFA can be phished.
let WeakMFACohort = dynamic([%s]);
SigninLogs
| where TimeGenerated > ago(14d)
| where ResultType == "0"
| where array_length(WeakMFACohort) == 0 or UserPrincipalName in~ (WeakMFACohort)
| where tostring(DeviceDetail.isCompliant) != "true"
| summarize
    Sessions = count(),
    DistinctIPs = dcount(IPAddress),
    SourceIPs = make_set(IPAddress, 15),
    Apps = make_set(AppDisplayName, 10)
  by UserPrincipalName, AuthenticationRequirement
| order by DistinctIPs desc, Sessions desc`, quoteList(weakMFAUsers))

	q8 := fmt.Sprintf(`// Numbat: Early signs of ransomware
// Office starting other programs, and blocked changes to protected folders.
let UnhardenedHosts = dynamic([%s]);
union isfuzzy=true DeviceProcessEvents, DeviceEvents
| where Timestamp > ago(14d)
| where array_length(UnhardenedHosts) == 0 or tolower(DeviceName) has_any (UnhardenedHosts)
| where (InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe")
         and FileName in~ ("powershell.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe"))
   or ActionType startswith "ControlledFolderAccess"
   or ActionType startswith "AsrOffice"
| project Timestamp, DeviceName, ActionType, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc`, quoteList(ransomwareGapHosts))

	q9 := `// Numbat: New app registrations, app consent and guest invitations
// Looks for people adding apps, consenting to app access, or inviting external users in Entra ID.
let WatchedActions = dynamic(["Consent to application", "Add application", "Add app role assignment to service principal", "Invite external user"]);
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in~ (WatchedActions)
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
| order by TimeGenerated desc`

	q10 := `// Numbat: New app credentials and directory role grants
// Looks for secrets or certificates added to apps, and accounts added to Entra ID roles.
let WatchedActions = dynamic(["Add service principal credentials", "Update application - Certificates and secrets management", "Add member to role"]);
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in~ (WatchedActions)
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
| order by TimeGenerated desc`

	q11 := `// Numbat: Devices with impaired or inactive Defender sensors
// Looks for endpoints whose Defender for Endpoint sensor has stopped reporting normally.
DeviceInfo
| where Timestamp > ago(7d)
| where isnotempty(SensorHealthState) and SensorHealthState !~ "Active"
| summarize LastSeen=max(Timestamp), States=make_set(SensorHealthState, 5) by DeviceId, DeviceName, OSPlatform, OSVersion
| order by LastSeen desc`

	q12 := `// Numbat: External guest sign-ins across tenants
// Looks for successful external or guest account sign-ins over the last 30 days.
SigninLogs
| where TimeGenerated > ago(30d)
| where ResultType == "0" and UserPrincipalName has "#EXT#"
| summarize SignIns=count(), DistinctIPs=dcount(IPAddress), Apps=make_set(AppDisplayName, 10) by UserPrincipalName, Location, RiskLevelDuringSignIn
| order by SignIns desc`

	q13 := `// Numbat: Anonymous SharePoint and OneDrive sharing links
// Looks for anonymous link creation and external use across SharePoint and OneDrive over the last 30 days.
let LinkActions = dynamic(["AnonymousLinkCreated", "AnonymousLinkUsed", "AnonymousLinkUpdated"]);
OfficeActivity
| where TimeGenerated > ago(30d)
| where OfficeWorkload in~ ("SharePoint", "OneDrive") and Operation in~ (LinkActions)
| summarize Events=count(), DistinctIPs=dcount(ClientIP), Files=make_set(SourceFileName, 10) by UserId, Operation, Site_Url
| order by Events desc`

	q14 := `// Numbat: Azure Recovery Services vault tampering and backup deletion
// Looks for soft delete changes, immutability updates, or backup deletion events on Azure vaults over the last 30 days.
AzureDiagnostics
| where TimeGenerated > ago(30d)
| where ResourceType =~ "VAULTS"
| extend Op=column_ifexists("OperationName", ""), Status=column_ifexists("ResultType", ""), CallerIP=column_ifexists("callerIpAddress_s", "")
| where Op has_any ("Delete", "Disable", "SoftDelete", "Immutability", "Unregister")
| project TimeGenerated, Category, Op, Status, CallerIP
| order by TimeGenerated desc`

	q15 := `// Numbat: Azure Key Vault secret, key and certificate access audit
// Looks for secret reads, key operations, or policy changes recorded in Key Vault audit events over the last 14 days.
AzureDiagnostics
| where TimeGenerated > ago(14d)
| where ResourceType =~ "VAULTS" and Category =~ "AuditEvent"
| extend Op=column_ifexists("OperationName", ""), CallerIP=column_ifexists("CallerIPAddress", ""), Principal=column_ifexists("identity_claim_upn_s", "")
| where Op has_any ("SecretGet", "SecretList", "KeySign", "KeyDecrypt", "VaultPut", "Delete")
| summarize Calls=count(), DistinctIPs=dcount(CallerIP), Operations=make_set(Op, 10) by Principal
| order by Calls desc`

	q16 := `// Numbat: New Entra ID device registrations and joins
// Looks for users registering or joining devices in Entra ID over the last 14 days.
let DeviceOps = dynamic(["Add device", "Register device", "Add registered users to device", "Update device"]);
AuditLogs
| where TimeGenerated > ago(14d)
| where OperationName in~ (DeviceOps)
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
| order by TimeGenerated desc`

	q17 := `// Numbat: Azure SQL and SQL Managed Instance security audit events
// Looks for failed sign-ins, firewall changes or database access on Azure SQL servers and Managed Instances over the last 14 days.
AzureDiagnostics
| where TimeGenerated > ago(14d)
| where ResourceType in~ ("SERVERS", "MANAGEDINSTANCES")
| extend Op=column_ifexists("action_name_s", ""), ClientIP=column_ifexists("client_ip_s", ""), Principal=column_ifexists("server_principal_name_s", "")
| summarize Events=count(), DistinctIPs=dcount(ClientIP), Actions=make_set(Op, 10) by Principal, ResourceType
| order by Events desc`

	q18 := `// Numbat: Successful sign-ins from non-compliant or unmanaged mobile devices
// Looks for iOS and Android sign-ins where the device did not report as compliant over the last 14 days.
SigninLogs
| where TimeGenerated > ago(14d)
| where ResultType == "0" and tostring(DeviceDetail.operatingSystem) has_any ("iOS", "Android")
| where tostring(DeviceDetail.isCompliant) != "true"
| summarize SignIns=count(), DistinctIPs=dcount(IPAddress), Apps=make_set(AppDisplayName, 10) by UserPrincipalName, Location, RiskLevelDuringSignIn
| order by SignIns desc`

	q19 := `// Numbat: Successful medium or high risk sign-ins in Entra ID
// Looks for sign-ins that Microsoft Entra ID Protection flagged as medium or high risk yet still succeeded over the last 14 days.
SigninLogs
| where TimeGenerated > ago(14d)
| where ResultType == "0" and RiskLevelDuringSignIn in~ ("high", "medium")
| summarize SignIns=count(), DistinctIPs=dcount(IPAddress), Apps=make_set(AppDisplayName, 10) by UserPrincipalName, RiskLevelDuringSignIn, ConditionalAccessStatus, Location
| order by SignIns desc`

	q20 := `// Numbat: Conditional Access policy modifications and deletions
// Looks for Conditional Access policies created, updated or deleted in Entra ID over the last 30 days.
let PolicyOps = dynamic(["Add conditional access policy", "Update conditional access policy", "Delete conditional access policy"]);
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in~ (PolicyOps)
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
| order by TimeGenerated desc`

	q21 := `// Numbat: Privileged Identity Management role activations and directory role changes
// Looks for PIM role activations, eligibility grants, settings changes and role removals over the last 30 days.
let RoleOps = dynamic(["Add member to role completed (PIM activation)", "Add eligible member to role", "Add scoped member to role", "Update role setting in PIM", "Remove member from role"]);
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName in~ (RoleOps)
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
| order by TimeGenerated desc`

	q22 := `// Numbat: Exchange Online inbox rules and mailbox forwarding changes
// Looks for inbox rules or mailbox changes in Exchange Online over the last 30 days that may hide or forward email.
let RuleOps = dynamic(["New-InboxRule", "Set-InboxRule", "Enable-InboxRule", "Set-Mailbox"]);
OfficeActivity
| where TimeGenerated > ago(30d)
| where OfficeWorkload =~ "Exchange" and Operation in~ (RuleOps)
| summarize Events=count(), DistinctIPs=dcount(ClientIP), Targets=make_set(OfficeObjectId, 10) by UserId, Operation
| order by Events desc`

	q23 := `// Numbat: Security info registration and MFA method changes
// Looks for MFA methods or security info registered, updated or deleted in Entra ID over the last 14 days.
let RegOps = dynamic(["User registered security info", "User deleted security info", "Admin registered security info", "Admin deleted security info", "User updated security info", "Admin updated security info"]);
AuditLogs
| where TimeGenerated > ago(14d)
| where OperationName in~ (RegOps)
| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources
| order by TimeGenerated desc`

	q24 := `// Numbat: Repeated failed SSH and remote logons
// Looks for devices with 10 or more failed logons from the same remote address over the last 7 days.
DeviceLogonEvents
| where Timestamp > ago(7d)
| where ActionType == "LogonFailed" and isnotempty(RemoteIP)
| summarize FailedLogons=count(), Accounts=make_set(AccountName, 10) by DeviceName, RemoteIP
| where FailedLogons >= 10
| order by FailedLogons desc`

	q25 := `// Numbat: OAuth device code sign-in attempts in Entra ID
// Looks for device code authentication attempts over the last 14 days to spot phishing or legacy device logins.
SigninLogs
| where TimeGenerated > ago(14d)
| where AuthenticationProtocol =~ "deviceCode"
| summarize SignIns=count(), DistinctIPs=dcount(IPAddress), Apps=make_set(AppDisplayName, 10) by UserPrincipalName, Location, ResultType, ConditionalAccessStatus
| order by SignIns desc`

	q26 := `// Numbat: Successful sign-ins with no Conditional Access policy applied
// Looks for successful sign-ins where Conditional Access was not applied over the last 14 days.
SigninLogs
| where TimeGenerated > ago(14d)
| where ResultType == "0" and ConditionalAccessStatus =~ "notApplied"
| summarize SignIns=count(), DistinctIPs=dcount(IPAddress), Apps=make_set(AppDisplayName, 10) by UserPrincipalName, ClientAppUsed, AuthenticationRequirement
| order by SignIns desc`

	q27 := `// Numbat: Successful sign-ins from unmanaged or non-compliant desktops
// Looks for successful Windows and macOS sign-ins where the device did not report as compliant over the last 14 days.
SigninLogs
| where TimeGenerated > ago(14d)
| where ResultType == "0" and tostring(DeviceDetail.operatingSystem) has_any ("Windows", "MacOs", "macOS")
| where tostring(DeviceDetail.isCompliant) != "true"
| summarize SignIns=count(), DistinctIPs=dcount(IPAddress), Apps=make_set(AppDisplayName, 10) by UserPrincipalName, Location, RiskLevelDuringSignIn
| order by SignIns desc`

	q28 := `// Numbat: Azure security policy, NSG, Defender and SQL firewall changes
// Looks for control-plane write or delete actions on Azure policy assignments, network security groups, Defender settings and SQL firewall rules over the last 14 days.
let CriticalOps = dynamic([
  "Microsoft.Authorization/policyAssignments/write",
  "Microsoft.Authorization/policyAssignments/delete",
  "Microsoft.Network/networkSecurityGroups/write",
  "Microsoft.Network/networkSecurityGroups/delete",
  "Microsoft.Security/securitySolutions/write",
  "Microsoft.Security/securitySolutions/delete",
  "Microsoft.Security/settings/write",
  "Microsoft.Sql/servers/firewallRules/write",
  "Microsoft.Sql/servers/firewallRules/delete"
]);
AzureActivity
| where TimeGenerated > ago(14d)
| where CategoryValue =~ "Administrative" and OperationNameValue in~ (CriticalOps)
| summarize Events=count(), DistinctIPs=dcount(CallerIpAddress), Statuses=make_set(ActivityStatusValue, 5) by Caller, OperationNameValue, SubscriptionId, ResourceGroup
| order by Events desc`

	q29 := `// Numbat: OAuth application consent and delegated permission grants
// Finds tenant-wide or delegated OAuth consent grants in Entra ID over the last 30 days.
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName has_any ("Consent to application", "Add delegated permission grant", "Add OAuth2PermissionGrant", "Add app role assignment to service principal")
| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result
| order by TimeGenerated desc`

	q30 := `// Numbat: Azure Storage and Redis shared key or SAS token enumeration
// Finds callers listing storage account keys, generating SAS tokens or listing Redis access keys over the last 14 days.
AzureActivity
| where TimeGenerated > ago(14d)
| where OperationNameValue has_any ("Microsoft.Storage/storageAccounts/listKeys", "listAccountSas", "listServiceSas", "Microsoft.Cache/Redis/listKeys")
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId
| order by TimeGenerated desc`

	q31 := `// Numbat: Azure managed disk and snapshot export token requests
// Finds callers requesting shared access export links for managed disks or snapshots over the last 14 days.
AzureActivity
| where TimeGenerated > ago(14d)
| where OperationNameValue has_any ("Microsoft.Compute/snapshots/beginGetAccess", "Microsoft.Compute/disks/beginGetAccess")
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId
| order by TimeGenerated desc`

	q32 := `// Numbat: Entra ID directory and group governance setting changes
// Finds changes to Group.Unified or Password Rule Settings directory settings in Entra ID over the last 30 days.
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName has_any ("Add directory setting", "Update directory setting", "Delete directory setting")
| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result
| order by TimeGenerated desc`

	q33 := `// Numbat: Failed or anomalous Entra ID service principal sign-ins
// Looks for workload identities with failed sign-ins or activity from three or more distinct IP addresses over the last 14 days.
AADServicePrincipalSignInLogs
| where TimeGenerated > ago(14d)
| summarize SignIns=count(), FailedSignIns=countif(ResultType != "0"), DistinctIPs=dcount(IPAddress), Resources=make_set(ResourceDisplayName, 10) by ServicePrincipalName, AppId
| where FailedSignIns > 0 or DistinctIPs >= 3
| order by FailedSignIns desc, DistinctIPs desc`

	q34 := `// Numbat: Azure backup immutability and protected item deletions
// Looks for Recovery Services vault or Backup vault configuration updates and backup item deletions over the last 30 days.
AzureActivity
| where TimeGenerated > ago(30d)
| where OperationNameValue has_any ("Microsoft.RecoveryServices/vaults/backupconfig/write", "Microsoft.DataProtection/backupVaults/write", "Microsoft.RecoveryServices/vaults/backupFabrics/protectionContainers/protectedItems/delete", "Microsoft.DataProtection/backupVaults/backupInstances/delete")
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId
| order by TimeGenerated desc`

	q35 := `// Numbat: Entra ID custom token lifetime policy changes
// Looks for additions or updates to custom Entra ID token lifetime policies over the last 30 days.
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName has_any ("Add policy", "Update policy", "Set policy") or tostring(TargetResources) has "TokenLifetimePolicy"
| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result
| order by TimeGenerated desc`

	q36 := `// Numbat: Entra ID cross-tenant access partner override changes
// Looks for additions or edits to partner-specific cross-tenant access settings over the last 30 days.
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName has_any ("Add cross-tenant access policy partner", "Update cross-tenant access policy partner", "Update partner-specific cross-tenant access setting") or tostring(TargetResources) has "CrossTenantAccessPolicy"
| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result
| order by TimeGenerated desc`

	q37 := `// Numbat: Entra ID Temporary Access Pass issued or policy changed
// Looks for Temporary Access Pass creation, updates or authentication methods policy edits over the last 30 days.
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName has_any ("Temporary Access Pass", "Update authentication methods policy", "Authentication methods policy") or tostring(TargetResources) has "TemporaryAccessPass"
| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result
| order by TimeGenerated desc`

	q38 := `// Numbat: Microsoft Admin Portals and Azure Management sign-ins without MFA
// Looks for successful sign-ins to Microsoft Admin Portals or Azure Management without MFA over the last 14 days.
SigninLogs
| where TimeGenerated > ago(14d)
| where ResultType == "0" and AppDisplayName has_any ("Windows Azure Service Management", "Microsoft Entra admin center", "Microsoft 365 Admin", "Microsoft Intune", "Exchange admin center")
| where AuthenticationRequirement !~ "multiFactorAuthentication"
| project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, IPAddress, Location, ConditionalAccessStatus, ResultType
| order by TimeGenerated desc`

	q39 := `// Numbat: Azure Bastion shareable link and configuration changes
// Looks for Azure Bastion host updates or shareable link creation over the last 30 days.
AzureActivity
| where TimeGenerated > ago(30d)
| where OperationNameValue has_any ("Microsoft.Network/bastionHosts/write", "Microsoft.Network/bastionHosts/createShareableLinks")
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId
| order by TimeGenerated desc`

	q40 := `// Numbat: Entra ID web idle session timeout policy changes
// Looks for additions, updates or deletions of activity-based timeout policies over the last 30 days.
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName has_any ("Add policy", "Update policy", "Set policy", "Delete policy") or tostring(TargetResources) has "ActivityBasedTimeoutPolicy"
| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result
| order by TimeGenerated desc`

	q41 := `// Numbat: Azure web app basic publishing credentials changes and reads
// Looks for FTP or SCM basic publishing credential policy edits or credential retrievals over the last 30 days.
AzureActivity
| where TimeGenerated > ago(30d)
| where OperationNameValue has_any ("Microsoft.Web/sites/basicPublishingCredentialsPolicies/write", "Microsoft.Web/sites/config/publishingcredentials/list")
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId
| order by TimeGenerated desc`

	q42 := `// Numbat: Entra ID default cross-tenant access policy changes
// Looks for updates to the default cross-tenant access policy over the last 30 days.
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName has "Update cross-tenant access policy default" or tostring(TargetResources) has "CrossTenantAccessPolicy"
| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result
| order by TimeGenerated desc`

	q43 := `// Numbat: Successful sign-ins from unknown or unsupported device platforms
// Looks for successful sign-ins where the device operating system is blank or unrecognised over the last 14 days.
SigninLogs
| where TimeGenerated > ago(14d)
| where ResultType == "0" and (isempty(tostring(DeviceDetail.operatingSystem)) or not(tostring(DeviceDetail.operatingSystem) has_any ("Windows", "MacOs", "macOS", "iOS", "Android", "Linux")))
| project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, IPAddress, Location, ConditionalAccessStatus, ResultType
| order by TimeGenerated desc`

	q44 := `// Numbat: Azure Storage account copy scope and configuration changes
// Looks for storage account updates that can alter allowedCopyScope or tenant restrictions over the last 30 days.
AzureActivity
| where TimeGenerated > ago(30d)
| where OperationNameValue has "Microsoft.Storage/storageAccounts/write"
| project TimeGenerated, OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, ResourceGroup, SubscriptionId
| order by TimeGenerated desc`

	return []KQLHuntingQuery{
		{
			ID:          "KQL-DEFENDER-KEV",
			Title:       "Endpoints with flaws that attackers use",
			Target:      "Defender XDR",
			Description: "Where Defender sees the vulnerabilities on Numbat's list that are known to be used in attacks.",
			KQL:         q1,
		},
		{
			ID:          "KQL-PERIMETER-INTRUSION",
			Title:       "Signs of a break-in on internet-facing servers",
			Target:      "Microsoft Sentinel",
			Description: "Commands that attackers run after getting in, over the last 14 days.",
			KQL:         q2,
		},
		{
			ID:          "KQL-ENTRA-ADMINS",
			Title:       "Administrator sign-ins, and sign-ins that skip MFA",
			Target:      "Microsoft Sentinel",
			Description: "Accounts that are Global Administrator all the time, and anyone still using old sign-in methods.",
			KQL:         q3,
		},
		{
			ID:          "KQL-ENTRA-SPN-SECRETS",
			Title:       "Apps with powerful secrets, and where they sign in from",
			Target:      "Microsoft Sentinel",
			Description: "A new address can mean that someone has obtained the app secret or certificate.",
			KQL:         q4,
		},
		{
			ID:          "KQL-EXPOSED-DB-SOCKETS",
			Title:       "Connections to databases and remote access",
			Target:      "Defender XDR",
			Description: "Who has connected to databases, file sharing and Remote Desktop on your endpoints.",
			KQL:         q5,
		},
		{
			ID:          "KQL-LOCAL-ADMIN-HW-TRUST",
			Title:       "New administrators, and protection being turned off",
			Target:      "Defender XDR",
			Description: "Accounts added to local Administrators, BitLocker turned off, and attempts to read passwords from memory.",
			KQL:         q6,
		},
		{
			ID:          "KQL-ENTRA-AITM-SESSION",
			Title:       "Stolen sessions",
			Target:      "Microsoft Sentinel",
			Description: "Risky sign-ins from devices you do not manage, by people whose MFA can be phished.",
			KQL:         q7,
		},
		{
			ID:          "KQL-RANSOMWARE-CFA-ASR",
			Title:       "Early signs of ransomware",
			Target:      "Defender XDR",
			Description: "Office starting other programs, and blocked changes to protected folders.",
			KQL:         q8,
		},
		{
			ID:          "KQL-ENTRA-APP-CONSENT",
			Title:       "New app registrations, app consent and guest invitations",
			Target:      "Microsoft Sentinel",
			Description: "People adding apps, consenting to app access, or inviting external users over the last 30 days.",
			KQL:         q9,
		},
		{
			ID:          "KQL-ENTRA-CREDS-ROLES",
			Title:       "New app credentials and directory role grants",
			Target:      "Microsoft Sentinel",
			Description: "Secrets or certificates added to apps, and accounts added to Entra ID roles over the last 30 days.",
			KQL:         q10,
		},
		{
			ID:          "KQL-DEFENDER-SENSOR-HEALTH",
			Title:       "Devices with impaired or inactive Defender sensors",
			Target:      "Defender XDR",
			Description: "Endpoints whose Defender for Endpoint sensor reported anything other than Active over the last 7 days.",
			KQL:         q11,
		},
		{
			ID:          "KQL-ENTRA-CROSS-TENANT-ACCESS",
			Title:       "External guest sign-ins across tenants",
			Target:      "Microsoft Sentinel",
			Description: "Successful external or guest sign-ins over the last 30 days, to spot unexpected cross-tenant access.",
			KQL:         q12,
		},
		{
			ID:          "KQL-SPO-ANONYMOUS-LINKS",
			Title:       "Anonymous SharePoint and OneDrive sharing links",
			Target:      "Microsoft Sentinel",
			Description: "Anonymous link creation, updates and use across SharePoint and OneDrive over the last 30 days.",
			KQL:         q13,
		},
		{
			ID:          "KQL-AZURE-BACKUP-VAULT-TAMPER",
			Title:       "Azure Recovery Services vault tampering and backup deletion",
			Target:      "Microsoft Sentinel",
			Description: "Soft delete changes, immutability updates and backup deletion operations on Azure vaults over the last 30 days.",
			KQL:         q14,
		},
		{
			ID:          "KQL-AZURE-KEYVAULT-ACCESS",
			Title:       "Azure Key Vault secret, key and certificate access audit",
			Target:      "Microsoft Sentinel",
			Description: "Secret reads, key operations and vault policy changes recorded in Key Vault audit logs over the last 14 days.",
			KQL:         q15,
		},
		{
			ID:          "KQL-ENTRA-DEVICE-JOIN",
			Title:       "New Entra ID device registrations and joins",
			Target:      "Microsoft Sentinel",
			Description: "Users registering or joining devices in Entra ID over the last 14 days.",
			KQL:         q16,
		},
		{
			ID:          "KQL-AZURE-SQL-PUBLIC-AUDIT",
			Title:       "Azure SQL and SQL Managed Instance security audit events",
			Target:      "Microsoft Sentinel",
			Description: "Failed sign-ins, firewall changes and database access on Azure SQL servers and Managed Instances over the last 14 days.",
			KQL:         q17,
		},
		{
			ID:          "KQL-INTUNE-UNMANAGED-MOBILE",
			Title:       "Successful sign-ins from non-compliant or unmanaged mobile devices",
			Target:      "Microsoft Sentinel",
			Description: "Successful iOS and Android sign-ins where the device did not report as compliant over the last 14 days.",
			KQL:         q18,
		},
		{
			ID:          "KQL-ENTRA-RISKY-SIGNINS",
			Title:       "Successful medium or high risk sign-ins in Entra ID",
			Target:      "Microsoft Sentinel",
			Description: "Sign-ins that Microsoft Entra ID Protection flagged as medium or high risk yet still succeeded over the last 14 days.",
			KQL:         q19,
		},
		{
			ID:          "KQL-ENTRA-CA-POLICY-CHANGES",
			Title:       "Conditional Access policy changes and deletions",
			Target:      "Microsoft Sentinel",
			Description: "Conditional Access policies created, updated or deleted in Entra ID over the last 30 days.",
			KQL:         q20,
		},
		{
			ID:          "KQL-ENTRA-PIM-ACTIVATIONS",
			Title:       "Privileged Identity Management role activations and directory role changes",
			Target:      "Microsoft Sentinel",
			Description: "PIM role activations, eligibility grants, settings updates and role removals in Entra ID over the last 30 days.",
			KQL:         q21,
		},
		{
			ID:          "KQL-EXO-MAILBOX-FORWARDING",
			Title:       "Exchange Online inbox rules and mailbox forwarding changes",
			Target:      "Microsoft Sentinel",
			Description: "Inbox rules and mailbox configuration changes in Exchange Online over the last 30 days.",
			KQL:         q22,
		},
		{
			ID:          "KQL-ENTRA-SECINFO-REG",
			Title:       "Security info registration and MFA method changes",
			Target:      "Microsoft Sentinel",
			Description: "Security info and MFA methods registered, updated or deleted in Entra ID over the last 14 days.",
			KQL:         q23,
		},
		{
			ID:          "KQL-LINUX-SSH-BRUTEFORCE",
			Title:       "Repeated failed SSH and remote logons",
			Target:      "Defender XDR",
			Description: "Devices seeing 10 or more failed logons from the same remote address over the last 7 days.",
			KQL:         q24,
		},
		{
			ID:          "KQL-ENTRA-DEVICE-CODE-SIGNINS",
			Title:       "OAuth device code sign-in attempts in Entra ID",
			Target:      "Microsoft Sentinel",
			Description: "Device code authentication attempts over the last 14 days to spot phishing or legacy device logins.",
			KQL:         q25,
		},
		{
			ID:          "KQL-ENTRA-NO-CA-SIGNINS",
			Title:       "Successful sign-ins with no Conditional Access policy applied",
			Target:      "Microsoft Sentinel",
			Description: "Successful sign-ins over the last 14 days where no Conditional Access policy was applied.",
			KQL:         q26,
		},
		{
			ID:          "KQL-INTUNE-NONCOMPLIANT-DESKTOP",
			Title:       "Successful sign-ins from unmanaged or non-compliant desktops",
			Target:      "Microsoft Sentinel",
			Description: "Successful Windows and macOS sign-ins where the device did not report as compliant over the last 14 days.",
			KQL:         q27,
		},
		{
			ID:          "KQL-AZURE-ACTIVITY-TAMPER",
			Title:       "Azure security policy, NSG, Defender and SQL firewall changes",
			Target:      "Microsoft Sentinel",
			Description: "Control-plane write or delete actions on Azure policy assignments, network security groups, Defender settings and SQL firewall rules over the last 14 days.",
			KQL:         q28,
		},
		{
			ID:          "KQL-ENTRA-OAUTH-CONSENT",
			Title:       "OAuth application consent and delegated permission grants in Entra ID",
			Target:      "Microsoft Sentinel",
			Description: "Tenant-wide or delegated OAuth consent grants and service principal app role assignments in Entra ID over the last 30 days.",
			KQL:         q29,
		},
		{
			ID:          "KQL-AZURE-STORAGE-SAS-KEYS",
			Title:       "Azure Storage and Redis shared key or SAS token enumeration",
			Target:      "Microsoft Sentinel",
			Description: "Callers listing storage account keys, generating SAS tokens or listing Redis access keys over the last 14 days.",
			KQL:         q30,
		},
		{
			ID:          "KQL-AZURE-SNAPSHOT-EXPORT",
			Title:       "Azure managed disk and snapshot export token requests",
			Target:      "Microsoft Sentinel",
			Description: "Callers requesting shared access export links for managed disks or snapshots over the last 14 days.",
			KQL:         q31,
		},
		{
			ID:          "KQL-ENTRA-GROUP-SETTINGS-CHANGE",
			Title:       "Entra ID directory and group governance setting changes",
			Target:      "Microsoft Sentinel",
			Description: "Changes to Group.Unified or Password Rule Settings directory settings in Entra ID over the last 30 days.",
			KQL:         q32,
		},
		{
			ID:          "KQL-ENTRA-RISKY-WORKLOAD-SIGNINS",
			Title:       "Failed or anomalous Entra ID service principal sign-ins",
			Target:      "Microsoft Sentinel",
			Description: "Workload identities with failed sign-ins or activity from three or more distinct IP addresses over the last 14 days.",
			KQL:         q33,
		},
		{
			ID:          "KQL-AZURE-BACKUP-IMMUTABILITY-CHANGE",
			Title:       "Azure backup immutability and protected item deletions",
			Target:      "Microsoft Sentinel",
			Description: "Recovery Services vault or Backup vault configuration updates and backup item deletions over the last 30 days.",
			KQL:         q34,
		},
		{
			ID:          "KQL-ENTRA-TOKEN-LIFETIME-CHANGE",
			Title:       "Entra ID custom token lifetime policy changes",
			Target:      "Microsoft Sentinel",
			Description: "Additions or updates to custom Entra ID token lifetime policies over the last 30 days.",
			KQL:         q35,
		},
		{
			ID:          "KQL-ENTRA-CROSS-TENANT-PARTNER-CHANGE",
			Title:       "Entra ID cross-tenant access partner override changes",
			Target:      "Microsoft Sentinel",
			Description: "Additions or updates to partner-specific cross-tenant access settings over the last 30 days.",
			KQL:         q36,
		},
		{
			ID:          "KQL-ENTRA-TAP-ISSUED",
			Title:       "Entra ID Temporary Access Pass issued or policy changed",
			Target:      "Microsoft Sentinel",
			Description: "Temporary Access Pass creation, updates or authentication methods policy edits over the last 30 days.",
			KQL:         q37,
		},
		{
			ID:          "KQL-ENTRA-ADMIN-PORTALS-NO-MFA",
			Title:       "Microsoft Admin Portals and Azure Management sign-ins without MFA",
			Target:      "Microsoft Sentinel",
			Description: "Successful sign-ins to Microsoft Admin Portals or Azure Management without MFA over the last 14 days.",
			KQL:         q38,
		},
		{
			ID:          "KQL-AZURE-BASTION-SHAREABLE-LINK",
			Title:       "Azure Bastion shareable link and configuration changes",
			Target:      "Microsoft Sentinel",
			Description: "Azure Bastion host updates or shareable link creation over the last 30 days.",
			KQL:         q39,
		},
		{
			ID:          "KQL-ENTRA-IDLE-TIMEOUT-CHANGE",
			Title:       "Entra ID web idle session timeout policy changes",
			Target:      "Microsoft Sentinel",
			Description: "Additions, updates or deletions of activity-based timeout policies over the last 30 days.",
			KQL:         q40,
		},
		{
			ID:          "KQL-AZURE-WEB-BASIC-AUTH",
			Title:       "Azure web app basic publishing credentials changes and reads",
			Target:      "Microsoft Sentinel",
			Description: "FTP or SCM basic publishing credential policy edits or credential retrievals over the last 30 days.",
			KQL:         q41,
		},
		{
			ID:          "KQL-ENTRA-CROSS-TENANT-DEFAULT-CHANGE",
			Title:       "Entra ID default cross-tenant access policy changes",
			Target:      "Microsoft Sentinel",
			Description: "Updates to the default cross-tenant access policy over the last 30 days.",
			KQL:         q42,
		},
		{
			ID:          "KQL-ENTRA-UNKNOWN-PLATFORM-SIGNINS",
			Title:       "Successful sign-ins from unknown or unsupported device platforms",
			Target:      "Microsoft Sentinel",
			Description: "Successful sign-ins where the device operating system is blank or unrecognised over the last 14 days.",
			KQL:         q43,
		},
		{
			ID:          "KQL-AZURE-STORAGE-COPY-SCOPE-CHANGE",
			Title:       "Azure Storage account copy scope and configuration changes",
			Target:      "Microsoft Sentinel",
			Description: "Storage account updates that can alter allowedCopyScope or tenant restrictions over the last 30 days.",
			KQL:         q44,
		},
	}, nil
}

// RenderKQLPackText serialises the hunting pack as a single ready-to-import .kql script with header comments.
func RenderKQLPackText(orgName string, queries []KQLHuntingQuery) string {
	var b strings.Builder
	if strings.TrimSpace(orgName) == "" {
		orgName = "Sovereign Tenant"
	}
	fmt.Fprintf(&b, "// Queries for Microsoft Defender and Sentinel, made by Numbat\n")
	fmt.Fprintf(&b, "// Organisation: %s | Queries: %d\n", orgName, len(queries))
	b.WriteString("\n")
	for _, q := range queries {
		fmt.Fprintf(&b, "// ============================================================\n")
		fmt.Fprintf(&b, "// %s (%s) | Target: %s\n", q.Title, q.ID, q.Target)
		fmt.Fprintf(&b, "// %s\n", q.Description)
		fmt.Fprintf(&b, "// ============================================================\n%s\n\n", q.KQL)
	}
	return b.String()
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func quoteList(items []string) string {
	quoted := make([]string, len(items))
	for i, it := range items {
		quoted[i] = fmt.Sprintf("%q", it)
	}
	return strings.Join(quoted, ", ")
}
