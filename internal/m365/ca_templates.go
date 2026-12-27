package m365

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// ConditionalAccessTemplate provides an auditable, report-only Microsoft Graph Conditional Access
// policy JSON template aligned to ASD Essential Eight and Australian ISM guidance.
type ConditionalAccessTemplate struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	E8Control   string `json:"e8_control"`
	ISMControl  string `json:"ism_control"`
	// StatusInTenant is enforced, report_only, missing, similar (one has a similar name) or unknown.
	StatusInTenant string         `json:"status_in_tenant"`
	SimilarPolicy  string         `json:"similar_policy,omitempty"`
	WhyItMatters   string         `json:"why_it_matters"`
	BreakGlassSafe bool           `json:"break_glass_safe"`
	GraphEndpoint  string         `json:"graph_endpoint"`
	GraphPayload   map[string]any `json:"graph_payload"`
}

// minimumRoles are the ones that Microsoft says to protect with MFA that resists phishing, at least:
// https://learn.microsoft.com/en-us/entra/identity/conditional-access/policy-admin-phish-resistant-mfa
var minimumRoles = []string{
	"62e90394-69f5-4237-9190-012177145e10", // Global Administrator
	"9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3", // Application Administrator
	"c4e39bd9-1100-46d3-8c65-fb160da0071f", // Authentication Administrator
	"b0f54661-2d74-4c50-afa3-1ec803f12efe", // Billing Administrator
	"158c047a-c907-4556-b7ef-446551a6b5f7", // Cloud Application Administrator
	"b1be1c3e-b65d-4f19-8427-f6fa0d97feb9", // Conditional Access Administrator
	"29232cdf-9323-42fd-ade2-1d097af3e4de", // Exchange Administrator
	"729827e3-9c14-49f7-bb1b-9608f156bbb8", // Helpdesk Administrator
	"966707d0-3269-4727-9be2-8c3a10f19b9d", // Password Administrator
	"7be44c8a-adaf-4e2a-84d6-ab2649e08a13", // Privileged Authentication Administrator
	"e8611ab8-c189-46e8-94e1-60213ab1f814", // Privileged Role Administrator
	"194ae4cb-b126-40b2-bd5b-6091b380977d", // Security Administrator
	"f28a1f50-f6e7-4571-818b-6a12f2af6b6c", // SharePoint Administrator
	"fe930be7-5e62-47db-91af-98c3a49a38b1", // User Administrator
}

// intuneAdministrator can run scripts on every managed device.
const intuneAdministrator = "3a2c62db-5318-420d-8d74-23affee5d9d5"

// administratorRoles are the ones that Numbat's own policies are for.
var administratorRoles = append(slices.Clone(minimumRoles), intuneAdministrator)

var roleNames = map[string]string{
	"62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
	"9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
	"c4e39bd9-1100-46d3-8c65-fb160da0071f": "Authentication Administrator",
	"b0f54661-2d74-4c50-afa3-1ec803f12efe": "Billing Administrator",
	"158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
	"b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
	"29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
	"729827e3-9c14-49f7-bb1b-9608f156bbb8": "Helpdesk Administrator",
	"3a2c62db-5318-420d-8d74-23affee5d9d5": "Intune Administrator",
	"966707d0-3269-4727-9be2-8c3a10f19b9d": "Password Administrator",
	"7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
	"e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
	"194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
	"f28a1f50-f6e7-4571-818b-6a12f2af6b6c": "SharePoint Administrator",
	"fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
}

// BuildConditionalAccessTemplates inspects the synced Entra ID Conditional Access posture and emits
// safe Report-Only Microsoft Graph JSON templates for every baseline policy gap or verification check.
func BuildConditionalAccessTemplates(snap *Snapshot) []ConditionalAccessTemplate {
	// detected is for policies Numbat can recognise by what they do, and names one that leaves something out. For the others
	// it can only point to one with a similar name, because a name proves nothing.
	detected := func(enforced bool, r Reach) (status, name string) {
		switch {
		case !snap.Covers(AreaConditionalAccess):
			return "unknown", ""
		case enforced:
			return "enforced", ""
		case len(r.LeavesOut)+len(r.ToJudge) > 0 && r.Policy != "":
			return "similar", r.Policy
		case r.ReportOnly:
			return "report_only", ""
		}
		return "missing", ""
	}
	similar := func(words string) (status, name string) {
		if !snap.Covers(AreaConditionalAccess) {
			return "unknown", ""
		}
		for _, p := range snap.ConditionalAccess.Policies {
			if strings.Contains(strings.ToLower(p.DisplayName), words) {
				return "similar", p.DisplayName
			}
		}
		return "missing", ""
	}
	var ca ConditionalAccessSummary
	if snap != nil {
		ca = snap.ConditionalAccess
	}
	// Security defaults go off when you turn policies on, and then a policy has to do what they did.
	legacyStatus, legacyName := detected(ca.LegacyAuthBlocked && !ca.SecurityDefaults, ca.LegacyAuth)
	everyoneStatus, everyoneName := detected(ca.AllUsersMFAEnforced, ca.EveryoneMFA)
	adminStatus, adminName := detected(ca.PhishingResistantAdmins, ca.AdminMFA)
	deviceStatus, deviceName := detected(ca.CompliantDeviceEnforced, ca.ManagedDevice)
	riskStatus, riskName := detected(ca.SignInRiskEnforced, ca.SignInRisk)
	userRiskStatus, userRiskName := detected(ca.UserRiskEnforced, ca.UserRisk)
	infoStatus, infoName := detected(ca.RegSecurityInfoEnforced, ca.RegSecurityInfo)
	tokenStatus, tokenName := similar("token protection")
	againStatus, againName := detected(ca.AdminSessionEnforced, ca.AdminSession)
	deviceCodeStatus, deviceCodeName := detected(ca.DeviceCodeFlowBlocked, ca.DeviceCodeFlow)

	const breakGlassPlaceholder = "<BREAK_GLASS_EXCLUSION_GROUP_OBJECT_ID>"
	const graphEndpoint = "POST https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"
	// Microsoft only has token protection in the beta version:
	// https://learn.microsoft.com/en-us/graph/api/resources/securesigninsessioncontrol
	const betaEndpoint = "POST https://graph.microsoft.com/beta/identity/conditionalAccess/policies"

	return []ConditionalAccessTemplate{
		{
			ID:             "CA-BASE-01",
			DisplayName:    "Block old sign-in methods that skip MFA",
			E8Control:      "E8-P7 Multi-Factor Authentication",
			ISMControl:     "ISM-1504",
			StatusInTenant: legacyStatus,
			SimilarPolicy:  legacyName,
			WhyItMatters:   "Older email apps sign in with only a password, so attackers use them to try stolen ones.",
			BreakGlassSafe: true,
			GraphEndpoint:  graphEndpoint,
			GraphPayload: map[string]any{
				"displayName": "NUMBAT-CA01: Block Legacy Authentication (Report-Only)",
				"state":       "enabledForReportingButNotEnforced",
				"conditions": map[string]any{
					"clientAppTypes": []string{"exchangeActiveSync", "other"},
					"applications":   map[string]any{"includeApplications": []string{"All"}},
					"users": map[string]any{
						"includeUsers":  []string{"All"},
						"excludeGroups": []string{breakGlassPlaceholder},
						"excludeRoles":  []string{directorySyncRoleID},
					},
				},
				"grantControls": map[string]any{
					"operator":        "OR",
					"builtInControls": []string{"block"},
				},
			},
		},
		{
			ID:             "CA-BASE-07",
			DisplayName:    "Require MFA for everyone",
			E8Control:      "E8-P7 Multi-Factor Authentication",
			ISMControl:     "ISM-1504",
			StatusInTenant: everyoneStatus,
			SimilarPolicy:  everyoneName,
			WhyItMatters:   "A stolen password alone is then not enough to sign in, whoever it belongs to and wherever they are.",
			BreakGlassSafe: true,
			GraphEndpoint:  graphEndpoint,
			GraphPayload: map[string]any{
				"displayName": "NUMBAT-CA07: Require MFA for Everyone (Report-Only)",
				"state":       "enabledForReportingButNotEnforced",
				"conditions": map[string]any{
					"clientAppTypes": []string{"all"},
					"applications":   map[string]any{"includeApplications": []string{"All"}},
					"users": map[string]any{
						"includeUsers":  []string{"All"},
						"excludeGroups": []string{breakGlassPlaceholder},
						"excludeRoles":  []string{directorySyncRoleID},
					},
				},
				"grantControls": map[string]any{
					"operator":        "OR",
					"builtInControls": []string{"mfa"},
				},
			},
		},
		{
			ID:             "CA-BASE-02",
			DisplayName:    "Require administrators to use MFA that resists phishing",
			E8Control:      "E8-P7 Multi-Factor Authentication (ML2/ML3)",
			ISMControl:     "ISM-1872",
			StatusInTenant: adminStatus,
			SimilarPolicy:  adminName,
			WhyItMatters:   "A fake sign-in page can pass on a code or a push approval. It cannot pass on a passkey, security key or Windows Hello.",
			BreakGlassSafe: true,
			GraphEndpoint:  graphEndpoint,
			GraphPayload: map[string]any{
				"displayName": "NUMBAT-CA02: Phishing-Resistant MFA for Privileged Admins (Report-Only)",
				"state":       "enabledForReportingButNotEnforced",
				"conditions": map[string]any{
					"clientAppTypes": []string{"all"},
					"applications":   map[string]any{"includeApplications": []string{"All"}},
					"users": map[string]any{
						"includeRoles":  administratorRoles,
						"excludeGroups": []string{breakGlassPlaceholder},
					},
				},
				"grantControls": map[string]any{
					"operator": "OR",
					"authenticationStrength": map[string]any{
						"id": "00000000-0000-0000-0000-000000000004", // Microsoft built-in Phishing-Resistant MFA strength
					},
				},
			},
		},
		{
			ID:             "CA-BASE-03",
			DisplayName:    "Require a compliant device to open email and files",
			E8Control:      "",
			ISMControl:     "",
			StatusInTenant: deviceStatus,
			SimilarPolicy:  deviceName,
			WhyItMatters:   "A stolen password or session is no use on an attacker's own computer. It leaves out phones and Macs at first, because even in report-only mode it could ask people there for a certificate. Add them when you turn it on.",
			BreakGlassSafe: true,
			GraphEndpoint:  graphEndpoint,
			GraphPayload: map[string]any{
				"displayName": "NUMBAT-CA03: Require Intune Compliant Device (Report-Only)",
				"state":       "enabledForReportingButNotEnforced",
				"conditions": map[string]any{
					"clientAppTypes": []string{"all"},
					"applications":   map[string]any{"includeApplications": []string{"Office365"}},
					// https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-conditional-access-report-only
					"platforms": map[string]any{
						"includePlatforms": []string{"all"},
						"excludePlatforms": []string{"android", "iOS", "macOS"},
					},
					"users": map[string]any{
						"includeUsers":  []string{"All"},
						"excludeGroups": []string{breakGlassPlaceholder},
						"excludeRoles":  []string{directorySyncRoleID},
					},
				},
				"grantControls": map[string]any{
					"operator":        "OR",
					"builtInControls": []string{"compliantDevice", "domainJoinedDevice"},
				},
			},
		},
		{
			ID:             "CA-BASE-04",
			DisplayName:    "Block sign-ins that Microsoft rates as high risk",
			E8Control:      "E8-P7 Multi-Factor Authentication (ML3)",
			ISMControl:     "",
			StatusInTenant: riskStatus,
			SimilarPolicy:  riskName,
			WhyItMatters:   "Stops sign-ins that look like an attacker, such as from two countries in an hour. It needs Entra ID P2.",
			BreakGlassSafe: true,
			GraphEndpoint:  graphEndpoint,
			GraphPayload: map[string]any{
				"displayName": "NUMBAT-CA04: Block High-Risk Sign-Ins (Report-Only)",
				"state":       "enabledForReportingButNotEnforced",
				"conditions": map[string]any{
					"clientAppTypes":   []string{"all"},
					"signInRiskLevels": []string{"high"},
					"applications":     map[string]any{"includeApplications": []string{"All"}},
					"users": map[string]any{
						"includeUsers":  []string{"All"},
						"excludeGroups": []string{breakGlassPlaceholder},
						"excludeRoles":  []string{directorySyncRoleID},
					},
				},
				"grantControls": map[string]any{
					"operator":        "OR",
					"builtInControls": []string{"block"},
				},
			},
		},
		{
			ID:             "CA-BASE-09",
			DisplayName:    "Require MFA and password change for high-risk users",
			E8Control:      "E8-P7 Multi-Factor Authentication (ML3)",
			ISMControl:     "",
			StatusInTenant: userRiskStatus,
			SimilarPolicy:  userRiskName,
			WhyItMatters:   "Forces a compromised account to verify with MFA and change its password before continuing. It needs Entra ID P2.",
			BreakGlassSafe: true,
			GraphEndpoint:  graphEndpoint,
			GraphPayload: map[string]any{
				"displayName": "NUMBAT-CA09: Remediate High-Risk Users (Report-Only)",
				"state":       "enabledForReportingButNotEnforced",
				"conditions": map[string]any{
					"clientAppTypes": []string{"all"},
					"userRiskLevels": []string{"high"},
					"applications":   map[string]any{"includeApplications": []string{"All"}},
					"users": map[string]any{
						"includeUsers":  []string{"All"},
						"excludeGroups": []string{breakGlassPlaceholder},
						"excludeRoles":  []string{directorySyncRoleID},
					},
				},
				"grantControls": map[string]any{
					"operator":        "AND",
					"builtInControls": []string{"mfa", "passwordChange"},
				},
			},
		},
		{
			ID:             "CA-BASE-05",
			DisplayName:    "Protect the page where people register for MFA",
			E8Control:      "E8-P7 Multi-Factor Authentication",
			ISMControl:     "ISM-1872",
			StatusInTenant: infoStatus,
			SimilarPolicy:  infoName,
			WhyItMatters:   "Stops someone with a stolen password from registering their own phone for MFA. New people need a Temporary Access Pass to register, and report-only mode cannot try this one out, so turn it on for a few people first.",
			BreakGlassSafe: true,
			GraphEndpoint:  graphEndpoint,
			GraphPayload: map[string]any{
				"displayName": "NUMBAT-CA05: Harden Security Info Registration (Report-Only)",
				"state":       "enabledForReportingButNotEnforced",
				"conditions": map[string]any{
					"clientAppTypes": []string{"all"},
					"applications": map[string]any{
						"includeUserActions": []string{"urn:user:registersecurityinfo"},
					},
					"users": map[string]any{
						"includeUsers":  []string{"All"},
						"excludeUsers":  []string{guests}, // they register in their own organisation
						"excludeGroups": []string{breakGlassPlaceholder},
						"excludeRoles":  []string{directorySyncRoleID},
					},
				},
				"grantControls": map[string]any{
					"operator":        "OR",
					"builtInControls": []string{"compliantDevice", "mfa"},
				},
			},
		},
		{
			ID:             "CA-BASE-06",
			DisplayName:    "Tie sessions to the device they started on",
			E8Control:      "E8-P7 Multi-Factor Authentication (ML3)",
			ISMControl:     "",
			StatusInTenant: tokenStatus,
			SimilarPolicy:  tokenName,
			WhyItMatters:   "A stolen session does not work on another device. Try it with a few people first: apps that do not support it are blocked.",
			BreakGlassSafe: true,
			GraphEndpoint:  betaEndpoint,
			GraphPayload: map[string]any{
				"displayName": "NUMBAT-CA06: Token Protection on Windows (Report-Only)",
				"state":       "enabledForReportingButNotEnforced",
				// Microsoft says to leave browsers out and to choose only these apps. Anything else blocks Teams on the web.
				// https://learn.microsoft.com/en-us/entra/identity/conditional-access/deployment-guide-token-protection-windows
				"conditions": map[string]any{
					"clientAppTypes": []string{"mobileAppsAndDesktopClients"},
					"applications": map[string]any{
						"includeApplications": []string{
							exchangeAppID,
							sharePointAppID,
							"cc15fd57-2c6c-4117-a88c-83b1d56b4bbe", // Microsoft Teams Services
						},
					},
					"platforms": map[string]any{
						"includePlatforms": []string{"windows"},
					},
					"users": map[string]any{
						"includeUsers":  []string{"All"},
						"excludeGroups": []string{breakGlassPlaceholder},
						"excludeRoles":  []string{directorySyncRoleID},
					},
				},
				"sessionControls": map[string]any{
					"secureSignInSession": map[string]any{
						"isEnabled": true,
					},
				},
			},
		},
		{
			ID:             "CA-BASE-08",
			DisplayName:    "Ask administrators to sign in again every 4 hours",
			E8Control:      "E8-P7 Multi-Factor Authentication",
			ISMControl:     "",
			StatusInTenant: againStatus,
			SimilarPolicy:  againName,
			WhyItMatters:   "An administrator's session that is stolen, or left open, stops working the same day.",
			BreakGlassSafe: true,
			GraphEndpoint:  graphEndpoint,
			GraphPayload: map[string]any{
				"displayName": "NUMBAT-CA08: 4-Hour Sign-In Frequency for Administrators (Report-Only)",
				"state":       "enabledForReportingButNotEnforced",
				"conditions": map[string]any{
					"clientAppTypes": []string{"all"},
					"applications":   map[string]any{"includeApplications": []string{"All"}},
					"users": map[string]any{
						"includeRoles":  administratorRoles,
						"excludeGroups": []string{breakGlassPlaceholder},
					},
				},
				"sessionControls": map[string]any{
					"signInFrequency": map[string]any{
						"value":     4,
						"type":      "hours",
						"isEnabled": true,
					},
					"persistentBrowser": map[string]any{
						"mode":      "never",
						"isEnabled": true,
					},
				},
			},
		},
		{
			ID:             "CA-BASE-10",
			DisplayName:    "Block device code sign-in flow",
			E8Control:      "E8-P7 Multi-Factor Authentication",
			ISMControl:     "ISM-1872",
			StatusInTenant: deviceCodeStatus,
			SimilarPolicy:  deviceCodeName,
			WhyItMatters:   "Device code phishing tricks staff into signing in on an attacker's session using a short code on Microsoft's real sign-in page.",
			BreakGlassSafe: true,
			GraphEndpoint:  graphEndpoint,
			GraphPayload: map[string]any{
				"displayName": "NUMBAT-CA10: Block Device Code Flow (Report-Only)",
				"state":       "enabledForReportingButNotEnforced",
				"conditions": map[string]any{
					"clientAppTypes": []string{"all"},
					"applications":   map[string]any{"includeApplications": []string{"All"}},
					"authenticationFlows": map[string]any{
						"transferMethods": "deviceCodeFlow",
					},
					"users": map[string]any{
						"includeUsers":  []string{"All"},
						"excludeGroups": []string{breakGlassPlaceholder},
						"excludeRoles":  []string{directorySyncRoleID},
					},
				},
				"grantControls": map[string]any{
					"operator":        "OR",
					"builtInControls": []string{"block"},
				},
			},
		},
	}
}

// RenderConditionalAccessDeployPS1 emits an auditable Microsoft Graph PowerShell script that
// deploys Numbat's Conditional Access baseline strictly in Report-Only mode while requiring an
// explicit break-glass exclusion group GUID to prevent accidental tenant lockout.
func RenderConditionalAccessDeployPS1(orgName string, templates []ConditionalAccessTemplate) string {
	// The name goes in a comment at the top. Without this, one with "#>" in it would end the comment, and the rest of the
	// name would run.
	orgName = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if strings.ContainsRune("<>#`$", r) || unicode.IsControl(r) {
			return ' '
		}
		return r
	}, orgName)), " ")
	if orgName == "" {
		orgName = "your organisation"
	}
	var b strings.Builder
	b.WriteString("<#\n")
	b.WriteString(".SYNOPSIS\n")
	b.WriteString(fmt.Sprintf("    Deploy Numbat Conditional Access Baseline (Report-Only) for %s.\n", orgName))
	b.WriteString(".DESCRIPTION\n")
	b.WriteString("    Creates missing ASD Essential Eight and Australian ISM Conditional Access policies\n")
	b.WriteString("    strictly in enabledForReportingButNotEnforced (Report-Only) state via Microsoft Graph.\n")
	b.WriteString("    Requires a valid Break-Glass Exclusion Group Object ID so emergency admin accounts can\n")
	b.WriteString("    never be locked out, and supports -WhatIf dry runs before touching your tenancy.\n")
	b.WriteString(".EXAMPLE\n")
	b.WriteString("    .\\Deploy-NumbatCABaseline.ps1 -BreakGlassGroupId 00000000-0000-0000-0000-000000000001 -WhatIf\n")
	b.WriteString("#>\n\n")
	b.WriteString("[CmdletBinding(SupportsShouldProcess = $true)]\n")
	b.WriteString("param(\n")
	b.WriteString("    [Parameter(Mandatory = $true, HelpMessage = 'Entra ID Object ID (GUID) of your emergency break-glass exclusion group')]\n")
	b.WriteString("    [ValidatePattern('^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')]\n")
	b.WriteString("    [string]$BreakGlassGroupId,\n\n")
	b.WriteString("    [Parameter(Mandatory = $false)]\n")
	b.WriteString("    [bool]$OnlyMissing = $true\n")
	b.WriteString(")\n\n")
	b.WriteString("Set-StrictMode -Version Latest\n")
	b.WriteString("$ErrorActionPreference = 'Stop'\n\n")
	b.WriteString("if ($BreakGlassGroupId -eq '00000000-0000-0000-0000-000000000000') {\n")
	b.WriteString("    throw 'Refusing to run with an all-zero GUID. Supply your real Entra ID break-glass exclusion group Object ID.'\n")
	b.WriteString("}\n\n")
	b.WriteString("if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {\n")
	b.WriteString("    throw 'Install Microsoft.Graph.Authentication first: Install-Module Microsoft.Graph.Authentication -Scope CurrentUser'\n")
	b.WriteString("}\n\n")
	b.WriteString("Write-Host 'Connecting to Microsoft Graph with delegated Conditional Access scopes...' -ForegroundColor Cyan\n")
	b.WriteString("Connect-MgGraph -Scopes 'Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess' -NoWelcome\n\n")
	b.WriteString("$existingNames = @()\n")
	b.WriteString("# The beta version lists every policy. The other one can leave out those that use something new.\n$next = 'https://graph.microsoft.com/beta/identity/conditionalAccess/policies?$select=displayName,state'\n")
	b.WriteString("while ($next) {\n")
	b.WriteString("    $page = Invoke-MgGraphRequest -Method GET -Uri $next\n")
	b.WriteString("    $existingNames += @($page['value'] | ForEach-Object { $_.displayName })\n")
	b.WriteString("    $next = $page['@odata.nextLink']\n")
	b.WriteString("}\n\n")
	b.WriteString("$templates = @(\n")

	for idx, tpl := range templates {
		// Defensive copy ensuring state is always forced to Report-Only.
		payloadCopy := make(map[string]any, len(tpl.GraphPayload))
		for k, v := range tpl.GraphPayload {
			payloadCopy[k] = v
		}
		payloadCopy["state"] = "enabledForReportingButNotEnforced"
		// Go would write the < and > of the placeholder as codes, and the script would never find it.
		var rawJSON bytes.Buffer
		enc := json.NewEncoder(&rawJSON)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		_ = enc.Encode(payloadCopy)
		// Escape single quotes for PowerShell single-quoted here-string safety (here-strings take literal text,
		// so we only ensure no line begins with "'@").
		safeJSON := strings.ReplaceAll(strings.TrimSpace(rawJSON.String()), "\n'@", "\n '@")
		b.WriteString("    @{\n")
		b.WriteString(fmt.Sprintf("        Id = '%s'\n", strings.ReplaceAll(tpl.ID, "'", "''")))
		b.WriteString(fmt.Sprintf("        StatusInTenant = '%s'\n", strings.ReplaceAll(tpl.StatusInTenant, "'", "''")))
		b.WriteString(fmt.Sprintf("        ISMControl = '%s'\n", strings.ReplaceAll(tpl.ISMControl, "'", "''")))
		b.WriteString(fmt.Sprintf("        E8Control = '%s'\n", strings.ReplaceAll(tpl.E8Control, "'", "''")))
		b.WriteString(fmt.Sprintf("        Uri = '%s'\n", strings.TrimPrefix(tpl.GraphEndpoint, "POST ")))
		b.WriteString("        Json = @'\n")
		b.WriteString(safeJSON)
		b.WriteString("\n'@\n")
		if idx < len(templates)-1 {
			b.WriteString("    },\n")
		} else {
			b.WriteString("    }\n")
		}
	}

	b.WriteString(")\n\n")
	b.WriteString("$created = 0\n")
	b.WriteString("$skipped = 0\n")
	b.WriteString("$failed = @()\n")
	b.WriteString("foreach ($tpl in $templates) {\n")
	b.WriteString("    if ($OnlyMissing -and $tpl.StatusInTenant -ne 'missing') {\n")
	b.WriteString("        Write-Host \"[SKIP] $($tpl.Id): you may have a policy for this already. To add it anyway, use -OnlyMissing `$false.\" -ForegroundColor DarkGray\n")
	b.WriteString("        $skipped++\n")
	b.WriteString("        continue\n")
	b.WriteString("    }\n")
	b.WriteString("    $body = $tpl.Json.Replace('<BREAK_GLASS_EXCLUSION_GROUP_OBJECT_ID>', $BreakGlassGroupId)\n")
	b.WriteString("    $parsed = $body | ConvertFrom-Json\n")
	b.WriteString("    if (@($parsed.conditions.users.excludeGroups) -notcontains $BreakGlassGroupId) {\n")
	b.WriteString("        throw \"$($tpl.Id) does not leave out your emergency accounts, so it was not added.\"\n")
	b.WriteString("    }\n")
	b.WriteString("    $parsed.state = 'enabledForReportingButNotEnforced'\n")
	b.WriteString("    if ($existingNames -contains $parsed.displayName) {\n")
	b.WriteString("        Write-Host \"[SKIP] Policy '$($parsed.displayName)' already exists in Entra ID.\" -ForegroundColor Yellow\n")
	b.WriteString("        $skipped++\n")
	b.WriteString("        continue\n")
	b.WriteString("    }\n")
	b.WriteString("    $finalJson = $parsed | ConvertTo-Json -Depth 10\n")
	b.WriteString("    if ($PSCmdlet.ShouldProcess($parsed.displayName, 'Create Conditional Access policy in Report-Only mode')) {\n")
	b.WriteString("        # One that Microsoft refuses, for example because a licence is missing, must not stop the others.\n")
	b.WriteString("        try {\n")
	b.WriteString("            Invoke-MgGraphRequest -Method POST -Uri $tpl.Uri -ContentType 'application/json' -Body $finalJson | Out-Null\n")
	b.WriteString("            Write-Host \"[CREATED REPORT-ONLY] $($tpl.Id): $($parsed.displayName)\" -ForegroundColor Green\n")
	b.WriteString("            $created++\n")
	b.WriteString("        } catch {\n")
	b.WriteString("            $why = if ($_.ErrorDetails) { $_.ErrorDetails.Message } else { $_.Exception.Message }\n")
	b.WriteString("            Write-Host \"[FAILED] $($tpl.Id): $why\" -ForegroundColor Red\n")
	b.WriteString("            $failed += $tpl.Id\n")
	b.WriteString("        }\n")
	b.WriteString("    }\n")
	b.WriteString("}\n\n")
	b.WriteString("Write-Host \"Numbat Conditional Access rollout finished: $created created (Report-Only), $skipped skipped, $($failed.Count) failed.\" -ForegroundColor Cyan\n")
	b.WriteString("Write-Host 'Next step: Review Entra ID Sign-In Logs > Report-Only tab for 7 to 14 days before switching policies to On.' -ForegroundColor Cyan\n")
	b.WriteString("if ($failed.Count -gt 0) {\n")
	b.WriteString("    Write-Host \"These were not added: $($failed -join ', '). The reasons are above. You can run this script again.\" -ForegroundColor Red\n")
	b.WriteString("    exit 1\n")
	b.WriteString("}\n")
	return b.String()
}
