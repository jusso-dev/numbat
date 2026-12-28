package attackpath

import (
	"fmt"
	"strings"

	"github.com/jusso-dev/numbat/internal/m365"
)

func m365Target(snap *m365.Snapshot) string {
	if snap == nil {
		return "Microsoft 365"
	}
	return firstNonEmpty(strings.TrimSpace(snap.TenantName), strings.TrimSpace(snap.PrimaryDomain), "Microsoft 365")
}

func failingM365Finding(snap *m365.Snapshot, area, checkID string) (m365.M365Finding, bool) {
	if snap == nil || !snap.Covers(area) {
		return m365.M365Finding{}, false
	}
	for _, f := range snap.Findings {
		if f.CheckID == checkID && f.Status == "fail" {
			return f, true
		}
	}
	return m365.M365Finding{}, false
}

func m365Action(f m365.M365Finding, title, kind, e8 string) RemediationAction {
	summary := cloudSentence(f.Remediation)
	if summary == "" {
		summary = cloudSentence(title)
	}
	return RemediationAction{
		ID:            "m365-" + slug(f.CheckID),
		Title:         strings.TrimRight(strings.TrimSpace(title), "."),
		Kind:          kind,
		AutoHealReady: false,
		E8Control:     e8,
		Summary:       summary,
		change:        m365FindingFixed(f.CheckID),
	}
}

// discoverM365PosturePaths turns failing Microsoft 365 posture findings into attack paths with proved remediations.
// Findings marked pass, not assessed, or from uncovered areas never produce a path.
func discoverM365PosturePaths(in Input) []DiscoveredPath {
	if in.M365 == nil {
		return nil
	}
	var paths []DiscoveredPath
	target := m365Target(in.M365)

	fConsent, hasConsent := failingM365Finding(in.M365, m365.AreaEntraPolicies, "M365-ENTRA-USER-CONSENT")
	fAppReg, hasAppReg := failingM365Finding(in.M365, m365.AreaEntraPolicies, "M365-ENTRA-USER-APP-REG")
	if hasConsent || hasAppReg {
		var title, likelihood, vulnLabel string
		var steps []string
		var actions []RemediationAction
		switch {
		case hasConsent && hasAppReg:
			title = "Staff can register apps and approve unverified Microsoft 365 apps"
			likelihood = fmt.Sprintf("Standard users in %s can register Entra ID applications and approve unverified apps without administrator review.", target)
			vulnLabel = "Open app registration and user consent"
			steps = []string{
				"An attacker sends a phishing link that asks a staff member to approve an unverified app or registers a rogue app using a compromised account.",
				"The staff member approves broad access to read email, files and chats without prompting an administrator.",
				"The attacker reads Microsoft 365 data using the app token even after the user changes their password.",
			}
			actions = append(actions,
				m365Action(fConsent, "Restrict Entra ID app consent to administrators", "m365_ca", "E8-P5 / ISM-1508"),
				m365Action(fAppReg, "Stop standard users from registering Entra ID apps", "m365_ca", "E8-P5 / ISM-1508"),
			)
		case hasConsent:
			title = "Staff can approve unverified apps to read Microsoft 365 data"
			likelihood = fmt.Sprintf("Standard users in %s can approve unverified apps without administrator review.", target)
			vulnLabel = "Unverified app consent allowed"
			steps = []string{
				"An attacker sends a phishing link asking a staff member to approve an unverified Microsoft 365 app.",
				"The staff member grants consent without administrator approval.",
				"The attacker reads Microsoft 365 email, files and chats using the granted app token.",
			}
			actions = append(actions, m365Action(fConsent, "Restrict Entra ID app consent to administrators", "m365_ca", "E8-P5 / ISM-1508"))
		default:
			title = "Staff can register their own apps in Microsoft Entra ID"
			likelihood = fmt.Sprintf("Standard users in %s can register new applications in Microsoft Entra ID.", target)
			vulnLabel = "Standard user app registration allowed"
			steps = []string{
				"An attacker compromises a standard user account and registers a new application in Microsoft Entra ID.",
				"They use the application identity to establish persistent access or lure colleagues into signing in.",
				"They gather Microsoft 365 email, files and chats from the tenant.",
			}
			actions = append(actions, m365Action(fAppReg, "Stop standard users from registering Entra ID apps", "m365_ca", "E8-P5 / ISM-1508"))
		}
		score := 82
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:entra-consent"
		vulnID := "vuln:m365:entra-consent"
		crownID := "crown:m365:data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-CONSENT",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "email",
			CrownJewel:      "Microsoft 365 email, files and chats",
			Likelihood:      likelihood,
			BusinessRisk:    "An attacker can gain lasting access to Microsoft 365 data using an approved app token even if MFA is turned on.",
			BlastRadius:     len(actions),
			MITRETactics:    []string{"Initial Access", "Credential Access", "Collection"},
			MITRETechniques: []string{"T1566.002", "T1528", "T1114.002"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Phishing email or stolen account", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: vulnLabel, Sublabel: "Microsoft Entra ID", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 email, files and chats", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1566.002", Label: "Lure staff to approve or register an app", Evidence: vulnLabel, Exploitability: 0.87},
				{From: vulnID, To: crownID, TechniqueID: "T1528", Label: "Read email and files via app token", Evidence: fmt.Sprintf("Entra ID settings in %s allow user-driven app access", target), Exploitability: 0.86},
			},
			Steps:         steps,
			BreakTheChain: actions,
			DefenderKQL:   "AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has_any (\"Consent to application\", \"Add delegated permission grant\", \"Add application\", \"Add app role assignment to service principal\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result",
		})
	}

	if fSPO, ok := failingM365Finding(in.M365, m365.AreaSharePoint, "M365-SPO-ANONYMOUS-LINKS"); ok {
		score := 78
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:spo-anonymous"
		vulnID := "vuln:m365:spo-anonymous"
		crownID := "crown:m365:spo-docs"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-SPO-ANONYMOUS",
			Title:           "Anyone on the internet can open anonymous SharePoint or OneDrive links",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Documents in SharePoint and OneDrive",
			Likelihood:      fmt.Sprintf("Anonymous sharing links are enabled for SharePoint and OneDrive in %s.", target),
			BusinessRisk:    "Forwarded or leaked links let outsiders download internal documents without signing in or leaving an identity trail.",
			BlastRadius:     1,
			MITRETactics:    []string{"Reconnaissance", "Collection"},
			MITRETechniques: []string{"T1595", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "SharePoint and OneDrive"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "The internet", Sublabel: "No sign-in required", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Anonymous sharing links enabled", Sublabel: "SharePoint and OneDrive", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Documents in SharePoint and OneDrive", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1595", Label: "Find or receive a shared link", Evidence: cloudSentence(fSPO.CurrentValue), Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Download files without signing in", Evidence: fmt.Sprintf("Anonymous links are enabled in %s", target), Exploitability: 0.84},
			},
			Steps: []string{
				fmt.Sprintf("SharePoint and OneDrive in %s allow anyone-with-the-link anonymous access.", target),
				"An external party obtains a shared link that was forwarded, leaked or indexed.",
				"They open or download the linked files without signing in or passing Conditional Access.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fSPO, "Turn off anonymous sharing links in SharePoint and OneDrive", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "OfficeActivity\n| where TimeGenerated > ago(14d)\n| where OfficeWorkload in (\"SharePoint\", \"OneDrive\")\n| where Operation in (\"AnonymousLinkCreated\", \"AnonymousLinkUsed\")\n| project TimeGenerated, Operation, UserId, ClientIP, Site_Url, SourceFileName, OfficeObjectId",
		})
	}

	if fGuest, ok := failingM365Finding(in.M365, m365.AreaPrivilegedRoles, "M365-ENTRA-GUEST-ADMINS"); ok {
		score := 88
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:guest-admin"
		idID := "identity:m365:guest-admin"
		crownID := "crown:m365:tenant-guest"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-GUEST-ADMIN",
			Title:           "An external guest account holds an Entra ID directory role",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 and Entra ID",
			Likelihood:      fmt.Sprintf("At least one external guest account holds a directory role in %s.", target),
			BusinessRisk:    "A compromise in an external partner organisation gives an attacker privileged access inside your tenant.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised external partner account", Sublabel: "External tenant", Severity: sev},
				{ID: idID, Type: NodeIdentity, Label: "Guest account with directory role", Sublabel: target, Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 and Entra ID", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: idID, TechniqueID: "T1078.004", Label: "Sign in as the external guest", Evidence: cloudSentence(fGuest.CurrentValue), Exploitability: 0.90},
				{From: idID, To: crownID, TechniqueID: "T1098", Label: "Use assigned directory role privileges", Evidence: fmt.Sprintf("External guest role assignment found in %s", target), Exploitability: 0.91},
			},
			Steps: []string{
				fmt.Sprintf("An external guest account holds a privileged Entra ID directory role in %s.", target),
				"An attacker takes over that user's account in the partner organisation, outside your direct identity controls.",
				"They sign in to your tenant and exercise the assigned directory role privileges.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fGuest, "Remove Entra ID directory roles from external guest accounts", "m365_ca", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where UserPrincipalName has \"#EXT#\" and ResultType == \"0\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, ConditionalAccessStatus, ResultType",
		})
	}

	if fTrust, ok := failingM365Finding(in.M365, m365.AreaCrossTenant, "M365-ENTRA-CROSS-TENANT-TRUST"); ok {
		score := 84
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:cross-tenant-trust"
		vulnID := "vuln:m365:cross-tenant-trust"
		crownID := "crown:m365:tenant-trust"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-CROSS-TENANT-TRUST",
			Title:           "Default cross-tenant settings trust external MFA or device claims",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 and Entra ID",
			Likelihood:      fmt.Sprintf("Default cross-tenant access settings in %s accept MFA or device claims from unlisted external organisations.", target),
			BusinessRisk:    "An attacker who signs in through a weakly secured external tenant can satisfy your Conditional Access checks without completing MFA or device checks you control.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Lateral Movement"},
			MITRETechniques: []string{"T1078.004", "T1550.001"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An unlisted external organisation", Sublabel: "External tenant", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "External MFA or device claims trusted", Sublabel: "Cross-tenant default settings", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 and Entra ID", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Present external MFA or device claims", Evidence: cloudSentence(fTrust.CurrentValue), Exploitability: 0.85},
				{From: vulnID, To: crownID, TechniqueID: "T1550.001", Label: "Bypass local MFA or device checks", Evidence: fmt.Sprintf("Default cross-tenant inbound trust is enabled in %s", target), Exploitability: 0.86},
			},
			Steps: []string{
				fmt.Sprintf("Default cross-tenant access settings in %s trust inbound MFA or device claims from any external organisation.", target),
				"An attacker compromises a guest account in an external tenant with weaker sign-in or device controls.",
				"Your tenant accepts that external tenant's claim and lets the attacker past Conditional Access rules.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fTrust, "Turn off default cross-tenant trust for external MFA and device claims", "m365_ca", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where UserPrincipalName has \"#EXT#\" and ResultType == \"0\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, ConditionalAccessStatus, ResultType",
		})
	}

	if fJB, ok := failingM365Finding(in.M365, m365.AreaIntune, "M365-INTUNE-JAILBROKEN"); ok {
		score := 78
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:intune-jailbroken"
		vulnID := "vuln:m365:intune-jailbroken"
		crownID := "crown:m365:mobile-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-INTUNE-JAILBROKEN",
			Title:           "Jailbroken or rooted mobile devices can access Microsoft 365",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "endpoint",
			CrownJewel:      "Corporate email and files in Microsoft 365",
			Likelihood:      fmt.Sprintf("Intune reported one or more jailbroken or rooted mobile devices in %s.", target),
			BusinessRisk:    "Operating system protections are disabled on those devices, so malicious apps can read sign-in tokens, corporate email and files.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Intune"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised mobile device", Sublabel: "Jailbroken or rooted", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Device security protections bypassed", Sublabel: "Microsoft Intune", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Corporate email and files in Microsoft 365", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in from a compromised device", Evidence: cloudSentence(fJB.CurrentValue), Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read cached email, files and tokens", Evidence: fmt.Sprintf("Jailbroken or rooted devices detected in %s", target), Exploitability: 0.82},
			},
			Steps: []string{
				fmt.Sprintf("Intune reported at least one jailbroken or rooted mobile device in %s.", target),
				"Because built-in device protections are bypassed, malicious software can read app data and steal active sign-in tokens.",
				"An attacker reuses those tokens or app sessions to read corporate email and files in Microsoft 365.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fJB, "Block jailbroken or rooted devices in Intune and Conditional Access", "m365_ca", "E8-OS / ISM-0870"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and tostring(DeviceDetail.operatingSystem) has_any (\"iOS\", \"Android\")\n| where tostring(DeviceDetail.isCompliant) != \"true\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, DeviceOS=tostring(DeviceDetail.operatingSystem), ResultType",
		})
	}

	if fDevMFA, ok := failingM365Finding(in.M365, m365.AreaDeviceRegistration, "M365-ENTRA-DEVICE-JOIN-MFA"); ok {
		score := 76
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:device-join-mfa"
		vulnID := "vuln:m365:device-join-mfa"
		crownID := "crown:m365:device-join-tenant"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-DEVICE-JOIN-MFA",
			Title:           "Users can register or join devices to Entra ID without MFA",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 and Entra ID",
			Likelihood:      fmt.Sprintf("Device registration settings in %s do not require MFA to register or join devices.", target),
			BusinessRisk:    "An attacker with a stolen password can enrol their own device to bypass device-based controls and persist in the tenant.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Persistence"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen staff password", Sublabel: "Without MFA", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Device join skips MFA", Sublabel: "Entra ID device settings", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 and Entra ID", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Register a rogue device with a password", Evidence: cloudSentence(fDevMFA.CurrentValue), Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Obtain trusted device tokens", Evidence: fmt.Sprintf("Device registration does not require MFA in %s", target), Exploitability: 0.76},
			},
			Steps: []string{
				fmt.Sprintf("Entra ID device registration settings in %s allow staff accounts to register or join devices without completing MFA.", target),
				"An attacker uses a stolen password to enrol an attacker-controlled device into your directory.",
				"They use the registered device identity to gain longer-lived access and weaken device-based checks.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fDevMFA, "Require MFA to register or join devices in Entra ID", "m365_ca", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName in (\"Add registered users to device\", \"Add device\", \"Register device\")\n| extend Actor = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress)\n| project TimeGenerated, OperationName, Actor, IP, Result",
		})
	}

	if fAdmin, ok := failingM365Finding(in.M365, m365.AreaDeviceRegistration, "M365-ENTRA-JOIN-LOCAL-ADMIN"); ok {
		score := 78
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:join-local-admin"
		vulnID := "vuln:m365:join-local-admin"
		crownID := "crown:m365:workstations"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-JOIN-LOCAL-ADMIN",
			Title:           "Staff automatically gain local administrator rights when joining devices",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "endpoint",
			CrownJewel:      "Workstations and credentials in Microsoft Entra ID",
			Likelihood:      fmt.Sprintf("Device registration settings in %s grant local administrator rights to every user who joins a device.", target),
			BusinessRisk:    "Local administrator access lets malware disable security tools, install software and read stored credentials on joined workstations.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Credential Access"},
			MITRETechniques: []string{"T1078.004", "T1552"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A standard staff workstation", Sublabel: "Entra-joined device", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Automatic local administrator rights", Sublabel: "Entra ID device settings", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Workstations and credentials in Microsoft Entra ID", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Join a device as a local administrator", Evidence: cloudSentence(fAdmin.CurrentValue), Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1552", Label: "Disable controls and read local secrets", Evidence: fmt.Sprintf("Registering users become local administrators in %s", target), Exploitability: 0.78},
			},
			Steps: []string{
				fmt.Sprintf("Entra ID device settings in %s automatically make every user who joins a device a local administrator.", target),
				"Malware or a mistaken action running under that staff account gains full control of the workstation.",
				"An attacker disables endpoint protections or harvests saved sign-in material from the machine.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fAdmin, "Restrict local administrator rights on Entra-joined devices", "m365_ca", "E8-AP / ISM-1175"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName in (\"Add device\", \"Register device\", \"Add registered users to device\")\n| extend Actor = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress)\n| project TimeGenerated, OperationName, Actor, IP, Result",
		})
	}

	if fRisk, ok := failingM365Finding(in.M365, m365.AreaConditionalAccess, "M365-CA-SIGNIN-RISK"); ok {
		score := 78
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:risky-signin"
		vulnID := "vuln:m365:signin-risk-gap"
		crownID := "crown:m365:tenant-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-M365-SIGNIN-RISK",
			Title:           "High-risk sign-ins in Microsoft 365 are not blocked or challenged",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 mailboxes, files and directory data",
			Likelihood:      fmt.Sprintf("No enabled Conditional Access policy blocks or challenges high-risk sign-ins in %s.", target),
			BusinessRisk:    "Attackers signing in with stolen credentials from anomalous locations or anonymised networks face no extra block or challenge.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A high-risk sign-in attempt", Sublabel: "Stolen password or unusual location", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "No sign-in risk policy", Sublabel: "Conditional Access", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 mailboxes, files and directory data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in without a risk-based block", Evidence: cloudSentence(fRisk.CurrentValue), Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Access email, files and directory records", Evidence: fmt.Sprintf("High-risk sign-ins are not blocked or challenged in %s", target), Exploitability: 0.80},
			},
			Steps: []string{
				fmt.Sprintf("Conditional Access in %s does not block or require MFA for sign-ins that Microsoft rates as high risk.", target),
				"An attacker uses stolen credentials from an unusual location or known attack infrastructure.",
				"Without a risk-based check, the session opens email, SharePoint files and directory data.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fRisk, "Require MFA or block high-risk sign-ins in Conditional Access", "m365_ca", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and RiskLevelDuringSignIn in~ (\"high\", \"medium\")\n| summarize SignIns=count(), DistinctIPs=dcount(IPAddress) by UserPrincipalName, RiskLevelDuringSignIn, Location",
		})
	}

	if fRisky, ok := failingM365Finding(in.M365, m365.AreaEntraPolicies, "M365-ENTRA-RISKY-CONSENT"); ok {
		score := 80
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:risky-consent"
		vulnID := "vuln:m365:risky-consent"
		crownID := "crown:m365:risky-consent-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-RISKY-CONSENT",
			Title:           "Users can approve risky third-party apps in Microsoft Entra ID",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "email",
			CrownJewel:      "Microsoft 365 email, files and directory access",
			Likelihood:      fmt.Sprintf("Entra ID in %s lets standard users consent to applications that Microsoft flags as risky.", target),
			BusinessRisk:    "A staff member tricked into approving a risky app grants persistent access to email and files without needing a password.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Persistence"},
			MITRETechniques: []string{"T1566", "T1098"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A phishing link to a risky app", Sublabel: "App consent request", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Risky app user consent allowed", Sublabel: "Entra ID authorisation policy", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 email, files and directory access", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1566", Label: "Trick a user into opening the consent prompt", Evidence: cloudSentence(fRisky.CurrentValue), Exploitability: 0.85},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Grant persistent access to email and files", Evidence: fmt.Sprintf("User consent for risky apps is allowed in %s", target), Exploitability: 0.82},
			},
			Steps: []string{
				fmt.Sprintf("Entra ID in %s allows standard users to approve apps Microsoft flags as risky.", target),
				"An attacker sends a phishing link leading to a malicious app consent prompt.",
				"Once approved, the app keeps delegated access to mailboxes and files even after a password change.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fRisky, "Block user consent for risky apps in Entra ID", "m365_ca", "E8-AP / ISM-1508"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName in (\"Consent to application\", \"Add OAuth2PermissionGrant\")\n| extend Actor = tostring(InitiatedBy.user.userPrincipalName)\n| project TimeGenerated, OperationName, Actor, TargetResources, Result",
		})
	}

	if fUserRisk, ok := failingM365Finding(in.M365, m365.AreaConditionalAccess, "M365-CA-USER-RISK"); ok {
		score := 80
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:user-risk"
		vulnID := "vuln:m365:user-risk-gap"
		crownID := "crown:m365:user-risk-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-M365-USER-RISK",
			Title:           "Compromised high-risk user accounts are not blocked or forced to reset passwords",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 mailboxes, files and directory data",
			Likelihood:      fmt.Sprintf("No enabled Conditional Access policy blocks high-risk users or forces MFA and a password change in %s.", target),
			BusinessRisk:    "Accounts flagged with leaked credentials keep signing in without being stopped or forced to change their password.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised user account", Sublabel: "High user risk", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "No user risk policy", Sublabel: "Conditional Access", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 mailboxes, files and directory data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Keep signing in with leaked credentials", Evidence: cloudSentence(fUserRisk.CurrentValue), Exploitability: 0.85},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read email, files and directory data", Evidence: fmt.Sprintf("High-risk users are not blocked or forced to reset passwords in %s", target), Exploitability: 0.82},
			},
			Steps: []string{
				fmt.Sprintf("Conditional Access in %s does not block high-risk users or require MFA and a password change.", target),
				"An attacker signs in with credentials that Microsoft has flagged as leaked.",
				"Because access stays open without a reset, they continue reading email and files.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fUserRisk, "Require MFA and password change or block high-risk users in Conditional Access", "m365_ca", "E8-MFA / ISM-1508"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and RiskLevelDuringSignIn in~ (\"high\", \"medium\")\n| summarize SignIns=count(), DistinctIPs=dcount(IPAddress) by UserPrincipalName, RiskLevelDuringSignIn, Location",
		})
	}

	if fReg, ok := failingM365Finding(in.M365, m365.AreaConditionalAccess, "M365-CA-REG-SECURITY-INFO"); ok {
		score := 78
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:reg-secinfo"
		vulnID := "vuln:m365:reg-secinfo-gap"
		crownID := "crown:m365:reg-secinfo-accounts"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-M365-REG-SECINFO",
			Title:           "Security info registration in Microsoft Entra ID is not protected by Conditional Access",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Staff accounts and MFA methods in Microsoft Entra ID",
			Likelihood:      fmt.Sprintf("No enabled Conditional Access policy protects security info registration in %s.", target),
			BusinessRisk:    "An attacker with a stolen password can enrol their own MFA device and lock out the real user.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Persistence"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen staff password", Sublabel: "Without managed device check", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Unprotected MFA registration", Sublabel: "Conditional Access", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Staff accounts and MFA methods in Microsoft Entra ID", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Open security info registration", Evidence: cloudSentence(fReg.CurrentValue), Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Register an attacker-controlled MFA method", Evidence: fmt.Sprintf("Security info registration is unprotected in %s", target), Exploitability: 0.78},
			},
			Steps: []string{
				fmt.Sprintf("Conditional Access in %s does not require MFA or a managed device to register security info.", target),
				"An attacker signs in with a stolen password and enrols their own authenticator app or phone.",
				"They use that method to pass MFA prompts persistently on the account.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fReg, "Protect security info registration with MFA or a managed device in Conditional Access", "m365_ca", "E8-MFA / ISM-1872"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName in (\"User registered security info\", \"User registered all required security info\", \"Admin registered security info\")\n| extend Actor = tostring(InitiatedBy.user.userPrincipalName), IP = tostring(InitiatedBy.user.ipAddress)\n| project TimeGenerated, OperationName, Actor, IP, TargetResources, Result",
		})
	}

	if fDCF, ok := failingM365Finding(in.M365, m365.AreaConditionalAccess, "M365-CA-DEVICE-CODE-FLOW"); ok {
		score := 82
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:device-code-flow"
		vulnID := "vuln:m365:device-code-flow"
		crownID := "crown:m365:device-code-tokens"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-M365-DEVICE-CODE-FLOW",
			Title:           "OAuth device code sign-in flow is not blocked in Microsoft 365",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "email",
			CrownJewel:      "Microsoft 365 mailboxes, files and tokens",
			Likelihood:      fmt.Sprintf("No enabled Conditional Access policy blocks the OAuth device code sign-in flow in %s.", target),
			BusinessRisk:    "A staff member tricked into typing a short code on Microsoft's real sign-in page hands an attacker live tokens for email and files.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Credential Access"},
			MITRETechniques: []string{"T1566.002", "T1528"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A device code phishing message", Sublabel: "Real Microsoft login page", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Device code flow allowed", Sublabel: "Conditional Access", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 mailboxes, files and tokens", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1566.002", Label: "Trick a user into entering a sign-in code", Evidence: cloudSentence(fDCF.CurrentValue), Exploitability: 0.86},
				{From: vulnID, To: crownID, TechniqueID: "T1528", Label: "Collect access and refresh tokens", Evidence: fmt.Sprintf("Device code flow is not blocked in %s", target), Exploitability: 0.85},
			},
			Steps: []string{
				fmt.Sprintf("Conditional Access in %s does not block the OAuth device code sign-in flow.", target),
				"An attacker sends a phishing message with a short code and asks a staff member to sign in at Microsoft's device login page.",
				"Once the user approves, the attacker receives live tokens and reads mailboxes and files even with MFA enabled.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fDCF, "Block OAuth device code sign-in flow in Conditional Access", "m365_ca", "E8-MFA / ISM-1872"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where AuthenticationProtocol =~ \"deviceCode\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, ConditionalAccessStatus, ResultType",
		})
	}

	if fCert, ok := failingM365Finding(in.M365, m365.AreaAppCredentials, "M365-ENTRA-APP-CERT-AGE"); ok {
		score := 84
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:app-cert"
		vulnID := "vuln:m365:app-cert"
		crownID := "crown:m365:app-cert-tenant"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-APP-CERT",
			Title:           "Privileged Entra ID apps rely on stale or long-lived certificates",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 and Entra ID",
			Likelihood:      fmt.Sprintf("At least one high-privilege application in %s uses a stale or long-lived X.509 certificate.", target),
			BusinessRisk:    "A copied private key lets an attacker authenticate as the privileged app without MFA until the certificate expires or is revoked.",
			BlastRadius:     1,
			MITRETactics:    []string{"Persistence", "Credential Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1098.001", "T1528", "T1078.004"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A copied app private key", Sublabel: "Long-lived X.509 certificate", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Stale or long-lived app certificate", Sublabel: "Microsoft Entra ID", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 and Entra ID", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1098.001", Label: "Authenticate with the app certificate", Evidence: cloudSentence(fCert.CurrentValue), Exploitability: 0.85},
				{From: vulnID, To: crownID, TechniqueID: "T1528", Label: "Call privileged Microsoft Graph APIs", Evidence: fmt.Sprintf("Privileged apps in %s hold stale or long-lived certificates", target), Exploitability: 0.88},
			},
			Steps: []string{
				fmt.Sprintf("A high-privilege application in %s holds an X.509 certificate older than 365 days or valid for more than 365 days.", target),
				"An attacker copies the private key from a build server, backup or workstation.",
				"They request app tokens without MFA and exercise the application's granted permissions.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fCert, "Replace stale or long-lived certificates on privileged Entra ID apps", "m365_ca", "E8-P5 / ISM-1508"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has_any (\"Update application - Certificates and secrets management\", \"Add application\", \"Add service principal credentials\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result",
		})
	}

	if in.M365.Covers(m365.AreaSecurityDefaults) && in.M365.Covers(m365.AreaConditionalAccess) &&
		in.M365.SecurityDefaults.IsEnabled != nil && !*in.M365.SecurityDefaults.IsEnabled &&
		in.M365.ConditionalAccess.EnabledCount == 0 {
		score := 92
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:no-baseline"
		vulnID := "vuln:m365:no-baseline"
		crownID := "crown:m365:no-baseline-tenant"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-NO-BASELINE",
			Title:           "Entra ID has neither Security Defaults nor any active Conditional Access policy",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Microsoft 365 and Entra ID",
			Likelihood:      fmt.Sprintf("Security Defaults is disabled and no Conditional Access policy is enabled in %s.", target),
			BusinessRisk:    "Any attacker with a leaked or guessed password can sign in from the internet without baseline MFA or legacy authentication blocks.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Credential Access"},
			MITRETechniques: []string{"T1078.004", "T1110"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "Password spraying or leaked credentials", Sublabel: "The internet", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "No Security Defaults or active Conditional Access", Sublabel: "Microsoft Entra ID", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 and Entra ID", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1110", Label: "Try passwords against accounts without baseline MFA", Evidence: fmt.Sprintf("Security Defaults is disabled and 0 Conditional Access policies are enabled in %s", target), Exploitability: 0.94},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Sign in to Microsoft 365 without MFA challenges", Evidence: fmt.Sprintf("No active Conditional Access policies protect %s", target), Exploitability: 0.93},
			},
			Steps: []string{
				fmt.Sprintf("Security Defaults is disabled in %s, and no Conditional Access policy is enabled.", target),
				"An attacker uses a leaked password or password spraying from the internet against user or administrator accounts.",
				"Because no baseline policy blocks legacy authentication or requires MFA, they sign straight in to Microsoft 365.",
			},
			BreakTheChain: []RemediationAction{
				{
					ID:            "entra-enable-security-defaults",
					Title:         "Enable Entra ID Security Defaults or Conditional Access policies",
					Kind:          "m365_ca",
					AutoHealReady: false,
					E8Control:     "E8-MFA / CIS Azure 5.1.1",
					Summary:       "Turn on Entra ID Security Defaults for baseline MFA and legacy authentication blocking, or enable Conditional Access policies if your tenant has Entra ID P1 or P2.",
					change: tenant(func(t *m365.Snapshot) {
						on := true
						t.SecurityDefaults.IsEnabled = &on
					}),
				},
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and ConditionalAccessStatus =~ \"notApplied\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, IPAddress, AuthenticationRequirement, ResultType",
		})
	}

	fPIMMFA, hasPIMMFA := failingM365Finding(in.M365, m365.AreaPIMPolicy, "M365-ENTRA-PIM-GA-MFA")
	fPIMNoPerm, hasPIMNoPerm := failingM365Finding(in.M365, m365.AreaPIMPolicy, "M365-ENTRA-PIM-GA-NO-PERM")
	if hasPIMMFA || hasPIMNoPerm {
		var title, likelihood, vulnLabel string
		var steps []string
		var actions []RemediationAction
		switch {
		case hasPIMMFA && hasPIMNoPerm:
			title = "Global Administrator PIM policy skips MFA on activation and allows permanent active roles"
			likelihood = fmt.Sprintf("Global Administrator PIM settings in %s neither enforce MFA on activation nor require active assignments to expire.", target)
			vulnLabel = "Weak Global Administrator PIM policy"
			steps = []string{
				"An attacker takes over an eligible or administrative account in Microsoft Entra ID.",
				"They activate Global Administrator without a fresh MFA challenge, or assign a permanent active Global Administrator role that never expires.",
				"They retain full administrative control across Microsoft 365 and Entra ID.",
			}
			actions = append(actions,
				m365Action(fPIMMFA, "Require MFA or authentication context on Global Administrator PIM activation", "m365_ca", "CIS M365 5.3 / E8-P5"),
				m365Action(fPIMNoPerm, "Require expiration on active Global Administrator assignments in PIM", "m365_ca", "CIS M365 5.3 / E8-P5"),
			)
		case hasPIMMFA:
			title = "Global Administrator PIM activation does not require MFA or authentication context"
			likelihood = fmt.Sprintf("Eligible Global Administrators in %s can activate the role without an MFA or authentication context challenge.", target)
			vulnLabel = "PIM activation skips MFA"
			steps = []string{
				"An attacker compromises a user session that is eligible for Global Administrator in PIM.",
				"They activate the Global Administrator role without passing a fresh MFA or authentication context challenge.",
				"They exercise full tenant administrative control across Microsoft 365 and Entra ID.",
			}
			actions = append(actions, m365Action(fPIMMFA, "Require MFA or authentication context on Global Administrator PIM activation", "m365_ca", "CIS M365 5.3 / E8-P5"))
		default:
			title = "Active Global Administrator assignments in PIM do not require expiration"
			likelihood = fmt.Sprintf("Administrators in %s can assign permanent active Global Administrator roles in PIM.", target)
			vulnLabel = "Permanent active Global Administrator allowed"
			steps = []string{
				"An attacker compromises an account able to manage Entra ID role assignments.",
				"They grant a permanent active Global Administrator assignment that never expires automatically.",
				"They maintain lasting administrative control across Microsoft 365 and Entra ID.",
			}
			actions = append(actions, m365Action(fPIMNoPerm, "Require expiration on active Global Administrator assignments in PIM", "m365_ca", "CIS M365 5.3 / E8-P5"))
		}
		score := 88
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:pim-policy"
		vulnID := "vuln:m365:pim-policy"
		crownID := "crown:m365:pim-policy-tenant"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-PIM-POLICY",
			Title:           title,
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 and Entra ID",
			Likelihood:      likelihood,
			BusinessRisk:    "Weak PIM guardrails let an attacker gain or keep Global Administrator rights without fresh verification or automatic expiry.",
			BlastRadius:     len(actions),
			MITRETactics:    []string{"Privilege Escalation", "Persistence"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised privileged session", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: vulnLabel, Sublabel: "Microsoft Entra PIM", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 and Entra ID", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Activate or assign Global Administrator", Evidence: vulnLabel, Exploitability: 0.89},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Exercise persistent Global Administrator control", Evidence: fmt.Sprintf("Global Administrator PIM policy weaknesses found in %s", target), Exploitability: 0.90},
			},
			Steps:         steps,
			BreakTheChain: actions,
			DefenderKQL:   "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Add member to role completed (PIM activation)\", \"Add member to role\", \"Add eligible member to role\", \"Update role setting\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result",
		})
	}

	if fDefault, ok := failingM365Finding(in.M365, m365.AreaIntuneSettings, "M365-INTUNE-SECURE-BY-DEFAULT"); ok {
		score := 82
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:intune-default"
		vulnID := "vuln:m365:intune-default"
		crownID := "crown:m365:intune-default-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-INTUNE-COMPLIANCE-DEFAULT",
			Title:           "Intune marks devices without a compliance policy as compliant by default",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 mailboxes, files and directory data",
			Likelihood:      fmt.Sprintf("Unassigned devices in %s are marked compliant by default in Intune.", target),
			BusinessRisk:    "Endpoints without an assigned compliance policy can satisfy Conditional Access compliant-device checks and access corporate email and files unchecked.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Defense Evasion", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Intune"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An unmanaged or unassigned endpoint", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Intune secureByDefault is disabled", Sublabel: "Microsoft Intune", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 mailboxes, files and directory data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Bypass compliant-device Conditional Access", Evidence: cloudSentence(fDefault.CurrentValue), Exploitability: 0.84},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Access email, SharePoint and OneDrive data", Evidence: fmt.Sprintf("Unassigned devices appear compliant in %s", target), Exploitability: 0.83},
			},
			Steps: []string{
				fmt.Sprintf("Intune in %s is configured to mark devices with no compliance policy assigned as compliant by default.", target),
				"An enrolled device with no compliance policy assigned (or a newly enrolled device missing policy targeting) appears compliant to Conditional Access.",
				"The user signs in from the unchecked endpoint and accesses Microsoft 365 mailboxes and files.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fDefault, "Mark devices without an Intune compliance policy as non-compliant", "m365_ca", "ISO 27001 A.8.1 / CIS M365"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and tostring(DeviceDetail.isCompliant) == \"true\" and tostring(DeviceDetail.isManaged) != \"true\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, ConditionalAccessStatus, ResultType",
		})
	}

	if fBroad, ok := failingM365Finding(in.M365, m365.AreaNamedLocations, "M365-CA-NAMED-LOCATIONS-BROAD"); ok {
		score := 80
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:broad-ip"
		vulnID := "vuln:m365:broad-ip"
		crownID := "crown:m365:broad-ip-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-M365-BROAD-TRUSTED-IP",
			Title:           "Overly broad trusted IP named locations weaken Entra ID Conditional Access",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Microsoft 365 mailboxes, files and directory data",
			Likelihood:      fmt.Sprintf("Trusted Conditional Access IP named locations in %s include overly broad CIDR ranges.", target),
			BusinessRisk:    "External attackers inside broad trusted CIDR blocks can bypass location-based Conditional Access checks and suppress sign-in risk signals.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An external IP inside a broad trusted CIDR", Sublabel: "The internet", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Overly broad trusted named location", Sublabel: "Conditional Access", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 mailboxes, files and directory data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in from an address treated as trusted", Evidence: cloudSentence(fBroad.CurrentValue), Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Access email, SharePoint and OneDrive data", Evidence: fmt.Sprintf("Broad trusted IP ranges exist in %s", target), Exploitability: 0.80},
			},
			Steps: []string{
				fmt.Sprintf("Conditional Access in %s marks an overly broad CIDR block (/15 or wider IPv4, or /31 or wider IPv6) as a trusted named location.", target),
				"An attacker with valid credentials signs in from an external IP address covered by that broad range.",
				"Entra ID treats the sign-in as trusted, weakening location-based policies and risk detection while the attacker accesses Microsoft 365 data.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fBroad, "Tighten or untrust overly broad Conditional Access IP named locations", "m365_ca", "CIS M365 5.2 / ISM-1508"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and ConditionalAccessStatus =~ \"notApplied\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, ConditionalAccessStatus, ResultType",
		})
	}

	if fGrant, ok := failingM365Finding(in.M365, m365.AreaOAuthGrants, "M365-ENTRA-OAUTH-RISKY-GRANTS"); ok {
		score := 84
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:oauth-grants"
		vulnID := "vuln:m365:oauth-grants"
		crownID := "crown:m365:oauth-grants-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-OAUTH-GRANTS",
			Title:           "Non-Microsoft OAuth apps hold broad tenant-wide delegated permissions",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 mailboxes, files and directory data",
			Likelihood:      fmt.Sprintf("At least one non-Microsoft application in %s holds tenant-wide high-risk OAuth delegated consent.", target),
			BusinessRisk:    "A compromised third-party app or stolen refresh token can read mailboxes, modify files or change directory objects across every user without triggering interactive MFA.",
			BlastRadius:     1,
			MITRETactics:    []string{"Credential Access", "Lateral Movement", "Collection"},
			MITRETechniques: []string{"T1528", "T1550.001", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised third-party OAuth app", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Tenant-wide high-risk OAuth grant", Sublabel: "AllPrincipals consent", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 mailboxes, files and directory data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1528", Label: "Abuse tenant-wide delegated OAuth tokens", Evidence: cloudSentence(fGrant.CurrentValue), Exploitability: 0.85},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read or modify mail, files and directory data", Evidence: fmt.Sprintf("Risky AllPrincipals grants found in %s", target), Exploitability: 0.84},
			},
			Steps: []string{
				fmt.Sprintf("A non-Microsoft application in %s holds tenant-wide (AllPrincipals) admin consent for high-risk mail, file or directory scopes.", target),
				"If the vendor or application token is compromised, the attacker obtains delegated API access on behalf of any user.",
				"They access mailboxes, SharePoint files or directory settings across the tenant without signing in interactively.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fGrant, "Revoke broad tenant-wide OAuth delegated permission grants", "m365_ca", "CIS M365 5.1.2 / E8-P5"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Consent to application\", \"Add delegated permission grant\", \"Add OAuth2PermissionGrant\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result",
		})
	}

	if fEnrol, ok := failingM365Finding(in.M365, m365.AreaIntuneEnrollment, "M365-INTUNE-PERSONAL-ENROL"); ok {
		score := 78
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:intune-personal-enrol"
		vulnID := "vuln:m365:intune-personal-enrol"
		crownID := "crown:m365:intune-personal-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-INTUNE-PERSONAL-ENROL",
			Title:           "Personal devices can enrol into Intune without corporate ownership checks",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Corporate Microsoft 365 data and Intune device compliance trust",
			Likelihood:      fmt.Sprintf("Default Intune enrolment restrictions in %s allow personally owned devices to enrol.", target),
			BusinessRisk:    "An attacker with stolen credentials can enrol an unmanaged personal device to satisfy device-based access policies and reach corporate email and files.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Intune"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen user credential", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Personal device enrolment allowed", Sublabel: "Default Intune policy", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Corporate Microsoft 365 data and Intune device compliance trust", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Enrol an unmanaged personal device", Evidence: cloudSentence(fEnrol.CurrentValue), Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Access email, files and corporate apps", Evidence: fmt.Sprintf("Personal BYOD enrolment permitted in %s", target), Exploitability: 0.78},
			},
			Steps: []string{
				fmt.Sprintf("Default Intune enrolment restrictions in %s permit personally owned devices to enrol.", target),
				"An attacker with valid user credentials enrols their own device instead of a corporate-owned handset or laptop.",
				"The attacker accesses corporate Microsoft 365 apps and data on hardware your team does not own or control.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fEnrol, "Block personal device enrolment in Intune default enrolment restrictions", "cloud_config", "ISM-1420"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has_any (\"Add device\", \"Add registered owner to device\", \"Add registered users to device\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result",
		})
	}

	if fRisky, ok := failingM365Finding(in.M365, m365.AreaRiskyUsers, "M365-ENTRA-RISKY-USERS"); ok {
		score := 90
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:risky-users"
		vulnID := "vuln:m365:risky-users"
		crownID := "crown:m365:risky-users-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-RISKY-USERS",
			Title:           "Compromised or high-risk Entra ID accounts remain active",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 mailboxes, files and identity sessions",
			Likelihood:      fmt.Sprintf("Microsoft Entra ID Protection flags confirmed compromised or high-risk user accounts in %s.", target),
			BusinessRisk:    "An attacker using a compromised or high-risk account can maintain session access, exfiltrate mailboxes and files, or target colleagues with internal phishing.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Credential Access"},
			MITRETechniques: []string{"T1078.004", "T1528"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised user account", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Active high-risk or compromised user", Sublabel: "Entra ID Protection", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 mailboxes, files and sessions", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in or retain tokens for a flagged account", Evidence: cloudSentence(fRisky.CurrentValue), Exploitability: 0.90},
				{From: vulnID, To: crownID, TechniqueID: "T1528", Label: "Steal session tokens or access cloud data", Evidence: fmt.Sprintf("Confirmed compromised or high-risk accounts flagged in %s", target), Exploitability: 0.88},
			},
			Steps: []string{
				fmt.Sprintf("Entra ID Protection has flagged one or more confirmed compromised or high-risk user accounts in %s.", target),
				"Without session revocation and credential reset, an attacker continues authenticating or replaying stolen tokens.",
				"The attacker accesses mailboxes, SharePoint files or internal workflows as a trusted colleague.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fRisky, "Revoke sessions and reset credentials for confirmed compromised and high-risk Entra ID users", "m365_ca", "CIS M365 5.2.2.7 / ISO 27001 A.8.16"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where RiskLevelDuringSignIn in~ (\"high\", \"medium\")\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, RiskLevelDuringSignIn, ConditionalAccessStatus, ResultType",
		})
	}

	if fWorkload, ok := failingM365Finding(in.M365, m365.AreaRiskyWorkloads, "M365-ENTRA-RISKY-WORKLOADS"); ok {
		score := 92
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:risky-workloads"
		vulnID := "vuln:m365:risky-workloads"
		crownID := "crown:m365:risky-workloads-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-RISKY-WORKLOADS",
			Title:           "Compromised or high-risk Entra ID workload identities remain active",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 and Azure APIs accessible to service principals",
			Likelihood:      fmt.Sprintf("Microsoft Entra ID Protection flags confirmed compromised or high-risk workload identities in %s.", target),
			BusinessRisk:    "Service principals authenticate without MFA; a compromised workload identity lets attackers keep non-interactive access to cloud APIs and data.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Credential Access"},
			MITRETechniques: []string{"T1078.004", "T1528"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised workload identity", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Active high-risk service principal", Sublabel: "Entra ID Protection", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Cloud APIs and tenant data", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Authenticate non-interactively as a flagged app", Evidence: cloudSentence(fWorkload.CurrentValue), Exploitability: 0.92},
				{From: vulnID, To: crownID, TechniqueID: "T1528", Label: "Call Graph or Azure APIs with app tokens", Evidence: fmt.Sprintf("Confirmed compromised or high-risk workload identities flagged in %s", target), Exploitability: 0.90},
			},
			Steps: []string{
				fmt.Sprintf("Entra ID Protection has flagged one or more confirmed compromised or high-risk workload identities in %s.", target),
				"Because service principals do not use interactive MFA, stolen secrets or certificates continue obtaining access tokens.",
				"The attacker accesses Microsoft 365 or Azure resources granted to the service principal.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fWorkload, "Disable or rotate credentials for confirmed compromised and high-risk Entra ID workload identities", "m365_ca", "E8-P5 / ISO 27001 A.8.16"),
			},
			DefenderKQL: "AADServicePrincipalSignInLogs\n| where TimeGenerated > ago(14d)\n| summarize SignIns=count(), FailedSignIns=countif(ResultType != \"0\"), DistinctIPs=dcount(IPAddress), Resources=make_set(ResourceDisplayName, 10) by ServicePrincipalName, AppId\n| where FailedSignIns > 0 or DistinctIPs >= 3\n| order by FailedSignIns desc, DistinctIPs desc",
		})
	}

	if fTok, ok := failingM365Finding(in.M365, m365.AreaTokenPolicies, "M365-ENTRA-TOKEN-LIFETIME"); ok {
		score := 78
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:token-lifetime"
		vulnID := "vuln:m365:token-lifetime"
		crownID := "crown:m365:token-lifetime-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-TOKEN-LIFETIME",
			Title:           "Long-lived Entra ID access tokens widen session hijack windows",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 mailboxes, files and cloud API sessions",
			Likelihood:      fmt.Sprintf("Custom Entra ID token lifetime policies in %s extend access tokens past 1 hour.", target),
			BusinessRisk:    "If an access token is stolen, it remains accepted until it expires even after sign-in risk changes or password resets.",
			BlastRadius:     1,
			MITRETactics:    []string{"Credential Access", "Defense Evasion"},
			MITRETechniques: []string{"T1528", "T1550.001"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen access token", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Extended access token lifetime", Sublabel: "Token lifetime policy", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 sessions and APIs", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1528", Label: "Capture a long-lived bearer token", Evidence: cloudSentence(fTok.CurrentValue), Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1550.001", Label: "Replay the token past the 1-hour default", Evidence: fmt.Sprintf("Access token lifetime exceeds 1 hour in %s", target), Exploitability: 0.78},
			},
			Steps: []string{
				fmt.Sprintf("One or more custom Entra ID tokenLifetimePolicies in %s allow access tokens to live longer than 1 hour.", target),
				"An attacker steals an active access token from a browser session, malware or proxy.",
				"Because the token stays valid longer than the default 1 hour, they keep calling Microsoft 365 and cloud APIs before revocation catches up.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fTok, "Remove or shorten custom Entra ID token lifetime policies to 1 hour or less", "m365_ca", "CIS M365 5.2.2.8 / E8-MFA"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Add policy\", \"Update policy\", \"Set policy\") or tostring(TargetResources) has \"TokenLifetimePolicy\"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fPartner, ok := failingM365Finding(in.M365, m365.AreaCrossTenantPartners, "M365-ENTRA-CROSS-TENANT-PARTNER-TRUST"); ok {
		score := 80
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:partner-trust"
		vulnID := "vuln:m365:partner-trust"
		crownID := "crown:m365:partner-trust-data"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-PARTNER-TRUST",
			Title:           "External partner tenants satisfy MFA and device checks for Microsoft 365",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 mailboxes, SharePoint sites and Teams channels",
			Likelihood:      fmt.Sprintf("One or more Entra ID cross-tenant partner overrides in %s trust external MFA or device claims.", target),
			BusinessRisk:    "If a partner tenant is compromised or weakens its MFA rules, attackers can enter your tenant without completing your own MFA or device compliance checks.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Defense Evasion"},
			MITRETechniques: []string{"T1078.004", "T1550.001"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised partner account", Sublabel: "External tenant", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Partner inbound trust enabled", Sublabel: "Cross-tenant override", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 data and Teams", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in as a guest with trusted partner claims", Evidence: cloudSentence(fPartner.CurrentValue), Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1550.001", Label: "Bypass local MFA and device compliance checks", Evidence: fmt.Sprintf("Partner inbound trust enabled in %s", target), Exploitability: 0.80},
			},
			Steps: []string{
				fmt.Sprintf("Cross-tenant access partner overrides in %s accept inbound MFA, compliant device or hybrid join claims from external tenants.", target),
				"An attacker compromises a user or device in that partner organisation.",
				"Because those claims are trusted automatically, the attacker skips your tenant's MFA and device checks to access shared resources.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fPartner, "Disable inbound MFA and device claim trust on Entra ID cross-tenant partner overrides", "m365_ca", "CIS M365 5.1.6 / E8-MFA"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where UserPrincipalName has \"#EXT#\" and ResultType == \"0\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, ConditionalAccessStatus, ResultType\n| order by TimeGenerated desc",
		})
	}

	if fAzMgmt, ok := failingM365Finding(in.M365, m365.AreaConditionalAccess, "M365-CA-AZURE-MGMT-MFA"); ok {
		score := 84
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:azure-mgmt-mfa"
		vulnID := "vuln:m365:azure-mgmt-mfa"
		crownID := "crown:m365:azure-mgmt-plane"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-M365-AZURE-MGMT-MFA",
			Title:           "Microsoft Azure Management is reachable without enforced MFA",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Azure subscriptions and management APIs",
			Likelihood:      fmt.Sprintf("No enabled Conditional Access policy enforces MFA for Microsoft Azure Management across all users in %s.", target),
			BusinessRisk:    "An attacker with a stolen password can open the Azure portal, CLI or PowerShell management APIs and modify or delete cloud resources without completing MFA.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen staff or operator password", Sublabel: "Without MFA", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Azure Management skips MFA", Sublabel: "Conditional Access", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Azure subscriptions and management APIs", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in to Azure Management without MFA", Evidence: cloudSentence(fAzMgmt.CurrentValue), Exploitability: 0.86},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Modify subscriptions, IAM or cloud workloads", Evidence: fmt.Sprintf("Conditional Access in %s does not require MFA for Azure Management", target), Exploitability: 0.85},
			},
			Steps: []string{
				fmt.Sprintf("Conditional Access in %s does not require MFA for all users accessing Microsoft Azure Management (797f4846-ba00-4fd7-ba43-dac1f8f63013).", target),
				"An attacker obtains a password for an account with Azure portal, CLI or PowerShell access.",
				"They sign in to Azure Resource Manager without an MFA challenge and manage cloud infrastructure.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fAzMgmt, "Require MFA for Microsoft Azure Management in Conditional Access", "m365_ca", "CIS M365 5.2.2.11 / ISM-1872"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and AppDisplayName has \"Windows Azure Service Management\"\n| where AuthenticationRequirement !~ \"multiFactorAuthentication\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, IPAddress, Location, ConditionalAccessStatus, ResultType\n| order by TimeGenerated desc",
		})
	}

	if fAdmPortals, ok := failingM365Finding(in.M365, m365.AreaConditionalAccess, "M365-CA-ADMIN-PORTALS-MFA"); ok {
		score := 84
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:admin-portals-mfa"
		vulnID := "vuln:m365:admin-portals-mfa"
		crownID := "crown:m365:admin-portals"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-M365-ADMIN-PORTALS-MFA",
			Title:           "Microsoft Admin Portals are reachable without enforced MFA",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 and Entra ID admin portals",
			Likelihood:      fmt.Sprintf("No enabled Conditional Access policy enforces MFA for Microsoft Admin Portals across all users in %s.", target),
			BusinessRisk:    "An attacker with a stolen password can open Microsoft Entra, Exchange, Intune or Microsoft 365 admin portals and alter tenant security settings without completing MFA.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen administrator or staff password", Sublabel: "Without MFA", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Admin Portals skip MFA", Sublabel: "Conditional Access", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 and Entra ID admin portals", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in to admin portals without MFA", Evidence: cloudSentence(fAdmPortals.CurrentValue), Exploitability: 0.86},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Change tenant policies, roles or mail rules", Evidence: fmt.Sprintf("Conditional Access in %s does not require MFA for Microsoft Admin Portals", target), Exploitability: 0.85},
			},
			Steps: []string{
				fmt.Sprintf("Conditional Access in %s does not require MFA for all users accessing Microsoft Admin Portals.", target),
				"An attacker obtains a password for an account with access to a Microsoft administration portal.",
				"They sign in without an MFA challenge and modify directory, mail or device management settings.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fAdmPortals, "Require MFA for Microsoft Admin Portals in Conditional Access", "m365_ca", "CIS M365 5.2.2.4 / ISM-1872"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and AppDisplayName has_any (\"Microsoft Entra admin center\", \"Microsoft 365 Admin\", \"Microsoft Intune\", \"Exchange admin center\")\n| where AuthenticationRequirement !~ \"multiFactorAuthentication\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, IPAddress, Location, ConditionalAccessStatus, ResultType\n| order by TimeGenerated desc",
		})
	}

	if fInc, ok := failingM365Finding(in.M365, m365.AreaSecurityIncidents, "M365-DEFENDER-XDR-INCIDENTS"); ok {
		score := 90
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:xdr-incidents"
		vulnID := "vuln:m365:xdr-incidents"
		crownID := "crown:m365:xdr-incidents"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-DEFENDER-XDR-INCIDENTS",
			Title:           "Active High or Critical Defender XDR incidents remain unresolved",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 mailboxes, identities and endpoints",
			Likelihood:      fmt.Sprintf("Microsoft Defender XDR reports active High or Critical incidents in %s.", target),
			BusinessRisk:    "Unresolved High or Critical security incidents indicate ongoing attacker activity that can escalate to privilege abuse or data theft.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Privilege Escalation"},
			MITRETechniques: []string{"T1078.004", "T1098"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Defender XDR"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An active security incident", Sublabel: "High or Critical severity", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Unresolved Defender XDR incident", Sublabel: target, Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Identities, mail and endpoints", Sublabel: target, Severity: "critical"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Continue operating inside flagged accounts or hosts", Evidence: cloudSentence(fInc.CurrentValue), Exploitability: 0.90},
				{From: vulnID, To: crownID, TechniqueID: "T1098", Label: "Escalate privileges or maintain persistence", Evidence: fmt.Sprintf("Active High or Critical Defender XDR incidents in %s", target), Exploitability: 0.88},
			},
			Steps: []string{
				fmt.Sprintf("Microsoft Defender XDR holds active High or Critical incidents in %s.", target),
				"Without timely triage and containment, an attacker keeps access across affected accounts or devices.",
				"The intrusion can expand into privileged roles, mailboxes or sensitive files.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fInc, "Triage and resolve active High and Critical Defender XDR incidents", "cloud_config", "ISO 27001 A.8.16 / NIST DE.CM-09"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and RiskLevelDuringSignIn in~ (\"high\", \"medium\")\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, Location, RiskLevelDuringSignIn, ConditionalAccessStatus, ResultType\n| order by TimeGenerated desc",
		})
	}

	if fAuto, ok := failingM365Finding(in.M365, m365.AreaCrossTenantPartners, "M365-ENTRA-CROSS-TENANT-PARTNER-AUTO-CONSENT"); ok {
		score := 78
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:partner-auto-consent"
		vulnID := "vuln:m365:partner-auto-consent"
		crownID := "crown:m365:partner-auto-consent"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-PARTNER-AUTO-CONSENT",
			Title:           "Cross-tenant partner overrides allow automatic user consent",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 user profiles and shared resources",
			Likelihood:      fmt.Sprintf("Cross-tenant access partner overrides in %s allow inbound automatic user consent.", target),
			BusinessRisk:    "External partner tenants can establish B2B access without interactive consent prompts, hiding cross-organisation data sharing.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Credential Access"},
			MITRETechniques: []string{"T1078.004", "T1528"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An external partner tenant", Sublabel: "Auto-consent enabled", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Inbound automatic user consent", Sublabel: "Cross-tenant override", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Shared Microsoft 365 data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Skip interactive user consent prompts", Evidence: cloudSentence(fAuto.CurrentValue), Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1528", Label: "Obtain cross-tenant session access silently", Evidence: fmt.Sprintf("Partner automatic user consent enabled in %s", target), Exploitability: 0.76},
			},
			Steps: []string{
				fmt.Sprintf("One or more Entra ID cross-tenant partner overrides in %s set automaticUserConsentSettings.inboundAllowed to true.", target),
				"An attacker in a partner tenant initiates access without requiring local users to review a consent dialog.",
				"The silent cross-tenant trust widens exposure to shared Teams, SharePoint and directory data.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fAuto, "Disable inbound automatic user consent on Entra ID cross-tenant partner overrides", "m365_ca", "CIS M365 5.1.6 / ISM-1508"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Add cross-tenant access policy partner\", \"Update cross-tenant access policy partner\") or tostring(TargetResources) has \"CrossTenantAccessPolicy\"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fExt, ok := failingM365Finding(in.M365, m365.AreaAuthFlows, "M365-ENTRA-EXT-SELFSERVICE"); ok {
		score := 76
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:ext-selfservice"
		vulnID := "vuln:m365:ext-selfservice"
		crownID := "crown:m365:ext-selfservice"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-EXT-SELFSERVICE",
			Title:           "External Identities self-service guest sign-up is enabled",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Microsoft Entra ID directory and guest access boundary",
			Likelihood:      fmt.Sprintf("External Identities self-service sign-up flows are enabled in %s.", target),
			BusinessRisk:    "Outsiders can self-enrol guest accounts without administrator invitations, expanding the external user attack surface.",
			BlastRadius:     1,
			MITRETactics:    []string{"Persistence", "Initial Access"},
			MITRETechniques: []string{"T1098", "T1078.004"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An external user on the internet", Sublabel: "Self-service sign-up", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "External self-service sign-up enabled", Sublabel: "Authentication flows policy", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Directory and guest access", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1098", Label: "Self-create a guest account", Evidence: cloudSentence(fExt.CurrentValue), Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Authenticate as an unvetted external identity", Evidence: fmt.Sprintf("Self-service guest sign-up enabled in %s", target), Exploitability: 0.74},
			},
			Steps: []string{
				fmt.Sprintf("External Identities self-service sign-up is enabled in %s via authenticationFlowsPolicy.", target),
				"An external actor enrols an account without administrator approval or invitation.",
				"They gain a foothold inside the guest boundary to probe shared resources or directory visibility.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fExt, "Disable External Identities self-service sign-up in Entra ID", "m365_ca", "CIS M365 5.1.6 / ISM-1508"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Invite external user\", \"Redeem external user invite\", \"Add user\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fSPOLeg, ok := failingM365Finding(in.M365, m365.AreaSharePoint, "M365-SPO-LEGACY-AUTH"); ok {
		score := 80
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:spo-legacy-auth"
		vulnID := "vuln:m365:spo-legacy-auth"
		crownID := "crown:m365:spo-legacy-auth"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-SPO-LEGACY-AUTH",
			Title:           "SharePoint Online still accepts legacy authentication protocols",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "SharePoint and OneDrive files",
			Likelihood:      fmt.Sprintf("SharePoint Online in %s permits legacy authentication protocols.", target),
			BusinessRisk:    "Legacy protocols cannot enforce modern MFA challenges, exposing document libraries to password spraying and stolen credential replay.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "SharePoint and OneDrive"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A stolen password", Sublabel: "Legacy protocol client", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Legacy authentication allowed", Sublabel: "SharePoint Online", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "SharePoint and OneDrive files", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Authenticate via legacy SharePoint client", Evidence: cloudSentence(fSPOLeg.CurrentValue), Exploitability: 0.82},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Download files without modern MFA", Evidence: fmt.Sprintf("SharePoint legacy auth enabled in %s", target), Exploitability: 0.80},
			},
			Steps: []string{
				fmt.Sprintf("SharePoint Online tenant settings in %s keep legacyAuthProtocolsEnabled set to true.", target),
				"An attacker uses stolen credentials with a legacy client or script that bypasses modern MFA prompts.",
				"They enumerate and download internal SharePoint and OneDrive files.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fSPOLeg, "Disable legacy authentication protocols in SharePoint Online", "cloud_config", "CIS M365 7.2 / E8-MFA"),
			},
			DefenderKQL: "OfficeActivity\n| where TimeGenerated > ago(14d)\n| where OfficeWorkload in (\"SharePoint\", \"OneDrive\")\n| where Operation in (\"FileAccessed\", \"FileDownloaded\", \"FileSyncDownloadedFull\")\n| project TimeGenerated, Operation, UserId, ClientIP, Site_Url, SourceFileName, OfficeObjectId",
		})
	}

	if fIdle, ok := failingM365Finding(in.M365, m365.AreaIdleTimeout, "M365-ENTRA-IDLE-TIMEOUT"); ok {
		score := 74
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:idle-timeout"
		vulnID := "vuln:m365:idle-timeout"
		crownID := "crown:m365:idle-timeout"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-IDLE-TIMEOUT",
			Title:           "Long or missing Entra ID web idle session timeout leaves browser sessions open",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 web sessions and browser data",
			Likelihood:      fmt.Sprintf("No organisation-default web idle session timeout of 3 hours or less is enforced in %s.", target),
			BusinessRisk:    "Unattended browsers or copied session cookies stay signed in longer, extending the window for mailbox and document access without re-authenticating.",
			BlastRadius:     1,
			MITRETactics:    []string{"Credential Access", "Lateral Movement"},
			MITRETechniques: []string{"T1539", "T1550.004"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An unattended or stolen browser session", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Weak web idle session timeout", Sublabel: "Activity-based timeout policy", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 web sessions and data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1539", Label: "Capture or reuse an idle web session cookie", Evidence: cloudSentence(fIdle.CurrentValue), Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1550.004", Label: "Access email and files without re-authenticating", Evidence: fmt.Sprintf("Weak or missing idle session timeout in %s", target), Exploitability: 0.74},
			},
			Steps: []string{
				fmt.Sprintf("Entra ID in %s does not enforce an organisation-default web idle session timeout of 3 hours or less.", target),
				"An attacker takes over an unattended browser or steals an active web session cookie.",
				"Because the session does not expire promptly on inactivity, they keep reading Microsoft 365 web data.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fIdle, "Configure Entra ID web idle session timeout to 3 hours or less", "m365_ca", "CIS M365 5.2.2.8 / ISM-0428"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Add policy\", \"Update policy\", \"Set policy\", \"Delete policy\") or tostring(TargetResources) has \"ActivityBasedTimeoutPolicy\"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fDA, ok := failingM365Finding(in.M365, m365.AreaIntuneEnrollment, "M365-INTUNE-ANDROID-DA"); ok {
		score := 76
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:intune-android-da"
		vulnID := "vuln:m365:intune-android-da"
		crownID := "crown:m365:intune-android-da"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-INTUNE-ANDROID-DA",
			Title:           "Default Intune enrolment restriction allows legacy Android Device Administrator",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "endpoint",
			CrownJewel:      "Corporate email and Microsoft 365 files on mobile devices",
			Likelihood:      fmt.Sprintf("The default Intune platform restriction in %s allows legacy Android Device Administrator enrolment.", target),
			BusinessRisk:    "Legacy Android Device Administrator lacks modern Android Enterprise work-profile isolation and strong compliance guarantees, exposing corporate data on older or unmanaged handsets.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Intune"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An unhardened Android handset", Sublabel: "Legacy Device Administrator", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Legacy Android enrolment allowed", Sublabel: "Intune default restriction", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Corporate email and files", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Enrol using legacy Android Device Administrator", Evidence: cloudSentence(fDA.CurrentValue), Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Sync corporate email and documents without isolation", Evidence: fmt.Sprintf("Legacy Android Device Administrator allowed in %s", target), Exploitability: 0.74},
			},
			Steps: []string{
				fmt.Sprintf("The default Intune platform enrolment restriction in %s permits Android Device Administrator enrolment.", target),
				"A user or attacker enrols an Android device under the deprecated management model.",
				"Corporate apps and documents sync onto a device without modern Android Enterprise isolation controls.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fDA, "Block legacy Android Device Administrator enrolment in Intune default restrictions", "cloud_config", "ISO 27001 A.8.1 / CIS M365"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"deviceEnrollment\", \"enrollment\", \"Register device\", \"Add device\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fBL, ok := failingM365Finding(in.M365, m365.AreaEntraPolicies, "M365-ENTRA-BITLOCKER-KEYS"); ok {
		score := 78
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:bitlocker-keys"
		vulnID := "vuln:m365:bitlocker-keys"
		crownID := "crown:m365:bitlocker-keys"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-BITLOCKER-KEYS",
			Title:           "Standard users can read BitLocker recovery keys in Entra ID",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "endpoint",
			CrownJewel:      "BitLocker-encrypted endpoint disks and local secrets",
			Likelihood:      fmt.Sprintf("The Entra ID authorisation policy in %s allows standard users to read BitLocker recovery keys for owned devices.", target),
			BusinessRisk:    "Anyone who compromises a standard user account or steals a laptop with that session can retrieve BitLocker recovery keys and decrypt the disk offline.",
			BlastRadius:     1,
			MITRETactics:    []string{"Credential Access", "Collection"},
			MITRETechniques: []string{"T1552", "T1005"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised standard user account", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "BitLocker keys readable by users", Sublabel: "Entra authorisation policy", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Encrypted endpoint disks", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1552", Label: "Retrieve BitLocker recovery key from Entra ID", Evidence: cloudSentence(fBL.CurrentValue), Exploitability: 0.80},
				{From: vulnID, To: crownID, TechniqueID: "T1005", Label: "Unlock disk offline and extract local data", Evidence: fmt.Sprintf("Standard user BitLocker key reads allowed in %s", target), Exploitability: 0.78},
			},
			Steps: []string{
				fmt.Sprintf("Entra ID in %s sets allowedToReadBitlockerKeysForOwnedDevice to true in the authorisation policy.", target),
				"An attacker with a user session queries Microsoft Entra ID for the device BitLocker recovery key.",
				"They use the recovery key to bypass full-disk encryption and copy local files or cached credentials.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fBL, "Block standard users from reading BitLocker recovery keys in Entra ID", "m365_ca", "CIS M365 5.1.2.4"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Read BitLocker key\", \"BitLocker\", \"Update authorization policy\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fPwd, ok := failingM365Finding(in.M365, m365.AreaGroupSettings, "M365-ENTRA-PASSWORD-PROTECTION"); ok {
		score := 76
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:password-protection"
		vulnID := "vuln:m365:password-protection"
		crownID := "crown:m365:password-protection"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-PASSWORD-PROTECTION",
			Title:           "Weak Entra ID password protection or Smart Lockout settings",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "internet",
			CrownJewel:      "Microsoft 365 user accounts and mailboxes",
			Likelihood:      fmt.Sprintf("Entra ID password protection in %s disables the custom banned password list or sets Smart Lockout above 10 attempts.", target),
			BusinessRisk:    "Organisation-specific weak passwords remain allowed and attackers get more guesses before lockout during password spraying.",
			BlastRadius:     1,
			MITRETactics:    []string{"Credential Access", "Initial Access"},
			MITRETechniques: []string{"T1110", "T1078.004"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "External password spraying", Sublabel: "Internet", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Weak password protection", Sublabel: "Smart Lockout / banned list", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "User accounts and mailboxes", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1110", Label: "Spray predictable organisation passwords", Evidence: cloudSentence(fPwd.CurrentValue), Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1078.004", Label: "Sign in to a guessed staff account", Evidence: fmt.Sprintf("Weak password protection or Smart Lockout in %s", target), Exploitability: 0.76},
			},
			Steps: []string{
				fmt.Sprintf("Entra ID in %s either omits custom banned password protection or allows more than 10 failed attempts before Smart Lockout.", target),
				"An attacker runs automated password sprays using organisation names, seasons and common patterns.",
				"Weak passwords and higher lockout thresholds raise the chance of taking over a valid cloud account.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fPwd, "Enable custom banned password protection and set Smart Lockout to 10 or fewer attempts", "m365_ca", "CIS M365 1.3.2"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType in (\"50126\", \"50053\")\n| summarize Attempts=count(), DistinctUsers=dcount(UserPrincipalName) by IPAddress, AppDisplayName, ResultType\n| where Attempts >= 10\n| order by Attempts desc",
		})
	}

	fCTOut, hasCTOut := failingM365Finding(in.M365, m365.AreaCrossTenant, "M365-ENTRA-CROSS-TENANT-B2B-OUTBOUND")
	fCTDirectOut, hasCTDirectOut := failingM365Finding(in.M365, m365.AreaCrossTenant, "M365-ENTRA-CROSS-TENANT-DIRECT-OUTBOUND")
	if hasCTOut || hasCTDirectOut {
		var gaps, steps []string
		var actions []RemediationAction
		if hasCTOut {
			gaps = append(gaps, cloudSentence(fCTOut.CurrentValue))
			steps = append(steps, fmt.Sprintf("Default cross-tenant access in %s permits outbound B2B collaboration to unlisted external organisations.", target))
			actions = append(actions, m365Action(fCTOut, "Block default outbound B2B collaboration to unlisted external organisations", "m365_ca", "CIS M365 5.1.6"))
		}
		if hasCTDirectOut {
			gaps = append(gaps, cloudSentence(fCTDirectOut.CurrentValue))
			steps = append(steps, fmt.Sprintf("Default cross-tenant access in %s permits outbound B2B direct connect to unlisted external organisations.", target))
			actions = append(actions, m365Action(fCTDirectOut, "Block default outbound B2B direct connect to unlisted external organisations", "m365_ca", "CIS M365 5.1.6"))
		}
		steps = append(steps,
			"Staff accounts can collaborate with or join shared channels hosted in unapproved external Microsoft 365 tenants.",
			"Sensitive files, conversations or credentials can leave the organisation boundary without per-partner approval.",
		)
		score := 76
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:cross-tenant-outbound"
		vulnID := "vuln:m365:cross-tenant-outbound"
		crownID := "crown:m365:cross-tenant-outbound"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-CROSS-TENANT-OUTBOUND",
			Title:           "Default cross-tenant access allows outbound B2B collaboration or direct connect",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Corporate data shared with external Microsoft 365 tenants",
			Likelihood:      fmt.Sprintf("Default cross-tenant access settings in %s permit outbound connections to unlisted external organisations.", target),
			BusinessRisk:    "Unrestricted outbound B2B collaboration or direct connect lets internal users share identities, Teams channels and files with unvetted external tenants.",
			BlastRadius:     len(actions),
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An internal account", Sublabel: "Unrestricted outbound B2B", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Open outbound cross-tenant default", Sublabel: countOf(len(actions), "setting", "settings"), Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Data in external tenants", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Authenticate outbound to an unapproved tenant", Evidence: strings.Join(gaps, " "), Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Share internal files or Teams discussions outside the tenant", Evidence: fmt.Sprintf("Open outbound B2B defaults across %s", countOf(len(actions), "check", "checks")), Exploitability: 0.76},
			},
			Steps:         steps,
			BreakTheChain: actions,
			DefenderKQL:   "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Update cross-tenant access policy default\", \"Add cross-tenant access policy partner\", \"Update cross-tenant access policy partner\") or tostring(TargetResources) has \"CrossTenantAccessPolicy\"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fLim, ok := failingM365Finding(in.M365, m365.AreaIntuneEnrollment, "M365-INTUNE-DEVICE-LIMIT"); ok {
		score := 72
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:intune-device-limit"
		vulnID := "vuln:m365:intune-device-limit"
		crownID := "crown:m365:intune-device-limit"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-INTUNE-DEVICE-LIMIT",
			Title:           "Default Intune device limit allows excessive enrolled devices per user",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "endpoint",
			CrownJewel:      "Microsoft 365 data synced to managed endpoints",
			Likelihood:      fmt.Sprintf("The default Intune device limit restriction in %s allows more than 10 enrolled devices per user.", target),
			BusinessRisk:    "High or unbounded device enrolment quotas let compromised accounts register extra devices to sync email and files unnoticed.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Intune"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised user account", Sublabel: "Extra device enrolment", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "High Intune device limit", Sublabel: "Default restriction", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Synced email and files", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Enrol an additional endpoint under a valid account", Evidence: cloudSentence(fLim.CurrentValue), Exploitability: 0.74},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Sync corporate email and documents to an extra device", Evidence: fmt.Sprintf("High default Intune device limit in %s", target), Exploitability: 0.72},
			},
			Steps: []string{
				fmt.Sprintf("The default Intune device limit restriction in %s permits more than 10 enrolled devices per user.", target),
				"An attacker with compromised credentials enrols an extra device without hitting the cap.",
				"Corporate mail and SharePoint files sync onto an unreviewed device.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fLim, "Lower the default Intune device limit restriction to 10 or fewer devices per user", "cloud_config", "ISO 27001 A.8.1 / CIS M365"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"deviceEnrollment\", \"enrollment\", \"Register device\", \"Add device\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fGrpG, ok := failingM365Finding(in.M365, m365.AreaGroupSettings, "M365-ENTRA-GROUP-GUESTS"); ok {
		score := 74
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:group-guests"
		vulnID := "vuln:m365:group-guests"
		crownID := "crown:m365:group-guests"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-GROUP-GUESTS",
			Title:           "Group owners can add external guests to Microsoft 365 groups",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft 365 Teams, SharePoint sites and group mailboxes",
			Likelihood:      fmt.Sprintf("Entra ID group settings in %s permit group owners to add external guests.", target),
			BusinessRisk:    "Unreviewed guest additions widen access to Teams channels, SharePoint libraries and group conversations outside central approval.",
			BlastRadius:     1,
			MITRETactics:    []string{"Persistence", "Collection"},
			MITRETechniques: []string{"T1098", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised or careless group owner", Sublabel: target, Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Owner guest additions allowed", Sublabel: "Group.Unified setting", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Group files and Teams channels", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1098", Label: "Add an external guest to a Microsoft 365 group", Evidence: cloudSentence(fGrpG.CurrentValue), Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Read shared group files, mail and conversations", Evidence: fmt.Sprintf("Group owners can add guests in %s", target), Exploitability: 0.74},
			},
			Steps: []string{
				fmt.Sprintf("Entra ID in %s leaves AllowToAddGuests enabled (or unset at Microsoft's default) on Group.Unified settings.", target),
				"A group owner or hijacked account invites an external guest account directly into a group.",
				"The external guest inherits access to the group mailbox, Teams workspace and SharePoint documents.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fGrpG, "Disable external guest additions by group owners in Entra ID (AllowToAddGuests = false)", "m365_ca", "CIS M365 5.1.6"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Add member to group\", \"Invite external user\", \"Update group\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fLAPS, ok := failingM365Finding(in.M365, m365.AreaDeviceRegistration, "M365-ENTRA-LAPS"); ok {
		score := 76
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:entra-laps"
		vulnID := "vuln:m365:entra-laps"
		crownID := "crown:m365:entra-laps"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-LAPS",
			Title:           "Microsoft Entra ID Windows LAPS is turned off",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "endpoint",
			CrownJewel:      "Local administrator accounts across Windows endpoints",
			Likelihood:      fmt.Sprintf("Entra ID device registration policy in %s does not enable Windows LAPS.", target),
			BusinessRisk:    "Without unique rotated local administrator passwords, one stolen endpoint password can unlock lateral movement across Windows workstations.",
			BlastRadius:     1,
			MITRETactics:    []string{"Credential Access", "Lateral Movement"},
			MITRETechniques: []string{"T1003", "T1021.002"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "One compromised Windows endpoint", Sublabel: "Static local admin", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Entra Windows LAPS disabled", Sublabel: "Device registration policy", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Local admin across Windows fleet", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1003", Label: "Extract a shared or stale local admin credential", Evidence: cloudSentence(fLAPS.CurrentValue), Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1021.002", Label: "Authenticate laterally over SMB or admin shares", Evidence: fmt.Sprintf("Windows LAPS disabled in %s", target), Exploitability: 0.76},
			},
			Steps: []string{
				fmt.Sprintf("Microsoft Entra ID Windows LAPS is disabled in %s.", target),
				"An attacker dumps a local administrator password hash from one compromised workstation.",
				"Because passwords are not uniquely rotated into Entra ID, the credential aids lateral movement to peer hosts.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fLAPS, "Enable Microsoft Entra ID Windows LAPS in device settings", "cloud_config", "ISM-1508 / CIS M365"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Update device registration policy\", \"LAPS\", \"Read device local administrator password\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fMob, ok := failingM365Finding(in.M365, m365.AreaConditionalAccess, "M365-CA-MOBILE-APP-PROTECTION"); ok {
		score := 74
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:mobile-app-protection"
		vulnID := "vuln:m365:mobile-app-protection"
		crownID := "crown:m365:mobile-app-protection"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-M365-MOBILE-APP-PROTECTION",
			Title:           "Mobile apps access Microsoft 365 without Intune App Protection or device compliance",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "endpoint",
			CrownJewel:      "Exchange Online mail and SharePoint files on iOS and Android",
			Likelihood:      fmt.Sprintf("No enabled Conditional Access policy in %s requires Intune App Protection or device compliance on iOS and Android mobile apps.", target),
			BusinessRisk:    "Unmanaged or personal mobile apps can cache, copy or share corporate email and documents without Intune container controls or selective wipe.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An unmanaged iOS or Android device", Sublabel: "Mobile app client", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "No mobile app protection policy", Sublabel: "Conditional Access", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Corporate mail and files", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Sign in from an unmanaged mobile app", Evidence: cloudSentence(fMob.CurrentValue), Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Sync or copy email and SharePoint data off-device", Evidence: fmt.Sprintf("Mobile app protection not enforced in %s", target), Exploitability: 0.74},
			},
			Steps: []string{
				fmt.Sprintf("Conditional Access in %s does not require an Intune App Protection Policy or compliant device for iOS and Android mobile apps.", target),
				"A staff member or attacker signs in from an unmanaged mobile app client.",
				"Corporate email and documents download onto an unprotected app where they cannot be selectively wiped.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fMob, "Require an Intune App Protection Policy or compliant device for iOS and Android mobile apps", "m365_ca", "CIS M365 5.2.2.9 / ISO 27001 A.8.1"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and ClientAppUsed has_any (\"Mobile Apps and Desktop clients\", \"Exchange ActiveSync\")\n| where tostring(DeviceDetail.operatingSystem) has_any (\"iOS\", \"Android\") and tostring(DeviceDetail.isCompliant) !~ \"true\"\n| project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, IPAddress, Location, ConditionalAccessStatus, ResultType\n| order by TimeGenerated desc",
		})
	}

	if fUnk, ok := failingM365Finding(in.M365, m365.AreaConditionalAccess, "M365-CA-BLOCK-UNKNOWN-PLATFORMS"); ok {
		score := 74
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:unknown-platforms"
		vulnID := "vuln:m365:unknown-platforms"
		crownID := "crown:m365:unknown-platforms"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-M365-UNKNOWN-PLATFORMS",
			Title:           "Unknown or unsupported device platforms are allowed to sign in",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "endpoint",
			CrownJewel:      "Microsoft 365 mailboxes, files and cloud apps",
			Likelihood:      fmt.Sprintf("No enabled Conditional Access policy in %s blocks sign-ins from unknown or unsupported device platforms.", target),
			BusinessRisk:    "Attackers or unmanaged devices can spoof user-agent strings or sign in from unmonitored operating systems to bypass platform-scoped Conditional Access policies.",
			BlastRadius:     1,
			MITRETactics:    []string{"Initial Access", "Collection"},
			MITRETechniques: []string{"T1078.004", "T1530"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An unsupported or spoofed OS", Sublabel: "Unknown platform", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Unknown platforms not blocked", Sublabel: "Conditional Access", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Microsoft 365 data", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Authenticate from an unrecognised device platform", Evidence: cloudSentence(fUnk.CurrentValue), Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1530", Label: "Access email and documents past platform rules", Evidence: fmt.Sprintf("Unknown device platforms allowed in %s", target), Exploitability: 0.74},
			},
			Steps: []string{
				fmt.Sprintf("Conditional Access in %s does not block unknown or unsupported device platforms.", target),
				"An attacker signs in using a stolen credential from an unsupported OS or modified user-agent header.",
				"Because unknown platforms are not blocked, platform-targeted controls fail to stop access.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fUnk, "Block unknown or unsupported device platforms in Conditional Access", "m365_ca", "CIS M365 5.2.2.13 / ISM-1872"),
			},
			DefenderKQL: "SigninLogs\n| where TimeGenerated > ago(14d)\n| where ResultType == \"0\" and (isempty(tostring(DeviceDetail.operatingSystem)) or not(tostring(DeviceDetail.operatingSystem) has_any (\"Windows\", \"MacOs\", \"macOS\", \"iOS\", \"Android\", \"Linux\")))\n| project TimeGenerated, UserPrincipalName, AppDisplayName, ClientAppUsed, IPAddress, Location, ConditionalAccessStatus, ResultType\n| order by TimeGenerated desc",
		})
	}

	if fMSOL, ok := failingM365Finding(in.M365, m365.AreaEntraPolicies, "M365-ENTRA-MSOL-BLOCK"); ok {
		score := 74
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:msol-block"
		vulnID := "vuln:m365:msol-block"
		crownID := "crown:m365:msol-block"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-ENTRA-MSOL-BLOCK",
			Title:           "Legacy MSOnline PowerShell module access is still allowed",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "cloud_identity",
			CrownJewel:      "Microsoft Entra ID directory configuration and accounts",
			Likelihood:      fmt.Sprintf("Entra ID authorisation policy in %s still permits legacy MSOnline PowerShell module access.", target),
			BusinessRisk:    "Legacy MSOnline cmdlets widen the scripting surface for automated directory reconnaissance and weaken modern Graph audit and permission boundaries.",
			BlastRadius:     1,
			MITRETactics:    []string{"Execution", "Initial Access"},
			MITRETechniques: []string{"T1059", "T1078.004"},
			AffectedHosts:   uniqueStrings([]string{target, "Microsoft Entra ID"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "A compromised Entra ID account", Sublabel: "MSOnline PowerShell", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Legacy MSOnline access allowed", Sublabel: "Entra authorisation policy", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Directory settings and accounts", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1078.004", Label: "Authenticate with legacy MSOnline client", Evidence: cloudSentence(fMSOL.CurrentValue), Exploitability: 0.76},
				{From: vulnID, To: crownID, TechniqueID: "T1059", Label: "Run automated PowerShell directory queries or changes", Evidence: fmt.Sprintf("MSOnline PowerShell allowed in %s", target), Exploitability: 0.74},
			},
			Steps: []string{
				fmt.Sprintf("Entra ID in %s leaves blockMsolPowerShell disabled in the authorisation policy.", target),
				"An attacker runs scripts using the deprecated MSOnline PowerShell module.",
				"They enumerate directory objects or make automated tenant changes outside modern Microsoft Graph scopes.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fMSOL, "Block legacy MSOnline PowerShell access in the Entra ID authorisation policy", "m365_ca", "CIS M365 / ISM-1508"),
			},
			DefenderKQL: "AuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any (\"Update authorization policy\", \"Set directory feature\", \"Update policy\")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result\n| order by TimeGenerated desc",
		})
	}

	if fSync, ok := failingM365Finding(in.M365, m365.AreaSharePoint, "M365-SPO-UNMANAGED-SYNC"); ok {
		score := 76
		sev := cloudRiskSeverity(score)
		entryID := "entry:m365:spo-unmanaged-sync"
		vulnID := "vuln:m365:spo-unmanaged-sync"
		crownID := "crown:m365:spo-unmanaged-sync"
		paths = append(paths, DiscoveredPath{
			ID:              "AP-CLOUD-SPO-UNMANAGED-SYNC",
			Title:           "Unmanaged devices can sync SharePoint and OneDrive libraries",
			Severity:        sev,
			RiskScore:       score,
			EntryVector:     "endpoint",
			CrownJewel:      "SharePoint and OneDrive document libraries",
			Likelihood:      fmt.Sprintf("SharePoint Online in %s does not restrict the OneDrive sync client to domain-joined or managed devices.", target),
			BusinessRisk:    "Personal or unmanaged PCs can download complete SharePoint and OneDrive libraries locally outside BitLocker, Defender and wipe controls.",
			BlastRadius:     1,
			MITRETactics:    []string{"Collection"},
			MITRETechniques: []string{"T1530", "T1005"},
			AffectedHosts:   uniqueStrings([]string{target, "SharePoint and OneDrive"}),
			Nodes: []GraphNode{
				{ID: entryID, Type: NodeEntryPoint, Label: "An unmanaged workstation", Sublabel: "OneDrive sync client", Severity: sev},
				{ID: vulnID, Type: NodeVulnerability, Label: "Unmanaged sync unrestricted", Sublabel: "SharePoint Online", Severity: sev},
				{ID: crownID, Type: NodeCrownJewel, Label: "Synced corporate libraries", Sublabel: target, Severity: "high"},
			},
			Edges: []GraphEdge{
				{From: entryID, To: vulnID, TechniqueID: "T1530", Label: "Synchronise SharePoint and OneDrive folders", Evidence: cloudSentence(fSync.CurrentValue), Exploitability: 0.78},
				{From: vulnID, To: crownID, TechniqueID: "T1005", Label: "Store unmonitored local copies off-device", Evidence: fmt.Sprintf("Unmanaged sync allowed in %s", target), Exploitability: 0.76},
			},
			Steps: []string{
				fmt.Sprintf("SharePoint Online tenant settings in %s allow unmanaged devices to sync document libraries.", target),
				"A user or attacker links the OneDrive sync client on a personal or unmonitored PC.",
				"Full document libraries copy onto local storage outside endpoint encryption and wipe enforcement.",
			},
			BreakTheChain: []RemediationAction{
				m365Action(fSync, "Restrict OneDrive and SharePoint sync to managed domain-joined devices", "cloud_config", "CIS M365 7.2 / ISO 27001 A.8.1"),
			},
			DefenderKQL: "OfficeActivity\n| where TimeGenerated > ago(14d)\n| where OfficeWorkload in (\"SharePoint\", \"OneDrive\")\n| where Operation in (\"FileSyncDownloadedFull\", \"FileDownloaded\")\n| project TimeGenerated, Operation, UserId, ClientIP, Site_Url, SourceFileName, OfficeObjectId",
		})
	}

	return paths
}
