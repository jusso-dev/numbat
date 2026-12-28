package compliance

import (
	"fmt"

	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// control is one line of a framework that Numbat can gather evidence for.
type control struct {
	id, title, source string
	check             func(*facts) assessment
}

func build(f *facts, controls []control) []ControlEvidence {
	out := make([]ControlEvidence, 0, len(controls))
	for _, c := range controls {
		a := c.check(f)
		action := a.Action
		if action == "" && a.Status == StatusPass {
			action = "No action needed."
		} else if action == "" {
			action = "Connect the missing data source, or gather evidence outside Numbat."
		}
		out = append(out, ControlEvidence{ControlID: c.id, Title: c.title, Status: a.Status, Evidence: a.Evidence, Remediation: action, Source: c.source})
	}
	return out
}

const (
	srcAgent    = "Endpoint agent"
	srcPatching = "Endpoint agent and vulnerability feeds"
	srcM365     = "Microsoft 365"
	srcAzure    = "Azure"
	srcDevOps   = "Azure DevOps"
	srcCloud    = "Connected cloud services"
	srcDNS      = "Public DNS"
	srcScanner  = "Attack surface scanners"
	srcAudit    = "Numbat audit log"
)

// Checks of one setting, on the endpoints in scope.
func encryptedIn(scope func(*device) bool) func(*facts) assessment {
	return checkKnown(scope, knows(protocol.SectionEncryption), noDevices, "have full-disk encryption on", func(d *device) bool { return d.SecurityPosture.DiskEncrypted }, "Turn on disk encryption for %s, with recovery keys backed up first.")
}

func firewallIn(scope func(*device) bool) func(*facts) assessment {
	return checkKnown(scope, knows(protocol.SectionFirewall), noDevices, "have their host firewall on", func(d *device) bool { return d.SecurityPosture.FirewallEnabled }, "Turn on the host firewall for %s.")
}

func malwareIn(scope func(*device) bool) func(*facts) assessment {
	return checkKnown(scope, knows(protocol.SectionAntivirus), noDevices, "have real-time malware protection with current signatures", func(d *device) bool {
		p := d.SecurityPosture
		return p.AVEnabled && p.AVRealtimeProtection && p.AVSignaturesUpToDate
	}, "Restore malware protection on %s.")
}

func smb1OffIn(scope func(*device) bool) func(*facts) assessment {
	return checkKnown(scope, knows(protocol.SectionHardening), noWindows, "running Windows have SMBv1 off", func(d *device) bool { return d.SecurityPosture.SMBv1Disabled }, windowsFix)
}

// Checks shared by several frameworks.
var (
	encrypted    = encryptedIn(anyDevice)
	hostFirewall = firewallIn(anyDevice)
	malware      = malwareIn(anyDevice)
	smb1Off      = smb1OffIn(isWindows)
	asrRules     = checkWindows(protocol.SectionAntivirus, "have at least 10 attack surface reduction rules in block mode", func(d *device) bool { return d.SecurityPosture.ASRRulesCount >= 10 })
	inventory    = func(f *facts) assessment {
		if len(f.devices) == 0 {
			return notAssessed(noDevices)
		}
		return assessment{Status: StatusPass, Evidence: fmt.Sprintf("%s reporting hardware and software.", plural(len(f.devices), "endpoint is", "endpoints are"))}
	}
	patchedInTime = all(
		checkPatched(2*day, urgentFlaw, "software and operating systems", anyDevice),
		checkPatched(14*day, anyFlaw, "software and operating systems", anyDevice),
	)
	supported = all(checkSupportedOS, checkUnsupported("in any software", anyDevice, func(string) bool { return true }))
)

// all combines checks. The worst result wins, and missing evidence outranks a pass.
func all(checks ...func(*facts) assessment) func(*facts) assessment {
	rank := map[Status]int{StatusPass: 0, StatusNotAssessed: 1, StatusPartial: 2, StatusFail: 3}
	return func(f *facts) assessment {
		worst := checks[0](f)
		for _, c := range checks[1:] {
			if a := c(f); rank[a.Status] > rank[worst.Status] {
				worst = a
			}
		}
		return worst
	}
}

func emailAuth(field func(m365.DomainEmailPosture) bool, what, action string) func(*facts) assessment {
	return func(f *facts) assessment {
		if !f.m365.Covers(m365.AreaEmailAuth) || len(f.m365.ExchangeEmail.Domains) == 0 {
			return notAssessed(f.m365Reason(m365.AreaEmailAuth))
		}
		var missing []string
		for _, d := range f.m365.ExchangeEmail.Domains {
			if !field(d) {
				missing = append(missing, d.Domain)
			}
		}
		if len(missing) > 0 {
			return assessment{Status: StatusFail, Evidence: fmt.Sprintf("%s is missing on %s.", what, names(missing)), Action: fmt.Sprintf(action, names(missing))}
		}
		return assessment{Status: StatusPass, Evidence: fmt.Sprintf("%s is in place on all %d domains.", what, len(f.m365.ExchangeEmail.Domains))}
	}
}

var (
	dmarcReject = emailAuth(func(d m365.DomainEmailPosture) bool { return d.DMARCStatus == m365.DMARCEnforced }, "A DMARC reject policy", "Read the DMARC reports for %s. When only fakes fail, move to p=quarantine, and then to p=reject.")
	spfHardFail = emailAuth(func(d m365.DomainEmailPosture) bool { return d.SPFStatus == "pass" }, "An SPF record ending in -all", "End the SPF record for %s with -all.")
	dkimSigned  = emailAuth(func(d m365.DomainEmailPosture) bool { return d.DKIMStatus == "pass" }, "DKIM signing", "Enable DKIM signing for %s.")
)

func adminMFA(f *facts) assessment {
	if !f.m365.Covers(m365.AreaMFA) {
		return notAssessed(f.m365Reason(m365.AreaMFA))
	}
	if n := f.m365.EntraMFA.AdminsWithoutPRMFACount; n > 0 {
		return assessment{Status: StatusFail, Evidence: fmt.Sprintf("%s no phishing-resistant MFA method.", plural(n, "administrator has", "administrators have")), Action: "Issue passkeys or FIDO2 keys to the administrators listed on the Microsoft 365 page."}
	}
	return assessment{Status: StatusPass, Evidence: "Every administrator has a phishing-resistant MFA method registered."}
}

func legacyAuthBlocked(f *facts) assessment {
	if !f.m365.Covers(m365.AreaConditionalAccess) {
		return notAssessed(f.m365Reason(m365.AreaConditionalAccess))
	}
	if f.m365.ConditionalAccess.LegacyAuth.Unclear() {
		return notAssessed("Microsoft Entra ID:" + legacyExceptions(f))
	}
	if !f.m365.ConditionalAccess.LegacyAuthBlocked {
		return assessment{Status: StatusFail, Evidence: "No enabled policy blocks legacy authentication for all users." + legacyLeavesOut(f), Action: "Block legacy authentication through Conditional Access."}
	}
	by := "Conditional Access blocks"
	if f.m365.ConditionalAccess.SecurityDefaults {
		by = "Security defaults block"
	}
	return assessment{Status: StatusPass, Evidence: by + " legacy authentication for all users."}
}

func intuneCompliant(f *facts) assessment {
	if !f.m365.Covers(m365.AreaIntune) || f.m365.Intune.TotalDevices == 0 {
		return notAssessed(f.m365Reason(m365.AreaIntune))
	}
	in := f.m365.Intune
	a := assessment{Status: StatusPass, Evidence: fmt.Sprintf("%d of %d Intune devices are compliant.", in.CompliantCount, in.TotalDevices)}
	if in.NonCompliantCount > 0 {
		a.Status, a.Action = StatusFail, "Fix the devices Intune lists as not compliant."
	}
	return a
}

// perimeter needs a recent external scan. Without one, "nothing exposed" would only mean "nobody looked".
func perimeter(f *facts) assessment {
	latest := f.latestScan("external")
	if latest.IsZero() || f.now.Sub(latest) > scanFreshFor {
		return notAssessed("No external scan has run in the last 30 days.")
	}
	targets := map[string]bool{}
	for _, s := range newestPerTarget(f.scans, "external") {
		for _, sf := range s.Findings {
			switch sf.Port {
			case 22, 23, 445, 1433, 3306, 3389, 5432, 5985, 5986, 6379:
				targets[fmt.Sprintf("%s:%d", firstOf(sf.Host, s.Target), sf.Port)] = true
			}
		}
	}
	if len(targets) > 0 {
		var list []string
		for t := range targets {
			list = append(list, t)
		}
		return assessment{Status: StatusFail, Evidence: "Administration or database ports are reachable from outside: " + names(list) + ".", Action: "Close them, or move them behind Azure Bastion, a VPN or Entra Private Access."}
	}
	return assessment{Status: StatusPass, Evidence: "The latest external scan found no administration or database port open to the internet."}
}

func webApps(f *facts) assessment {
	latest := f.latestScan("owasp")
	if latest.IsZero() || f.now.Sub(latest) > scanFreshFor {
		return notAssessed("No web application scan has run in the last 30 days.")
	}
	n := 0
	for _, s := range newestPerTarget(f.scans, "owasp") {
		for _, sf := range s.Findings {
			if sf.Severity == "critical" || sf.Severity == "high" {
				n++
			}
		}
	}
	if n > 0 {
		return assessment{Status: StatusFail, Evidence: plural(n, "serious web application issue is", "serious web application issues are") + " open.", Action: "Fix the high and critical findings on the Attack Surface page."}
	}
	return assessment{Status: StatusPass, Evidence: "The latest web application scans found no high or critical issue."}
}

// newestPerTarget drops superseded scans, so an exposure that has since been closed stops counting.
func newestPerTarget(scans []store.ScanRun, kind string) map[string]store.ScanRun {
	out := map[string]store.ScanRun{}
	for _, s := range scans {
		if s.ScanType == kind && s.CompletedAt.After(out[s.Target].CompletedAt) {
			out[s.Target] = s
		}
	}
	return out
}

func auditIntact(f *facts) assessment {
	if f.audit == nil {
		return notAssessed("The audit log could not be checked.")
	}
	if !f.audit.Valid {
		return assessment{Status: StatusFail, Evidence: "The audit log failed verification: " + f.audit.FailureReason, Action: "Preserve the database, investigate, and restore the log from an export."}
	}
	return assessment{Status: StatusPass, Evidence: fmt.Sprintf("Numbat's own audit log is intact. It has %s. Other systems' logs are not covered by this check.", plural(f.audit.CheckedEntries, "entry", "entries"))}
}

func leastPrivilege(f *facts) assessment { return all(checkLeastPrivilege, checkJustInTime)(f) }

func ismFramework(f *facts, strategies []EssentialEightStrategyScore) FrameworkScore {
	controls := build(f, []control{
		{"ISM-1962", "SMB version 1 is not used", srcAgent, smb1Off},
		{"ISM-0459", "Media is protected with full-disk encryption", srcAgent, encrypted},
		{"ISM-1416", "Workstations and servers run a host firewall", srcAgent, hostFirewall},
		{"ISM-1540", "DMARC rejects email that fails its checks", srcDNS, dmarcReject},
		{"ISM-1183", "SPF is published with a hard fail", srcDNS, spfHardFail},
		{"ISM-0861", "Outgoing email is signed with DKIM", srcDNS, dkimSigned},
	})
	// Essential Eight requirements are ISM controls. Only the ones with live evidence are repeated here.
	seen := map[string]bool{}
	for _, s := range strategies {
		for _, r := range s.Requirements {
			if r.Source != sourceLive || seen[r.Control] {
				continue
			}
			seen[r.Control] = true
			action := r.Action
			if action == "" {
				action = "No action needed."
			}
			controls = append(controls, ControlEvidence{ControlID: r.Control, Title: r.Statement, Status: r.Status, Evidence: r.Evidence, Remediation: action, Source: s.Name})
		}
	}
	return scoreFramework(ismID, "Australian ISM", "Australian Signals Directorate (ASD)", "Control numbers checked December 2026",
		"The ISM controls Numbat can check. This is not a complete ISM assessment.",
		fmt.Sprintf("Numbat checks %d controls, a small part of the manual", len(controls)), controls)
}

func otherFrameworks(f *facts) []FrameworkScore {
	return []FrameworkScore{
		scoreFramework("cis-benchmarks", "CIS Controls and Benchmarks", "Center for Internet Security", "Controls v8.1, Microsoft 365 and Azure Benchmarks",
			"The CIS safeguards, Microsoft 365 recommendations and Azure checks Numbat can read.",
			"Numbat checks 8 of 153 safeguards, 24 M365 and 9 Azure checks", build(f, []control{
				{"CIS-1.1", "Keep a detailed inventory of enterprise assets", srcAgent, inventory},
				{"CIS-2.2", "Make sure authorised software is supported", srcAgent, supported},
				{"CIS-3.6", "Encrypt data on end-user devices", srcAgent, encrypted},
				{"CIS-4.5", "Run a firewall on end-user devices", srcAgent, hostFirewall},
				{"CIS-4.8", "Remove or disable unnecessary services", srcAgent, smb1Off},
				{"CIS-7.4", "Patch applications automatically and on time", srcPatching, patchedInTime},
				{"CIS-10.1", "Run anti-malware software", srcAgent, malware},
				{"CIS-10.5", "Turn on anti-exploitation features", srcAgent, asrRules},
				{"CIS-M365-1.1.3", "Keep standing Global Administrators to a minimum", srcM365, checkJustInTime},
				{"CIS-M365-1.3.2", "Set cloud-managed Entra ID passwords not to expire", srcM365, all(entraPasswordExpiry, entraPasswordProtection)},
				{"CIS-M365-2.1", "Authenticate outgoing email with SPF, DKIM and DMARC", srcDNS, all(spfHardFail, dkimSigned, dmarcReject)},
				{"CIS-M365-5.1.1", "Enforce Entra ID Security Defaults or Conditional Access", srcM365, entraSecurityDefaults},
				{"CIS-M365-5.1.2", "Restrict app registration and unverified user consent", srcM365, all(entraAppConsentAndReg, entraOAuthRiskyGrants, entraGroupCreationRestricted)},
				{"CIS-M365-5.1.4.1", "Restrict which users can join devices to Entra ID", srcM365, entraJoinScope},
				{"CIS-M365-5.1.4.2", "Require MFA to register or join devices in Entra ID", srcM365, entraDeviceJoinMFA},
				{"CIS-M365-5.1.4.3", "Limit the maximum number of Entra ID devices per user", srcM365, entraDeviceQuota},
				{"CIS-M365-5.1.4.4", "Do not make every user a local administrator when joining devices to Entra ID", srcM365, entraJoinLocalAdmin},
				{"CIS-M365-5.1.6", "Restrict guest directory access and invitations", srcM365, all(entraGuestRestrictions, entraCrossTenantOutbound, entraGroupGuestsRestricted, entraExtSelfServiceSignUp, entraCrossTenantPartners)},
				{"CIS-M365-5.2.2.3", "Block legacy authentication", srcM365, legacyAuthBlocked},
				{"CIS-M365-5.2.2.4", "Require MFA for Microsoft Admin Portals", srcM365, entraAdminPortalsMFA},
				{"CIS-M365-5.2.2.6", "Enable a Conditional Access sign-in risk policy", srcM365, entraSignInRiskPolicy},
				{"CIS-M365-5.2.2.7", "Enable a Conditional Access user risk policy", srcM365, all(entraUserRiskPolicy, entraRiskyUsers)},
				{"CIS-M365-5.2.2.8", "Limit administrator sign-in frequency and disable persistent browser sessions", srcM365, all(entraAdminSessionLimits, entraTokenLifetime, entraIdleTimeout)},
				{"CIS-M365-5.2.2.9", "Require Intune App Protection Policy or compliant device for mobile apps", srcM365, entraMobileAppProtection},
				{"CIS-M365-5.2.2.10", "Protect security info registration with Conditional Access", srcM365, entraRegSecurityInfo},
				{"CIS-M365-5.2.2.11", "Require MFA for Microsoft Azure Management", srcM365, entraAzureMgmtMFA},
				{"CIS-M365-5.2.2.12", "Block OAuth device code sign-in flow with Conditional Access", srcM365, entraDeviceCodeFlowBlocked},
				{"CIS-M365-5.2.2.13", "Block sign-ins from unknown or unsupported device platforms", srcM365, entraUnknownPlatformsBlocked},
				{"CIS-M365-5.2.2.16", "Require token protection for Windows sign-in sessions with Conditional Access", srcM365, entraTokenProtection},
				{"CIS-M365-5.2.3", "Disable SMS and Voice MFA for all users", srcM365, entraNoWeakMFAMethods},
				{"CIS-M365-5.3", "Require MFA, approval and time limits on Global Administrator PIM activations", srcM365, entraPIMRolePolicy},
				{"CIS-M365-7.2", "Restrict SharePoint and OneDrive sharing and block legacy authentication", srcM365, sharePointSharingAndLegacyAuth},
				{"CIS-AZURE-1", "Restrict Azure remote access, database ports, disks and anonymous data access", srcAzure, azurePerimeterAndPublicData},
				{"CIS-AZURE-2", "Protect Azure Key Vaults with soft delete, purge protection, RBAC and network restrictions", srcAzure, azureKeyVaultSecurity},
				{"CIS-AZURE-3", "Enable Microsoft Defender for Cloud plans, Resource Manager, CSPM and security contacts", srcAzure, azureDefenderForCloud},
				{"CIS-AZURE-4", "Limit subscription owners and block app principals from owning subscriptions", srcAzure, azureSubscriptionAccess},
				{"CIS-AZURE-5", "Harden compute OS patching, Linux SSH authentication, managed disks and AKS clusters", srcAzure, azureComputeAndAKSHardening},
				{"CIS-AZURE-6", "Retain Log Analytics logs for at least 90 days, require Entra ID access and alert on critical Activity Log changes", srcAzure, azureLoggingSecurity},
				{"CIS-AZURE-7", "Disable static access keys and require Entra ID authentication across Azure services", srcAzure, azureEntraOnlyAuth},
				{"CIS-AZURE-8", "Require HTTPS, FTPS and TLS 1.2 or newer across Azure services", srcAzure, cloudEncryptionInTransit},
				{"CIS-AZURE-9", "Protect Azure backups with soft delete, immutability, retention and geo-redundancy", srcAzure, azureBackupProtection},
			})),
		scoreFramework("iso-27001", "ISO/IEC 27001:2022", "ISO / IEC", "2022 Annex A",
			"Technical evidence for the Annex A controls Numbat can check. Certification also needs policies, people and process.",
			"Numbat checks 12 of 93 Annex A controls", build(f, []control{
				{"A.5.9", "Inventory of information and other associated assets", srcAgent, inventory},
				{"A.5.23", "Information security for use of cloud services", srcCloud, cloudServicesPosture},
				{"A.8.1", "User endpoint devices", srcAgent + " and Intune", all(encrypted, intuneCompliant, intuneNoJailbroken, intuneSecureByDefault, intuneEnrollmentRestrictions)},
				{"A.8.2", "Privileged access rights", srcAgent + " and Microsoft 365", leastPrivilege},
				{"A.8.5", "Secure authentication", srcM365, checkMFAEnforced},
				{"A.8.7", "Protection against malware", srcAgent, malware},
				{"A.8.8", "Management of technical vulnerabilities", srcPatching, patchedInTime},
				{"A.8.13", "Information backup", srcAzure, azureBackupProtection},
				{"A.8.15", "Logging", srcAudit, auditIntact},
				{"A.8.16", "Monitoring activities", srcM365, all(defenderSensorsAndAlerts, defenderXDRIncidents, entraRiskyUsers, entraRiskyWorkloads)},
				{"A.8.20", "Networks security", srcScanner, all(perimeter, webApps)},
				{"A.8.25", "Secure development life cycle", srcDevOps, devOpsSecureDelivery},
			})),
		scoreFramework("nist-csf", "NIST CSF 2.0", "NIST", "2.0",
			"The Cybersecurity Framework outcomes Numbat can check.",
			"Numbat checks 11 of 106 outcomes", build(f, []control{
				{"ID.AM-01", "Hardware inventories are maintained", srcAgent, inventory},
				{"ID.RA-01", "Vulnerabilities in assets are identified, validated and recorded", srcPatching, all(checkVulnerabilityFeed, checkSeen(anyDevice, 14*day))},
				{"PR.AA-03", "Users, services and hardware are authenticated", srcM365, all(checkMFAEnforced, adminMFA)},
				{"PR.AA-05", "Access follows least privilege", srcAgent + " and Microsoft 365", leastPrivilege},
				{"PR.DS-01", "Data at rest is protected", srcAgent, encrypted},
				{"PR.DS-02", "Data in transit is protected", srcAzure, cloudEncryptionInTransit},
				{"PR.DS-11", "Backups of data are created, protected, maintained, and tested", srcAzure, azureBackupProtection},
				{"PR.PS-02", "Software is maintained, replaced and removed in line with risk", srcPatching, all(patchedInTime, supported)},
				{"PR.PS-06", "Secure software development practices are integrated and monitored", srcDevOps, devOpsSecureDelivery},
				{"PR.IR-01", "Networks are protected from unauthorised access", srcScanner, all(perimeter, hostFirewall)},
				{"DE.CM-09", "Computing hardware and software, runtime environments and data are monitored", srcM365, all(defenderSensorsAndAlerts, defenderXDRIncidents, entraRiskyUsers, entraRiskyWorkloads)},
			})),
		scoreFramework("cyber-essentials", "Cyber Essentials", "UK NCSC / IASME", "Five technical controls",
			"The five Cyber Essentials controls, checked against live evidence.",
			"Numbat checks all 5 technical controls", build(f, []control{
				{"CE-FW", "Firewalls", srcScanner + " and endpoint agent", all(perimeter, hostFirewall)},
				{"CE-CFG", "Secure configuration", srcAgent, all(smb1Off, supported)},
				{"CE-UPD", "Security update management within 14 days", srcPatching, checkPatched(14*day, anyFlaw, "software and operating systems", anyDevice)},
				{"CE-UAC", "User access control", srcAgent + " and Microsoft 365", all(leastPrivilege, checkMFAEnforced)},
				{"CE-MAL", "Malware protection", srcAgent, malware},
			})),
	}
}

// scoreFramework counts the result of each check. Checks without evidence are counted separately.
func scoreFramework(id, name, publisher, version, summary, coverage string, controls []ControlEvidence) FrameworkScore {
	s := FrameworkScore{FrameworkID: id, Name: name, Publisher: publisher, Version: version, Summary: summary, Coverage: coverage, Total: len(controls), Controls: controls}
	for _, c := range controls {
		switch c.Status {
		case StatusPass:
			s.Passing++
		case StatusPartial:
			s.Partial++
		case StatusNotAssessed:
			s.NotAssessed++
		default:
			s.Failing++
		}
	}
	s.Result = fmt.Sprintf("%d of %d checks pass", s.Passing, s.Total)
	if s.NotAssessed == s.Total {
		s.Result = "Not assessed"
	}
	return s
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
