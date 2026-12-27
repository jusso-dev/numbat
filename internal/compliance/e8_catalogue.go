package compliance

import "github.com/jusso-dev/numbat/pkg/protocol"

// The Essential Eight requirements, from ASD's Essential Eight maturity model (November 2023) and its
// ISM mapping (October 2024). Statements are summarised in Numbat's own words. Read ASD's publication for
// the authoritative text:
// https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/essential-eight

// Level is an Essential Eight maturity level.
type Level int

// requirement is one line of the maturity model. It applies from level From up to level To.
type requirement struct {
	Control   string // ISM control number, or a Numbat ID where ASD's number is not confirmed
	From, To  Level
	Statement string
	// check assesses the requirement from live data. Without one, a person has to attest to it.
	check func(*facts) assessment
}

type strategy struct {
	Code, Name   string
	Requirements []requirement
}

// Requirements that ASD repeats under several strategies.
var (
	centralLogging = []requirement{
		{"ISM-1815", 2, 3, "Event logs cannot be changed or deleted without authorisation.", nil},
		{"ISM-1906", 2, 3, "Event logs from internet-facing servers are analysed promptly.", nil},
		{"ISM-1228", 2, 3, "Security events are analysed promptly to identify incidents.", nil},
		{"ISM-0123", 2, 3, "Incidents are reported to the chief information security officer as soon as possible.", nil},
		{"ISM-0140", 2, 3, "Incidents are reported to ASD as soon as possible.", nil},
		{"ISM-1819", 2, 3, "The incident response plan is put into action once an incident is identified.", nil},
		{"ISM-1907", 3, 3, "Event logs from servers that do not face the internet are analysed promptly.", nil},
		{"ISM-0109", 3, 3, "Event logs from workstations are analysed promptly.", nil},
	}
	discovery = []requirement{
		{"ISM-1807", 1, 3, "Assets are discovered automatically at least every fortnight.", checkAssetDiscovery},
		{"ISM-1808", 1, 3, "Vulnerability scanning uses an up-to-date vulnerability database.", checkVulnerabilityFeed},
	}
)

func with(shared []requirement, own ...requirement) []requirement {
	return append(own, shared...)
}

// essentialEight lists the strategies in the order and with the codes Numbat has always used.
var essentialEight = []strategy{
	{"P1", "Application Control", with(centralLogging,
		requirement{"ISM-0843", 1, 3, "Application control is in place on workstations.", appControl(isWorkstation, "No Windows workstation is reporting yet.")},
		requirement{"ISM-1870", 1, 3, "Application control covers user profiles and temporary folders.", nil},
		requirement{"ISM-1657", 1, 3, "Only an approved set of programs, libraries, scripts and installers can run.", nil},
		requirement{"ISM-1490", 2, 3, "Application control is in place on internet-facing servers.", appControl(isInternetServer, "No Windows server is marked as internet-facing.")},
		requirement{"ISM-1871", 2, 3, "Application control covers every location beyond user profiles and temporary folders.", nil},
		requirement{"ISM-1544", 2, 3, "Microsoft's recommended application blocklist is in place.", nil},
		requirement{"ISM-1582", 2, 3, "Application control rules are reviewed at least every year.", nil},
		requirement{"ISM-1660", 2, 3, "Allowed and blocked application control events are logged centrally.", nil},
		requirement{"ISM-1656", 3, 3, "Application control is in place on servers that do not face the internet.", appControl(isInternalServer, "No internal Windows server is reporting yet.")},
		requirement{"ISM-1658", 3, 3, "Only an approved set of drivers can run.", nil},
		requirement{"ISM-1659", 3, 3, "Microsoft's vulnerable driver blocklist is in place.", nil},
	)},
	{"P2", "Patch Applications", with(discovery,
		requirement{"ISM-1698", 1, 3, "Online services are scanned for missing patches at least daily.", checkSeen(internetFacing, day)},
		requirement{"ISM-1699", 1, 3, "Office suites, browsers, email clients, PDF software and security products are scanned at least weekly.", checkSeen(anyDevice, 7*day)},
		requirement{"ISM-1876", 1, 3, "Critical or exploited vulnerabilities in online services are patched within 48 hours.", checkPatched(2*day, urgentFlaw, "internet-facing software", internetFacing, isApp)},
		requirement{"ISM-1690", 1, 3, "Other vulnerabilities in online services are patched within two weeks.", checkPatched(14*day, anyFlaw, "internet-facing software", internetFacing, isApp)},
		requirement{"ISM-1691", 1, 2, "Office suites, browsers, email clients, PDF software and security products are patched within two weeks.", checkPatched(14*day, anyFlaw, "office, browser and PDF software", anyDevice, isCoreApp)},
		requirement{"ISM-1905", 1, 3, "Online services that vendors no longer support are removed.", checkUnsupported("on internet-facing endpoints", internetFacing, func(string) bool { return true })},
		requirement{"ISM-1704", 1, 3, "Office suites, browsers, email clients, PDF software, Flash Player and security products that vendors no longer support are removed.", checkUnsupported("among office, browser and PDF software", anyDevice, coreApp)},
		requirement{"ISM-1700", 2, 3, "Other applications are scanned at least every fortnight.", checkSeen(anyDevice, 14*day)},
		requirement{"ISM-1693", 2, 3, "Other applications are patched within one month.", checkPatched(30*day, anyFlaw, "other software", anyDevice, isOtherApp)},
		requirement{"ISM-1692", 3, 3, "Critical or exploited vulnerabilities in office suites, browsers, email clients, PDF software and security products are patched within 48 hours.", checkPatched(2*day, urgentFlaw, "office, browser and PDF software", anyDevice, isCoreApp)},
		requirement{"ISM-1901", 3, 3, "Other vulnerabilities in that software are patched within two weeks.", checkPatched(14*day, anyFlaw, "office, browser and PDF software", anyDevice, isCoreApp)},
		requirement{"ISM-0304", 3, 3, "Any other application that its vendor no longer supports is removed.", checkUnsupported("in any software", anyDevice, func(string) bool { return true })},
	)},
	{"P3", "Restrict Microsoft Office Macros", []requirement{
		{"ISM-1671", 1, 3, "Macros are disabled for users without a proven business need.", nil},
		{"ISM-1488", 1, 3, "Macros in files from the internet are blocked.", checkWindows(protocol.SectionOffice, "block internet macros by policy", func(d *device) bool { return d.SecurityPosture.OfficeMacrosRestricted })},
		{"ISM-1672", 1, 3, "Antivirus scanning of macros is on.", nil},
		{"ISM-1489", 1, 3, "Users cannot change macro security settings.", nil},
		{"ISM-1673", 2, 3, "Macros cannot call the Win32 API.", asrRule("92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "stop macros calling the Win32 API")},
		{"ISM-1674", 3, 3, "Only macros that are sandboxed, in a trusted location or signed by a trusted publisher can run.", nil},
		{"ISM-1890", 3, 3, "Macros are checked for malicious code before they are signed or trusted.", nil},
		{"ISM-1487", 3, 3, "Only the people who check macros can write to trusted locations.", nil},
		{"ISM-1675", 3, 3, "Users cannot enable macros signed by an untrusted publisher.", nil},
		{"E8-MACRO-V3", 3, 3, "Users cannot enable macros signed with anything older than a V3 signature.", nil},
		{"ISM-1676", 3, 3, "The list of trusted publishers is reviewed at least every year.", nil},
	}},
	{"P4", "User Application Hardening", with(centralLogging,
		requirement{"ISM-1654", 1, 3, "Internet Explorer 11 is disabled or removed.", nil},
		requirement{"ISM-1486", 1, 3, "Browsers do not process Java from the internet.", nil},
		requirement{"ISM-1485", 1, 3, "Browsers do not process web advertisements from the internet.", nil},
		requirement{"ISM-1585", 1, 3, "Users cannot change browser security settings.", nil},
		requirement{"ISM-1412", 2, 3, "Browsers follow ASD and vendor hardening guidance.", nil},
		requirement{"ISM-1667", 2, 3, "Office cannot create child processes.", asrRule("d4f940ab-401b-4efc-aadc-ad5f3c50688a", "stop Office creating child processes")},
		requirement{"ISM-1668", 2, 3, "Office cannot create executable content.", asrRule("3b576869-a4ec-4529-8536-b80a7769e899", "stop Office creating executable content")},
		requirement{"ISM-1669", 2, 3, "Office cannot inject code into other processes.", asrRule("75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "stop Office injecting code into other processes")},
		requirement{"ISM-1542", 2, 3, "Office cannot activate OLE packages.", nil},
		requirement{"ISM-1859", 2, 3, "Office follows ASD and vendor hardening guidance.", nil},
		requirement{"ISM-1823", 2, 3, "Users cannot change Office security settings.", nil},
		requirement{"ISM-1670", 2, 3, "PDF software cannot create child processes.", nil},
		requirement{"ISM-1860", 2, 3, "PDF software follows ASD and vendor hardening guidance.", nil},
		requirement{"ISM-1824", 2, 3, "Users cannot change PDF software security settings.", nil},
		requirement{"ISM-1623", 2, 3, "PowerShell module, script block and transcription events are logged centrally.", nil},
		requirement{"ISM-1889", 2, 3, "Command line process creation events are logged centrally.", nil},
		requirement{"ISM-1655", 3, 3, ".NET Framework 3.5 and earlier is disabled or removed.", checkSetting(isWindows, protocol.SectionHardening, noWindows, "have .NET Framework 3.5 removed", func(d *device) bool { return !d.SecurityPosture.NetFramework35 }, "Remove .NET Framework 3.5 from %s.")},
		requirement{"ISM-1621", 3, 3, "Windows PowerShell 2.0 is disabled or removed.", checkSetting(isWindows, protocol.SectionHardening, noWindows, "have Windows PowerShell 2.0 removed", func(d *device) bool { return !d.SecurityPosture.PowerShell2 }, "Remove the Windows PowerShell 2.0 feature from %s.")},
		requirement{"ISM-1622", 3, 3, "PowerShell runs in Constrained Language Mode.", nil},
	)},
	{"P5", "Restrict Administrative Privileges", with(centralLogging,
		requirement{"ISM-1507", 1, 3, "Requests for privileged access are validated when first made.", nil},
		requirement{"ISM-0445", 1, 3, "Privileged users have a separate account used only for privileged work.", nil},
		requirement{"ISM-1175", 1, 3, "Privileged accounts cannot reach the internet, email or web services, unless authorised for online services.", nil},
		requirement{"ISM-1883", 1, 3, "Privileged accounts authorised for online services have only the access they need.", nil},
		requirement{"ISM-1380", 1, 3, "Privileged and everyday work happen in separate environments.", nil},
		requirement{"ISM-1688", 1, 3, "Everyday accounts cannot sign in to privileged environments.", nil},
		requirement{"ISM-1689", 1, 3, "Privileged accounts, other than local administrators, cannot sign in to everyday environments.", nil},
		requirement{"ISM-1647", 2, 3, "Privileged access is disabled after 12 months unless it is revalidated.", nil},
		requirement{"ISM-1648", 2, 3, "Privileged access is disabled after 45 days without use.", nil},
		requirement{"ISM-1687", 2, 3, "Privileged environments are not virtualised inside everyday ones.", nil},
		requirement{"ISM-1387", 2, 3, "Administration is done through jump servers.", nil},
		requirement{"ISM-1685", 2, 3, "Break-glass, local administrator and service account credentials are long, unique, unpredictable and managed.", checkLocalAdminPasswords},
		requirement{"ISM-1509", 2, 3, "Privileged access events are logged centrally.", nil},
		requirement{"ISM-1650", 2, 3, "Changes to privileged accounts and groups are logged centrally.", nil},
		requirement{"ISM-1508", 3, 3, "Privileged access is limited to what each person or service needs.", checkLeastPrivilege},
		requirement{"ISM-1649", 3, 3, "Administration uses just-in-time access.", checkJustInTime},
		requirement{"ISM-1898", 3, 3, "Administration is done from secure admin workstations.", nil},
		requirement{"ISM-1896", 3, 3, "Memory integrity is on.", checkSetting(isWindows, protocol.SectionHardening, noWindows, "have memory integrity on", func(d *device) bool { return d.SecurityPosture.MemoryIntegrity }, "Turn on memory integrity for %s.")},
		requirement{"ISM-1861", 3, 3, "Local Security Authority protection is on.", checkSetting(isWindows, protocol.SectionHardening, noWindows, "have LSA protection on", func(d *device) bool { return d.SecurityPosture.LSAProtection }, "Turn on LSA protection for %s.")},
		requirement{"ISM-1686", 3, 3, "Credential Guard is on.", checkSetting(isWindows, protocol.SectionHardening, noWindows, "have Credential Guard on", func(d *device) bool { return d.SecurityPosture.CredentialGuard }, "Turn on Credential Guard for %s.")},
		requirement{"ISM-1897", 3, 3, "Remote Credential Guard is on.", nil},
	)},
	{"P6", "Patch Operating Systems", with(discovery,
		requirement{"ISM-1701", 1, 3, "Internet-facing servers and network devices are scanned for missing patches at least daily.", checkSeen(internetFacing, day)},
		requirement{"ISM-1702", 1, 3, "Workstations and other servers are scanned for missing patches at least every fortnight.", checkSeen(notInternetFacing, 14*day)},
		requirement{"ISM-1877", 1, 3, "Critical or exploited operating system vulnerabilities on internet-facing servers are patched within 48 hours.", checkPatched(2*day, urgentFlaw, "internet-facing operating systems", internetFacing, isOS)},
		requirement{"ISM-1694", 1, 3, "Other operating system vulnerabilities on internet-facing servers are patched within two weeks.", checkPatched(14*day, anyFlaw, "internet-facing operating systems", internetFacing, isOS)},
		requirement{"ISM-1695", 1, 2, "Operating system vulnerabilities on workstations and other servers are patched within one month.", checkPatched(30*day, anyFlaw, "other operating systems", notInternetFacing, isOS)},
		requirement{"ISM-1501", 1, 3, "Operating systems that vendors no longer support are replaced.", checkSupportedOS},
		requirement{"ISM-1703", 3, 3, "Drivers are scanned for missing patches at least every fortnight.", nil},
		requirement{"ISM-1900", 3, 3, "Firmware is scanned for missing patches at least every fortnight.", nil},
		requirement{"ISM-1696", 3, 3, "Critical or exploited operating system vulnerabilities on workstations and other servers are patched within 48 hours.", checkPatched(2*day, urgentFlaw, "other operating systems", notInternetFacing, isOS)},
		requirement{"ISM-1902", 3, 3, "Other operating system vulnerabilities on workstations and other servers are patched within one month.", checkPatched(30*day, anyFlaw, "other operating systems", notInternetFacing, isOS)},
		requirement{"ISM-1879", 3, 3, "Critical or exploited driver vulnerabilities are patched within 48 hours.", nil},
		requirement{"ISM-1697", 3, 3, "Other driver vulnerabilities are patched within one month.", nil},
		requirement{"ISM-1903", 3, 3, "Critical or exploited firmware vulnerabilities are patched within 48 hours.", nil},
		requirement{"ISM-1904", 3, 3, "Other firmware vulnerabilities are patched within one month.", nil},
		requirement{"ISM-1407", 3, 3, "The latest or previous release of each operating system is used.", nil},
	)},
	{"P7", "Multi-Factor Authentication", with(centralLogging,
		requirement{"ISM-1504", 1, 3, "Staff use multi-factor authentication for the organisation's own online services that hold sensitive data.", checkMFAEnforced},
		requirement{"ISM-1679", 1, 3, "Staff use multi-factor authentication for third-party online services that hold sensitive data.", nil},
		requirement{"ISM-1680", 1, 3, "Staff use multi-factor authentication, where offered, for third-party online services that hold other data.", nil},
		requirement{"ISM-1892", 1, 3, "Staff use multi-factor authentication for the organisation's own customer services that hold sensitive customer data.", nil},
		requirement{"ISM-1893", 1, 3, "Staff use multi-factor authentication for third-party customer services that hold sensitive customer data.", nil},
		requirement{"ISM-1681", 1, 3, "Customers use multi-factor authentication for online services that hold sensitive customer data.", nil},
		requirement{"ISM-1401", 1, 3, "Multi-factor authentication combines something people have with something they know or are.", nil},
		requirement{"ISM-1173", 2, 3, "Privileged users use multi-factor authentication to sign in to systems.", nil},
		requirement{"ISM-0974", 2, 3, "Unprivileged users use multi-factor authentication to sign in to systems.", nil},
		requirement{"ISM-1872", 2, 3, "Multi-factor authentication for staff using online services is phishing-resistant.", checkPhishingResistant},
		requirement{"ISM-1873", 2, 2, "Customers are offered a phishing-resistant option.", nil},
		requirement{"ISM-1682", 2, 3, "Multi-factor authentication for signing in to systems is phishing-resistant.", nil},
		requirement{"ISM-1683", 2, 3, "Successful and failed multi-factor authentication events are logged centrally.", nil},
		requirement{"ISM-1505", 3, 3, "Multi-factor authentication is used for data repositories.", nil},
		requirement{"ISM-1874", 3, 3, "Multi-factor authentication for customers is phishing-resistant.", nil},
		requirement{"ISM-1894", 3, 3, "Multi-factor authentication for data repositories is phishing-resistant.", nil},
	)},
	{"P8", "Regular Backups", []requirement{
		{"ISM-1511", 1, 3, "Data, applications and settings are backed up as often, and kept as long, as business continuity requires.", nil},
		{"ISM-1810", 1, 3, "Backups can be restored to a common point in time.", nil},
		{"ISM-1811", 1, 3, "Backups are kept securely and resiliently.", nil},
		{"ISM-1515", 1, 3, "Restoring from backup is tested as part of disaster recovery exercises.", nil},
		{"ISM-1812", 1, 3, "Unprivileged accounts cannot access other accounts' backups.", nil},
		{"ISM-1814", 1, 3, "Unprivileged accounts cannot change or delete backups.", nil},
		{"ISM-1705", 2, 3, "Privileged accounts, other than backup administrators, cannot access other accounts' backups.", nil},
		{"ISM-1707", 2, 3, "Privileged accounts, other than backup administrators, cannot change or delete backups.", nil},
		{"ISM-1813", 3, 3, "Unprivileged accounts cannot access their own backups.", nil},
		{"ISM-1706", 3, 3, "Privileged accounts, other than backup administrators, cannot access their own backups.", nil},
		{"ISM-1708", 3, 3, "Backup administrators cannot change or delete backups during their retention period.", nil},
	}},
}
