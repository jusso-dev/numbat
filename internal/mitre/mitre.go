// Package mitre has the names of the MITRE ATT&CK techniques that Numbat uses, as MITRE gives them.
//
// © The MITRE Corporation. ATT&CK is used with the permission of The MITRE Corporation:
// https://attack.mitre.org/resources/legal-and-branding/terms-of-use/
package mitre

// Version is the release of ATT&CK for Enterprise that these are from. Its data is at
// https://github.com/mitre-attack/attack-stix-data
const Version = "20"

// Technique is a way of doing something, and the tactics are what attackers want from it.
type Technique struct {
	Name    string
	Tactics []string
}

// Techniques are by their number.
var Techniques = map[string]Technique{
	"T1003":     {"OS Credential Dumping", []string{"Credential Access"}},
	"T1003.001": {"OS Credential Dumping: LSASS Memory", []string{"Credential Access"}},
	"T1005":     {"Data from Local System", []string{"Collection"}},
	"T1021":     {"Remote Services", []string{"Lateral Movement"}},
	"T1021.002": {"Remote Services: SMB/Windows Admin Shares", []string{"Lateral Movement"}},
	"T1021.004": {"Remote Services: SSH", []string{"Lateral Movement"}},
	"T1046":     {"Network Service Discovery", []string{"Discovery"}},
	"T1059":     {"Command and Scripting Interpreter", []string{"Execution"}},
	"T1068":     {"Exploitation for Privilege Escalation", []string{"Privilege Escalation"}},
	"T1070":     {"Indicator Removal", []string{"Stealth"}},
	"T1078":     {"Valid Accounts", []string{"Stealth", "Persistence", "Privilege Escalation", "Initial Access"}},
	"T1078.003": {"Valid Accounts: Local Accounts", []string{"Stealth", "Persistence", "Privilege Escalation", "Initial Access"}},
	"T1078.004": {"Valid Accounts: Cloud Accounts", []string{"Stealth", "Persistence", "Privilege Escalation", "Initial Access"}},
	"T1098":     {"Account Manipulation", []string{"Persistence", "Privilege Escalation"}},
	"T1098.001": {"Account Manipulation: Additional Cloud Credentials", []string{"Persistence", "Privilege Escalation"}},
	"T1110":     {"Brute Force", []string{"Credential Access"}},
	"T1111":     {"Multi-Factor Authentication Interception", []string{"Credential Access"}},
	"T1114.002": {"Email Collection: Remote Email Collection", []string{"Collection"}},
	"T1133":     {"External Remote Services", []string{"Persistence", "Initial Access"}},
	"T1189":     {"Drive-by Compromise", []string{"Initial Access"}},
	"T1190":     {"Exploit Public-Facing Application", []string{"Initial Access"}},
	"T1203":     {"Exploitation for Client Execution", []string{"Execution"}},
	"T1204.002": {"User Execution: Malicious File", []string{"Execution"}},
	"T1210":     {"Exploitation of Remote Services", []string{"Lateral Movement"}},
	"T1486":     {"Data Encrypted for Impact", []string{"Impact"}},
	"T1528":     {"Steal Application Access Token", []string{"Credential Access"}},
	"T1530":     {"Data from Cloud Storage", []string{"Collection"}},
	"T1539":     {"Steal Web Session Cookie", []string{"Credential Access"}},
	"T1542.003": {"Pre-OS Boot: Bootkit", []string{"Stealth", "Persistence"}},
	"T1543":     {"Create or Modify System Process", []string{"Persistence", "Privilege Escalation"}},
	"T1547.001": {"Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", []string{"Persistence", "Privilege Escalation"}},
	"T1548":     {"Abuse Elevation Control Mechanism", []string{"Privilege Escalation"}},
	"T1550.001": {"Use Alternate Authentication Material: Application Access Token", []string{"Lateral Movement"}},
	"T1550.002": {"Use Alternate Authentication Material: Pass the Hash", []string{"Lateral Movement"}},
	"T1550.004": {"Use Alternate Authentication Material: Web Session Cookie", []string{"Lateral Movement"}},
	"T1552":     {"Unsecured Credentials", []string{"Credential Access"}},
	"T1557":     {"Adversary-in-the-Middle", []string{"Credential Access", "Collection"}},
	"T1566":     {"Phishing", []string{"Initial Access"}},
	"T1566.001": {"Phishing: Spearphishing Attachment", []string{"Initial Access"}},
	"T1566.002": {"Phishing: Spearphishing Link", []string{"Initial Access"}},
	"T1595":     {"Active Scanning", []string{"Reconnaissance"}},
	"T1685":     {"Disable or Modify Tools", []string{"Defense Impairment"}},
	"T1686":     {"Disable or Modify System Firewall", []string{"Defense Impairment"}},
}
