// Package kqlcheck keeps the queries that Numbat writes for Microsoft Defender and Sentinel to tables and columns that
// exist there. Only tests use it. It is not a parser: it finds names that nothing explains.
package kqlcheck

import (
	"regexp"
	"slices"
	"strings"
)

// columns are Microsoft's, from https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-schema-tables and
// https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables-index. Only the ones that a query may need are
// listed. The columns of AzureDiagnostics depend on the service, so queries have to use column_ifexists for those.
var columns = map[string]string{
	"AADServicePrincipalSignInLogs":            "TimeGenerated ServicePrincipalName AppId IPAddress ResourceDisplayName ResultType",
	"AppServiceHTTPLogs":                       "TimeGenerated CIp CsMethod CsUriStem ScStatus CsHost",
	"AuditLogs":                                "TimeGenerated OperationName InitiatedBy TargetResources Result",
	"AzureActivity":                            "TimeGenerated OperationNameValue ActivityStatusValue Caller CallerIpAddress ResourceGroup SubscriptionId CategoryValue",
	"AzureDiagnostics":                         "TimeGenerated Category ResourceType",
	"DeviceEvents":                             "Timestamp DeviceId DeviceName ActionType FileName ProcessCommandLine AccountName RemoteUrl RemoteIP InitiatingProcessAccountName InitiatingProcessFileName InitiatingProcessCommandLine",
	"DeviceInfo":                               "Timestamp DeviceId DeviceName OSPlatform OSVersion SensorHealthState",
	"DeviceLogonEvents":                        "Timestamp DeviceId DeviceName ActionType LogonType AccountName AccountDomain RemoteIP RemoteDeviceName",
	"DeviceNetworkEvents":                      "Timestamp DeviceId DeviceName ActionType RemoteIP RemoteIPType RemotePort RemoteUrl LocalPort InitiatingProcessFileName InitiatingProcessCommandLine InitiatingProcessAccountName",
	"DeviceProcessEvents":                      "Timestamp DeviceId DeviceName ActionType FileName ProcessCommandLine AccountName InitiatingProcessAccountName InitiatingProcessFileName InitiatingProcessCommandLine",
	"DeviceTvmSecureConfigurationAssessment":   "DeviceId DeviceName OSPlatform Timestamp ConfigurationId ConfigurationCategory IsCompliant IsApplicable Context",
	"DeviceTvmSecureConfigurationAssessmentKB": "ConfigurationId ConfigurationName ConfigurationDescription ConfigurationCategory",
	"DeviceTvmSoftwareVulnerabilities":         "DeviceId DeviceName OSPlatform OSVersion SoftwareVendor SoftwareName SoftwareVersion CveId VulnerabilitySeverityLevel",
	"DeviceTvmSoftwareVulnerabilitiesKB":       "CveId CvssScore IsExploitAvailable VulnerabilitySeverityLevel",
	"OfficeActivity":                           "TimeGenerated Operation UserId ClientIP OfficeWorkload Site_Url SourceFileName OfficeObjectId",
	"SigninLogs":                               "TimeGenerated UserPrincipalName AppDisplayName ClientAppUsed IPAddress Location ResultType AuthenticationRequirement AuthenticationDetails AuthenticationProtocol ConditionalAccessStatus DeviceDetail RiskLevelDuringSignIn",
}

var (
	text    = regexp.MustCompile(`"[^"\n]*"`)
	comment = regexp.MustCompile(`(?m)^\s*//.*$`)
	defined = regexp.MustCompile(`(?:let\s+|[,\n(]\s*|\|\s*(?:extend|summarize|project)\s+)([A-Z]\w*)\s*=[^=~]`)
	name    = regexp.MustCompile(`\.?\b[A-Z]\w+`)
	exact   = regexp.MustCompile(`DeviceName\s*(?:=~|==)\s*"([^"]*)"(?:\s*or DeviceName startswith "([^"]*)")?`)
)

// Problems lists what is wrong with a query.
func Problems(query string) []string {
	var out []string
	// Defender knows a computer by its full name, so its short name alone finds nothing in a domain.
	for _, m := range exact.FindAllStringSubmatch(query, -1) {
		if m[2] != m[1]+"." {
			out = append(out, "it looks for a computer by its short name only")
		}
	}
	plain := text.ReplaceAllString(comment.ReplaceAllString(query, ""), `""`)
	var known []string
	for table, list := range columns {
		if regexp.MustCompile(`\b` + table + `\b`).MatchString(plain) {
			known = append(append(known, table), strings.Fields(list)...)
		}
	}
	if len(known) == 0 {
		return append(out, "it reads no table that is known here")
	}
	for _, m := range defined.FindAllStringSubmatch(plain, -1) {
		known = append(known, m[1])
	}
	for _, n := range name.FindAllString(plain, -1) {
		if !strings.HasPrefix(n, ".") && !slices.Contains(known, n) {
			out = append(out, "none of its tables has "+n)
		}
	}
	return out
}
