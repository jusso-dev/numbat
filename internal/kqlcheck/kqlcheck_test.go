package kqlcheck

import (
	"strings"
	"testing"
)

func TestProblems(t *testing.T) {
	for query, want := range map[string]string{
		"DeviceInfo\n| where DeviceName =~ \"pc\" or DeviceName startswith \"pc.\"\n| summarize Last=max(Timestamp) by DeviceName\n| order by Last": "",
		"DeviceInfo\n| where DeviceName =~ \"pc\"":                                                  "it looks for a computer by its short name only",
		"DeviceTvmSoftwareVulnerabilities\n| summarize max(CvssScore) by CveId":                     "none of its tables has CvssScore",
		"// A comment about SomethingElse\nSigninLogs\n| where DeviceDetail.displayName has \"PC\"": "",
		"SomeTable\n| take 1": "it reads no table that is known here",
	} {
		if got := strings.Join(Problems(query), "; "); got != want {
			t.Errorf("%s\ngives %q, not %q", query, got, want)
		}
	}
}
