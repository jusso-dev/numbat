package lifecycle

import (
	"testing"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestCheck(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		os, name, version string
		on, replace       string
	}{
		{"windows", "Python 3.9.13 (64-bit)", "3.9.13150.0", "2025-10-31", "Python 3.14"},
		{"windows", "Python 3.13.1 (64-bit)", "3.13.1150.0", "", ""},
		{"windows", "Python Launcher", "3.9.7427.0", "", ""},
		{"windows", "Node.js", "18.20.4", "2025-04-30", "Node.js 24"},
		{"windows", "Microsoft Windows Desktop Runtime - 6.0.36 (x64)", "6.0.36.34217", "2024-11-12", ".NET 10"},
		{"windows", "Microsoft ASP.NET Core 8.0.11 - Shared Framework (x64)", "8.0.11.24521", "2026-11-10", ".NET 10"},
		{"windows", "Microsoft .NET SDK 10.0.100 (x64)", "10.0.100", "", ""},
		{"windows", "Microsoft .NET Framework 4.8 SDK", "4.8.03928", "", ""},
		{"windows", "Microsoft SQL Server 2016 (64-bit)", "", "2026-07-14", "SQL Server 2022"},
		{"windows", "Microsoft SQL Server 2008 R2 (64-bit)", "", "2019-07-09", "SQL Server 2022"},
		{"windows", "Microsoft SQL Server 2012 Native Client ", "11.0.2100.60", "", ""},
		{"windows", "Microsoft Office Professional Plus 2016 - en-us", "16.0.4266.1001", "2025-10-14", "Microsoft 365 Apps or Office LTSC 2024"},
		{"windows", "Microsoft Office LTSC Professional Plus 2024 - en-us", "16.0.17932.20162", "", ""},
		{"windows", "Microsoft Office Proofing Tools 2016 - English", "16.0.4266.1001", "", ""},
		{"windows", "Microsoft 365 Apps for enterprise - en-us", "16.0.18227.20162", "", ""},
		{"windows", "Apache Tomcat 8.5 Tomcat8 (remove only)", "8.5.100", "2024-03-31", "Tomcat 11"},
		{"windows", "Apache Tomcat 10.1 Tomcat10 (remove only)", "10.1.34", "", ""},
		{"windows", "PostgreSQL 9.6 ", "9.6", "2021-11-11", "PostgreSQL 18"},
		{"windows", "PostgreSQL 13 ", "13.4-1", "2025-11-13", "PostgreSQL 18"},
		{"windows", "OpenSSL 1.1.1w (64-bit)", "1.1.1w", "2023-09-11", "OpenSSL 3.5"},
		{"windows", "OpenSSL 3.5.4 Light (64-bit)", "3.5.4", "", ""},
		{"windows", "PowerShell 7-x64", "7.4.6.0", "2026-11-10", "PowerShell 7.6"},
		{"windows", "Adobe Reader XI (11.0.23)", "11.0.23", "2017-10-15", "a current Adobe Acrobat or Acrobat Reader"},
		{"windows", "Adobe Acrobat (64-bit)", "24.005.20307", "", ""},
		{"windows", "Microsoft Teams", "1.6.00.4472", "2024-07-01", "the new Microsoft Teams"},
		{"windows", "Microsoft Teams", "24295.605.3225.8804", "", ""},
		{"windows", "Java 8 Update 431 (64-bit)", "8.0.4310.10", "", ""},
		{"windows", "Adobe Flash Player 32 NPAPI", "32.0.0.465", "2020-12-31", ""},
		{"windows", "Microsoft Silverlight", "5.1.50918.0", "2021-10-12", ""},
		// Linux distributions support these themselves, for as long as they support the release.
		{"linux", "python3.8", "3.8.10-0ubuntu1~20.04.12", "", ""},
		{"linux", "linux-image-5.19.0-50-generic", "5.19.0-50.50", "2023-07-27", "the current Ubuntu kernel"},
		{"linux", "linux-image-6.8.0-45-generic", "6.8.0-45.45", "", ""},
		{"linux", "linux-image-6.1.0-18-amd64", "6.1.76-1", "", ""}, // Debian's, which is a long-term one
		{"linux", "postgresql-12", "12.20-0ubuntu0.20.04.1", "", ""},
	} {
		got := protocol.SoftwareItem{SupportEnd: Check(tc.os, tc.name, tc.version, now)}
		if end := got.Support(); end.SupportEnded != tc.on || end.ReplaceWith != tc.replace {
			t.Errorf("%s %s: got %+v, want %s and %q", tc.name, tc.version, end, tc.on, tc.replace)
		}
	}
	// Support ends when the day is over, without anything being reported again.
	last := time.Date(2026, 11, 10, 9, 0, 0, 0, time.UTC)
	if Check("windows", "PowerShell 7-x64", "7.4.6.0", last) != nil {
		t.Error("it is still supported on its last day")
	}
	if Check("windows", "PowerShell 7-x64", "7.4.6.0", last.Add(24*time.Hour)) == nil {
		t.Error("it is not supported the day after")
	}
}

func TestDatesAreDates(t *testing.T) {
	for _, f := range families {
		dates := []string{f.all}
		for _, on := range f.ends {
			dates = append(dates, on)
		}
		for _, on := range dates {
			if on == "" && f.ends != nil {
				continue
			}
			if _, err := time.Parse(time.DateOnly, on); err != nil {
				t.Errorf("%s: %v", f.name, err)
			}
		}
	}
}
