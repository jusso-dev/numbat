package vuln

import (
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestMicrosoftServersAndOfficeAreJudgedByTheirBranch(t *testing.T) {
	e, st, d := estate(t)
	outdated := protocol.SoftwareItem{Name: "Microsoft 365 Apps for enterprise - en-us", Version: "16.0.20430.20200"}
	german := protocol.SoftwareItem{Name: "Microsoft 365 Apps for enterprise - de-de", Version: "16.0.20430.20200"}
	sql := protocol.SoftwareItem{Name: "Microsoft SQL Server 2022 (64-bit)", Version: "16.0.4085.2"}
	enrol(t, st, "pc", "windows", "Microsoft Windows 11 Enterprise", "26100.9974", outdated, german)
	enrol(t, st, "db", "windows", "Windows Server 2022 Standard", "20348.5870", sql, protocol.SoftwareItem{Name: "Microsoft Exchange Server Subscription Edition"})

	unchecked := func(want int) {
		t.Helper()
		if n, err := e.OfficeUnchecked(t.Context()); err != nil || n != want {
			t.Errorf("%v: %d endpoints with Office are said to be unchecked, not %d", err, n, want)
		}
	}
	unchecked(1)

	with := *d
	with.Advisories = append(with.Advisories, feeds.Advisory{CVE: "CVE-2026-5000", Title: "Excel", CVSS: 7.8, Published: "2026-12-08", Source: "Microsoft"}, feeds.Advisory{CVE: "CVE-2026-5011", Title: "SQL Server", CVSS: 8.8, Published: "2026-12-08", Source: "Microsoft"})
	with.Affected = append(with.Affected,
		feeds.Affected{CVE: "CVE-2026-5000", Product: feeds.Office365, Before: "16.0.20430.20332", Platform: "windows"},
		feeds.Affected{CVE: "CVE-2026-5000", Product: feeds.Office365, From: "16.0.20431", Before: "16.0.20527.20278", Platform: "windows"},
		feeds.Affected{CVE: "CVE-2026-5011", Product: "sql_server_2022", Before: "16.0.1230.4", Platform: "windows"},
		feeds.Affected{CVE: "CVE-2026-5011", Product: "sql_server_2022", From: "16.0.4000", Before: "16.0.4335.5", Platform: "windows"},
		feeds.Affected{CVE: "CVE-2026-5011", Product: "exchange_se", Before: "15.02.2562.058", Platform: "windows"})
	install := func(data feeds.Dataset) {
		t.Helper()
		data.GeneratedAt = time.Now().UTC()
		if err := e.install(t.Context(), &data, feedModeImported); err != nil {
			t.Fatal(err)
		}
	}
	install(with)
	unchecked(0)
	office := func() {
		t.Helper()
		fs := findings(t, e, st, "pc")
		if len(fs) != 1 || fs[0].FixedVersion != "16.0.20430.20332" || !strings.Contains(fs[0].RemediationHint, "Office updates itself") {
			t.Fatalf("one flaw, fixed in its own channel, whatever its languages: %+v", fs)
		}
	}
	office()
	fs := findings(t, e, st, "db")
	if len(fs) != 1 || fs[0].FixedVersion != "16.0.4335.5" || !strings.Contains(fs[0].RemediationHint, "on every instance") {
		t.Errorf("an Exchange server of an unknown version cannot be judged, and SQL Server can: %+v", fs)
	}

	// A new version of the server comes without Office. What it had downloaded about that is still true.
	d.Sources = []feeds.Source{{Name: "Microsoft 365 Apps release notes", Omitted: true}}
	install(*d)
	unchecked(0)
	office()
	if fs := findings(t, e, st, "db"); len(fs) != 0 {
		t.Errorf("the new data has nothing about SQL Server any more, and that was not on purpose: %+v", fs)
	}
}
