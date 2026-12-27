package compliance

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func result(t *testing.T, ms []EssentialEightStrategyScore, control string) RequirementResult {
	t.Helper()
	for _, m := range ms {
		for _, r := range m.Requirements {
			if r.Control == control {
				return r
			}
		}
	}
	t.Fatalf("no requirement %s", control)
	return RequirementResult{}
}

// A server that has just been installed knows nothing, so it must not claim anything.
func TestAnEmptyEstateClaimsNothing(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	posture, err := NewEngine(st, vuln.NewEngine(st), m365.NewConnector(st, m365.GraphConfig{}), audit.NewLogger(st.DB())).Evaluate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, fw := range posture.Frameworks {
		for _, c := range fw.Controls {
			// Numbat's own audit log is the one thing it can vouch for on day one.
			if c.Status == StatusPass && c.ControlID != "A.8.15" {
				t.Errorf("%s %s passed with no endpoints, no scans and no Microsoft 365: %s", fw.Name, c.ControlID, c.Evidence)
			}
		}
	}
	for _, s := range posture.EssentialEightMatrix {
		if s.ML1Met {
			t.Errorf("%s reached ML1 with no evidence", s.Name)
		}
	}
}

func TestCatalogueIsWellFormed(t *testing.T) {
	if len(essentialEight) != 8 {
		t.Fatalf("expected 8 strategies, got %d", len(essentialEight))
	}
	for _, s := range essentialEight {
		seen, atLevelOne := map[string]bool{}, 0
		for _, r := range s.Requirements {
			if seen[r.Control] || r.From < 1 || r.To > 3 || r.From > r.To || r.Statement == "" {
				t.Errorf("%s: bad requirement %+v", s.Code, r.Control)
			}
			seen[r.Control] = true
			if r.From == 1 {
				atLevelOne++
			}
		}
		if atLevelOne < 3 {
			t.Errorf("%s has only %d ML1 requirements", s.Name, atLevelOne)
		}
	}
}

func estate(now time.Time) *facts {
	return &facts{
		now: now, advisories: 60, feedUpdated: now,
		devices: []device{
			{Hostname: "WEB-01", OS: "windows", InternetFacing: true, LastSeenAt: now, SecurityPosture: protocol.SecurityPosture{OSSupported: true, OfficeMacrosRestricted: true}},
			{Hostname: "LT-01", OS: "windows", LastSeenAt: now, SecurityPosture: protocol.SecurityPosture{OSSupported: true, OfficeMacrosRestricted: true}},
			{Hostname: "MAC-01", OS: "darwin", LastSeenAt: now, SecurityPosture: protocol.SecurityPosture{OSSupported: true}},
		},
	}
}

func TestPatchDeadlinesFollowTheMaturityModel(t *testing.T) {
	now := time.Now().UTC()
	cases := []struct {
		name string
		gap  gap
		fail []string // controls that must fail
		pass []string
	}{
		{"exploited flaw on a web server, three days old",
			gap{host: "WEB-01", software: "Langflow", age: 3 * day, urgent: true, internetFacing: true},
			[]string{"ISM-1876"}, []string{"ISM-1690", "ISM-1691", "ISM-1693"}},
		{"ordinary browser flaw on a laptop, ten days old",
			gap{host: "LT-01", software: "Google Chrome", age: 10 * day},
			nil, []string{"ISM-1876", "ISM-1691", "ISM-1692", "ISM-1901"}},
		{"critical browser flaw on a laptop, ten days old: an ML3 gap only",
			gap{host: "LT-01", software: "Google Chrome", age: 10 * day, urgent: true},
			[]string{"ISM-1692"}, []string{"ISM-1876", "ISM-1691"}},
		{"7-Zip on a laptop, twenty days old: other software has a month",
			gap{host: "LT-01", software: "7-Zip", age: 20 * day},
			nil, []string{"ISM-1691", "ISM-1693"}},
		{"7-Zip on a laptop, forty days old",
			gap{host: "LT-01", software: "7-Zip", age: 40 * day},
			[]string{"ISM-1693"}, []string{"ISM-1691"}},
		{"workstation operating system, twenty days old",
			gap{host: "LT-01", software: "Windows 11", age: 20 * day, urgent: true, os: true},
			[]string{"ISM-1696"}, []string{"ISM-1695", "ISM-1877"}},
	}
	for _, c := range cases {
		f := estate(now)
		f.gaps = []gap{c.gap}
		ms, _ := assessEssentialEight(f, nil)
		for _, id := range c.fail {
			if r := result(t, ms, id); r.Status != StatusFail || !strings.Contains(r.Evidence, c.gap.host) {
				t.Errorf("%s: %s should fail and name the endpoint, got %s: %s", c.name, id, r.Status, r.Evidence)
			}
		}
		for _, id := range c.pass {
			if r := result(t, ms, id); r.Status != StatusPass {
				t.Errorf("%s: %s should pass, got %s: %s", c.name, id, r.Status, r.Evidence)
			}
		}
	}
}

func TestAttestationsFillGapsButNeverHideThem(t *testing.T) {
	now := time.Now().UTC()
	f := estate(now)
	attest := func(outcome string, age, valid int, controls ...string) map[string]store.Attestation {
		out := map[string]store.Attestation{}
		at := now.AddDate(0, 0, -age)
		for _, c := range controls {
			out[c] = store.Attestation{Control: c, Outcome: outcome, Statement: "checked", AttestedBy: "a@example.gov.au", CreatedAt: at, ExpiresAt: at.AddDate(0, 0, valid)}
		}
		return out
	}
	backups := []string{"ISM-1511", "ISM-1810", "ISM-1811", "ISM-1515", "ISM-1812", "ISM-1814"}
	level := func(atts map[string]store.Attestation, code string) string {
		ms, _ := assessEssentialEight(f, atts)
		for _, m := range ms {
			if m.Code == code {
				return m.AchievedML
			}
		}
		return ""
	}

	if got := level(nil, "P8"); got != maturityUnconfirmed {
		t.Errorf("backups with no evidence scored %s", got)
	}
	if got := level(attest(store.AttestedMet, 1, 365, backups...), "P8"); got != "ML1" {
		t.Errorf("fully attested ML1 backups scored %s", got)
	}
	if got := level(attest(store.AttestedMet, 1, 365, backups[1:]...), "P8"); got != maturityUnconfirmed {
		t.Errorf("one missing requirement still gave %s", got)
	}
	if got := level(attest(store.AttestedMet, 400, 365, backups...), "P8"); got != maturityUnconfirmed {
		t.Errorf("expired attestations still gave %s", got)
	}
	if got := level(attest(store.AttestedNotMet, 1, 365, backups[0]), "P8"); got != "ML0" {
		t.Errorf("a requirement recorded as not met gave %s", got)
	}

	// Someone attests that macros are blocked, but an endpoint shows that they are not.
	f.devices[1].SecurityPosture.OfficeMacrosRestricted = false
	ms, _ := assessEssentialEight(f, attest(store.AttestedMet, 1, 365, "ISM-1488"))
	if r := result(t, ms, "ISM-1488"); r.Status != StatusFail || r.Attestation == nil || !strings.Contains(r.Evidence, "live evidence takes priority") {
		t.Errorf("an attestation hid live evidence: %+v", r)
	}
}

func TestOverallMaturityIsTheWeakestStrategy(t *testing.T) {
	score := func(levels ...string) string {
		var ms []EssentialEightStrategyScore
		for _, l := range levels {
			ms = append(ms, EssentialEightStrategyScore{AchievedML: l})
		}
		return overallMaturity(ms)
	}
	for want, got := range map[string]string{
		"ML1":               score("ML3", "ML1", "ML2"),
		"ML0":               score("ML3", "ML0", maturityUnconfirmed),
		maturityUnconfirmed: score("ML3", "ML2", maturityUnconfirmed),
	} {
		if got != want {
			t.Errorf("overall maturity: got %s, want %s", got, want)
		}
	}
}

func TestClosedExposuresAndMacsDoNotCountAgainstTheEstate(t *testing.T) {
	now := time.Now().UTC()
	f := estate(now)
	scan := func(ageDays int, findings ...store.ScanFinding) store.ScanRun {
		return store.ScanRun{ScanType: "external", Target: "example.gov.au", CompletedAt: now.AddDate(0, 0, -ageDays), Findings: findings}
	}
	rdp := store.ScanFinding{Host: "example.gov.au", Port: 3389}
	f.scans = []store.ScanRun{scan(10, rdp), scan(1)}
	if a := perimeter(f); a.Status != StatusPass {
		t.Errorf("RDP that was closed ten days ago still fails: %s", a.Evidence)
	}
	f.scans = []store.ScanRun{scan(1, rdp)}
	if a := perimeter(f); a.Status != StatusFail {
		t.Errorf("open RDP was accepted: %s", a.Evidence)
	}
	f.scans = []store.ScanRun{scan(45)}
	if a := perimeter(f); a.Status != StatusNotAssessed {
		t.Errorf("a 45-day-old scan was used as evidence: %s", a.Status)
	}
	// The Mac has no Windows macro policy to set, so it is not part of the count.
	if r := checkWindows(protocol.SectionOffice, "x", func(d *device) bool { return d.SecurityPosture.OfficeMacrosRestricted })(f); r.Status != StatusPass || !strings.Contains(r.Evidence, "2 of 2") {
		t.Errorf("Windows checks included other systems: %s", r.Evidence)
	}
}

func TestMFAIsOnlyMetWhenNothingSlipsPast(t *testing.T) {
	check := func(change func(*m365.ConditionalAccessSummary)) assessment {
		snap := &m365.Snapshot{Coverage: map[string]m365.AreaStatus{m365.AreaConditionalAccess: {Status: m365.AreaOK}}}
		snap.ConditionalAccess = m365.ConditionalAccessSummary{AllUsersMFAEnforced: true, LegacyAuthBlocked: true}
		change(&snap.ConditionalAccess)
		return checkMFAEnforced(&facts{m365: snap})
	}
	for name, tt := range map[string]struct {
		change func(*m365.ConditionalAccessSummary)
		want   Status
		says   string
	}{
		"everyone": {func(*m365.ConditionalAccessSummary) {}, StatusPass, "for all users and all cloud apps"},
		"except the office": {func(ca *m365.ConditionalAccessSummary) {
			ca.AllUsersMFAEnforced, ca.EveryoneMFA.LeavesOut = false, []string{"trusted locations", "6 people"}
		}, StatusPartial, "it leaves out trusted locations and 6 people."},
		"except an app": {func(ca *m365.ConditionalAccessSummary) {
			ca.AllUsersMFAEnforced, ca.EveryoneMFA.ToJudge = false, []string{"1 app"}
		}, StatusNotAssessed, "except for 1 app."},
		"security defaults": {func(ca *m365.ConditionalAccessSummary) { ca.AllUsersMFAEnforced, ca.SecurityDefaults = false, true }, StatusPartial, "security defaults are on"},
		"old sign-in methods": {func(ca *m365.ConditionalAccessSummary) {
			ca.LegacyAuthBlocked, ca.LegacyAuth.LeavesOut = false, []string{"a group of 40 members"}
			ca.AllUsersMFAEnforced, ca.EveryoneMFA.ToJudge = false, []string{"guests"}
		}, StatusFail, "leaves out a group of 40 members."},
		"old sign-in methods in an unread group": {func(ca *m365.ConditionalAccessSummary) {
			ca.LegacyAuthBlocked, ca.LegacyAuth.ToJudge = false, []string{"1 group that Numbat cannot read"}
		}, StatusNotAssessed, "Legacy authentication is blocked, except for 1 group that Numbat cannot read."},
		"no policy": {func(ca *m365.ConditionalAccessSummary) { ca.AllUsersMFAEnforced = false }, StatusFail, "no enabled policy requires MFA"},
	} {
		if a := check(tt.change); a.Status != tt.want || !strings.Contains(a.Evidence, tt.says) {
			t.Errorf("%s: %+v", name, a)
		}
	}
}

// What Numbat cannot tell is left to somebody who can, and does not count as good.
func TestWhatNumbatCannotTellInMicrosoft365IsNotAPass(t *testing.T) {
	ok := m365.AreaStatus{Status: m365.AreaOK}
	snap := &m365.Snapshot{Coverage: map[string]m365.AreaStatus{m365.AreaConditionalAccess: ok, m365.AreaPrivilegedRoles: ok}}
	snap.ConditionalAccess.LegacyAuth.ToJudge = []string{"1 group that Numbat cannot read"}
	if a := legacyAuthBlocked(&facts{m365: snap}); a.Status != StatusNotAssessed || !strings.Contains(a.Evidence, "except for 1 group") {
		t.Errorf("%+v", a)
	}
	permanent := func(names ...string) {
		snap.PrivilegedIdentity.Assignments = nil
		for _, n := range names {
			snap.PrivilegedIdentity.Assignments = append(snap.PrivilegedIdentity.Assignments, m365.PrivilegedRoleAssignment{PrincipalName: n, RoleName: "Global Administrator", AssignmentType: "permanent", MaybeBreakGlass: true})
		}
	}
	for want, names := range map[Status][]string{StatusPass: {}, StatusNotAssessed: {"a", "b"}, StatusFail: {"a", "b", "c"}} {
		permanent(names...)
		if a := checkJustInTime(&facts{m365: snap}); a.Status != want || want == StatusFail && !strings.Contains(a.Evidence, "a, b, c. 2 of them may be for emergencies.") {
			t.Errorf("%v: %+v", names, a)
		}
	}
}

func TestAllOf(t *testing.T) {
	for want, n := range map[string]int{"The only endpoint runs": 1, "All 12 endpoints run": 12} {
		if got := allOf(n, "endpoint runs", "endpoints run"); got != want {
			t.Errorf("%d: %q, want %q", n, got, want)
		}
	}
}
