package compliance

import (
	"encoding/csv"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/essentials"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestDemoAssessmentFollowsASDsRules(t *testing.T) {
	fw := essentials.Current()
	different := 0
	for _, r := range DemoEssentials(time.Now()) {
		a, ok := fw.Action(r.Action)
		if !ok || a.FromStatements(r.Statements) != r.Rating {
			t.Errorf("%s in %s is rated %s, and its statements %v give %q", r.Action, r.Domain, r.Rating, r.Statements, a.FromStatements(r.Statements))
		}
		if r.Rating != store.RatedFullyEffective {
			different++
		}
	}
	if different != 9 {
		t.Errorf("%d findings are in a domain that they apply to, not all 9", different)
	}
}

func TestEvidenceComesFromTheControlsASDLists(t *testing.T) {
	posture := &PostureSummary{
		EssentialEightMatrix: []EssentialEightStrategyScore{{Requirements: []RequirementResult{
			{Control: "ISM-1694", Statement: "Patched within two weeks", Status: StatusFail, Evidence: "2 of 4 are late"},
			{Control: "ISM-1876", Statement: "Patched within 48 hours", Status: StatusPass, Evidence: "All are on time"},
			{Control: "ISM-1690", Statement: "Nobody knows", Status: StatusNotAssessed, Evidence: "No evidence"},
		}}},
		Frameworks: []FrameworkScore{{FrameworkID: ismID, Controls: []ControlEvidence{{ControlID: "ISM-9999", Status: StatusFail}}}},
	}
	fw := essentials.Current()
	view := &EssentialsView{Framework: fw, Evidence: listedControls(fw, posture)}
	if len(view.Evidence) != 2 {
		t.Errorf("only controls that ASD lists, and that something is known about, belong here: %+v", view.Evidence)
	}
	a, _ := fw.Action("IT.PRO-06.2")
	if got := strings.Join(view.listedFor(a), ", "); got != "ISM-1694 not met, ISM-1876 met" {
		t.Error(got)
	}
	if other, _ := fw.Action("IT.GOV-01.1"); len(view.listedFor(other)) != 0 {
		t.Error("patching says nothing about who is accountable")
	}
}

func TestEssentialsCSVHasEveryActionInEveryDomain(t *testing.T) {
	now := time.Now()
	fw := essentials.Current()
	ratings := []store.EssentialsRating{{
		Action: "IT.PRO-06.2", Domain: "user-devices", Rating: store.RatedPartiallyEffective, Statements: []string{"NE-1"}, Reason: "=HYPERLINK(1) is late",
		AssessedBy: "assessor@example.gov.au", CreatedAt: now, ExpiresAt: now.AddDate(0, 3, 0),
	}}
	view := &EssentialsView{Framework: fw, Assessment: essentials.Assess(fw, ratings, now)}
	data, err := RenderEssentialsCSV(view, "Example")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(data))).ReadAll()
	if err != nil || len(rows) != 213 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	rated := 0
	for _, row := range rows[1:] {
		if row[10] == "Not assessed" {
			continue
		}
		rated++
		if row[3] != "User devices" || row[2] != "3" || row[10] != "Partially effective" || row[12] != "Not effective" || row[13] != "'=HYPERLINK(1) is late" {
			t.Errorf("%q", row)
		}
	}
	if rated != 1 {
		t.Errorf("%d rows have a rating", rated)
	}
	if gaps := view.Gaps(); len(gaps) != 1 || gaps[0].Principle != "Vulnerability management" || gaps[0].Domain != "User devices" {
		t.Errorf("%+v", gaps)
	}
}

// The number is in docs/compliance.md.
func TestHowManyActionsNumbatHasEvidenceFor(t *testing.T) {
	known := EssentialEightControls()
	for _, c := range ismFramework(&facts{}, nil).Controls {
		known[c.ControlID] = c.Title
	}
	n := 0
	for _, p := range essentials.Current().Principles {
		for _, a := range p.Actions {
			if slices.ContainsFunc(a.References, func(r essentials.Reference) bool {
				return slices.ContainsFunc(r.Controls, func(c string) bool { return known[c] != "" })
			}) {
				n++
			}
		}
	}
	docs, err := os.ReadFile("../../docs/compliance.md")
	if err != nil || !strings.Contains(string(docs), fmt.Sprintf("something to check for %d of the 58 actions", n)) {
		t.Errorf("docs/compliance.md should say %d (%v)", n, err)
	}
}

func TestEachDomainIsJudgedByItsOwnEndpoints(t *testing.T) {
	now := time.Now()
	pc := func(host string, admins int, domains ...string) device {
		d := device{ID: host, Hostname: host, OS: "windows", OSName: "Windows 11 Enterprise", OSVersion: "25H2", OSBuild: "26200", LastSeenAt: now, Domains: domains, SecurityPosture: protocol.SecurityPosture{
			FirewallEnabled: true, DiskEncrypted: true, AVEnabled: true, AVRealtimeProtection: true, AVSignaturesUpToDate: true, SMBv1Disabled: true, HardeningReported: true, AppControl: "enforced",
		}}
		for range admins {
			d.LocalAdmins = append(d.LocalAdmins, "a")
		}
		return d
	}
	server := pc("SRV", 1, "identity-services", "boundary-services")
	server.OSName, server.OSBuild, server.SecurityPosture.FirewallEnabled = "Windows Server 2022", "20348", false
	mac := pc("MAC", 1, "user-devices")
	mac.OS, mac.OSName, mac.OSVersion, mac.OSBuild = "darwin", "macOS Tahoe", "26.2", ""
	old := pc("OLD", 1, "privileged-environments")
	old.OSName, old.OSVersion, old.OSBuild = "Windows Server 2012 R2 Standard", "6.3", "9600"
	old.SecurityPosture.FailedSections = []string{protocol.SectionFirewall}
	f := &facts{now: now, advisories: 10, accepted: map[string]int{"OLD": 1, "NOWHERE": 299}, devices: []device{pc("PC", 5, "user-devices"), server, mac, old, pc("NOWHERE", 9)}, gaps: []gap{{host: "SRV", age: 30 * day}, {host: "NOWHERE", age: 30 * day, urgent: true}}}
	got := domainEvidence(f)

	hosts := func(domain string) (out []string) {
		for _, e := range got[domain].Endpoints {
			out = append(out, e.Hostname)
		}
		return out
	}
	if !slices.Equal(hosts("user-devices"), []string{"PC", "MAC"}) || !slices.Equal(hosts("identity-services"), []string{"SRV"}) || len(got["business-systems"].Endpoints) != 0 || len(got["business-systems"].Findings) != 0 {
		t.Errorf("%+v", got)
	}
	if _, there := got["governance-and-culture"]; there {
		t.Error("no endpoint can be in a domain that is about people")
	}
	find := func(domain, action string) string {
		var out []string
		for _, r := range got[domain].Findings[action] {
			out = append(out, string(r.Status)+": "+r.Evidence)
		}
		return strings.Join(out, "\n")
	}
	for _, tt := range []struct{ domain, action, want, not string }{
		{"user-devices", "IT.PRO-06.2", "pass: No known flaw", "SRV"},
		{"identity-services", "IT.PRO-06.2", "fail: 1 known flaw in software and operating systems with a fix out for more than 14 days: SRV.", "NOWHERE"},
		{"user-devices", "IT.PRO-12.3", "Not met on PC.", "NOWHERE"},
		{"user-devices", "IT.PRO-18.2", "pass: 2 of 2 endpoints have their host firewall on.", "SRV"},
		{"boundary-services", "IT.PRO-18.2", "fail: 0 of 1 endpoints", "PC"},
		{"user-devices", "IT.PRO-07.1", "1 of 1 endpoints enforce application control", "MAC"},
		{"privileged-environments", "IT.PRO-07.1", "fail: 1 endpoint runs a release that is no longer supported by the vendor: OLD", "PC"},
		{"privileged-environments", "IT.PRO-18.2", "Numbat cannot tell whether all endpoints have their host firewall on. It could not read that on OLD.", "PC"},
		{"privileged-environments", "IT.PRO-06.2", "1 risk-accepted finding is left out.", "300"},
	} {
		if text := find(tt.domain, tt.action); !strings.Contains(text, tt.want) || strings.Contains(text, tt.not) {
			t.Errorf("%s in %s:\n%s", tt.action, tt.domain, text)
		}
	}
	fw := essentials.Current()
	for action := range domainChecks {
		if _, ok := fw.Action(action); !ok {
			t.Errorf("%s is not an action", action)
		}
	}
}

func TestARatingThatIsDueForReviewStaysInTheReport(t *testing.T) {
	now := time.Now()
	rate := func(action, rating string, until time.Time) store.EssentialsRating {
		return store.EssentialsRating{Action: action, Domain: "user-devices", Rating: rating, Reason: "Two laptops were late.", AssessedBy: "a@example.gov.au", CreatedAt: now.AddDate(0, -4, 0), ExpiresAt: until}
	}
	fw := essentials.Current()
	view := &EssentialsView{Framework: fw, Assessment: essentials.Assess(fw, []store.EssentialsRating{
		rate("IT.PRO-06.2", store.RatedNotEffective, now.AddDate(0, -1, 0)),
		rate("IT.PRO-06.1", store.RatedFullyEffective, now.AddDate(0, -1, 0)),
	}, now)}
	if done, _ := view.Assessment.Assessed(); done != 0 || !view.Started() || view.overdue() != 2 {
		t.Errorf("%d count, started %v, %d overdue", done, view.Started(), view.overdue())
	}
	gaps := view.Gaps()
	if len(gaps) != 2 || gaps[1].Rating != reviewOverdue || !strings.Contains(gaps[1].Reason, "It was rated not effective, and that was due for review on ") || !strings.HasSuffix(gaps[1].Reason, "Two laptops were late.") {
		t.Errorf("%+v", gaps)
	}
	b := &ReportBundle{Essentials: view, EstateHealth: &vuln.EstateHealth{}, Compliance: &PostureSummary{}}
	if text := strings.Join(b.summarise(nil), " "); !strings.Contains(text, "2 ratings are past their review date, and no longer count.") {
		t.Error(text)
	}
}
