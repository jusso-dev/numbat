package attackpath

import (
	"bytes"
	"context"
	"encoding/csv"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func sampleAnalysis(t *testing.T) *AnalysisResult {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatal(err)
	}
	ve := vuln.NewEngine(st)
	if _, err := ve.LoadBundledFeeds(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := ve.EvaluateEstate(ctx); err != nil {
		t.Fatal(err)
	}
	snap, err := m365.NewDemoConnector(st).Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	devices, _ := st.ListDevices(ctx, true)
	findings, _ := st.ListVulnFindings(ctx, "", "", store.StatusUnresolved, false)
	scans, _ := st.LatestScanRuns(ctx)
	return Analyze(Input{OrganisationName: "Example Agency", Devices: devices, Findings: findings, Scans: scans, M365: snap})
}

// People paste commands out of these documents. The only ones Numbat can stand behind are the ones Auto-Heal runs.
func TestOnlyAutoHealFixesHaveACommand(t *testing.T) {
	for _, fix := range heal.BenchmarkFixCatalogue() {
		if got := commandFor(RemediationAction{Kind: "auto_heal_benchmark", AutoHealReady: true, BenchmarkFixID: fix.ID}); got != fix.CommandPreview || got == "" {
			t.Errorf("%s: the command shown is not the one that runs: %q", fix.ID, got)
		}
	}
	if got := commandFor(RemediationAction{Kind: "auto_heal_winget", AutoHealReady: true, WingetID: "Google.Chrome"}); !strings.Contains(got, "winget upgrade --id Google.Chrome") {
		t.Errorf("winget: %q", got)
	}
	if got := commandFor(RemediationAction{Kind: "auto_heal_uninstall", AutoHealReady: true, PackageName: "Adobe Flash Player NPAPI"}); !strings.Contains(got, "winget uninstall") {
		t.Errorf("uninstall: %q", got)
	}
	// The same update on a Linux server is not something Auto-Heal can do.
	if got := commandFor(RemediationAction{Kind: "auto_heal_winget", WingetID: "PostgreSQL.PostgreSQL.16"}); got != "" {
		t.Errorf("a Windows command was given for something Auto-Heal cannot do: %q", got)
	}
	for _, kind := range []string{"m365_ca", "dns_email", "web_hardening", "perimeter_firewall", "os_patch", "something new"} {
		if got := commandFor(RemediationAction{Kind: kind, Title: "Limit who can connect to PostgreSQL", TargetHostname: "agency.gov.au", CVEID: "CVE-2026-1"}); got != "" {
			t.Errorf("%s: somebody has to do this by hand, but it came with a command: %q", kind, got)
		}
	}
	with := 0
	for _, p := range sampleAnalysis(t).Paths {
		for _, act := range p.BreakTheChain {
			if (act.CommandPreview != "") != act.AutoHealReady {
				t.Errorf("%s: Auto-Heal ready is %v, and the command is %q", act.ID, act.AutoHealReady, act.CommandPreview)
			}
			if act.CommandPreview != "" {
				with++
			}
		}
	}
	if with == 0 {
		t.Error("nothing in the sample has a command, so this proves little")
	}
}

var oldWords = regexp.MustCompile(`(?i)sovereign|choke.?point|crown.?jewel|severed|exposure score|\bCAB\b|governance|tamper-evident|blast radius|\x{2014}|\(s\)|\[NUMBAT\]| \| [A-Z]`)

func inPlainWords(t *testing.T, name, text string) {
	t.Helper()
	outside := regexp.MustCompile("(?s)```.*?```").ReplaceAllString(text, "") // commands and queries are what they are
	if found := oldWords.FindAllString(outside, 5); len(found) > 0 {
		t.Errorf("%s says %q", name, found)
	}
}

func TestARunbookSaysWhatBreaksThePathAndWhatOnlyHelps(t *testing.T) {
	res := sampleAnalysis(t)
	both := false
	for i := range res.Paths {
		p := &res.Paths[i]
		doc := RenderRunbook("Example Agency", p, nil)
		inPlainWords(t, p.ID, doc)
		for _, act := range p.BreakTheChain {
			at, harder := strings.Index(doc, "### "+act.Title), strings.Index(doc, "## These make it harder")
			if at < 0 {
				t.Errorf("%s leaves out %q", p.ID, act.Title)
			}
			if act.Breaks && harder >= 0 {
				both = true
				if at > harder {
					t.Errorf("%s: %q breaks the path, but is listed as only helping", p.ID, act.Title)
				}
			}
		}
		if !strings.Contains(doc, "Path: "+p.ID) || !strings.Contains(doc, "choose **Check again**") {
			t.Errorf("%s does not say how to check it is closed", p.ID)
		}
	}
	if !both {
		t.Error("no sample path has both kinds of fix, so the order was not tested")
	}
	late := RenderRunbook("", &res.Paths[0], &store.AttackPathAssignment{OwnerEmail: "sam@agency.gov.au", DueAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Overdue: true, Notes: "Waiting for a part"})
	for _, want := range []string{"sam@agency.gov.au, by 1 December 2026, which has passed", "Waiting for a part"} {
		if !strings.Contains(late, want) {
			t.Errorf("the runbook should say %q", want)
		}
	}
	if RenderRunbook("Org", nil, nil) != "" {
		t.Error("no path should make no runbook")
	}
}

func TestAChangeRequestSaysWhatChangesAndHowToUndoIt(t *testing.T) {
	res := sampleAnalysis(t)
	var auto, manual string
	for _, cp := range res.ChokePoints {
		if cp.Remediation.CommandPreview != "" && auto == "" {
			auto = cp.ID
		}
		if cp.Remediation.CommandPreview == "" && cp.PathsBroken > 0 && manual == "" {
			manual = cp.ID
		}
	}
	sim := Simulate(res, []string{auto, manual})
	doc := RenderChangeRequest("Example Agency", "sam@agency.gov.au", res, sim)
	inPlainWords(t, "the change request", doc)
	for _, want := range []string{"**Asked for by:** sam@agency.gov.au", "### 1. ", "### 2. ", "```powershell", "Somebody has to make this change by hand", "**To undo it:** Write down the current setting", "Somebody other than the person who asks has to approve", "These should be gone:"} {
		if !strings.Contains(doc, want) {
			t.Errorf("the change request should say %q:\n%s", want, doc)
		}
	}
	if strings.Count(doc, "**To undo it:**") != 2 {
		t.Error("every change needs a way back")
	}
	byHand := RenderChangeRequest("", "", res, Simulate(res, []string{manual}))
	if strings.Contains(byHand, "How Auto-Heal keeps this safe") || strings.Contains(byHand, "```") {
		t.Errorf("a change made by hand should not talk about Auto-Heal:\n%s", byHand)
	}
}

func TestThePrintedSummary(t *testing.T) {
	res := sampleAnalysis(t)
	doc, err := RenderBrief("<b>Agency</b>", res)
	if err != nil {
		t.Fatal(err)
	}
	inPlainWords(t, "the summary", doc)
	if strings.Contains(doc, "<b>Agency") || regexp.MustCompile(`(src|href)=|url\("?http|<script|<link`).MatchString(doc) {
		t.Error("the summary has to escape what it is given, and load nothing")
	}
	if n := strings.Count(doc, `<div class="path">`); n != len(res.Paths) {
		t.Errorf("the summary lists %d of %d paths", n, len(res.Paths))
	}
	if !strings.Contains(doc, "Do these first") || !strings.Contains(doc, "Critical.") {
		t.Error("the summary should lead with what to do")
	}
}

func TestWorkItemsImportWithoutSettingUpTheProjectFirst(t *testing.T) {
	res := sampleAnalysis(t)
	res.ChokePoints[0].Title = "=HYPERLINK(\"http://evil\")"
	sim := Simulate(res, []string{res.ChokePoints[0].ID, res.ChokePoints[1].ID})
	for target, columns := range map[string][]string{
		"ado":  {"Work Item Type", "Title", "Priority", "Tags", "Description"},
		"jira": {"Summary", "Issue Type", "Priority", "Labels", "Description"},
	} {
		raw, err := RenderWorkItemsCSV(target, res, sim)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
		if err != nil || len(rows) != 3 {
			t.Fatalf("%s: %d rows, %v", target, len(rows), err)
		}
		// An area path or a state that the project does not have fails the whole import.
		if !slices.Equal(rows[0], columns) {
			t.Errorf("%s columns: %v", target, rows[0])
		}
		inPlainWords(t, target, strings.Join(rows[2], "\n"))
		if !strings.Contains(string(raw), "'=HYPERLINK") {
			t.Errorf("%s: a title that starts with = would run as a formula", target)
		}
		if !strings.Contains(rows[2][4], "Done when:") {
			t.Errorf("%s: the item should say when it is done: %q", target, rows[2][4])
		}
	}
}

func TestOfThem(t *testing.T) {
	for want, n := range map[string][2]int{"it": {1, 1}, "all of them": {4, 4}, "3 of them": {3, 4}, "1 of them": {1, 4}} {
		if got := OfThem(n[0], n[1]); got != want {
			t.Errorf("%v: %q, want %q", n, got, want)
		}
	}
}
