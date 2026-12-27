package attackpath

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
)

// jargon is what crept into attack paths before: code, arrows, technique numbers and words only a vendor uses.
var jargon = regexp.MustCompile(`->|=true|=false|\(s\)|\bT1\d{3}|Sovereign|Crown Jewel|AiTM|Tier-0|Choke|Blast|Lateral|Pivot|Adversar| & |  |\.\.|!`)

func TestAttackPathsAreWrittenForPeople(t *testing.T) {
	res := Analyze(sampleInput(t))
	check := func(where, text string, sentence bool) {
		t.Helper()
		if found := jargon.FindString(text); found != "" {
			t.Errorf("%s has %q: %s", where, found, text)
		}
		if sentence && (text == "" || !strings.HasSuffix(text, ".")) {
			t.Errorf("%s is not a sentence: %q", where, text)
		}
	}
	for _, p := range res.Paths {
		if len(p.Title) > 120 || strings.HasSuffix(p.Title, ".") {
			t.Errorf("the title of %s is too long or ends in a full stop: %s", p.ID, p.Title)
		}
		check(p.ID+" title", p.Title, false)
		check(p.ID+" reason", p.Likelihood, true)
		check(p.ID+" impact", p.BusinessRisk, true)
		check(p.ID+" target", p.CrownJewel, false)
		for _, s := range p.Steps {
			// What a scan saw is quoted as it was.
			if !strings.HasPrefix(s, "What it saw: ") {
				check(p.ID+" step", s, true)
			}
		}
		for _, n := range p.Nodes {
			check(p.ID+" map", n.Label+" / "+n.Sublabel, false)
		}
		for _, a := range p.BreakTheChain {
			check(p.ID+" fix", a.Title, false)
			check(p.ID+" fix summary", a.Summary, true)
		}
	}
}

func TestSeverityLeavesRoomForWhatMattersMost(t *testing.T) {
	res := Analyze(sampleInput(t))
	for _, p := range res.Paths {
		want := "medium"
		switch {
		case p.RiskScore >= 85:
			want = "critical"
		case p.RiskScore >= 65:
			want = "high"
		}
		if p.Severity != want {
			t.Errorf("%s scores %d but is %s", p.ID, p.RiskScore, p.Severity)
		}
		// Critical means somebody outside could do it now.
		if p.Severity == "critical" && !slices.Contains([]string{"internet", "email", "cloud_identity", "webapp"}, p.EntryVector) {
			t.Errorf("%s starts inside the network (%s), so it should not be critical", p.ID, p.EntryVector)
		}
	}
	if s := res.Summary; s.CriticalPaths*2 > s.TotalPaths || s.MediumPaths == 0 {
		t.Errorf("severity says little when most paths are critical: %+v", s)
	}
}

func TestOneWeaknessIsReportedOnce(t *testing.T) {
	in := sampleInput(t)
	ids := func(in Input) map[string]bool {
		out := map[string]bool{}
		for _, p := range Analyze(in).Paths {
			out[p.ID] = true
		}
		return out
	}
	// The missing updates on this server are the flaw in Windows that path 1 describes.
	got := ids(in)
	if !got["AP-EXT-CBR-EDGE-IIS01"] || got["AP-OS-PATCH-SLA-CBR-EDGE-IIS01"] {
		t.Error("a missing Windows update should give one path, not two")
	}
	// Without a matching vulnerability, the missing updates still count.
	in.Findings = slices.DeleteFunc(slices.Clone(in.Findings), func(f store.VulnFinding) bool { return f.Hostname == "CBR-EDGE-IIS01" })
	if got := ids(in); !got["AP-OS-PATCH-SLA-CBR-EDGE-IIS01"] {
		t.Error("missing critical updates on an internet-facing server were not reported")
	}
	// Installing them has to close the path, and not open the other one.
	for _, p := range Analyze(sampleInput(t)).Paths {
		if p.ID != "AP-EXT-CBR-EDGE-IIS01" {
			continue
		}
		for _, a := range p.BreakTheChain {
			if strings.HasPrefix(a.ID, "update-") {
				if left := withFixes(sampleInput(t), NormalizePolicy(nil), a.change); left["AP-OS-PATCH-SLA-CBR-EDGE-IIS01"] {
					t.Error("updating Windows left the path for missing updates open")
				}
			}
		}
	}

	// Intune already marks these devices as not compliant, which is one path for all of them.
	for id := range got {
		if strings.HasPrefix(id, "AP-INTUNE-DRIFT-") {
			t.Errorf("%s repeats AP-CLOUD-INTUNE-BYOD", id)
		}
	}
	in = sampleInput(t)
	snap := *in.M365
	snap.Intune.Devices = slices.Clone(snap.Intune.Devices)
	snap.Intune.Devices = append(snap.Intune.Devices, m365.IntuneDeviceRecord{ID: "new-99", DeviceName: "PER-NEW-LT99", OS: "Windows", ComplianceState: "compliant"})
	in.M365 = &snap
	if got := ids(in); got["AP-INTUNE-DRIFT-PER-NEW-LT99"] {
		t.Error("a device with no Numbat agent is a gap in what Numbat sees, not a way in")
	}
}

func TestACountOfPathsLeadsToThosePaths(t *testing.T) {
	res := Analyze(sampleInput(t))
	counts := res.CVEPaths()
	if len(counts) == 0 {
		t.Fatal("the sample estate has CVEs on attack paths")
	}
	for cve, n := range counts {
		if _, matched := res.View(cve, 1000, nil); matched < n {
			t.Errorf("%s is said to be on %d paths, but searching finds %d", cve, n, matched)
		}
	}
}
