package attackpath

import (
	"encoding/json"
	"math/rand/v2"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/kqlcheck"
	"github.com/jusso-dev/numbat/internal/mitre"
)

// Every kind of path has a query that people paste into Microsoft Defender or Sentinel. Random estates bring out most kinds.
func TestQueriesOnlyUseWhatMicrosoftHas(t *testing.T) {
	values := regexp.MustCompile(`"[^"\n]*"|\([\d, ]+\)`)
	kinds := map[string]string{}
	add := func(in Input) {
		for _, p := range Analyze(in).Paths {
			kinds[values.ReplaceAllString(p.DefenderKQL, "x")] = p.DefenderKQL
		}
	}
	add(sampleInput(t))
	r := rand.New(rand.NewPCG(3, 5))
	for range 300 {
		add(randomEstate(r))
	}
	for _, query := range kinds {
		for _, problem := range kqlcheck.Problems(query) {
			t.Errorf("%s:\n%s", problem, query)
		}
	}
	if len(kinds) < 15 {
		t.Errorf("only %d kinds of query were checked", len(kinds))
	}
	if path := os.Getenv("NUMBAT_WRITE_QUERIES"); path != "" { // to check them with Microsoft's own parser
		raw, _ := json.Marshal(kinds)
		_ = os.WriteFile(path, raw, 0o600)
	}
}

// People look these numbers up, and compare them with other tools.
func TestTechniquesAreTheOnesMITREHas(t *testing.T) {
	seen := map[string]bool{}
	check := func(in Input) {
		for _, p := range Analyze(in).Paths {
			tactics := map[string]bool{}
			for _, id := range p.MITRETechniques {
				technique, ok := mitre.Techniques[id]
				if !ok {
					t.Errorf("%s lists %s, which is not in the list of techniques", p.ID, id)
				}
				for _, tactic := range technique.Tactics {
					tactics[tactic] = true
				}
			}
			for _, e := range p.Edges {
				if e.TechniqueID != "" && e.TechniqueName == "" {
					t.Errorf("%s uses %s, which has no name", p.ID, e.TechniqueID)
				}
				for _, tactic := range mitre.Techniques[e.TechniqueID].Tactics {
					tactics[tactic] = true
				}
			}
			if len(p.MITRETactics) == 0 || len(p.MITRETechniques) == 0 {
				t.Errorf("%s has tactics %v and techniques %v", p.ID, p.MITRETactics, p.MITRETechniques)
			}
			for _, tactic := range p.MITRETactics {
				if kind := p.EntryVector + " " + tactic + " " + strings.Join(p.MITRETechniques, " "); !tactics[tactic] && !seen[kind] {
					seen[kind] = true
					t.Errorf("%s says %q, and none of its techniques is for that: %v", p.ID, tactic, p.MITRETechniques)
				}
			}
		}
	}
	check(sampleInput(t))
	r := rand.New(rand.NewPCG(3, 5))
	for range 300 {
		check(randomEstate(r))
	}
}

// A search that finds what everybody does all day says nothing about one path.
func TestQueriesLookForWhatThePathIsAbout(t *testing.T) {
	for _, p := range Analyze(sampleInput(t)).Paths {
		for _, about := range map[string][]string{
			"AP-ID-":                 {`DeviceName =~ "`, `"winword.exe"`},
			"AP-CLOUD-ENTRA-TIER0":   {`UserPrincipalName in~ ("`},
			"AP-EOL-":                {`matches regex "(?i)flash`, `DeviceName =~ "`},
			"AP-WEB-":                {`CsHost =~ "`},
			"AP-SHARED-ADMIN-":       {`AccountName =~ "`, `DeviceName =~ "`},
			"AP-EXT-CBR-APP-LNX01":   {`DeviceName =~ "CBR-APP-LNX01"`, "InboundConnectionAccepted"},
			"AP-NET-PORTAL-SOUTHERN": {`RemoteIPType == "Public"`},
		}[prefixOf(p.ID)] {
			if !strings.Contains(p.DefenderKQL, about) {
				t.Errorf("%s: no %s in\n%s", p.ID, about, p.DefenderKQL)
			}
		}
		if strings.Contains(p.DefenderKQL, `AccountName =~ "AzureAD`) {
			t.Errorf("%s: Defender keeps the domain of an account apart from its name\n%s", p.ID, p.DefenderKQL)
		}
	}
}

func prefixOf(id string) string {
	for _, p := range []string{"AP-ID-", "AP-CLOUD-ENTRA-TIER0", "AP-EOL-", "AP-WEB-", "AP-SHARED-ADMIN-", "AP-EXT-CBR-APP-LNX01", "AP-NET-PORTAL-SOUTHERN"} {
		if strings.HasPrefix(id, p) {
			return p
		}
	}
	return ""
}
