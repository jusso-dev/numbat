package attackpath

import (
	"bytes"
	_ "embed"
	"html/template"
	"strings"

	"github.com/jusso-dev/numbat/internal/brand"
	"github.com/jusso-dev/numbat/internal/when"
)

//go:embed brief.html
var briefTemplate string

var briefHTML = template.Must(template.New("attack-paths").Funcs(template.FuncMap{
	"logo":     brand.Logo,
	"dateTime": when.Time,
	"join":     func(items []string) string { return strings.Join(items, "; ") },
	"severity": capitalise,
	"list":     andList,
	"ofThem":   OfThem,
	"breaks": func(p DiscoveredPath) []string {
		var out []string
		for _, act := range p.BreakTheChain {
			if act.Breaks {
				out = append(out, act.Title)
			}
		}
		return out
	},
}).Parse(briefTemplate))

// RenderBrief writes the attack paths up as a page to print, for people who do not use Numbat.
func RenderBrief(orgName string, res *AnalysisResult) (string, error) {
	if res == nil {
		return "", nil
	}
	var buf bytes.Buffer
	err := briefHTML.Execute(&buf, struct {
		OrganisationName string
		Analysis         *AnalysisResult
		Plan             *OptimalPlanResult
	}{firstNonEmpty(orgName, "Your organisation"), res, ComputeOptimalRemediationPlan(res, 5, false)})
	return buf.String(), err
}
