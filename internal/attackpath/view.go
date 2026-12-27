package attackpath

import (
	"regexp"
	"slices"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
)

// Matches reports whether a path mentions some text anywhere a reader would see it. The console searches the same
// fields, and CVEPaths counts CVEs in them, so a count always leads to the paths it counted.
func (p *DiscoveredPath) Matches(text string) bool {
	text = strings.ToLower(strings.TrimSpace(text))
	if text == "" {
		return true
	}
	has := func(values ...string) bool {
		return slices.ContainsFunc(values, func(v string) bool { return strings.Contains(strings.ToLower(v), text) })
	}
	if has(p.ID, p.Title, p.CrownJewel, p.Likelihood, p.BusinessRisk) || has(p.AffectedHosts...) || has(p.MITRETechniques...) || has(p.MITRETactics...) || has(p.Steps...) {
		return true
	}
	return slices.ContainsFunc(p.Nodes, func(n GraphNode) bool { return has(n.Label, n.Sublabel) }) ||
		slices.ContainsFunc(p.BreakTheChain, func(a RemediationAction) bool { return has(a.Title, a.CVEID) })
}

// View returns the part of an analysis worth sending to a browser: the most serious paths that match, and the
// graph and fixes that go with them. The summary still describes the whole estate. A large estate has
// thousands of paths, which is far more than anybody can read or a browser can draw.
func (res *AnalysisResult) View(text string, limit int, always map[string]bool) (view *AnalysisResult, matched int) {
	v := *res
	v.Paths = make([]DiscoveredPath, 0, min(limit, len(res.Paths)))
	for i := range res.Paths { // most serious first
		p := &res.Paths[i]
		if !p.Matches(text) {
			continue
		}
		matched++
		if len(v.Paths) < limit || always[p.ID] {
			v.Paths = append(v.Paths, *p)
		}
	}
	if len(v.Paths) == len(res.Paths) {
		return &v, matched
	}

	nodes, edges, fixes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := range v.Paths {
		p := &v.Paths[i]
		for _, n := range p.Nodes {
			nodes[n.ID] = true
		}
		for _, e := range p.Edges {
			edges[eKey(e)] = true
		}
		for _, a := range p.BreakTheChain {
			fixes[a.ID] = true
		}
	}
	v.GraphNodes, v.GraphEdges, v.ChokePoints = []GraphNode{}, []GraphEdge{}, []ChokePoint{}
	for _, n := range res.GraphNodes {
		if nodes[n.ID] {
			v.GraphNodes = append(v.GraphNodes, n)
		}
	}
	for _, e := range res.GraphEdges {
		if edges[eKey(e)] {
			v.GraphEdges = append(v.GraphEdges, e)
		}
	}
	const fixesShown = 100
	for i, c := range res.ChokePoints { // breaks the most paths first
		if i < fixesShown || fixes[c.ID] {
			c.AffectedPathIDs = firstN(c.AffectedPathIDs, limit)
			c.AffectedHosts = firstN(c.AffectedHosts, 50)
			v.ChokePoints = append(v.ChokePoints, c)
		}
	}
	if len(v.HostExposures) > 50 {
		v.HostExposures = v.HostExposures[:50]
	}
	if len(v.CrownJewels) > 50 {
		v.CrownJewels = v.CrownJewels[:50]
	}
	return &v, matched
}

var cveID = regexp.MustCompile(`CVE-\d{4}-\d{4,7}`)

// CVEPaths counts the paths that involve each CVE.
func (res *AnalysisResult) CVEPaths() map[string]int {
	out := map[string]int{}
	for i := range res.Paths {
		p := &res.Paths[i]
		found := map[string]bool{}
		note := func(text string) {
			for _, id := range cveID.FindAllString(strings.ToUpper(text), -1) {
				found[id] = true
			}
		}
		note(p.Title)
		for _, n := range p.Nodes {
			note(n.Label)
		}
		for _, a := range p.BreakTheChain {
			note(a.CVEID)
		}
		for id := range found {
			out[id]++
		}
	}
	return out
}

// Through lists the paths that use an endpoint, highest risk first.
func (a *AnalysisResult) Through(dev *store.Device) []DiscoveredPath {
	var out []DiscoveredPath
	for _, p := range a.Paths {
		if hostMatchesPath(dev, p) {
			out = append(out, p)
		}
	}
	return out
}

func hostMatchesPath(dev *store.Device, p DiscoveredPath) bool {
	hostNode := "host:" + dev.ID
	for _, n := range p.Nodes {
		if n.ID == hostNode {
			return true
		}
	}
	for _, h := range p.AffectedHosts {
		if strings.EqualFold(h, dev.Hostname) || strings.EqualFold(h, nameWithID(dev)) || (dev.FQDN != "" && strings.EqualFold(h, dev.FQDN)) {
			return true
		}
	}
	return false
}
