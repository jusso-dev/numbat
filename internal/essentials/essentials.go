// Package essentials holds ASD Essentials for enterprise IT, and works out results the way that ASD's assessment
// process guide says to.
//
// The framework is © Commonwealth of Australia 2026, used under CC BY 4.0. Its text is ASD's own, from the OSCAL
// release at https://www.cyber.gov.au/e4eit/oscal. To take a new release, run generate.go.
package essentials

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

//go:embed framework.json
var release []byte

// Framework is one release of the enterprise IT chapter.
type Framework struct {
	Name       string      `json:"name"`
	Version    string      `json:"version"`
	Published  string      `json:"published"`
	Source     string      `json:"source"`
	Domains    []Domain    `json:"domains"`
	Principles []Principle `json:"principles"`
}

// Domain is a part of the organisation that is assessed by itself.
type Domain struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Phase       int    `json:"phase,omitempty"` // 1 to 3. The two capability domains are part of every phase and have none
}

// Principle is an outcome, and Action is something to do to reach it.
type Principle struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Function string   `json:"function"` // Govern, Identify, Protect, Detect or Respond
	Text     string   `json:"text"`
	Actions  []Action `json:"actions"`
}

// Action is assessed separately in each domain that it applies to.
type Action struct {
	ID         string      `json:"id"`
	Text       string      `json:"text"`
	Domains    []string    `json:"domains"`
	Techniques []string    `json:"techniques,omitempty"` // of MITRE ATT&CK, that it makes harder
	References []Reference `json:"references,omitempty"`
	// ASD's indicators of good practice.
	NotEffective       []Statement `json:"not_effective"`
	PartiallyEffective []Statement `json:"partially_effective"`
	FullyEffective     []Statement `json:"fully_effective"`
}

// Statement is one indicator of good practice, such as FE-1.
type Statement struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

// Reference says which controls of another framework may already have evidence for an action.
type Reference struct {
	Framework string   `json:"framework"`
	Controls  []string `json:"controls"`
}

// Current is the release inside the server.
var Current = sync.OnceValue(func() *Framework {
	var fw Framework
	if err := json.Unmarshal(release, &fw); err != nil {
		panic("the copy of ASD Essentials inside Numbat cannot be read: " + err.Error())
	}
	return &fw
})

// Action finds an action by its identifier.
func (fw *Framework) Action(id string) (Action, bool) {
	for _, p := range fw.Principles {
		for _, a := range p.Actions {
			if a.ID == id {
				return a, true
			}
		}
	}
	return Action{}, false
}

// EndpointDomains checks a choice of domains for an endpoint, and puts them in ASD's order. The two domains without a
// phase are about what an organisation can do, so no endpoint is in them.
func (fw *Framework) EndpointDomains(chosen []string) ([]string, error) {
	out := []string{}
	for _, d := range fw.Domains {
		if d.Phase > 0 && slices.Contains(chosen, d.ID) {
			out = append(out, d.ID)
		}
	}
	for _, id := range chosen {
		if !slices.Contains(out, id) {
			return nil, fmt.Errorf("%q is not a domain that an endpoint can be in", id)
		}
	}
	return out, nil
}

// Statements lists every indicator of an action, the worst first.
func (a Action) Statements() []Statement {
	return slices.Concat(a.NotEffective, a.PartiallyEffective, a.FullyEffective)
}

// FromStatements is the rating that ASD's rule gives for the statements that are true. It is empty if none are.
func (a Action) FromStatements(isTrue []string) string {
	count := func(list []Statement) (n int) {
		for _, s := range list {
			if slices.Contains(isTrue, s.ID) {
				n++
			}
		}
		return n
	}
	not, partly, fully := count(a.NotEffective), count(a.PartiallyEffective), count(a.FullyEffective)
	switch {
	case not > 0:
		return store.RatedNotEffective
	case not+partly+fully == 0:
		return ""
	case partly == 0 && fully == len(a.FullyEffective):
		return store.RatedFullyEffective
	}
	return store.RatedPartiallyEffective
}

// Assessment is where an organisation stands in every domain.
type Assessment struct {
	Domains []DomainResult `json:"domains"`
}

// DomainResult counts principles, as ASD's summary table does.
type DomainResult struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Phase              int    `json:"phase,omitempty"`
	FullyEffective     int    `json:"fully_effective"`
	PartiallyEffective int    `json:"partially_effective"`
	NotEffective       int    `json:"not_effective"`
	NotAssessed        int    `json:"not_assessed"`
	// Percent is ASD's score for the domain. Principles that are not assessed yet add nothing to it. It is left out
	// until something has been assessed.
	Percent    *int              `json:"percent,omitempty"`
	Principles []PrincipleResult `json:"principles"`
}

// PrincipleResult is a principle in one domain.
type PrincipleResult struct {
	ID      string         `json:"id"`
	Name    string         `json:"name"`
	Rating  string         `json:"rating"`
	Actions []ActionResult `json:"actions"`
}

// ActionResult is an action in one domain.
type ActionResult struct {
	ID     string `json:"id"`
	Rating string `json:"rating"`
	// Record is what the assessor said. It stays here after its review date, when the action counts as not assessed.
	Record *store.EssentialsRating `json:"record,omitempty"`
	Lapsed bool                    `json:"lapsed,omitempty"`
}

// Assess applies the ratings, of which the newest for an action in a domain counts.
func Assess(fw *Framework, ratings []store.EssentialsRating, now time.Time) Assessment {
	type place struct{ action, domain string }
	newest := map[place]*store.EssentialsRating{}
	for i := range ratings {
		r := &ratings[i]
		at := place{r.Action, r.Domain}
		if have := newest[at]; have == nil || r.CreatedAt.After(have.CreatedAt) {
			newest[at] = r
		}
	}

	var out Assessment
	for _, d := range fw.Domains {
		res := DomainResult{ID: d.ID, Name: d.Name, Phase: d.Phase}
		for _, p := range fw.Principles {
			pr := PrincipleResult{ID: p.ID, Name: p.Name}
			for _, a := range p.Actions {
				if !slices.Contains(a.Domains, d.ID) {
					continue
				}
				ar := ActionResult{ID: a.ID, Rating: store.RatedNotAssessed}
				if r := newest[place{a.ID, d.ID}]; r != nil && r.Rating != store.RatedNotAssessed {
					ar.Record, ar.Lapsed = r, r.Lapsed(now)
					if !ar.Lapsed {
						ar.Rating = r.Rating
					}
				}
				pr.Actions = append(pr.Actions, ar)
			}
			if len(pr.Actions) > 0 {
				pr.Rating = principleRating(pr.Actions)
				res.Principles = append(res.Principles, pr)
			}
		}
		res.count()
		out.Domains = append(out.Domains, res)
	}
	return out
}

// principleRating is the lowest rating of its actions. One that is not effective settles it. Otherwise all of them
// have to be assessed before anything can be said.
func principleRating(actions []ActionResult) string {
	has := func(rating string) bool {
		return slices.ContainsFunc(actions, func(a ActionResult) bool { return a.Rating == rating })
	}
	for _, rating := range []string{store.RatedNotEffective, store.RatedNotAssessed, store.RatedPartiallyEffective} {
		if has(rating) {
			return rating
		}
	}
	return store.RatedFullyEffective
}

func (d *DomainResult) count() {
	for _, p := range d.Principles {
		switch p.Rating {
		case store.RatedFullyEffective:
			d.FullyEffective++
		case store.RatedPartiallyEffective:
			d.PartiallyEffective++
		case store.RatedNotEffective:
			d.NotEffective++
		default:
			d.NotAssessed++
		}
	}
	if total := len(d.Principles); d.NotAssessed < total {
		// A full score is 1 and a partial one is a half. Halves are rounded up, as in ASD's own example.
		percent := (100*(2*d.FullyEffective+d.PartiallyEffective) + total) / (2 * total)
		d.Percent = &percent
	}
}

// Assessed counts the actions that have a rating, and all of those that need one.
func (a Assessment) Assessed() (done, all int) {
	for _, d := range a.Domains {
		for _, p := range d.Principles {
			for _, act := range p.Actions {
				all++
				if act.Rating != store.RatedNotAssessed {
					done++
				}
			}
		}
	}
	return done, all
}
