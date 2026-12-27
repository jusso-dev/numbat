package compliance

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/essentials"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/when"
)

// essentialsID is how reports choose ASD Essentials, next to the identifiers of the other frameworks.
const essentialsID = "asd-essentials"

const ismID = "australian-ism"

// EssentialsView is ASD Essentials with the ratings that assessors gave. Numbat never rates an action itself. ASD wants
// a judgement about an outcome, so Numbat only shows what it already knows about the controls that ASD lists.
type EssentialsView struct {
	Framework  *essentials.Framework `json:"framework"`
	Assessment essentials.Assessment `json:"assessment"`
	// Evidence has the listed controls that Numbat has checked, or that somebody attested to.
	Evidence map[string]ListedControl `json:"evidence"`
	// Domains has what Numbat found on the endpoints in each domain.
	Domains map[string]DomainEvidence `json:"domains"`
	// Unplaced are the endpoints that nobody has put in a domain, and that Numbat cannot place itself.
	Unplaced []ScopedEndpoint `json:"unplaced,omitempty"`
}

// DomainEvidence is what Numbat found on the endpoints in one domain.
type DomainEvidence struct {
	Endpoints []ScopedEndpoint `json:"endpoints"`
	// Findings are by action.
	Findings map[string][]Finding `json:"findings,omitempty"`
}

// ScopedEndpoint is an endpoint in a domain.
type ScopedEndpoint struct {
	ID       string `json:"id"`
	Hostname string `json:"hostname"`
	Chosen   bool   `json:"chosen,omitempty"` // somebody put it there. Numbat put the others there
}

// Finding is the result of one check.
type Finding struct {
	Status   Status `json:"status"`
	Evidence string `json:"evidence"`
}

// domainChecks are the checks that say something about an action, on the endpoints in a domain. They are evidence for
// an assessor, and not a rating: ASD wants to know whether an outcome is reached, and these only see part of it.
var domainChecks = map[string][]func(scope func(*device) bool) func(*facts) assessment{
	"IT.PRO-06.1": {func(in func(*device) bool) func(*facts) assessment { return checkSeen(in, 7*day) }},
	"IT.PRO-06.2": {
		func(in func(*device) bool) func(*facts) assessment {
			return checkPatched(2*day, urgentFlaw, everything, in)
		},
		func(in func(*device) bool) func(*facts) assessment {
			return checkPatched(14*day, anyFlaw, everything, in)
		},
	},
	"IT.PRO-06.3": {func(in func(*device) bool) func(*facts) assessment {
		return checkPatched(2*day, urgentFlaw, everything, in)
	}},
	"IT.PRO-07.1": {
		supportedOSIn,
		func(in func(*device) bool) func(*facts) assessment {
			return checkUnsupported("in this domain", in, func(string) bool { return true })
		},
		onWindows(func(in func(*device) bool) func(*facts) assessment { return appControl(in, noWindows) }),
	},
	"IT.PRO-04.2": {firewallIn, encryptedIn, malwareIn, onWindows(smb1OffIn)},
	"IT.PRO-12.3": {fewAdmins},
	"IT.PRO-18.2": {firewallIn},
}

const everything = "software and operating systems"

// onWindows leaves out the other systems, which do not have the setting.
func onWindows(check func(func(*device) bool) func(*facts) assessment) func(func(*device) bool) func(*facts) assessment {
	return func(in func(*device) bool) func(*facts) assessment {
		return check(func(d *device) bool { return in(d) && isWindows(d) })
	}
}

func scoped(f *facts, scope func(*device) bool) []ScopedEndpoint {
	out := []ScopedEndpoint{}
	for _, d := range f.in(scope) {
		out = append(out, ScopedEndpoint{ID: d.ID, Hostname: d.Hostname, Chosen: d.DomainsChosen})
	}
	return out
}

func domainEvidence(f *facts) map[string]DomainEvidence {
	out := map[string]DomainEvidence{}
	for _, d := range essentials.Current().Domains {
		if d.Phase == 0 {
			continue
		}
		in := func(dev *device) bool { return slices.Contains(dev.Domains, d.ID) }
		ev := DomainEvidence{Endpoints: scoped(f, in), Findings: map[string][]Finding{}}
		if len(ev.Endpoints) > 0 {
			for action, checks := range domainChecks {
				for _, check := range checks {
					// One that could not be made has nothing to say, unless it names an endpoint it could not see into.
					if a := check(in)(f); a.Status != StatusNotAssessed || a.Evidence != noWindows {
						ev.Findings[action] = append(ev.Findings[action], Finding{Status: a.Status, Evidence: a.Evidence})
					}
				}
			}
		}
		out[d.ID] = ev
	}
	return out
}

// ListedControl is an ISM or Essential Eight control that ASD lists as possible evidence for an action.
type ListedControl struct {
	Statement string `json:"statement"`
	Status    Status `json:"status"`
	Evidence  string `json:"evidence"`
}

// Essentials puts the ratings and the evidence together.
func (e *Engine) Essentials(ctx context.Context, posture *PostureSummary) (*EssentialsView, error) {
	ratings, err := e.store.ListEssentialsRatings(ctx)
	if err != nil {
		return nil, err
	}
	fw := essentials.Current()
	return &EssentialsView{Framework: fw, Assessment: essentials.Assess(fw, ratings, time.Now()), Evidence: listedControls(fw, posture), Domains: posture.domains, Unplaced: posture.unplaced}, nil
}

func listedControls(fw *essentials.Framework, posture *PostureSummary) map[string]ListedControl {
	listed := map[string]bool{}
	for _, p := range fw.Principles {
		for _, a := range p.Actions {
			for _, ref := range a.References {
				for _, c := range ref.Controls {
					listed[c] = true
				}
			}
		}
	}
	out := map[string]ListedControl{}
	add := func(control, statement string, status Status, evidence string) {
		if listed[control] && status != StatusNotAssessed {
			out[control] = ListedControl{Statement: statement, Status: status, Evidence: evidence}
		}
	}
	for _, fw := range posture.Frameworks {
		if fw.FrameworkID == ismID {
			for _, c := range fw.Controls {
				add(c.ControlID, c.Title, c.Status, c.Evidence)
			}
		}
	}
	for _, s := range posture.EssentialEightMatrix {
		for _, r := range s.Requirements {
			add(r.Control, r.Statement, r.Status, r.Evidence)
		}
	}
	return out
}

// listedFor is the evidence for one action, the controls that are not met first.
func (v *EssentialsView) listedFor(a essentials.Action) []string {
	var bad, good []string
	seen := map[string]bool{}
	for _, ref := range a.References {
		for _, c := range ref.Controls {
			known, ok := v.Evidence[c]
			if !ok || seen[c] {
				continue
			}
			seen[c] = true
			switch known.Status {
			case StatusPass:
				good = append(good, c+" met")
			case StatusPartial:
				bad = append(bad, c+" partly met")
			default:
				bad = append(bad, c+" not met")
			}
		}
	}
	return append(bad, good...)
}

func (v *EssentialsView) foundIn(domain, action string) string {
	var out []string
	for _, f := range v.Domains[domain].Findings[action] {
		out = append(out, f.Evidence)
	}
	return sanitizeComplianceCSV(strings.Join(out, " "))
}

var ratingNames = map[string]string{
	store.RatedNotAssessed:        "Not assessed",
	store.RatedNotEffective:       "Not effective",
	store.RatedPartiallyEffective: "Partially effective",
	store.RatedFullyEffective:     "Fully effective",
}

func phaseName(n int) string {
	if n == 0 {
		return "All"
	}
	return strconv.Itoa(n)
}

// Started reports whether anything has been assessed, even if it is due for review by now.
func (v *EssentialsView) Started() bool {
	done, _ := v.Assessment.Assessed()
	return done > 0 || v.overdue() > 0
}

// overdue counts the ratings that no longer count, because their review date has passed.
func (v *EssentialsView) overdue() (n int) {
	for _, d := range v.Assessment.Domains {
		for _, p := range d.Principles {
			for _, a := range p.Actions {
				if a.Lapsed {
					n++
				}
			}
		}
	}
	return n
}

const reviewOverdue = "Review overdue"

// EssentialsGap is an action that holds its principle back, for the report.
type EssentialsGap struct {
	Domain, Principle, Action, Rating, Reason, By string
	At                                            time.Time
}

// Gaps lists what is rated below fully effective, the worst first, and what was rated and is due for review.
func (v *EssentialsView) Gaps() []EssentialsGap {
	var worst, late, rest []EssentialsGap
	for _, d := range v.Assessment.Domains {
		for _, p := range d.Principles {
			for _, a := range p.Actions {
				if !a.Lapsed && a.Rating != store.RatedNotEffective && a.Rating != store.RatedPartiallyEffective {
					continue
				}
				act, _ := v.Framework.Action(a.ID)
				g := EssentialsGap{Domain: d.Name, Principle: p.Name, Action: act.Text, Rating: ratingNames[a.Rating], Reason: a.Record.Reason, By: a.Record.AssessedBy, At: a.Record.CreatedAt}
				switch {
				case a.Lapsed:
					g.Rating = reviewOverdue
					g.Reason = fmt.Sprintf("It was rated %s, and that was due for review on %s. %s", strings.ToLower(ratingNames[a.Record.Rating]), when.Date(a.Record.ExpiresAt), g.Reason)
					late = append(late, g)
				case a.Rating == store.RatedNotEffective:
					worst = append(worst, g)
				default:
					rest = append(rest, g)
				}
			}
		}
	}
	return slices.Concat(worst, late, rest)
}

func (v *EssentialsView) notEffective() (n int) {
	for _, g := range v.Gaps() {
		if g.Rating == ratingNames[store.RatedNotEffective] {
			n++
		}
	}
	return n
}

// RenderEssentialsCSV has a row for every action in every domain, whether or not it has been assessed.
func RenderEssentialsCSV(v *EssentialsView, organisation string) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{
		"organisation", "framework_version", "priority_phase", "domain", "domain_percent_effective", "principle_id", "principle", "principle_rating",
		"action_id", "action", "rating", "true_statements", "rating_from_statements", "reason", "evidence_ref", "assessed_by", "assessed_on", "review_by", "found_on_endpoints_in_domain", "controls_numbat_checked",
	})
	for _, d := range v.Assessment.Domains {
		percent := "N/A"
		if d.Percent != nil {
			percent = strconv.Itoa(*d.Percent) + "%"
		}
		for _, p := range d.Principles {
			for _, a := range p.Actions {
				act, ok := v.Framework.Action(a.ID)
				if !ok {
					return nil, fmt.Errorf("%s is not in the framework", a.ID)
				}
				row := []string{
					sanitizeComplianceCSV(organisation), v.Framework.Version, phaseName(d.Phase), d.Name, percent, p.ID, p.Name, ratingNames[p.Rating],
					a.ID, act.Text, ratingNames[a.Rating], "", "", "", "", "", "", "", v.foundIn(d.ID, a.ID), strings.Join(v.listedFor(act), "; "),
				}
				if r := a.Record; r != nil {
					copy(row[11:], []string{
						strings.Join(r.Statements, " "), ratingNames[act.FromStatements(r.Statements)], sanitizeComplianceCSV(r.Reason), sanitizeComplianceCSV(r.EvidenceRef),
						sanitizeComplianceCSV(r.AssessedBy), r.CreatedAt.UTC().Format(time.DateOnly), r.ExpiresAt.UTC().Format(time.DateOnly),
					})
				}
				_ = w.Write(row)
			}
		}
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}
