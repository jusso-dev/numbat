// Package cloud finds settings in cloud services that let more people in than somebody meant to. It only ever reads.
package cloud

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"
)

// What became of a check.
const (
	Pass     = "pass"
	Fail     = "fail"
	NotKnown = "not_assessed"   // something could not be read, or does not say
	Nothing  = "not_applicable" // there is nothing of the kind to look at
)

// Azure is the name of the service in results.
const Azure = "azure"

// maxListed is how many resources a finding names. It always says how many there are.
const maxListed = 50

// Check is one way that a service should be set up.
type Check struct {
	ID       string `json:"id"`
	Service  string `json:"service"`
	Area     string `json:"area"`
	Severity string `json:"severity"` // critical, high, medium or low
	Title    string `json:"title"`    // how it should be
	Problem  string `json:"problem"`  // what to call it when it is not
	Why      string `json:"why"`      // what could happen when it is not
	Fix      string `json:"fix"`
	Learn    string `json:"learn"` // what the vendor says about it
}

// Resource is one thing that a check looked at.
type Resource struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Where string `json:"where"`          // such as its subscription and resource group
	Note  string `json:"note,omitempty"` // what is wrong with it, if the title does not say
}

// Finding is a check with its result.
type Finding struct {
	Check
	Status string `json:"status"`
	Found  string `json:"found"`
	// Wrong and Unsure name resources, up to a limit. The totals count all of them.
	Wrong       []Resource `json:"wrong"`
	WrongTotal  int        `json:"wrong_total"`
	Unsure      []Resource `json:"unsure"`
	UnsureTotal int        `json:"unsure_total"`
	LookedAt    int        `json:"looked_at"`
}

// Advice is something that the vendor itself recommends, for the resources that it is about.
type Advice struct {
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Resources int    `json:"resources"`
}

var rank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3}

// With returns the findings with one of these results, the most serious first.
func (s *Snapshot) With(results ...string) []Finding {
	var out []Finding
	if s == nil {
		return nil
	}
	for _, f := range s.Findings {
		if slices.Contains(results, f.Status) {
			out = append(out, f)
		}
	}
	slices.SortStableFunc(out, func(a, b Finding) int { return cmp.Compare(rank[a.Severity], rank[b.Severity]) })
	return out
}

// Names lists the resources that are wrong, or may be. It says so when there are more.
func (f Finding) Names(limit int) string {
	list, total := f.Wrong, f.WrongTotal
	if f.Status == NotKnown {
		list, total = f.Unsure, f.UnsureTotal
	}
	var out []string
	for _, r := range list[:min(limit, len(list))] {
		out = append(out, r.Name)
	}
	if more := total - len(out); more > 0 && len(out) > 0 {
		return fmt.Sprintf("%s and %d more", strings.Join(out, ", "), more)
	}
	return strings.Join(out, ", ")
}

// Snapshot is what one service looked like at one moment.
type Snapshot struct {
	Service  string    `json:"service"`
	Target   string    `json:"target"` // the tenant, organisation or site
	Mode     string    `json:"mode"`   // live or sample
	SyncedAt time.Time `json:"synced_at"`
	// Scope says how much of the service this is about, such as "3 subscriptions".
	Scope    []string  `json:"scope"`
	Findings []Finding `json:"findings"`
	Advice   []Advice  `json:"advice"`
	// Unread says which parts could not be read, and why.
	Unread map[string]string `json:"unread,omitempty"`
}

// verdict is what a check makes of one resource.
type verdict int

const (
	good verdict = iota
	wrong
	unsure
)

// judge runs a check over every resource of a kind. things names the kind, such as "storage accounts".
func judge[T any](c Check, one, things string, all []T, unread error, look func(T) (verdict, Resource)) Finding {
	f := Finding{Check: c, Wrong: []Resource{}, Unsure: []Resource{}, LookedAt: len(all)}
	switch {
	case unread != nil:
		f.Status, f.Found = NotKnown, fmt.Sprintf("Numbat could not read your %s: %v.", things, unread)
		return f
	case len(all) == 0:
		f.Status, f.Found = Nothing, fmt.Sprintf("There are no %s.", things)
		return f
	}
	for _, t := range all {
		switch v, r := look(t); v {
		case wrong:
			f.WrongTotal++
			f.Wrong = append(f.Wrong, r)
		case unsure:
			f.UnsureTotal++
			f.Unsure = append(f.Unsure, r)
		}
	}
	for _, list := range []*[]Resource{&f.Wrong, &f.Unsure} {
		slices.SortStableFunc(*list, func(a, b Resource) int { return cmp.Or(cmp.Compare(a.Where, b.Where), cmp.Compare(a.Name, b.Name)) })
		*list = (*list)[:min(maxListed, len(*list))]
	}
	switch {
	case f.WrongTotal > 0:
		f.Status, f.Found = Fail, fmt.Sprintf("%d of %s.", f.WrongTotal, count(len(all), one, things))
	case f.UnsureTotal > 0:
		f.Status, f.Found = NotKnown, fmt.Sprintf("%d of %s do not say.", f.UnsureTotal, count(len(all), one, things))
	default:
		f.Status, f.Found = Pass, fmt.Sprintf("All %s.", count(len(all), one, things))
	}
	if len(all) == 1 {
		f.Found = fmt.Sprintf("The only %s you have.", one)
		if f.Status == NotKnown {
			f.Found = fmt.Sprintf("The only %s you have does not say.", one)
		}
	}
	return f
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
