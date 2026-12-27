package essentials

import (
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

var now = time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)

func rated(action, domain, rating string) store.EssentialsRating {
	return store.EssentialsRating{Action: action, Domain: domain, Rating: rating, CreatedAt: now.AddDate(0, 0, -1), ExpiresAt: now.AddDate(0, 6, 0)}
}

func domain(t *testing.T, a Assessment, id string) DomainResult {
	t.Helper()
	for _, d := range a.Domains {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("no domain %s", id)
	return DomainResult{}
}

// The example in ASD's assessment process guide: how many principles each domain has, and the score that each mix of
// ratings gives.
func TestResultsMatchASDsOwnExample(t *testing.T) {
	fw := Current()
	for _, tt := range []struct {
		domain                       string
		phase, full, partly, not, is int
	}{
		{"governance-and-culture", 0, 7, 0, 0, 100},
		{"visibility-and-response", 0, 5, 4, 1, 70},
		{"boundary-services", 1, 9, 7, 0, 78},
		{"identity-services", 1, 9, 5, 2, 72},
		{"critical-processes-and-services", 2, 12, 4, 0, 88},
		{"privileged-environments", 2, 7, 6, 3, 63},
		{"business-systems", 3, 0, 0, 0, -13},
		{"user-devices", 3, 0, 0, 0, -10},
	} {
		blank := domain(t, Assess(fw, nil, now), tt.domain)
		var ratings []store.EssentialsRating
		for i, p := range blank.Principles {
			rating := store.RatedNotEffective
			switch {
			case tt.is < 0:
				continue
			case i < tt.full:
				rating = store.RatedFullyEffective
			case i < tt.full+tt.partly:
				rating = store.RatedPartiallyEffective
			}
			for _, a := range p.Actions {
				ratings = append(ratings, rated(a.ID, tt.domain, rating))
			}
		}
		got := domain(t, Assess(fw, ratings, now), tt.domain)
		if got.Phase != tt.phase || got.FullyEffective != tt.full || got.PartiallyEffective != tt.partly || got.NotEffective != tt.not {
			t.Errorf("%s: phase %d, %d full, %d partial, %d not effective of %d", tt.domain, got.Phase, got.FullyEffective, got.PartiallyEffective, got.NotEffective, len(got.Principles))
		}
		if tt.is < 0 {
			if got.Percent != nil || got.NotAssessed != -tt.is {
				t.Errorf("%s: %v%% with %d not assessed", tt.domain, got.Percent, got.NotAssessed)
			}
		} else if got.Percent == nil || *got.Percent != tt.is || got.NotAssessed != 0 {
			t.Errorf("%s: %v, and ASD gets %d%%", tt.domain, got.Percent, tt.is)
		}
	}
}

func TestAPrincipleIsAsGoodAsItsWeakestAction(t *testing.T) {
	const where, principle = "business-systems", "PRO-13" // five actions there
	give := func(ratings ...string) string {
		var list []store.EssentialsRating
		for i, r := range ratings {
			list = append(list, rated("IT.PRO-13."+[]string{"1", "2", "4", "5", "6"}[i], where, r))
		}
		for _, p := range domain(t, Assess(Current(), list, now), where).Principles {
			if p.ID == principle {
				if len(p.Actions) != 5 {
					t.Fatalf("%d actions", len(p.Actions))
				}
				return p.Rating
			}
		}
		return "missing"
	}
	const full, partly, not, none = store.RatedFullyEffective, store.RatedPartiallyEffective, store.RatedNotEffective, store.RatedNotAssessed
	for _, tt := range []struct {
		want    string
		ratings []string
	}{
		{partly, []string{full, full, full, partly, partly}},
		{full, []string{full, full, full, full, full}},
		{not, []string{full, partly, full, full, not}},
		{none, []string{full, full, full, partly}}, // one is not assessed, so it could still be worse
		{not, []string{not}},                       // nothing can lift it from here
		{none, nil},
	} {
		if got := give(tt.ratings...); got != tt.want {
			t.Errorf("%v gives %s, not %s", tt.ratings, got, tt.want)
		}
	}
}

func TestARatingCountsUntilItsReviewDate(t *testing.T) {
	const action, where = "IT.PRO-06.2", "user-devices"
	old, fresh := rated(action, where, store.RatedFullyEffective), rated(action, where, store.RatedPartiallyEffective)
	old.CreatedAt = now.AddDate(0, -3, 0)
	find := func(ratings ...store.EssentialsRating) ActionResult {
		for _, p := range domain(t, Assess(Current(), ratings, now), where).Principles {
			for _, a := range p.Actions {
				if a.ID == action {
					return a
				}
			}
		}
		t.Fatal("not in this domain")
		return ActionResult{}
	}
	if got := find(old, fresh); got.Rating != store.RatedPartiallyEffective {
		t.Errorf("the newest rating should count, whichever comes first: %+v", got)
	}
	if got := find(fresh, old); got.Rating != store.RatedPartiallyEffective {
		t.Errorf("the newest rating should count, whichever comes first: %+v", got)
	}
	fresh.ExpiresAt = now
	if got := find(old, fresh); got.Rating != store.RatedNotAssessed || !got.Lapsed || got.Record == nil {
		t.Errorf("a rating that is due for review should no longer count, nor bring back an older one: %+v", got)
	}
	gone := rated(action, where, store.RatedNotAssessed)
	gone.CreatedAt = now
	if got := find(old, gone); got.Rating != store.RatedNotAssessed || got.Record != nil {
		t.Errorf("a rating that was withdrawn is still there: %+v", got)
	}
	if other := domain(t, Assess(Current(), []store.EssentialsRating{old}, now), "business-systems"); other.Percent != nil {
		t.Error("a rating in one domain counted in another")
	}
}

func TestTheStatementsGiveARating(t *testing.T) {
	a, ok := Current().Action("IT.PRO-06.1")
	if !ok || len(a.NotEffective) != 3 || len(a.PartiallyEffective) != 5 || len(a.FullyEffective) != 4 {
		t.Fatalf("%+v", a)
	}
	for _, tt := range []struct{ isTrue, want string }{
		{"", ""},
		{"FE-1 FE-2 FE-3 FE-4", store.RatedFullyEffective},
		{"FE-1 FE-2 FE-3", store.RatedPartiallyEffective},
		{"FE-1 FE-2 FE-3 FE-4 PE-2", store.RatedPartiallyEffective},
		{"FE-1 FE-2 FE-3 FE-4 NE-3", store.RatedNotEffective},
		{"PE-1", store.RatedPartiallyEffective},
	} {
		if got := a.FromStatements(strings.Fields(tt.isTrue)); got != tt.want {
			t.Errorf("%q gives %q, not %q", tt.isTrue, got, tt.want)
		}
	}
}

func TestTheFrameworkIsComplete(t *testing.T) {
	fw := Current()
	known := map[string]bool{}
	for _, d := range fw.Domains {
		known[d.ID] = true
	}
	actions := map[string]bool{}
	for _, p := range fw.Principles {
		if p.Name == "" || p.Text == "" || p.Function == "" || strings.Contains(p.Name, p.ID) {
			t.Errorf("%s: %q", p.ID, p.Name)
		}
		for _, a := range p.Actions {
			if actions[a.ID] {
				t.Errorf("%s is there twice", a.ID)
			}
			actions[a.ID] = true
			for _, d := range a.Domains {
				if !known[d] {
					t.Errorf("%s is in %q, which has no name", a.ID, d)
				}
			}
			for _, s := range a.Statements() {
				if s.ID == "" || s.Text == "" || strings.Contains(s.ID, "IT.") {
					t.Errorf("%s: %+v", a.ID, s)
				}
			}
			if len(a.References) == 0 {
				t.Errorf("%s has no references", a.ID)
			}
		}
	}
	if len(actions) != 58 || len(fw.Principles) != 28 {
		t.Errorf("%d actions and %d principles", len(actions), len(fw.Principles))
	}
	done, all := Assess(fw, nil, now).Assessed()
	if done != 0 || all != 212 {
		t.Errorf("%d of %d", done, all)
	}
}
