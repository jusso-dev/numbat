package api

import (
	"context"
	"testing"
	"time"
)

func TestRecentResultsAreReusedOnlyWhenThatIsSafe(t *testing.T) {
	rig := newSignInRig(t, "")
	s := NewServer(Dependencies{Store: rig.store, Audit: rig.log, Auth: rig.auth, ReuseFor: time.Hour})
	var r recent[int]
	made := 0
	get := func(ctx context.Context) int {
		t.Helper()
		return must(r.get(ctx, s, func(context.Context) (int, error) { made++; return made, nil }))
	}
	report := func() { _ = rig.store.SetSetting(t.Context(), "k", time.Now().String()) } // an agent changing the database

	person := t.Context()
	if get(person) != 1 || get(person) != 1 {
		t.Fatal("worked it out twice with nothing changed")
	}
	report()
	if get(person) != 1 {
		t.Fatal("agents reporting should not make every page slow")
	}
	if got := get(context.WithValue(person, changing{}, true)); got != 2 {
		t.Fatalf("a request that changed something saw an old result: %d", got)
	}
	report()
	s.edits.Add(1) // somebody changed something
	if got := get(person); got != 3 {
		t.Fatalf("a person's change did not show: %d", got)
	}
	r.at = time.Now().Add(-2 * time.Hour)
	report()
	if got := get(person); got != 4 {
		t.Fatalf("an old result was kept: %d", got)
	}

	s.deps.ReuseFor = 0
	report()
	if got := get(person); got != 5 {
		t.Fatalf("got %d", got)
	}
}
