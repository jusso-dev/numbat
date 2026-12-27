package when

import (
	"testing"
	"time"
)

func TestAMorningInCanberraIsNotTheDayBefore(t *testing.T) {
	at := time.Date(2026, 12, 26, 23, 30, 0, 0, time.UTC)
	if got := Time(at); got != "26 December 2026 at 11:30 pm UTC" {
		t.Error(got)
	}
	if err := Use("Australia/Sydney"); err != nil {
		t.Fatal(err)
	}
	defer zone.Store(time.UTC)
	if Date(at) != "27 December 2026" || Day(at) != "27 December" || Time(at) != "27 December 2026 at 10:30 am AEDT" || Clock(at) != "10:30 am AEDT" || Sortable(at) != "2026-12-27 10:30" || Zone(at) != "AEDT" {
		t.Error(Date(at), Day(at), Time(at), Clock(at), Sortable(at), Zone(at))
	}
	if got := Zone(at.AddDate(0, 6, 0)); got != "AEST" {
		t.Error(got)
	}
	for _, name := range []string{"", "Local", "Canberra", "AEST+10"} {
		if Use(name) == nil {
			t.Errorf("%q was accepted", name)
		}
	}
}
