// Package when writes dates and times for people, in the time zone of the organisation. A report that somebody makes on the
// morning of the 27th in Canberra must not say the 26th, as it would in UTC.
package when

import (
	"fmt"
	"sync/atomic"
	"time"
	_ "time/tzdata" // the container has no time zones of its own
)

var zone atomic.Pointer[time.Location]

func init() { zone.Store(time.UTC) }

// Use sets the time zone, such as Australia/Sydney. The server does this once, when it starts.
func Use(name string) error {
	loc, err := time.LoadLocation(name)
	if err != nil || name == "" || name == "Local" {
		return fmt.Errorf("%q is not a time zone Numbat knows; use one such as Australia/Sydney", name)
	}
	zone.Store(loc)
	return nil
}

// Date writes a day, such as 27 December 2026.
func Date(t time.Time) string { return t.In(zone.Load()).Format("2 January 2006") }

// Day is Date without the year.
func Day(t time.Time) string { return t.In(zone.Load()).Format("2 January") }

// Time writes a moment, such as 27 December 2026 at 10:30 am AEDT.
func Time(t time.Time) string { return t.In(zone.Load()).Format("2 January 2006 at 3:04 pm MST") }

// Clock writes the time of a day, such as 10:30 am AEDT.
func Clock(t time.Time) string { return t.In(zone.Load()).Format("3:04 pm MST") }

// Sortable writes a moment for a table, such as 2026-12-27 10:30. Zone says in which time zone.
func Sortable(t time.Time) string { return t.In(zone.Load()).Format("2006-01-02 15:04") }

// Zone is the name of the time zone at a moment, such as AEDT.
func Zone(t time.Time) string { return t.In(zone.Load()).Format("MST") }
