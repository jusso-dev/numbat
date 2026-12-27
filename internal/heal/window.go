package heal

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
	// Zone rules travel with the server, so windows are right on hosts with none installed.
	_ "time/tzdata"

	"github.com/jusso-dev/numbat/internal/store"
)

var tzLocationCache sync.Map

func loadLocationCached(tz string) *time.Location {
	key := strings.TrimSpace(tz)
	if key == "" {
		return time.UTC
	}
	if cached, ok := tzLocationCache.Load(key); ok {
		return cached.(*time.Location)
	}
	loc, err := time.LoadLocation(key)
	if err != nil {
		loc = time.UTC
	}
	tzLocationCache.Store(key, loc)
	return loc
}

var week = []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday, time.Saturday, time.Sunday}

// CheckMaintenanceWindow tidies a window before it is saved, and refuses one that would open at a time
// nobody asked for. An unknown time zone would otherwise be read as UTC, which is mid-morning in Sydney
// for a window meant to open at night.
func CheckMaintenanceWindow(mw *store.MaintenanceWindow) error {
	mw.Name = strings.TrimSpace(mw.Name)
	mw.Timezone = strings.TrimSpace(mw.Timezone)
	if mw.Name == "" {
		return errors.New("give the maintenance window a name")
	}
	if mw.Timezone == "" {
		return errors.New("choose a time zone")
	}
	if _, err := time.LoadLocation(mw.Timezone); err != nil || mw.Timezone == "Local" {
		return fmt.Errorf("%q is not a time zone Numbat knows; use one such as Australia/Sydney", mw.Timezone)
	}
	if mw.StartHour < 0 || mw.StartHour > 23 || mw.EndHour < 0 || mw.EndHour > 23 {
		return errors.New("start and end hours go from 0 to 23")
	}
	days := make([]string, 0, len(week))
	for _, wd := range week {
		if slices.ContainsFunc(mw.Days, func(d string) bool { return sameDay(d, wd) }) {
			days = append(days, wd.String()[:3])
		}
	}
	for _, d := range mw.Days {
		if !slices.ContainsFunc(week, func(wd time.Weekday) bool { return sameDay(d, wd) }) {
			return fmt.Errorf("%q is not a day of the week", d)
		}
	}
	if len(days) == 0 {
		return errors.New("choose at least one day")
	}
	mw.Days = days
	return nil
}

// sameDay accepts "Mon" or "Monday" in any case.
func sameDay(given string, wd time.Weekday) bool {
	given = strings.TrimSpace(given)
	return strings.EqualFold(given, wd.String()[:3]) || strings.EqualFold(given, wd.String())
}

// IsWithinMaintenanceWindow evaluates whether atTime falls within the configured timezone, weekday, and hour window.
// The end hour is exclusive, so 22:00 to 05:00 closes at 05:00. Overnight hours belong to the day the window
// opened, and equal start and end hours mean a full 24 hours.
func IsWithinMaintenanceWindow(mw *store.MaintenanceWindow, atTime time.Time) bool {
	if mw == nil || !mw.Enabled {
		return true
	}
	local := atTime.In(loadLocationCached(mw.Timezone))
	length := (mw.EndHour - mw.StartHour + 24) % 24
	if length == 0 {
		length = 24
	}
	if (local.Hour()-mw.StartHour+24)%24 >= length {
		return false
	}
	openedOn := local.Weekday()
	if local.Hour() < mw.StartHour {
		openedOn = (openedOn + 6) % 7
	}
	return dayMatches(mw.Days, openedOn)
}

// NextWindowOpensAt finds the next timestamp (at hour boundary) when the maintenance window
// will be open, scanning forward up to 7 days. Returns (atTime, true) if already open.
func NextWindowOpensAt(mw *store.MaintenanceWindow, atTime time.Time) (time.Time, bool) {
	if mw == nil || !mw.Enabled || IsWithinMaintenanceWindow(mw, atTime) {
		return atTime.UTC(), true
	}
	loc := loadLocationCached(mw.Timezone)
	// Start scanning at the top of the next local hour.
	local := topOfHour(atTime.In(loc)).Add(time.Hour)
	for i := 0; i < 168; i++ {
		cand := local.Add(time.Duration(i) * time.Hour)
		if IsWithinMaintenanceWindow(mw, cand) {
			return cand.UTC(), true
		}
	}
	return time.Time{}, false
}

// windowClosesAt is when the window that is open at atTime closes, or the zero time if it never does.
func windowClosesAt(mw *store.MaintenanceWindow, atTime time.Time) time.Time {
	local := topOfHour(atTime.In(loadLocationCached(mw.Timezone))).Add(time.Hour)
	for i := range 7 * 24 {
		if at := local.Add(time.Duration(i) * time.Hour); !IsWithinMaintenanceWindow(mw, at) {
			return at.UTC()
		}
	}
	return time.Time{}
}

// topOfHour steps back to the start of the local hour. Truncate works on absolute time, which is half an hour out in
// places like Adelaide.
func topOfHour(local time.Time) time.Time {
	return local.Add(-time.Duration(local.Minute())*time.Minute - time.Duration(local.Second())*time.Second - time.Duration(local.Nanosecond()))
}

// LocalTimeFormatted formats atTime inside the maintenance window's configured timezone.
func LocalTimeFormatted(mw *store.MaintenanceWindow, atTime time.Time) string {
	loc := loadLocationCached(mw.Timezone)
	return atTime.In(loc).Format("Mon 15:04 MST")
}

func dayMatches(days []string, wd time.Weekday) bool {
	return len(days) == 0 || slices.ContainsFunc(days, func(d string) bool { return sameDay(d, wd) })
}
