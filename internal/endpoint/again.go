package endpoint

import (
	"slices"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
)

// noSerial lists what firmware reports when nobody set a serial number. Many computers share these.
var noSerial = []string{
	"", "none", "0", "n/a", "na", "unknown", "default string", "not specified", "not applicable", "not available", "system serial number",
	"to be filled by o.e.m.", "to be filled by oem", "o.e.m.", "oem", "invalid", "empty", "123456789", "0123456789",
}

func serialOf(d *store.Device) string {
	s := strings.ToLower(strings.TrimSpace(d.Hardware.SerialNumber))
	if slices.Contains(noSerial, s) || strings.Trim(s, "0") == "" || strings.Trim(s, "x") == "" {
		return ""
	}
	return s
}

// EnrolledBefore finds earlier records of the same computer. An agent that loses its state, or a computer that is set
// up again, enrols as if it were new. A record that is still reporting is a different computer, whatever it claims.
//
// A match is only ever a suggestion. An agent says what its own serial number is, so anyone with an enrolment token
// could claim somebody else's.
func EnrolledBefore(d *store.Device, all []store.Device) []store.Device {
	var out []store.Device
	serial := serialOf(d)
	for i := range all {
		o := &all[i]
		if o.ID == d.ID || o.OS != d.OS || !o.CreatedAt.Before(d.CreatedAt) || o.LastSeenAt.After(d.CreatedAt) {
			continue
		}
		theirs := serialOf(o)
		same := serial != "" && serial == theirs
		if serial == "" || theirs == "" {
			same = strings.EqualFold(o.Hostname, d.Hostname)
		}
		if same {
			out = append(out, *o)
		}
	}
	slices.SortFunc(out, func(a, b store.Device) int { return b.LastSeenAt.Compare(a.LastSeenAt) })
	return out
}
