package endpoint

import (
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestEnrolledBefore(t *testing.T) {
	day := func(n int) time.Time { return time.Date(2026, 12, n, 9, 0, 0, 0, time.UTC) }
	dev := func(id, host, serial string, created, seen int) store.Device {
		return store.Device{ID: id, Hostname: host, OS: "windows", Hardware: protocol.HardwareInfo{SerialNumber: serial}, CreatedAt: day(created), LastSeenAt: day(seen)}
	}
	now := dev("new", "SYD-LT01", "ABC123", 20, 26)
	mac := dev("mac", "SYD-LT01", "ABC123", 1, 19)
	mac.OS = "darwin"
	all := []store.Device{
		now,
		dev("older", "SYD-LT01", "abc123 ", 1, 19),
		dev("oldest-renamed", "OLD-NAME", "ABC123", 1, 5),
		dev("still-reporting", "SYD-LT01", "ABC123", 1, 26), // a claim to somebody else's serial number changes nothing
		dev("newer", "SYD-LT01", "ABC123", 25, 26),
		dev("replacement-laptop", "SYD-LT01", "XYZ789", 1, 19),
		dev("no-serial-same-name", "syd-lt01", "To be filled by O.E.M.", 2, 18),
		dev("no-serial-other-name", "BNE-LT02", "", 2, 18),
		mac,
	}
	got := ""
	for _, o := range EnrolledBefore(&now, all) {
		got += o.ID + " "
	}
	if got != "older no-serial-same-name oldest-renamed " {
		t.Fatalf("matched: %s", got)
	}
	// Cloned machines often share a serial number that means nothing.
	a, b := dev("a", "WEB-01", "0000000", 20, 26), dev("b", "WEB-02", "0000000", 1, 19)
	if found := EnrolledBefore(&a, []store.Device{a, b}); len(found) != 0 {
		t.Fatalf("two servers with an empty serial number were taken for one: %v", found)
	}
}
