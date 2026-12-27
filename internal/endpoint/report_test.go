package endpoint

import (
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// Somebody reads this during an incident. "Off" and "none" have to mean that an agent looked.
func TestTheReportSaysWhatNobodyKnows(t *testing.T) {
	page := func(d store.Device) string {
		t.Helper()
		raw, err := Report{OrganisationName: "Agency", PreparedBy: "a@example.org", At: now, Device: &d, Problems: Problems(&d, now)}.HTML()
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	cell := func(html, label string) string {
		_, rest, _ := strings.Cut(html, "<tr><th>"+label+"</th><td>")
		value, _, _ := strings.Cut(rest, "</td>")
		return value
	}

	blind := healthy()
	blind.LocalAdmins, blind.SecurityPosture.DiskEncrypted = nil, false
	blind.SecurityPosture.FailedSections = []string{protocol.SectionEncryption, protocol.SectionPorts, protocol.SectionAdmins}
	fresh := store.Device{Hostname: "NEW", OS: "windows", OSName: "windows"}
	seen := healthy()
	seen.LocalAdmins, seen.SecurityPosture.DiskEncrypted = nil, false
	for name, tc := range map[string]struct {
		device             store.Device
		admins, ports, enc string
	}{
		"its agent could not look": {blind, "Not known", "Not known", "Not known"},
		"it never reported":        {fresh, "Not known", "Not known", "Not known"},
		"its agent looked":         {seen, "None", "None", "Off"},
	} {
		html := page(tc.device)
		if a, p, e := cell(html, "Administrators"), cell(html, "Open ports"), cell(html, "Disk encryption"); a != tc.admins || p != tc.ports || e != tc.enc {
			t.Errorf("%s: administrators %q, ports %q, encryption %q", name, a, p, e)
		}
	}
	if html := page(fresh); strings.Contains(html, "found no way for an attacker") || !strings.HasPrefix(cell(html, "Last checked in"), "Not yet") || strings.Contains(html, time.Time{}.Format("2006")) {
		t.Error("an endpoint that never reported looks safe, or has a date")
	}
	if html := page(seen); !strings.Contains(html, "found no way for an attacker") {
		t.Error("no path was found, and the report does not say so")
	}
}
