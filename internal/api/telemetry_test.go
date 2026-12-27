package api

import (
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestFailedInventoryNeverLooksLikeAFix(t *testing.T) {
	now := time.Now().UTC()
	known := func() *store.Device {
		return &store.Device{
			OS: "windows", OSName: "Microsoft Windows 11 Enterprise", OSBuild: "26100.1", LocalAdmins: []string{"a", "b", "c"},
			Software:        []protocol.SoftwareItem{{Name: "Google Chrome", Version: "129"}},
			SecurityPosture: protocol.SecurityPosture{SMBv1Disabled: false, DiskEncrypted: false, OSCriticalPending: 3, AVProduct: "Microsoft Defender Antivirus", AVEnabled: true},
		}
	}

	// An agent that sends nothing at all, without saying so.
	d := known()
	applySnapshot(d, &protocol.TelemetrySnapshot{OS: "windows"}, now)
	if len(d.Software) != 1 || d.OSBuild != "26100.1" || len(d.SecurityPosture.FailedSections) != 1 {
		t.Fatalf("an empty upload wiped the inventory: %+v", d)
	}

	// An agent that says which parts failed.
	d = known()
	applySnapshot(d, &protocol.TelemetrySnapshot{
		OS: "windows", OSName: "Microsoft Windows 11 Enterprise", OSBuild: "22631.1",
		InstalledSoftware: []protocol.SoftwareItem{{Name: "Google Chrome", Version: "131"}},
		SecurityPosture: protocol.SecurityPosture{
			SMBv1Disabled: true, DiskEncrypted: true,
			FailedSections: []string{protocol.SectionAdmins, protocol.SectionUpdates, protocol.SectionAntivirus},
		},
	}, now)
	p := d.SecurityPosture
	if len(d.LocalAdmins) != 3 || p.OSCriticalPending != 3 || !p.AVEnabled {
		t.Errorf("failed sections replaced known values: admins=%v pending=%d av=%v", d.LocalAdmins, p.OSCriticalPending, p.AVEnabled)
	}
	if d.Software[0].Version != "131" || !p.SMBv1Disabled || !p.DiskEncrypted {
		t.Errorf("sections that worked were not updated: %+v", d)
	}
	// The agent cannot vouch for a release that is out of support.
	if at := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC); func() bool {
		applySnapshot(d, &protocol.TelemetrySnapshot{OS: "windows", OSName: d.OSName, OSBuild: "22631.1", InstalledSoftware: d.Software, SecurityPosture: protocol.SecurityPosture{OSSupported: true}}, at)
		return d.SecurityPosture.OSSupported
	}() {
		t.Error("Windows 11 23H2 was reported as supported after its end date")
	}
}
