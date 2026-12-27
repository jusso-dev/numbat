package compliance

import (
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

func TestWhatAnAgentCannotReadIsNotAGap(t *testing.T) {
	pc := func(host string, on bool) device {
		return device{Hostname: host, OS: "windows", OSName: "Windows 11 Enterprise", SecurityPosture: protocol.SecurityPosture{AVProduct: "Microsoft Defender Antivirus", AVEnabled: on, AVRealtimeProtection: on, AVSignaturesUpToDate: on, DiskEncrypted: on, FirewallEnabled: on}}
	}
	linux := device{Hostname: "WEB-01", OS: "linux", OSName: "Ubuntu 24.04 LTS", SecurityPosture: protocol.SecurityPosture{AVProduct: "None", DiskEncrypted: true, FirewallEnabled: true}}
	unread := pc("UNREAD", false)
	unread.SecurityPosture.FailedSections = []string{protocol.SectionEncryption}

	if a := malware(&facts{devices: []device{pc("A", true), linux}}); a.Status != StatusNotAssessed || !strings.Contains(a.Evidence, "WEB-01") {
		t.Errorf("the Linux agent does not look for antivirus, so nobody knows: %+v", a)
	}
	if a := malware(&facts{devices: []device{pc("A", false), linux}}); a.Status != StatusFail || strings.Contains(a.Evidence, "WEB-01") {
		t.Errorf("a gap that is known still counts, and only that one: %+v", a)
	}
	if a := encrypted(&facts{devices: []device{pc("A", true), unread}}); a.Status != StatusNotAssessed || !strings.Contains(a.Evidence, "UNREAD") {
		t.Errorf("a disk the agent could not read is not a disk without encryption: %+v", a)
	}
	if a := encrypted(&facts{devices: []device{pc("A", true), linux}}); a.Status != StatusPass {
		t.Errorf("everything is known and on: %+v", a)
	}
	if a := encrypted(&facts{}); a.Status != StatusNotAssessed {
		t.Errorf("no endpoints: %+v", a)
	}
}

func TestAnUnreadListOfAdministratorsProvesNothing(t *testing.T) {
	pc := func(host string, admins []string, failed ...string) device {
		return device{Hostname: host, OS: "windows", OSName: "Windows 11 Enterprise", LocalAdmins: admins, SecurityPosture: protocol.SecurityPosture{SMBv1Disabled: true, HardeningReported: true, FailedSections: failed}}
	}
	one, many := []string{"Administrator"}, []string{"Administrator", "a", "b"}
	if a := checkLeastPrivilege(&facts{devices: []device{pc("A", one), pc("EMPTY", nil)}}); a.Status != StatusNotAssessed || !strings.Contains(a.Evidence, "EMPTY") {
		t.Errorf("every Windows computer has an administrator, so an empty list was not read: %+v", a)
	}
	if a := checkLeastPrivilege(&facts{devices: []device{pc("A", many), pc("EMPTY", nil)}}); a.Status != StatusFail || strings.Contains(a.Evidence, "EMPTY") {
		t.Errorf("a gap that is known still counts, and only that one: %+v", a)
	}
	if a := checkLeastPrivilege(&facts{devices: []device{pc("A", one), pc("B", one)}}); a.Status != StatusPass {
		t.Errorf("both are known and fine: %+v", a)
	}

	server := pc("ROOT-ONLY", nil)
	server.OS, server.OSName = "linux", "Debian GNU/Linux 13"
	if a := checkLeastPrivilege(&facts{devices: []device{pc("A", one), server}}); a.Status != StatusPass {
		t.Errorf("a server where only root signs in has nobody to list: %+v", a)
	}

	// The same for Windows settings, one part of the set-up at a time.
	unread := pc("UNREAD", one, protocol.SectionHardening)
	unread.SecurityPosture.SMBv1Disabled = false
	if a := smb1Off(&facts{devices: []device{pc("A", one), unread}}); a.Status != StatusNotAssessed || !strings.Contains(a.Evidence, "UNREAD") {
		t.Errorf("a setting the agent could not read is not a gap: %+v", a)
	}
	macros := pc("NO-OFFICE", one, protocol.SectionOffice)
	if a := checkWindows(protocol.SectionOffice, "x", func(d *device) bool { return d.SecurityPosture.OfficeMacrosRestricted })(&facts{devices: []device{macros}}); a.Status != StatusNotAssessed {
		t.Errorf("%+v", a)
	}
}
