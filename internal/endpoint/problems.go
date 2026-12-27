// Package endpoint says what is wrong with one endpoint, in words anyone can act on.
package endpoint

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/osinfo"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// quietAfter is how long an endpoint can go without checking in before that is worth saying.
const quietAfter = 24 * time.Hour

// endingSoon leaves time to plan an upgrade.
const endingSoon = 90 * quietAfter

// Problem is one thing that should change on an endpoint.
type Problem struct {
	ID   string `json:"id"`
	Text string `json:"text"`
	// Serious problems leave the endpoint open to attack by themselves. The others make an attack easier.
	Serious bool `json:"serious"`
	// FixID is the Auto-Heal setting that puts it right, if there is one.
	FixID string `json:"fix_id,omitempty"`
	// ByHand is why Auto-Heal cannot put it right on this endpoint.
	ByHand string `json:"by_hand,omitempty"`
}

var sectionNames = map[string]string{
	protocol.SectionOS:         "its operating system version",
	protocol.SectionHardware:   "its hardware",
	protocol.SectionAntivirus:  "its antivirus",
	protocol.SectionEncryption: "its disk encryption",
	protocol.SectionFirewall:   "its firewall",
	protocol.SectionHardening:  "its Windows security settings",
	protocol.SectionLAPS:       "whether Windows LAPS works",
	protocol.SectionOffice:     "its Office macro setting",
	protocol.SectionAdmins:     "its administrators",
	protocol.SectionUpdates:    "its waiting updates",
	protocol.SectionPorts:      "its open ports",
	protocol.SectionIdentity:   "its identity",
	protocol.SectionSoftware:   "its installed apps",
}

// Problems lists what is wrong with an endpoint, serious ones first. Anything the agent could not read is
// said to be unknown, and never counted as good or bad.
func Problems(d *store.Device, now time.Time) []Problem {
	p, windows := &d.SecurityPosture, d.OS == "windows"
	found := []Problem{} // sent as an empty list, not null
	add := func(serious bool, id, fix, text string, args ...any) {
		if !windows {
			fix = "" // Auto-Heal only changes Windows
		}
		found = append(found, Problem{ID: id, Text: fmt.Sprintf(text, args...), Serious: serious, FixID: fix})
	}
	if !d.HasReported() {
		add(false, "no-inventory", "", "It has enrolled, but has not sent its inventory yet")
		return found
	}
	read := d.Knows

	support := osinfo.CheckSupport(d.OSHost(), now)
	system := firstOf(osinfo.Identify(d.OSHost()).Name, d.OSName)
	ends, err := time.Parse("2006-01-02", support.EndsOn)
	switch dated := err == nil; {
	case support.Status == osinfo.Ended && dated:
		add(true, "os-ended", "", "%s stopped getting security updates on %s", system, ends.Format("2 January 2006"))
	case support.Status == osinfo.Ended:
		add(true, "os-ended", "", "%s no longer gets security updates", system)
	case support.Status == osinfo.Supported && dated && ends.Sub(now) < endingSoon:
		add(false, "os-ending", "", "%s stops getting security updates on %s", system, ends.Format("2 January 2006"))
	}
	switch d.Unchecked {
	case store.UncheckedNoData:
		add(false, "unchecked", "", "%s is not checked for vulnerabilities, because this server has not downloaded the data for it", system)
	case store.UncheckedOldData:
		add(false, "unchecked", "", "Newer flaws in %s are not found, because this server has old data for it", system)
	case store.UncheckedNotCovered:
		add(false, "unchecked", "", "%s is not checked for vulnerabilities, because Numbat has no data for it", system)
	}
	if read(protocol.SectionAntivirus) {
		fix := ""
		if strings.Contains(strings.ToLower(p.AVProduct), "defender") {
			fix = "enable_defender_realtime"
		}
		switch {
		case !p.AVEnabled || !p.AVRealtimeProtection:
			add(true, "antivirus-off", fix, "Antivirus is not protecting it")
		case !p.AVSignaturesUpToDate:
			add(false, "antivirus-old", fix, "Its antivirus definitions are out of date")
		}
	}
	if read(protocol.SectionEncryption) && !p.DiskEncrypted {
		if d.OS == "linux" {
			// Most are virtual machines, whose disks are encrypted underneath, where the agent cannot see it.
			add(false, "disk", "", "Linux does not encrypt its disk. Check that your cloud or hypervisor does")
		} else {
			add(true, "disk", "enable_bitlocker", "Its disk is not encrypted")
		}
	}
	if read(protocol.SectionFirewall) && !p.FirewallEnabled {
		add(true, "firewall", "enable_firewall_all", "Its firewall is off")
	}
	if read(protocol.SectionUpdates) && p.OSCriticalPending > 0 {
		add(true, "updates", "", "%s waiting", count(p.OSCriticalPending, "critical system update is", "critical system updates are"))
	}
	if windows && read(protocol.SectionHardware) {
		if !d.Hardware.SecureBoot {
			add(true, "secure-boot", "", "Secure Boot is off")
		}
		if tpm := strings.ToLower(strings.TrimSpace(d.Hardware.TPMVersion)); tpm == "" || tpm == "none" || strings.HasPrefix(tpm, "1.") {
			add(false, "tpm", "", "It has no TPM 2.0 security chip")
		}
	}
	if windows && p.HardeningReported {
		if !p.SMBv1Disabled {
			add(true, "smbv1", "disable_smbv1", "SMBv1 is on")
		}
		if !p.WindowsLAPSEnabled && read(protocol.SectionLAPS) {
			add(false, "laps", "enable_windows_laps", "Windows LAPS does not manage its administrator password")
		}
	}
	if windows && read(protocol.SectionOffice) && !p.OfficeMacrosRestricted {
		add(false, "macros", "restrict_office_macros", "Office macros from the internet can run")
	}
	if windows && read(protocol.SectionAntivirus) {
		if want := protocol.ASRBaselineBlockCount(); p.ASRRulesCount < want {
			add(false, "asr", "enable_defender_asr", "%d of %d attack surface reduction rules are blocking", p.ASRRulesCount, want)
		}
		if !p.ControlledFolderAccess {
			add(false, "folders", "enable_controlled_folder_access", "Controlled folder access is off")
		}
	}
	if len(d.LocalAdmins) > 2 && read(protocol.SectionAdmins) {
		add(false, "admins", "", "%d accounts or groups are administrators", len(d.LocalAdmins))
	}
	if quiet := now.Sub(d.LastSeenAt); quiet > quietAfter {
		add(quiet > 7*quietAfter, "quiet", "", "It has not checked in for %s", count(int(quiet/quietAfter), "day", "days"))
	}
	if len(p.FailedSections) > 0 {
		parts := make([]string, 0, len(p.FailedSections))
		for _, s := range p.FailedSections {
			parts = append(parts, firstOf(sectionNames[s], s))
		}
		add(false, "unread", "", "Its agent could not check %s", strings.Join(parts, ", "))
	}
	slices.SortStableFunc(found, func(a, b Problem) int {
		switch {
		case a.Serious == b.Serious:
			return 0
		case a.Serious:
			return -1
		}
		return 1
	})
	return found
}

func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
