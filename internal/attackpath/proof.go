package attackpath

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// A fix is only said to break an attack path if the path is gone when the analysis is run again without the
// weakness. Each recommended fix therefore carries the change it makes to the estate.

// change applies a fix to a copy of the estate, and returns the endpoints it altered.
type change func(m *Input) []string

// editDevices changes the endpoints for which edit returns true, leaving the original data alone.
func editDevices(m *Input, edit func(d *store.Device) bool) []string {
	var changed []string
	for i := range m.Devices {
		if edit(&m.Devices[i]) {
			changed = append(changed, m.Devices[i].Hostname)
		}
	}
	return changed
}

// setPosture turns on a security setting everywhere it is off.
func setPosture(on func(p *protocol.SecurityPosture) *bool) change {
	return func(m *Input) []string {
		return editDevices(m, func(d *store.Device) bool {
			v := on(&d.SecurityPosture)
			if *v {
				return false
			}
			*v = true
			return true
		})
	}
}

// hardeningChanges says what each Auto-Heal hardening fix does.
var hardeningChanges = map[string]change{
	"disable_smbv1":                   setPosture(func(p *protocol.SecurityPosture) *bool { return &p.SMBv1Disabled }),
	"restrict_office_macros":          setPosture(func(p *protocol.SecurityPosture) *bool { return &p.OfficeMacrosRestricted }),
	"enable_bitlocker":                setPosture(func(p *protocol.SecurityPosture) *bool { return &p.DiskEncrypted }),
	"enable_controlled_folder_access": setPosture(func(p *protocol.SecurityPosture) *bool { return &p.ControlledFolderAccess }),
	"enable_firewall_all":             setPosture(func(p *protocol.SecurityPosture) *bool { return &p.FirewallEnabled }),
	"enable_defender_realtime":        setPosture(func(p *protocol.SecurityPosture) *bool { return &p.AVRealtimeProtection }),
	"enable_defender_asr": func(m *Input) []string {
		return editDevices(m, func(d *store.Device) bool {
			p := &d.SecurityPosture
			if p.ASREnabled && p.ASRRulesCount >= fullASR {
				return false
			}
			p.ASREnabled, p.ASRRulesCount = true, fullASR
			return true
		})
	},
}

// fullASR is how many attack surface reduction rules Auto-Heal turns on.
const fullASR = 16

// fixTitle names a fix for the whole estate. Without one, the fix keeps the title it was given on the path.
var fixTitle = map[string]string{
	"disable_smbv1":                   "Turn off SMBv1",
	"restrict_office_macros":          "Block Office macros from the internet",
	"enable_bitlocker":                "Turn on BitLocker",
	"enable_controlled_folder_access": "Turn on controlled folder access",
	"enable_firewall_all":             "Turn on Windows Firewall",
	"enable_defender_realtime":        "Turn on Defender real-time protection",
	"enable_defender_asr":             "Turn on attack surface reduction rules",
}

// onOne limits a change to a single endpoint.
func onOne(id string, edit func(d *store.Device)) change {
	return func(m *Input) []string {
		return editDevices(m, func(d *store.Device) bool {
			if d.ID == id {
				edit(d)
			}
			return d.ID == id
		})
	}
}

// updated is what happens when some software is updated or removed: its vulnerabilities go.
func updated(same func(f *store.VulnFinding) bool) change {
	return func(m *Input) []string {
		hosts := map[string]bool{}
		m.Findings = slices.DeleteFunc(slices.Clone(m.Findings), func(f store.VulnFinding) bool {
			if same(&f) {
				hosts[f.Hostname] = true
				return true
			}
			return false
		})
		return sortedMapKeys(hosts)
	}
}

func uninstalled(name string) change {
	return func(m *Input) []string {
		updated(func(f *store.VulnFinding) bool { return strings.EqualFold(f.SoftwareName, name) })(m)
		return editDevices(m, func(d *store.Device) bool {
			before := len(d.Software)
			d.Software = slices.DeleteFunc(slices.Clone(d.Software), func(s protocol.SoftwareItem) bool { return strings.EqualFold(s.Name, name) })
			return len(d.Software) < before
		})
	}
}

// withoutAdmins removes accounts from the local Administrators group.
func withoutAdmins(remove func(d *store.Device, account string) bool) change {
	return func(m *Input) []string {
		return editDevices(m, func(d *store.Device) bool {
			before := len(d.LocalAdmins)
			d.LocalAdmins = slices.DeleteFunc(slices.Clone(d.LocalAdmins), func(a string) bool { return remove(d, a) })
			return len(d.LocalAdmins) < before
		})
	}
}

// scanFixed removes scan results, as if the target was scanned again after the work.
func scanFixed(scanType string, fixed func(run *store.ScanRun, f *store.ScanFinding) bool) change {
	return func(m *Input) []string {
		m.Scans = slices.Clone(m.Scans)
		for i := range m.Scans {
			run := &m.Scans[i]
			if run.ScanType == scanType {
				run.Findings = slices.DeleteFunc(slices.Clone(run.Findings), func(f store.ScanFinding) bool { return fixed(run, &f) })
			}
		}
		return nil
	}
}

// tenant changes Microsoft 365 settings.
func tenant(edit func(s *m365.Snapshot)) change {
	return func(m *Input) []string {
		if m.M365 != nil {
			s := *m.M365
			edit(&s)
			m.M365 = &s
		}
		return nil
	}
}

// cloudFixed marks one cloud setting finding as passing on a deep copy of the snapshot so input state is never mutated.
func cloudFixed(service, findingID string) change {
	return func(m *Input) []string {
		if len(m.Cloud) == 0 {
			return nil
		}
		m.Cloud = slices.Clone(m.Cloud)
		for i := range m.Cloud {
			svc := &m.Cloud[i]
			if svc.Snapshot == nil || firstNonEmpty(svc.ID, svc.Snapshot.Service) != service {
				continue
			}
			snap := *svc.Snapshot
			snap.Findings = slices.Clone(snap.Findings)
			for j := range snap.Findings {
				if snap.Findings[j].ID == findingID {
					snap.Findings[j].Status = cloud.Pass
					snap.Findings[j].Wrong = []cloud.Resource{}
					snap.Findings[j].WrongTotal = 0
				}
			}
			svc.Snapshot = &snap
		}
		return nil
	}
}

// m365FindingFixed marks one Microsoft 365 posture finding as passing on a deep copy of the snapshot so input state is never mutated.
func m365FindingFixed(checkID string) change {
	return func(m *Input) []string {
		if m.M365 == nil {
			return nil
		}
		snap := *m.M365
		snap.Findings = slices.Clone(snap.Findings)
		for i := range snap.Findings {
			if snap.Findings[i].CheckID == checkID {
				snap.Findings[i].Status = "pass"
			}
		}
		m.M365 = &snap
		return nil
	}
}

func inOrder(changes ...change) change {
	return func(m *Input) []string {
		var hosts []string
		for _, c := range changes {
			hosts = append(hosts, c(m)...)
		}
		return uniqueStrings(hosts)
	}
}

// protectAdmins is what "phishing-resistant MFA for administrators, with no standing access" does.
var protectAdmins = tenant(func(s *m365.Snapshot) {
	s.ConditionalAccess.PhishingResistantAdmins = true
	s.EntraMFA.AdminsWithoutPRMFACount = 0
	s.PrivilegedIdentity.PermanentGlobalAdmins = 0
	s.PrivilegedIdentity.Assignments = slices.Clone(s.PrivilegedIdentity.Assignments)
	for i := range s.PrivilegedIdentity.Assignments {
		if a := &s.PrivilegedIdentity.Assignments[i]; !a.IsBreakGlass {
			a.AssignmentType = "eligible"
		}
	}
})

// dmarcEnforced stops other people sending email as the domain.
func dmarcEnforced(domain string) change {
	return inOrder(
		scanFixed("external", func(r *store.ScanRun, f *store.ScanFinding) bool {
			return f.Category == "dns_email" && firstNonEmpty(f.Host, r.Target) == domain
		}),
		tenant(func(s *m365.Snapshot) {
			s.ExchangeEmail.Domains = slices.Clone(s.ExchangeEmail.Domains)
			for i := range s.ExchangeEmail.Domains {
				if d := &s.ExchangeEmail.Domains[i]; d.Domain == domain {
					d.DMARCStatus = m365.DMARCEnforced
				}
			}
		}),
	)
}

var requireCompliantDevices = tenant(func(s *m365.Snapshot) { s.ConditionalAccess.CompliantDeviceEnforced = true })

// applicable returns a copy of the estate in which settings that an operating system does not have, or that
// an endpoint has not reported, are not treated as weaknesses.
func applicable(in Input) Input {
	in.Devices = slices.Clone(in.Devices)
	for i := range in.Devices {
		d := &in.Devices[i]
		p := &d.SecurityPosture
		if d.OS != "windows" || !p.HardeningReported || !d.Knows(protocol.SectionHardening) {
			p.SMBv1Disabled, p.WindowsLAPSEnabled = true, true
		}
		if d.OS != "windows" || !p.HardeningReported || !d.Knows(protocol.SectionAntivirus) {
			p.ControlledFolderAccess, p.ASREnabled, p.ASRRulesCount = true, true, fullASR
		}
		if !d.Knows(protocol.SectionAntivirus) {
			p.AVEnabled, p.AVRealtimeProtection, p.AVSignaturesUpToDate = true, true, true
		}
		if !d.Knows(protocol.SectionFirewall) {
			p.FirewallEnabled = true
		}
		if !d.Knows(protocol.SectionEncryption) {
			p.DiskEncrypted = true
		}
		if !d.Knows(protocol.SectionUpdates) {
			p.OSCriticalPending = 0
		}
		if !d.Knows(protocol.SectionOffice) {
			p.OfficeMacrosRestricted = true
		}
		if d.OS != "windows" || !d.Knows(protocol.SectionHardware) {
			d.Hardware.SecureBoot, d.Hardware.TPMVersion = true, "not applicable"
		}
		if d.OS != "windows" {
			p.OfficeMacrosRestricted = true
			// Macs have their own secure boot chain, and no TPM.
			d.Hardware.SecureBoot, d.Hardware.TPMVersion = true, "not applicable"
		}
	}
	return in
}

func nameWithID(d *store.Device) string { return fmt.Sprintf("%s (%s)", d.Hostname, d.ID) }

// distinctNames tells two endpoints with the same name apart. Paths are known by the name of their endpoint, so without
// this, accepting the risk on one would hide it on the other.
func distinctNames(devices []store.Device) []store.Device {
	count := map[string]int{}
	for i := range devices {
		count[slug(devices[i].Hostname)]++
	}
	out := slices.Clone(devices)
	for i := range out {
		if d := &out[i]; count[slug(d.Hostname)] > 1 {
			d.Hostname = nameWithID(d)
		}
	}
	return out
}

// staleAfter is how old an inventory can be before a path that rests on it has to say so.
const staleAfter = 7 * 24 * time.Hour

// datePaths adds the date of the evidence to paths through an endpoint that has not reported for a while. It may have
// been fixed, or have got worse, since.
func datePaths(paths []DiscoveredPath, devices []store.Device) {
	seen := map[string]time.Time{}
	for i := range devices {
		seen[devices[i].ID] = devices[i].LastSeenAt
	}
	for i := range paths {
		p := &paths[i]
		for _, id := range p.devices {
			p.DefenderKQL = strings.ReplaceAll(p.DefenderKQL, " ("+id+")", "") // Defender knows the plain name
		}
		if strings.HasPrefix(p.ID, "AP-STALE-AGENT-") {
			continue
		}
		var oldest time.Time
		for _, id := range p.devices {
			if at := seen[id]; !at.IsZero() && time.Since(at) > staleAfter && (oldest.IsZero() || at.Before(oldest)) {
				oldest = at
			}
		}
		if !oldest.IsZero() {
			p.Likelihood = strings.TrimSpace(p.Likelihood) + fmt.Sprintf(" This is from its last report, on %s.", when.Date(oldest))
		}
	}
}

// proveFixes runs the analysis again after each fix, and records on every path which fixes break it. It
// returns the endpoints each fix changes.
func proveFixes(in Input, pol Policy, paths []DiscoveredPath) map[string]*proof {
	out := map[string]*proof{}
	listed := map[string][]int{}
	for i := range paths {
		for j := range paths[i].BreakTheChain {
			act := &paths[i].BreakTheChain[j]
			if act.change == nil {
				act.change = hardeningChanges[act.BenchmarkFixID]
			}
			if out[act.ID] == nil {
				out[act.ID] = &proof{}
			}
			listed[act.ID] = append(listed[act.ID], i)
		}
	}
	// gone reports which of the given paths are missing after some fixes. Only the endpoints on those paths
	// matter, which keeps this quick on a large estate.
	estate := indexed(in)
	gone := func(which []int, fixes ...change) (map[int]bool, []string) {
		m := estate.onlyDevicesOn(paths, which)
		m.keepWeakPaths = true
		hosts := inOrder(fixes...)(&m)
		left := map[string]bool{}
		for _, p := range discover(m, pol) {
			left[p.ID] = true
		}
		broken := map[int]bool{}
		for _, i := range which {
			broken[i] = !left[paths[i].ID]
		}
		return broken, hosts
	}

	for id, which := range listed {
		var fix change
		for j := range paths[which[0]].BreakTheChain {
			if act := &paths[which[0]].BreakTheChain[j]; act.ID == id {
				fix = act.change
			}
		}
		if fix == nil {
			continue
		}
		broken, hosts := gone(which, fix)
		out[id].hosts = hosts
		for _, i := range which {
			for j := range paths[i].BreakTheChain {
				if act := &paths[i].BreakTheChain[j]; act.ID == id {
					act.Breaks = broken[i]
				}
			}
		}
	}

	for i := range paths {
		acts := paths[i].BreakTheChain
		slices.SortStableFunc(acts, func(a, b RemediationAction) int {
			switch {
			case a.Breaks == b.Breaks:
				return 0
			case a.Breaks:
				return -1
			}
			return 1
		})
		if len(acts) > 0 && !acts[0].Breaks {
			paths[i].NeedsAll = smallestSet(acts, func(fixes []change) bool {
				broken, _ := gone([]int{i}, fixes...)
				return broken[i]
			})
		}
	}
	return out
}

// smallestSet returns the fixes that are all needed to break a path, or nothing if even all of them do not.
func smallestSet(acts []RemediationAction, breaks func([]change) bool) []string {
	need := slices.Clone(acts)
	fixes := func(list []RemediationAction) []change {
		out := make([]change, 0, len(list))
		for _, a := range list {
			if a.change != nil {
				out = append(out, a.change)
			}
		}
		return out
	}
	if !breaks(fixes(need)) {
		return nil
	}
	for i := len(need) - 1; i >= 0; i-- {
		if without := slices.Delete(slices.Clone(need), i, i+1); breaks(fixes(without)) {
			need = without
		}
	}
	ids := make([]string, 0, len(need))
	for _, a := range need {
		ids = append(ids, a.ID)
	}
	return ids
}

type proof struct {
	hosts []string
}

// estateIndex finds the endpoints of a path, and what is known about them, without going through the whole estate.
type estateIndex struct {
	in       Input
	devices  map[string]int
	findings map[string][]int
}

func indexed(in Input) *estateIndex {
	x := &estateIndex{in: in, devices: make(map[string]int, len(in.Devices)), findings: map[string][]int{}}
	for i := range in.Devices {
		x.devices[in.Devices[i].ID] = i
	}
	for i := range in.Findings {
		id := in.Findings[i].DeviceID
		x.findings[id] = append(x.findings[id], i)
	}
	return x
}

// onlyDevicesOn is the estate with nothing but the endpoints on these paths, in the same order.
func (x *estateIndex) onlyDevicesOn(paths []DiscoveredPath, which []int) Input {
	var devices, findings []int
	seen := map[string]bool{}
	for _, i := range which {
		for _, id := range paths[i].devices {
			if at, ok := x.devices[id]; ok && !seen[id] {
				seen[id] = true
				devices, findings = append(devices, at), append(findings, x.findings[id]...)
			}
		}
	}
	slices.Sort(devices)
	slices.Sort(findings)
	m := x.in
	m.Devices, m.Findings = make([]store.Device, 0, len(devices)), make([]store.VulnFinding, 0, len(findings))
	for _, i := range devices {
		m.Devices = append(m.Devices, x.in.Devices[i])
	}
	for _, i := range findings {
		m.Findings = append(m.Findings, x.in.Findings[i])
	}
	return m
}

// estateTitle names a fix by how much of the estate it covers.
func estateTitle(act RemediationAction, hosts []string) string {
	verb := fixTitle[act.BenchmarkFixID]
	switch act.Kind {
	case "auto_heal_winget", "software_update":
		verb = "Update " + act.PackageName
	case "auto_heal_uninstall":
		verb = "Remove " + act.PackageName
	}
	switch {
	case verb == "" || len(hosts) == 0:
		return act.Title
	case len(hosts) == 1:
		return fmt.Sprintf("%s on %s", verb, hosts[0])
	}
	return fmt.Sprintf("%s on %d endpoints", verb, len(hosts))
}
