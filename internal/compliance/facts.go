package compliance

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/osinfo"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

const day = 24 * time.Hour

// scanFreshFor is how long an attack surface scan counts as current evidence.
const scanFreshFor = 30 * day

// Status is the outcome of assessing one control.
type Status string

const (
	StatusPass    Status = "pass"
	StatusPartial Status = "partial"
	StatusFail    Status = "fail"
	// StatusNotAssessed means Numbat has no evidence either way. It never counts towards a score.
	StatusNotAssessed Status = "not_assessed"
)

type assessment struct {
	Status   Status
	Evidence string
	Action   string
}

type device = store.Device

// gap is a fix that exists but is not on an endpoint.
type gap struct {
	host           string
	software       string
	cve            string
	age            time.Duration // since the vendor released the fix
	urgent         bool          // rated critical, or known to be exploited
	os             bool
	internetFacing bool
}

type facts struct {
	now         time.Time
	devices     []device
	gaps        []gap
	accepted    map[string]int // findings left out because someone accepted the risk, by endpoint
	advisories  int
	feedUpdated time.Time
	scans       []store.ScanRun
	m365        *m365.Snapshot
	cloud       []cloud.Service
	health      *vuln.EstateHealth
	audit       *audit.VerificationResult
}

func (e *Engine) gatherFacts(ctx context.Context, devices []device, findings []store.VulnFinding, scans []store.ScanRun, health *vuln.EstateHealth, snap *m365.Snapshot, cloudServices []cloud.Service, av *audit.VerificationResult) (*facts, error) {
	advisories, err := e.store.CountCVEAdvisories(ctx)
	if err != nil {
		return nil, err
	}
	f := &facts{accepted: map[string]int{}, now: time.Now().UTC(), devices: devices, advisories: advisories, scans: scans, m365: snap, cloud: cloudServices, health: health, audit: av}
	if raw, ok, _ := e.store.GetSetting(ctx, "cve_feed_last_sync"); ok {
		f.feedUpdated = parseDate(raw)
	}
	for _, v := range findings {
		switch v.Status {
		case "accepted_risk":
			f.accepted[v.Hostname]++
			continue
		case "resolved":
			continue
		}
		// ASD counts from when the vendor released the fix, not from when it was noticed here.
		since := parseDate(v.PublishedAt)
		if since.IsZero() {
			since = v.FirstDetectedAt
		}
		f.gaps = append(f.gaps, gap{
			host: v.Hostname, software: v.SoftwareName, cve: v.CVEID, age: f.now.Sub(since),
			urgent: v.InKEV || v.ArtexExploited || v.CVSSScore >= 9, os: v.E8Strategy == "Patch Operating Systems",
			internetFacing: v.InternetExposed,
		})
	}
	return f, nil
}

func parseDate(s string) time.Time {
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.000", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, strings.TrimSpace(s)); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// Device scopes.
func anyDevice(*device) bool           { return true }
func internetFacing(d *device) bool    { return d.InternetFacing }
func notInternetFacing(d *device) bool { return !d.InternetFacing }
func isWindows(d *device) bool         { return d.OS == "windows" }

func (f *facts) in(scope func(*device) bool) []*device {
	var out []*device
	for i := range f.devices {
		if scope(&f.devices[i]) {
			out = append(out, &f.devices[i])
		}
	}
	return out
}

// Gap filters.
func isOS(g *gap) bool       { return g.os }
func isApp(g *gap) bool      { return !g.os }
func isCoreApp(g *gap) bool  { return !g.os && coreApp(g.software) }
func isOtherApp(g *gap) bool { return !g.os && !coreApp(g.software) }

// coreApp picks out the software ASD holds to the shortest deadlines: office suites, browsers and their
// extensions, email clients, PDF software, Flash Player and security products.
func coreApp(name string) bool {
	n := strings.ToLower(name)
	return slices.ContainsFunc([]string{
		"chrome", "microsoft edge", "firefox", "safari", "brave", "opera", "acrobat", "adobe reader", "foxit", "pdf",
		"microsoft office", "microsoft 365 apps", "libreoffice", "openoffice", "outlook", "thunderbird", "flash player",
		"defender", "antivirus", "endpoint protection", "crowdstrike", "sentinelone",
	}, func(k string) bool { return strings.Contains(n, k) })
}

func notAssessed(why string) assessment {
	return assessment{Status: StatusNotAssessed, Evidence: why}
}

// names lists the first few hosts so evidence and actions point at something real.
func names(hosts []string) string {
	hosts = slices.Compact(slices.Sorted(slices.Values(hosts)))
	if len(hosts) > 3 {
		return fmt.Sprintf("%s and %d more", strings.Join(hosts[:3], ", "), len(hosts)-3)
	}
	return strings.Join(hosts, ", ")
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

const noDevices = "No endpoint is reporting yet."

func scopeEmpty(f *facts, scope func(*device) bool) (assessment, bool) {
	if len(f.devices) == 0 {
		return notAssessed(noDevices), true
	}
	if len(f.in(scope)) == 0 {
		return notAssessed("No endpoint is marked as internet-facing. Mark the ones that are, so Numbat can hold them to the shorter deadlines."), true
	}
	return assessment{}, false
}

// Kinds of flaw a deadline applies to.
const (
	urgentFlaw = "critical or exploited flaw"
	anyFlaw    = "known flaw"
)

// unchecked lists the endpoints whose system could not be checked for vulnerabilities.
func (f *facts) unchecked(scope func(*device) bool) []string {
	var out []string
	for _, d := range f.in(scope) {
		if d.Unchecked != "" {
			out = append(out, d.Hostname)
		}
	}
	return out
}

func cannotSay(unchecked []string) assessment {
	a := notAssessed(fmt.Sprintf("Numbat could not check %s for vulnerabilities: %s.", choose(len(unchecked), "1 endpoint", fmt.Sprintf("%d endpoints", len(unchecked))), names(unchecked)))
	a.Action = "Download the latest vulnerability data, or check " + names(unchecked) + " another way and attest to it."
	return a
}

// checkPatched looks for flaws whose fix has been available longer than limit.
func checkPatched(limit time.Duration, kind, what string, scope func(*device) bool, filters ...func(*gap) bool) func(*facts) assessment {
	return func(f *facts) assessment {
		if a, empty := scopeEmpty(f, scope); empty {
			return a
		}
		if f.advisories == 0 {
			return notAssessed("The vulnerability database is empty.")
		}
		inScope := map[string]bool{}
		for _, d := range f.in(scope) {
			inScope[d.Hostname] = true
		}
		var hosts []string
		late := 0
	gaps:
		for i := range f.gaps {
			g := &f.gaps[i]
			if !inScope[g.host] || g.age <= limit || (kind == urgentFlaw && !g.urgent) {
				continue
			}
			for _, keep := range filters {
				if !keep(g) {
					continue gaps
				}
			}
			late++
			hosts = append(hosts, g.host)
		}
		if late > 0 {
			return assessment{
				Status:   StatusFail,
				Evidence: fmt.Sprintf("%s in %s with a fix out for more than %s: %s.", plural(late, kind, kind+"s"), what, humanDays(limit), names(hosts)),
				Action:   fmt.Sprintf("Patch %s on %s.", what, names(hosts)),
			}
		}
		if left := f.unchecked(scope); len(left) > 0 {
			return cannotSay(left)
		}
		ev := fmt.Sprintf("No %s in %s has had a fix out for more than %s, across %s and %d advisories.", kind, what, humanDays(limit), plural(len(inScope), "endpoint", "endpoints"), f.advisories)
		accepted := 0
		for host := range inScope {
			accepted += f.accepted[host]
		}
		if accepted > 0 {
			ev += fmt.Sprintf(" %s left out.", plural(accepted, "risk-accepted finding is", "risk-accepted findings are"))
		}
		return assessment{Status: StatusPass, Evidence: ev}
	}
}

func humanDays(d time.Duration) string {
	if d <= 2*day {
		return fmt.Sprintf("%d hours", int(d.Hours()))
	}
	return fmt.Sprintf("%d days", int(d/day))
}

// checkSeen confirms endpoints in scope have been assessed recently enough. Numbat assesses an endpoint
// for missing patches each time its agent reports.
func checkSeen(scope func(*device) bool, within time.Duration) func(*facts) assessment {
	return func(f *facts) assessment {
		if a, empty := scopeEmpty(f, scope); empty {
			return a
		}
		ds := f.in(scope)
		var stale []string
		for _, d := range ds {
			if f.now.Sub(d.LastSeenAt) > within {
				stale = append(stale, d.Hostname)
			}
		}
		if len(stale) > 0 {
			return assessment{
				Status:   StatusFail,
				Evidence: fmt.Sprintf("%d of %d endpoints have not reported in the last %s: %s.", len(stale), len(ds), humanDays(within), names(stale)),
				Action:   "Bring " + names(stale) + " back online, or remove endpoints that no longer exist.",
			}
		}
		if left := f.unchecked(scope); len(left) > 0 {
			return cannotSay(left)
		}
		return assessment{Status: StatusPass, Evidence: fmt.Sprintf("%s assessed in the last %s.", allOf(len(ds), "endpoint in scope was", "endpoints in scope were"), humanDays(within))}
	}
}

func checkUnsupported(where string, scope func(*device) bool, match func(string) bool) func(*facts) assessment {
	return func(f *facts) assessment {
		if a, empty := scopeEmpty(f, scope); empty {
			return a
		}
		var hosts, apps []string
		do := "Remove"
		for _, d := range f.in(scope) {
			for _, sw := range d.Software {
				if sw.EndOfLife && match(sw.Name) {
					if sw.Support().ReplaceWith != "" {
						do = "Replace or remove"
					}
					hosts = append(hosts, d.Hostname)
					apps = append(apps, sw.Name)
				}
			}
		}
		if len(apps) > 0 {
			return assessment{
				Status:   StatusFail,
				Evidence: fmt.Sprintf("%s %s: %s on %s.", plural(len(apps), "unsupported application", "unsupported applications"), where, names(apps), names(hosts)),
				Action:   fmt.Sprintf("%s %s on %s.", do, names(apps), names(hosts)),
			}
		}
		return assessment{Status: StatusPass, Evidence: "No known unsupported application was found " + where + "."}
	}
}

func checkSupportedOS(f *facts) assessment { return supportedOSIn(anyDevice)(f) }

func supportedOSIn(scope func(*device) bool) func(*facts) assessment {
	return func(f *facts) assessment { return supportedOS(f, f.in(scope)) }
}

func supportedOS(f *facts, devices []*device) assessment {
	if len(devices) == 0 {
		return notAssessed(noDevices)
	}
	var ended, unknown []string
	for _, d := range devices {
		switch osinfo.CheckSupport(d.OSHost(), f.now).Status {
		case osinfo.Ended:
			ended = append(ended, fmt.Sprintf("%s (%s)", d.Hostname, firstOf(osinfo.Identify(d.OSHost()).Name, d.OSName)))
		case osinfo.Unknown:
			unknown = append(unknown, d.Hostname)
		}
	}
	switch {
	case len(ended) > 0:
		return assessment{Status: StatusFail, Evidence: fmt.Sprintf("%s no longer supported by the vendor: %s.", plural(len(ended), "endpoint runs a release that is", "endpoints run a release that is"), names(ended)), Action: "Upgrade or replace " + names(ended) + "."}
	case len(unknown) > 0:
		return notAssessed("Numbat has no support end date for the operating system on " + names(unknown) + ".")
	}
	return assessment{Status: StatusPass, Evidence: allOf(len(devices), "endpoint runs", "endpoints run") + " an operating system that its vendor still supports."}
}

// Windows roles, for requirements that apply to one or the other.
func isWorkstation(d *device) bool { return isWindows(d) && !isServer(d) }
func isServer(d *device) bool      { return d.IsServer() }
func isInternetServer(d *device) bool {
	return isServer(d) && d.InternetFacing
}
func isInternalServer(d *device) bool { return isServer(d) && !d.InternetFacing }

// checkSetting assesses a Windows setting that only newer agents report. Endpoints that have not reported
// it are named, because their silence is not a result.
func checkSetting(scope func(*device) bool, section, none, meets string, ok func(*device) bool, action string) func(*facts) assessment {
	return func(f *facts) assessment {
		if len(f.in(scope)) == 0 {
			return notAssessed(none)
		}
		reported := func(d *device) bool { return scope(d) && d.SecurityPosture.HardeningReported && d.Knows(section) }
		if len(f.in(reported)) < len(f.in(scope)) {
			// A known gap still counts, even while other endpoints have yet to report.
			if a := ratioOrEmpty(f, reported, meets, ok, action); a.Status == StatusFail || a.Status == StatusPartial {
				return a
			}
			return notAssessed("Not every endpoint has reported this setting yet. Update the agent, or attest to it.")
		}
		return ratio(f, scope, meets, ok, action)
	}
}

func ratioOrEmpty(f *facts, scope func(*device) bool, meets string, ok func(*device) bool, action string) assessment {
	if len(f.in(scope)) == 0 {
		return assessment{Status: StatusNotAssessed}
	}
	return ratio(f, scope, meets, ok, action)
}

const noWindows = "No Windows endpoint is reporting yet."

func appControl(scope func(*device) bool, none string) func(*facts) assessment {
	return checkSetting(scope, protocol.SectionHardening, none, "enforce application control", func(d *device) bool { return d.SecurityPosture.AppControl == "enforced" }, "Deploy an App Control for Business or AppLocker policy in enforced mode to %s.")
}

func asrRule(guid, meets string) func(*facts) assessment {
	return checkSetting(isWindows, protocol.SectionAntivirus, noWindows, meets, func(d *device) bool { return slices.Contains(d.SecurityPosture.ASRBlockRules, guid) }, "Run the Defender attack surface reduction fix on %s.")
}

// knows is for a part of the set-up that an agent can fail to read, such as protocol.SectionFirewall.
func knows(section string) func(*device) bool {
	return func(d *device) bool { return d.Knows(section) }
}

// knowsAdmins needs a list with somebody on it, except on Linux, where root may be the only one. Every other computer has
// an administrator, so an empty list was not read.
func knowsAdmins(d *device) bool {
	return d.Knows(protocol.SectionAdmins) && (len(d.LocalAdmins) > 0 || d.OS == "linux")
}

// checkKnown is ratio for something the agent could not read everywhere. A gap that is known still counts. Otherwise
// the endpoints that have not said are named, because their silence is not a result.
func checkKnown(scope, known func(*device) bool, none, meets string, ok func(*device) bool, action string) func(*facts) assessment {
	return func(f *facts) assessment {
		ds := f.in(scope)
		if len(ds) == 0 {
			return notAssessed(none)
		}
		a := ratioOrEmpty(f, func(d *device) bool { return scope(d) && known(d) }, meets, ok, action)
		if a.Status == StatusFail || a.Status == StatusPartial {
			return a
		}
		var silent []string
		for _, d := range ds {
			if !known(d) {
				silent = append(silent, d.Hostname)
			}
		}
		if len(silent) > 0 {
			return notAssessed(fmt.Sprintf("Numbat cannot tell whether all endpoints %s. It could not read that on %s.", meets, names(silent)))
		}
		return a
	}
}

// ratio passes only when every endpoint in scope meets a condition.
func ratio(f *facts, scope func(*device) bool, meets string, ok func(*device) bool, action string) assessment {
	ds := f.in(scope)
	if len(ds) == 0 {
		return notAssessed(noDevices)
	}
	var missing []string
	for _, d := range ds {
		if !ok(d) {
			missing = append(missing, d.Hostname)
		}
	}
	a := assessment{Status: StatusPass, Evidence: fmt.Sprintf("%d of %d endpoints %s.", len(ds)-len(missing), len(ds), meets)}
	if len(missing) > 0 {
		a.Evidence += " Not met on " + names(missing) + "."
		a.Action = fmt.Sprintf(action, names(missing))
		a.Status = StatusFail
		if len(missing)*4 <= len(ds) {
			a.Status = StatusPartial // at least three in four
		}
	}
	return a
}

func checkWindows(section, meets string, ok func(*device) bool) func(*facts) assessment {
	return checkKnown(isWindows, knows(section), noWindows, "running Windows "+meets, ok, windowsFix)
}

const windowsFix = "Apply the matching Auto-Heal fix or Intune policy to %s."

func checkAssetDiscovery(f *facts) assessment {
	latest := f.latestScan("lan")
	if latest.IsZero() {
		return notAssessed("No network discovery scan has run. Schedule a LAN scan, or attest to the tool you use.")
	}
	if f.now.Sub(latest) > 14*day {
		return assessment{Status: StatusFail, Evidence: fmt.Sprintf("The last network discovery scan ran %d days ago.", int(f.now.Sub(latest)/day)), Action: "Schedule a LAN discovery scan at least every fortnight."}
	}
	return assessment{Status: StatusPass, Evidence: "A network discovery scan ran on " + when.Date(latest) + "."}
}

func (f *facts) latestScan(kind string) time.Time {
	var latest time.Time
	for _, s := range f.scans {
		if s.ScanType == kind && s.CompletedAt.After(latest) {
			latest = s.CompletedAt
		}
	}
	return latest
}

func checkVulnerabilityFeed(f *facts) assessment {
	if f.feedUpdated.IsZero() || f.advisories == 0 {
		return assessment{Status: StatusFail, Evidence: "The vulnerability database has never been updated.", Action: "Sync the vulnerability feeds, or import an offline bundle."}
	}
	if age := f.now.Sub(f.feedUpdated); age > 7*day {
		return assessment{Status: StatusFail, Evidence: fmt.Sprintf("The vulnerability database was last updated %d days ago.", int(age/day)), Action: "Sync the vulnerability feeds, or import a newer offline bundle."}
	}
	return assessment{Status: StatusPass, Evidence: fmt.Sprintf("The vulnerability database holds %d advisories and was updated on %s.", f.advisories, when.Date(f.feedUpdated))}
}

func checkLocalAdminPasswords(f *facts) assessment {
	return checkWindows(protocol.SectionLAPS, "have their local administrator password managed by Windows LAPS", func(d *device) bool { return d.SecurityPosture.WindowsLAPSEnabled })(f)
}

func checkLeastPrivilege(f *facts) assessment {
	return fewAdmins(anyDevice)(f)
}

func fewAdmins(scope func(*device) bool) func(*facts) assessment {
	return checkKnown(scope, knowsAdmins, noDevices, "have no more than two local administrators", func(d *device) bool { return len(d.LocalAdmins) <= 2 }, "Remove everyday users and service accounts from the local Administrators group on %s.")
}

func checkJustInTime(f *facts) assessment {
	if !f.m365.Covers(m365.AreaPrivilegedRoles) {
		return notAssessed(f.m365Reason(m365.AreaPrivilegedRoles))
	}
	if standing := f.m365.StandingAdmins(); len(standing) > 0 {
		return assessment{Status: StatusFail, Evidence: fmt.Sprintf("%s Global Administrator all the time: %s.%s", plural(len(standing), "account that is not known to be for emergencies is", "accounts that are not known to be for emergencies are"), names(standing), f.m365.UnsureNote()), Action: "Make them eligible for the role in Privileged Identity Management instead."}
	}
	if n := f.m365.UnsureAdmins(); n > 0 {
		return notAssessed(fmt.Sprintf("Microsoft Entra ID: %s Global Administrator all the time. Numbat cannot tell whether that is an emergency account, so someone who knows has to attest to it.", plural(n, "account is", "accounts are")))
	}
	return assessment{Status: StatusPass, Evidence: fmt.Sprintf("Microsoft Entra ID: only emergency accounts are Global Administrators all the time. %s turned on when needed.", plural(f.m365.PrivilegedIdentity.EligiblePIMAssignments, "other role assignment is", "other role assignments are"))}
}

// allOf is for when nothing is left out: "All 12 endpoints run", or "The only endpoint runs".
func allOf(n int, one, many string) string {
	if n == 1 {
		return "The only " + one
	}
	return fmt.Sprintf("All %d %s", n, many)
}

func (f *facts) m365Reason(area string) string {
	if f.m365 == nil || f.m365.Coverage[area].Detail == "" {
		return "Microsoft 365 is not connected."
	}
	return f.m365.Coverage[area].Detail
}

func checkMFAEnforced(f *facts) assessment {
	if !f.m365.Covers(m365.AreaConditionalAccess) {
		return notAssessed(f.m365Reason(m365.AreaConditionalAccess))
	}
	ca := f.m365.ConditionalAccess
	switch {
	case ca.SecurityDefaults && !ca.AllUsersMFAEnforced:
		return assessment{Status: StatusPartial, Evidence: "Microsoft Entra ID: security defaults are on. Administrators always need MFA. Other people only do when Microsoft thinks it is necessary.", Action: "Replace security defaults with a Conditional Access policy that requires MFA for all users and all cloud apps. That needs Microsoft Entra ID P1."}
	case !ca.AllUsersMFAEnforced && !ca.EveryoneMFA.Unclear() && len(ca.EveryoneMFA.LeavesOut) == 0:
		return assessment{Status: StatusFail, Evidence: "Microsoft Entra ID: no enabled policy requires MFA for all users and all cloud apps.", Action: "Enable a Conditional Access policy that requires MFA for all users and all cloud apps."}
	case f.m365.LegacyAuthGap():
		return assessment{Status: StatusFail, Evidence: "Microsoft Entra ID: MFA is required, but legacy authentication can bypass it." + legacyLeavesOut(f), Action: "Block legacy authentication through Conditional Access."}
	case len(ca.EveryoneMFA.LeavesOut) > 0:
		return assessment{Status: StatusPartial, Evidence: fmt.Sprintf("Microsoft Entra ID: a policy requires MFA for all users, but it leaves out %s.", m365.AndList(ca.EveryoneMFA.LeavesOut)), Action: "Take those exceptions out of the policy, or cover them with another one that requires MFA."}
	case ca.EveryoneMFA.Unclear():
		return notAssessed(fmt.Sprintf("Microsoft Entra ID requires MFA for all users, except for %s.", m365.AndList(ca.EveryoneMFA.ToJudge)) + cannotTell)
	case ca.LegacyAuth.Unclear():
		return notAssessed("Microsoft Entra ID requires MFA for all users." + legacyExceptions(f))
	}
	return assessment{Status: StatusPass, Evidence: "Microsoft Entra ID requires MFA for all users and all cloud apps, and blocks legacy authentication. Services that do not sign in through Entra ID are not covered by this check."}
}

const cannotTell = " Numbat cannot tell whether that is safe, so someone who knows has to attest to it."

func legacyLeavesOut(f *facts) string {
	if out := f.m365.ConditionalAccess.LegacyAuth.LeavesOut; len(out) > 0 {
		return " The policy that blocks it leaves out " + m365.AndList(out) + "."
	}
	return ""
}

// legacyExceptions is for when legacy authentication is blocked, apart from what only the organisation can judge.
func legacyExceptions(f *facts) string {
	return " Legacy authentication is blocked, except for " + m365.AndList(f.m365.ConditionalAccess.LegacyAuth.ToJudge) + "." + cannotTell
}

func checkPhishingResistant(f *facts) assessment {
	if !f.m365.Covers(m365.AreaMFA) || f.m365.EntraMFA.TotalUsers == 0 {
		return notAssessed(f.m365Reason(m365.AreaMFA))
	}
	m := f.m365.EntraMFA
	if m.PhishingResistantCount < m.TotalUsers {
		return assessment{Status: StatusFail, Evidence: fmt.Sprintf("Microsoft Entra ID: %d of %d users have a phishing-resistant method registered.%s", m.PhishingResistantCount, m.TotalUsers, withoutGuests(m.Guests)), Action: "Roll out passkeys, FIDO2 keys or Windows Hello for Business, then require them through Conditional Access."}
	}
	// Registering a method does not mean it is the one people have to use.
	return notAssessed(fmt.Sprintf("%s a phishing-resistant method registered.%s Attest that Conditional Access requires people to use it.", allOf(m.TotalUsers, "user has", "users have"), withoutGuests(m.Guests)))
}

func withoutGuests(n int) string {
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" %s not counted, because guests use the methods of their own organisation.", plural(n, "guest is", "guests are"))
}
