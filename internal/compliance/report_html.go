package compliance

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"html/template"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/brand"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

//go:embed report.html
var reportTemplate string

// silentAfter is how long an endpoint can be quiet before a report says its results may be out of date.
const silentAfter = 7 * 24 * time.Hour

var reportHTML = template.Must(template.New("report").Funcs(template.FuncMap{
	"logo":     brand.Logo,
	"date":     when.Date,
	"dateTime": when.Time,
	"join":     func(items []string) string { return strings.Join(items, ", ") },
	"level":    maturityName,
	"levelMet": func(s string) string {
		return map[string]string{LevelMet: "Met", LevelGap: "Not met"}[s] // anything else is empty, and shown as no evidence
	},
	"status": func(s Status) string {
		switch s {
		case StatusPass:
			return "Met"
		case StatusPartial:
			return "Partly met"
		case StatusNotAssessed:
			return "No evidence"
		}
		return "Not met"
	},
	"severity": func(s string) string {
		if s == "" {
			return ""
		}
		return strings.ToUpper(s[:1]) + s[1:]
	},
	// What an agent could not read is not an answer.
	"encrypted": func(d store.Device) string {
		return knownAs(&d, protocol.SectionEncryption, yesNo(d.SecurityPosture.DiskEncrypted))
	},
	"protected": func(d store.Device) string {
		return knownAs(&d, protocol.SectionAntivirus, yesNo(d.SecurityPosture.AVRealtimeProtection))
	},
	"missing": func(d store.Device) string {
		return knownAs(&d, protocol.SectionUpdates, strconv.Itoa(d.SecurityPosture.OSCriticalPending))
	},
	"flaws": func(d store.Device) string {
		if d.OpenVulnCount == 0 && (d.Unchecked != "" || !d.HasReported()) {
			return notKnown
		}
		return strconv.Itoa(d.OpenVulnCount)
	},
	"lastSeen": func(d store.Device) string {
		if !d.HasReported() {
			return "Not yet"
		}
		return when.Date(d.LastSeenAt)
	},
	"wrongOnes":   func(s *cloud.Snapshot) []cloud.Finding { return s.With(cloud.Fail) },
	"unknownOnes": func(s *cloud.Snapshot) []cloud.Finding { return s.With(cloud.NotKnown) },
	"goodOnes":    func(s *cloud.Snapshot) []cloud.Finding { return s.With(cloud.Pass) },
	"few":         func(n int, f []cloud.Finding) []cloud.Finding { return f[:min(n, len(f))] },
	"evidence": func(r RequirementResult) string {
		if r.Evidence == nobodySays {
			return "Nobody has attested to it."
		}
		return r.Evidence
	},
	"phase": phaseName,
	"first": func(n int, g []EssentialsGap) []EssentialsGap { return g[:min(n, len(g))] },
	"limit": func(n int, u []vuln.Update) []vuln.Update { return u[:min(n, len(u))] },
}).Parse(reportTemplate))

const notKnown = "Not known"

func knownAs(d *store.Device, section, value string) string {
	if !d.Knows(section) {
		return notKnown
	}
	return value
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func maturityName(ml string) string {
	if ml == maturityUnconfirmed {
		return "Not confirmed"
	}
	return "Maturity Level " + strings.TrimPrefix(ml, "ML")
}

// choose picks the wording for one, or for any other number.
func choose(n int, one, other string) string {
	if n == 1 {
		return one
	}
	return other
}

// Board reports whether this is the short version, for people who decide what to pay for.
func (b *ReportBundle) Board() bool { return b.Audience == "board" }

// EssentialEight is the Essential Eight result, if the report includes that framework.
func (b *ReportBundle) EssentialEight() *FrameworkScore {
	for i := range b.Compliance.Frameworks {
		if b.Compliance.Frameworks[i].FrameworkID == "essential-eight" {
			return &b.Compliance.Frameworks[i]
		}
	}
	return nil
}

// OtherFrameworks are the ones shown in the shorter table.
func (b *ReportBundle) OtherFrameworks() []FrameworkScore {
	var out []FrameworkScore
	for _, fw := range b.Compliance.Frameworks {
		if fw.FrameworkID != "essential-eight" {
			out = append(out, fw)
		}
	}
	return out
}

// CriticalPaths are the attack paths someone outside could use now.
func (b *ReportBundle) CriticalPaths() []attackpath.DiscoveredPath {
	var out []attackpath.DiscoveredPath
	for _, p := range b.AttackPaths {
		if p.Severity == "critical" {
			out = append(out, p)
		}
	}
	return out
}

// Owner names who is responsible for an attack path, if anybody is.
func (b *ReportBundle) Owner(pathID string) string {
	for _, a := range b.AttackPathAssignments {
		if a.PathID == pathID {
			return a.OwnerEmail
		}
	}
	return ""
}

// PathTitle turns the ID of an attack path into words. A path that has been closed has no title any more.
func (b *ReportBundle) PathTitle(id string) string {
	for _, p := range b.AttackPaths {
		if p.ID == id {
			return p.Title
		}
	}
	return id + " (closed)"
}

// summarise writes the report's opening: where things stand, in the order that matters.
func (b *ReportBundle) summarise(history []store.PostureSnapshot) []string {
	var out []string
	if fw := b.EssentialEight(); fw != nil {
		if ml := b.Compliance.EssentialEightOverallML; ml == maturityUnconfirmed {
			out = append(out, "The Essential Eight maturity level cannot be confirmed, because some requirements have no evidence. "+fw.Result+".")
		} else {
			out = append(out, fmt.Sprintf("The Essential Eight result is %s. %s.", maturityName(ml), fw.Result))
		}
	}
	if b.Essentials != nil {
		done, all := b.Essentials.Assessment.Assessed()
		text := fmt.Sprintf("Assessors have rated %d of the %d actions that ASD Essentials asks for across its domains.", done, all)
		if n := b.Essentials.notEffective(); n > 0 {
			text += fmt.Sprintf(" %s rated not effective.", choose(n, "1 is", fmt.Sprintf("%d are", n)))
		}
		if n := b.Essentials.overdue(); n > 0 {
			text += fmt.Sprintf(" %s past %s review date, and no longer count%s.", choose(n, "1 rating is", fmt.Sprintf("%d ratings are", n)), choose(n, "its", "their"), choose(n, "s", ""))
		}
		out = append(out, text)
	}
	if text := cloudInShort(b.Cloud); text != "" {
		out = append(out, text)
	}
	h := b.EstateHealth
	text := fmt.Sprintf("There %s on %s.", choose(h.OpenFindings, "is 1 known vulnerability", fmt.Sprintf("are %d known vulnerabilities", h.OpenFindings)), choose(h.TotalDevices, "1 endpoint", fmt.Sprintf("%d endpoints", h.TotalDevices)))
	if h.TotalDevices == 0 {
		text = "No endpoint has enrolled yet, so nothing has been checked for vulnerabilities."
	}
	if then := monthAgo(history, b.GeneratedAt); then != nil && then.OpenFindings != h.OpenFindings {
		direction := "fewer"
		change := then.OpenFindings - h.OpenFindings
		if change < 0 {
			direction, change = "more", -change
		}
		text += fmt.Sprintf(" That is %d %s than on %s.", change, direction, when.Day(then.RecordedAt))
	}
	if h.KEVFindings > 0 {
		text += fmt.Sprintf(" Attackers are known to use %d of them.", h.KEVFindings)
	}
	if n := len(h.Unchecked); n > 0 {
		text += fmt.Sprintf(" %s could not be checked: %s.", choose(n, "1 endpoint", fmt.Sprintf("%d endpoints", n)), names(h.Unchecked))
	}
	out = append(out, text)
	if late := overdueUpdates(b.Updates); late > 0 {
		out = append(out, choose(late, "1 update is past the deadline Numbat gives it.", fmt.Sprintf("%d updates are past the deadline Numbat gives them.", late)))
	}
	if n := len(b.AttackPaths); n > 0 {
		text := fmt.Sprintf("Numbat found %s an attacker could reach something important.", choose(n, "1 way", fmt.Sprintf("%d ways", n)))
		if c := len(b.CriticalPaths()); c > 0 {
			text += fmt.Sprintf(" %s critical, which means someone outside could do it today.", choose(c, "1 is", fmt.Sprintf("%d are", c)))
		}
		if f := b.Fixes; f != nil && f.TotalPathsBroken > 0 {
			text += fmt.Sprintf(" The %s below would close %s.", choose(len(f.Steps), "fix", fmt.Sprintf("%d fixes", len(f.Steps))), attackpath.OfThem(f.TotalPathsBroken, n))
		}
		out = append(out, text)
	}
	return out
}

// cloudInShort says how many settings of the cloud services are wrong.
func cloudInShort(services []cloud.Service) string {
	var names []string
	bad, critical, unknown, all := 0, 0, 0, 0
	for _, s := range services {
		if s.Snapshot == nil {
			continue
		}
		names = append(names, s.Name)
		failed := s.Snapshot.With(cloud.Fail)
		for _, f := range failed {
			if f.Severity == "critical" {
				critical++
			}
		}
		n := len(s.Snapshot.With(cloud.NotKnown))
		bad, unknown, all = bad+len(failed), unknown+n, all+len(failed)+n+len(s.Snapshot.With(cloud.Pass))
	}
	if all == 0 {
		return ""
	}
	text := fmt.Sprintf("%d of the %d settings that Numbat checked in %s need attention.", bad, all, m365.AndList(names))
	if critical > 0 {
		text += fmt.Sprintf(" %s critical.", choose(critical, "1 is", fmt.Sprintf("%d are", critical)))
	}
	if unknown > 0 {
		text += fmt.Sprintf(" %s not known.", choose(unknown, "1 is", fmt.Sprintf("%d are", unknown)))
	}
	return text
}

func overdueUpdates(updates []vuln.Update) int {
	n := 0
	for _, u := range updates {
		if u.Overdue > 0 {
			n++
		}
	}
	return n
}

// monthAgo is the snapshot closest to 30 days old, if there is one at least three weeks old.
func monthAgo(history []store.PostureSnapshot, now time.Time) *store.PostureSnapshot {
	var best *store.PostureSnapshot
	for i := range history { // oldest first
		age := now.Sub(history[i].RecordedAt)
		if age < 21*24*time.Hour {
			break
		}
		if age <= 40*24*time.Hour && (best == nil || (age-30*24*time.Hour).Abs() < (now.Sub(best.RecordedAt)-30*24*time.Hour).Abs()) {
			best = &history[i]
		}
	}
	return best
}

// limits says what the report could not take into account. Readers should not have to work that out for themselves.
func (e *Engine) limits(ctx context.Context, b *ReportBundle, devices []store.Device, snap *m365.Snapshot, services []cloud.Service) []string {
	var out []string
	if len(devices) == 0 {
		out = append(out, "No endpoint had enrolled when this was made. Where it counts nothing, that is because there was nothing to look at.")
	}
	quiet, silent := 0, len(devices)-len(store.Reported(devices))
	if silent > 0 {
		out = append(out, choose(silent, "1 endpoint has enrolled and not reported yet, so nothing is known about it.", fmt.Sprintf("%d endpoints have enrolled and not reported yet, so nothing is known about them.", silent)))
	}
	for _, d := range store.Reported(devices) {
		if b.GeneratedAt.Sub(d.LastSeenAt) > silentAfter {
			quiet++
		}
	}
	if quiet > 0 {
		out = append(out, choose(quiet, "1 endpoint has not reported for at least a week. What this report says about it may be out of date.",
			fmt.Sprintf("%d endpoints have not reported for at least a week. What this report says about them may be out of date.", quiet)))
	}
	if age, dated := e.vuln.FeedAge(ctx, b.GeneratedAt); !dated {
		out = append(out, "No vulnerability data was loaded, so vulnerabilities could not be found.")
	} else if age > vuln.StaleAfter {
		out = append(out, fmt.Sprintf("The vulnerability data was %d days old. Newer vulnerabilities are missing.", int(age.Hours()/24)))
	}
	if n, err := e.vuln.OfficeUnchecked(ctx); err == nil && n > 0 {
		out = append(out, fmt.Sprintf("Microsoft 365 Apps %s not checked for vulnerabilities, because the vulnerability data had nothing about them.", choose(n, "on 1 endpoint were", fmt.Sprintf("on %d endpoints were", n))))
	}
	if !e.m365.Live() && snap == nil {
		out = append(out, "Microsoft 365 was not connected, so nothing in Entra ID, Intune or Defender was checked.")
	} else if snap != nil {
		var unread []string
		for area, c := range snap.Coverage {
			if !snap.Covers(area) && c.Status != "" {
				unread = append(unread, strings.ReplaceAll(area, "_", " "))
			}
		}
		if len(unread) > 0 {
			out = append(out, "Some of Microsoft 365 could not be read: "+strings.Join(slices.Sorted(slices.Values(unread)), ", ")+".")
		}
	}
	if len(services) == 0 {
		out = append(out, "Azure, Azure DevOps, Jira and Confluence were not connected, so how they are set up was not checked.")
	}
	for _, s := range services {
		switch {
		case s.Snapshot == nil:
			out = append(out, fmt.Sprintf("%s is connected, and could not be read yet, so nothing is known about its settings.", s.Name))
		case s.Problem != "":
			out = append(out, fmt.Sprintf("The last reading of %s failed. What this report says about it is from %s.", s.Name, when.Date(s.Snapshot.SyncedAt)))
		}
	}
	missing := 0
	for _, fw := range b.Compliance.Frameworks {
		if fw.FrameworkID == "essential-eight" {
			for _, s := range b.Compliance.EssentialEightMatrix {
				for _, r := range s.Requirements {
					if r.Status == StatusNotAssessed {
						missing++
					}
				}
			}
		}
	}
	if missing > 0 {
		out = append(out, fmt.Sprintf("%d Essential Eight requirements have no evidence. Numbat cannot check them, and nobody has attested to them.", missing))
	}
	out = append(out,
		"Numbat only knows about endpoints that have its agent, networks and websites it has scanned, and the Microsoft 365 tenant it is connected to.",
		"This is evidence for an assessment. It is not a certification.")
	return out
}

// RenderReportHTML makes a report to read on screen, print, or save as a PDF from the browser.
func RenderReportHTML(bundle *ReportBundle) ([]byte, error) {
	var buf bytes.Buffer
	if err := reportHTML.Execute(&buf, bundle); err != nil {
		return nil, err
	}
	return withContents(buf.Bytes()), nil
}

var sectionHeading = regexp.MustCompile(`<h2>(.*?)</h2>`)

// withContents gives every section something to link to, and lists them where the report has a place for that.
func withContents(page []byte) []byte {
	var list bytes.Buffer
	n := 0
	page = sectionHeading.ReplaceAllFunc(page, func(h []byte) []byte {
		n++
		title := sectionHeading.FindSubmatch(h)[1]
		fmt.Fprintf(&list, `<li><a href="#section-%d">%s</a></li>`, n, title)
		return fmt.Appendf(nil, `<h2 id="section-%d">%s</h2>`, n, title)
	})
	return bytes.Replace(page, []byte(`<ul class="contents"></ul>`), fmt.Appendf(nil, `<ul class="contents">%s</ul>`, list.Bytes()), 1)
}
