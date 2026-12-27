package compliance

import (
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/essentials"
	"github.com/jusso-dev/numbat/internal/store"
)

// DemoAttestations gives the sample estate the kind of evidence a real one builds up, including one
// control that was recorded as not met and one restore test that has gone out of date.
func DemoAttestations(now time.Time) []store.Attestation {
	const approver = "david.patel@southerncross.gov.au"
	var out []store.Attestation
	add := func(outcome, statement, ref string, age, valid int, controls ...string) {
		at := now.AddDate(0, 0, -age)
		for _, c := range controls {
			out = append(out, store.Attestation{Control: c, Outcome: outcome, Statement: statement, EvidenceRef: ref, AttestedBy: approver, CreatedAt: at, ExpiresAt: at.AddDate(0, 0, valid)})
		}
	}
	add(store.AttestedMet, "App Control for Business policy v7 is enforced on all workstations through Intune.", "SEC-1182", 40, 365, "ISM-0843", "ISM-1870", "ISM-1657")
	add(store.AttestedNotMet, "The two internet-facing servers run application control in audit mode only.", "SEC-1190", 40, 365, "ISM-1490")
	add(store.AttestedMet, "Office policies reviewed against the Intune export of 14 November.", "SEC-1203", 30, 365, "ISM-1671", "ISM-1672", "ISM-1489")
	add(store.AttestedMet, "Privileged access procedure PR-07 was audited in October with no findings.", "AUD-88", 60, 365, "ISM-1507", "ISM-0445", "ISM-1175", "ISM-1883", "ISM-1380", "ISM-1688", "ISM-1689")
	add(store.AttestedMet, "All third-party services holding agency data sign in through Entra ID.", "SEC-1211", 25, 365, "ISM-1679", "ISM-1680", "ISM-1401")
	add(store.AttestedNotApplicable, "The agency runs no online services that customers sign in to.", "", 25, 365, "ISM-1892", "ISM-1893", "ISM-1681")
	add(store.AttestedMet, "Azure Backup policy reviewed: immutable vault, 35-day retention, separate backup operators.", "BCP-31", 50, 365, "ISM-1511", "ISM-1810", "ISM-1811", "ISM-1812", "ISM-1814", "ISM-1705", "ISM-1707")
	add(store.AttestedMet, "Restore test completed for the finance and records systems.", "BCP-24", 200, 180, "ISM-1515")
	return out
}

// DemoEssentials is an assessment of the first phase, as a real one might look part of the way through. The other
// domains are not assessed yet.
func DemoEssentials(now time.Time) []store.EssentialsRating {
	const assessor = "david.patel@southerncross.gov.au"
	type finding struct{ rating, reason, ref, statements string }
	const full, partly, not = store.RatedFullyEffective, store.RatedPartiallyEffective, store.RatedNotEffective
	usual := map[string]string{
		"governance-and-culture":  "Checked against the risk committee papers and the policy register for this year.",
		"visibility-and-response": "Checked in Sentinel with the security operations lead, using a sample of 20 alerts from November.",
		"boundary-services":       "Checked on both gateways and all internet-facing servers with the network lead.",
		"identity-services":       "Checked in Entra ID and on both domain controllers with the identity lead.",
	}
	different := map[string]finding{
		"IT.GOV-08.1 governance-and-culture":  {partly, "The chief information officer is accountable for AI, but AI features inside purchased software are not in the risk register.", "RISK-52", "PE-2 PE-3"},
		"IT.GOV-14.1 governance-and-culture":  {partly, "Legacy systems are listed and risk assessed, but two have no funded date for replacement.", "RISK-47", "PE-5"},
		"IT.DET-05.1 visibility-and-response": {not, "Detection coverage has not been reviewed since the move to Sentinel.", "SEC-1221", "NE-1"},
		"IT.DET-01.2 boundary-services":       {partly, "The internet-facing servers send sign-in events to Sentinel, but not changes to their configuration.", "SEC-1220", "PE-2"},
		"IT.PRO-06.2 boundary-services":       {partly, "Deadlines are set, but two internet-facing servers were still missing critical updates after 48 hours in October and in November.", "SEC-1190", "PE-1"},
		"IT.PRO-06.3 boundary-services":       {partly, "Attackers already use some of the flaws that waited past the deadline, and nothing else was put in place to protect those servers.", "SEC-1190", "PE-1"},
		"IT.PRO-07.1 boundary-services":       {not, "Application control on the two internet-facing servers only records what it would block, so anything can still run.", "SEC-1190", "NE-1"},
		"IT.PRO-12.1 identity-services":       {partly, "The last review found three people who hold Global Administrator all the time. That has not been changed yet.", "AUD-88", "PE-2"},
		"IT.PRO-13.4 identity-services":       {partly, "Administrators sign in to Entra ID with security keys, but the domain controllers still accept a push notification.", "SEC-1211", "PE-1"},
	}
	var out []store.EssentialsRating
	fw := essentials.Current()
	for _, p := range fw.Principles {
		for _, a := range p.Actions {
			for _, d := range a.Domains {
				reason, assessed := usual[d]
				if !assessed || a.ID == "IT.PRO-10.3" { // the restore tests are still to come
					continue
				}
				f, ok := different[a.ID+" "+d]
				if !ok {
					f = finding{full, reason, "", ""}
					for _, s := range a.FullyEffective {
						f.statements += s.ID + " "
					}
				}
				out = append(out, store.EssentialsRating{
					Action: a.ID, Domain: d, Rating: f.rating, Statements: strings.Fields(f.statements), Reason: f.reason, EvidenceRef: f.ref,
					Version: fw.Version, AssessedBy: assessor, CreatedAt: now.AddDate(0, 0, -20), ExpiresAt: now.AddDate(0, 0, 345),
				})
			}
		}
	}
	return out
}
