package audit

import (
	"fmt"
	"slices"
	"strings"
)

// said is what each action means, for people. {} is where the name of the thing goes, when the entry has one.
// A test checks that everything the server records is here.
var said = map[string]string{
	"agent.enrolled":           "Enrolled {}",
	"agent.enrol_refused":      "Tried to enrol an endpoint without a valid token",
	"agent.package.downloaded": "Downloaded the agent package",

	"alerts.channel.deleted": "Removed an alert channel",
	"alerts.channel.saved":   "Saved the alert channel {}",
	"alerts.event.retried":   "Sent an alert again",
	"alerts.test.dispatched": "Sent a test alert",

	"attack_paths.assignment.cleared":       "Removed the owner of an attack path",
	"attack_paths.assignment.updated":       "Changed who owns an attack path",
	"attack_paths.assignments.bulk_updated": "Changed who owns several attack paths",
	"attack_paths.batch_plan.created":       "Planned fixes for attack paths",
	"attack_paths.cab_pack.exported":        "Downloaded a change request for attack paths",
	"attack_paths.exported":                 "Downloaded the attack paths",
	"attack_paths.policy.updated":           "Changed the attack path settings",
	"attack_paths.profile.deleted":          "Deleted the attack path scan {}",
	"attack_paths.profile.saved":            "Saved the attack path scan {}",
	"attack_paths.profile.scheduled_run":    "Ran the attack path scan {}",
	"attack_paths.runbook.exported":         "Downloaded a response guide for an attack path",
	"attack_paths.scan.completed":           "Looked for attack paths",
	"attack_paths.suppression.created":      "Accepted the risk of an attack path",
	"attack_paths.suppression.deleted":      "Stopped accepting the risk of an attack path",
	"attack_paths.work_items.exported":      "Downloaded work items for attack paths",

	"audit.exported":    "Downloaded the audit log",
	"audit.log.altered": "Found that the audit log had been changed",

	"auth.api_token_created": "Made the API token {}",
	"auth.api_token_revoked": "Revoked the API token {}",
	"auth.demo_login":        "Signed in to the sample estate",
	"auth.entra_oidc_login":  "Signed in",
	"auth.logout":            "Signed out",
	"auth.permission_denied": "Tried something their role does not allow",
	"auth.session_ended":     "Ended someone's session",

	"cloud.read":        "Read the settings of the cloud services",
	"cloud.read_failed": "Could not read the settings of the cloud services",
	"cloud.export_csv":  "Downloaded the cloud settings",

	"compliance.attested":         "Said that a control is met, or not",
	"compliance.essentials.rated": "Rated an action of ASD Essentials",
	"compliance.csv.exported":     "Downloaded the compliance results",
	"compliance.kql.exported":     "Downloaded the hunting queries",

	"device.decommissioned":   "Removed the endpoint {}",
	"device.records.joined":   "Joined the older record of {}",
	"device.report.exported":  "Downloaded the report on {}",
	"device.settings.updated": "Changed how {} is treated",
	"devices.bulk_updated":    "Changed how several endpoints are treated",

	"heal.job.approved":                  "Approved the fix {}",
	"heal.job.cancelled":                 "Stopped the fix {}",
	"heal.job.created":                   "Asked for the fix {}",
	"heal.job.paused":                    "Paused the fix {}",
	"heal.job.record_exported":           "Downloaded the change record for {}",
	"heal.job.rejected":                  "Rejected the fix {}",
	"heal.job.resumed":                   "Resumed the fix {}",
	"heal.job.retried_failed":            "Tried the failed endpoints again for {}",
	"heal.job.self_approval_denied":      "Tried to approve their own request",
	"heal.job.changed_before_approval":   "Did not approve a request, because it changed while they were reading it",
	"heal.maintenance_window.deleted":    "Deleted the maintenance window {}",
	"heal.maintenance_window.saved":      "Saved the maintenance window {}",
	"heal.policy.deleted":                "Deleted the saved fix {}",
	"heal.policy.saved":                  "Saved the fix {} to use again",
	"heal.ring.promoted":                 "Started the next group for {}",
	"heal.paused_after_restore":          "Paused every rollout, because the database is a restored backup",
	"heal.task.succeeded":                "Applied a fix to {}",
	"heal.task.failed":                   "Could not apply a fix to {}",
	"heal.task.timed_out":                "Heard nothing back about a fix from {}",
	"heal.task.expired_offline":          "Gave up on a fix, because {} never checked in",
	"heal.task.skipped_dry_run":          "Checked a fix without applying it to {}",
	"heal.task.rejected_readonly":        "Refused a fix, because {} is read-only",
	"heal.task.rejected_signature":       "Refused a fix on {}, because its signature was wrong",
	"heal.task.rejected_replay":          "Refused a fix on {} that had already run",
	"heal.task.rejected_device_mismatch": "Refused a fix on {} that was meant for another endpoint",
	"heal.task.result_refused":           "Sent a result that was not accepted",
	"heal.task.approval_expired":         "Did not run a fix on {}, because it was approved too long ago",
	"heal.task.approval_invalid":         "Did not run a fix on {}, because its approval does not match",

	"intune.enrolment_token.created": "Made the enrolment token {}",
	"intune.enrolment_token.revoked": "Revoked the enrolment token {}",

	"m365.ca_script.exported":            "Downloaded the Conditional Access script",
	"m365.defender_correlation.exported": "Downloaded the comparison with Defender",
	"m365.export_checks_csv":             "Downloaded the Microsoft 365 checks",
	"m365.posture.synced":                "Read Microsoft 365",

	"psa.config.deleted": "Removed the ticketing system {}",
	"psa.config.saved":   "Saved the ticketing system {}",
	"psa.ticket.retried": "Sent a ticket again",
	"psa.webhook.tested": "Raised a test ticket",

	"request.failed": "Started a change that did not finish",

	"report.evidence_pack.exported": "Downloaded the evidence pack",
	"report.exported":               "Downloaded a report",
	"sbom.device.exported":          "Downloaded the software list of {}",
	"sbom.fleet.exported":           "Downloaded the list of all software",

	"scan.collector.uploaded": "Sent the results of a scan of {}",
	"scan.external.completed": "Scanned {} from the internet",
	"scan.lan.completed":      "Scanned the network {}",
	"scan.owasp.completed":    "Scanned the website {}",
	"scan.schedule.deleted":   "Stopped scanning a target on a schedule",
	"scan.schedule.executed":  "Ran the scheduled scan of {}",
	"scan.schedule.saved":     "Set how often {} is scanned",
	"scan.target.removed":     "Removed the scans of {}",

	"security.signing_key.rotated": "Replaced the signing key",

	"tenant.database.backed_up": "Backed up the database",
	"tenant.initialised":        "Set up Numbat",
	"tenant.settings.exported":  "Downloaded the settings",

	"vuln.advisory.created":      "Added the advisory {}",
	"vuln.dataset.imported":      "Imported a vulnerability dataset",
	"vuln.exception.created":     "Accepted the risk of {}",
	"vuln.exception.deleted":     "Stopped accepting the risk of a vulnerability",
	"vuln.export.downloaded":     "Downloaded the vulnerabilities",
	"vuln.feeds.airgap_imported": "Imported vulnerability data from a file",
	"vuln.feeds.synced":          "Updated the vulnerability data",
}

// nameKeys are the details that hold the name of what an entry is about, best first.
var nameKeys = []string{"title", "hostname", "target", "name", "schedule_name", "profile", "cve_id"}

// Said describes an entry in a few words, such as: Approved the fix "Update 7-Zip".
func (e *Entry) Said() string {
	words, known := said[e.Action]
	if !known {
		return e.Action
	}
	if !strings.Contains(words, "{}") {
		return words
	}
	for _, key := range nameKeys {
		if name, _ := e.Details[key].(string); name != "" {
			if key == "title" || strings.HasSuffix(key, "name") && key != "hostname" {
				name = fmt.Sprintf("%q", name)
			}
			return strings.Replace(words, "{}", name, 1)
		}
	}
	switch {
	case strings.HasPrefix(e.Action, "device.") || strings.HasPrefix(e.Action, "agent.") || strings.HasPrefix(e.Action, "heal.task.") || strings.HasPrefix(e.Action, "sbom."):
		return strings.Replace(words, "{}", "an endpoint", 1)
	case strings.HasPrefix(e.Action, "vuln."):
		return strings.Replace(words, "{}", "a vulnerability", 1)
	}
	return strings.Join(strings.Fields(strings.Replace(words, "{}", "", 1)), " ")
}

// By names who did it. Agents and Numbat itself act too, and have no email address.
func (e *Entry) By() string {
	switch {
	case e.ActorRole == "agent":
		return "The agent on " + strings.TrimPrefix(e.ActorEmail, "agent@")
	case e.ActorRole == "system":
		return "Numbat"
	}
	return e.ActorEmail
}

// kinds groups actions by what they are about, for filtering.
var kinds = map[string][]string{
	"sign-in":         {"auth."},
	"fixes":           {"heal.", "security."},
	"endpoints":       {"device.", "devices.", "agent.", "intune."},
	"vulnerabilities": {"vuln."},
	"attack-paths":    {"attack_paths."},
	"scans":           {"scan."},
	"microsoft-365":   {"m365.", "cloud."},
	"reports":         {"compliance.", "report.", "sbom.", "audit."},
	"settings":        {"tenant.", "psa.", "alerts.", "request."},
}

// fine lists the outcomes that need no second look. Anything else was refused, or did not work.
var fine = []string{"success", "succeeded", "paused", "cancelled", "rejected", "skipped_dry_run"}

// Problem reports whether something was refused, or did not work.
func (e *Entry) Problem() bool { return !slices.Contains(fine, e.Outcome) }

// Kinds lists the groups that entries can be filtered by.
func Kinds() []string {
	out := make([]string, 0, len(kinds))
	for k := range kinds {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
