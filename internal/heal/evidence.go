package heal

import (
	"fmt"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

var ringNames = map[protocol.RolloutRing]string{
	protocol.RingCanary: "canary",
	protocol.RingPilot:  "pilot",
	protocol.RingBroad:  "everyone else",
}

// RenderChangeRecord writes the record of one fix for a change ticket or an assessor: what was asked for,
// who approved it, what happened on each endpoint, and how to undo it.
func RenderChangeRecord(orgName, signingPubKeyB64 string, job *store.HealJob, now time.Time) string {
	if job == nil {
		return ""
	}
	var b strings.Builder
	line := func(label, value string) {
		if value = inert(value); value != "" {
			fmt.Fprintf(&b, "- **%s:** %s\n", label, value)
		}
	}

	fmt.Fprintf(&b, "# Change record: %s\n\n", inert(job.Title))
	line("Organisation", orgName)
	line("Status", describeStatus(job))
	line("Record made", when.Time(now))
	line("Reference", "`"+job.ID+"`")

	b.WriteString("\n## What was asked for\n\n")
	line("Asked for by", fmt.Sprintf("%s on %s", job.RequestedBy, when.Time(job.CreatedAt)))
	switch {
	case job.PackageID != "" && job.PinVersion:
		line("App", fmt.Sprintf("%s (`%s`), version %s and no other", job.PackageName, job.PackageID, job.TargetVersion))
	case job.PackageID != "" && job.TargetVersion != "":
		line("App", fmt.Sprintf("%s (`%s`), version %s or newer", job.PackageName, job.PackageID, job.TargetVersion))
	case job.PackageID != "":
		line("App", fmt.Sprintf("%s (`%s`), newest version", job.PackageName, job.PackageID))
	default:
		line("App", job.PackageName)
	}
	line("Vulnerability", job.CVEID)
	if job.DownloadURL != "" {
		line("Installer", fmt.Sprintf("%s, SHA-256 `%s`", job.DownloadURL, job.ExpectedSHA256))
	}
	rings := make([]string, 0, len(job.TargetRings))
	for _, r := range job.TargetRings {
		rings = append(rings, ringNames[r])
	}
	line("Order", strings.Join(rings, ", then "))
	line("Stops by itself if", fmt.Sprintf("more than %d%% of a group fails", job.FailureThresholdPct))
	if len(job.Tasks) > 0 {
		fmt.Fprintf(&b, "\nEach endpoint runs this command and nothing else:\n\n```\n%s\n```\n", job.Tasks[0].CommandPreview)
	}

	b.WriteString("\n## Who approved it\n\n")
	switch job.ApprovalStatus {
	case "approved":
		line("Approved by", job.ApprovedBy)
	case "rejected":
		line("Rejected by", job.ApprovedBy)
	case "not_required":
		b.WriteString("This was only a plan. No endpoint was changed, so it did not need approval.\n")
	default:
		b.WriteString("Nobody has approved this yet, so nothing has run.\n")
	}
	if at, err := time.Parse(time.RFC3339, job.ApprovedAt); err == nil && job.ApprovalStatus == "approved" {
		line("Approved on", when.Time(at))
	}
	line("Reason", job.ApprovalReason)
	if job.FourEyesOverride {
		b.WriteString("- **Exception:** the same person asked for it and approved it, which this server is set to allow.\n")
	}
	if job.WindowOverride {
		b.WriteString("- **Exception:** it was approved to run outside its maintenance window.\n")
	}

	b.WriteString("\n## What happened\n\n")
	signed := 0
	counts := map[string]int{}
	for i := range job.Tasks {
		if strings.TrimSpace(job.Tasks[i].ManifestJSON) != "" {
			signed++
		}
		counts[describeTask(&job.Tasks[i])]++
	}
	for _, outcome := range taskOutcomes {
		if counts[outcome] > 0 {
			fmt.Fprintf(&b, "- %s: %d\n", outcome, counts[outcome])
		}
	}
	if len(job.Tasks) == 0 {
		b.WriteString("No endpoint was included.\n")
	} else {
		fmt.Fprintf(&b, "\n| Endpoint | Group | Result | Finished (%s) | Exit code | Detail |\n", when.Zone(now))
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for i := range job.Tasks {
			t := &job.Tasks[i]
			finished, exit := "", ""
			if at, err := time.Parse(time.RFC3339, t.CompletedAt); err == nil {
				finished, exit = when.Sortable(at), fmt.Sprint(t.ExitCode)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				tableCell(t.Hostname), ringNames[t.Ring], describeTask(t), finished, exit, tableCell(firstNonEmpty(t.ErrorMessage, t.VerificationDetail, t.Output)))
		}
	}

	b.WriteString("\n## How to undo it\n\n")
	fmt.Fprintf(&b, "Numbat does not undo changes by itself. %s\n", rollbackGuidance(&CreateJobInput{
		ActionType:     job.ActionType,
		PackageID:      job.PackageID,
		BenchmarkFixID: job.BenchmarkFixID,
	}))

	b.WriteString("\n## How to check this record\n\n")
	fmt.Fprintf(&b, "Numbat signed the instruction for %d of %d endpoints. An agent refuses any instruction that this key did not sign (Ed25519 public key):\n\n```\n%s\n```\n", signed, len(job.Tasks), signingPubKeyB64)
	b.WriteString("\nThe audit log holds the checksum of this file, so anyone with access to Numbat can confirm it is unchanged.\n")
	return b.String()
}

func describeStatus(job *store.HealJob) string {
	if job.DryRun {
		return "A plan only. Nothing was changed."
	}
	switch job.Status {
	case "pending_approval":
		return "Waiting for approval"
	case "in_progress":
		return "Running"
	case "ring_completed":
		return "Running, and ready for the next group"
	case "paused":
		return "Paused"
	case "completed":
		return "Finished"
	case StatusNothingChanged:
		return "Ended without changing anything, because no endpoint ran it"
	case "halted":
		return "Stopped by itself, because too many endpoints failed"
	case "cancelled":
		return "Stopped by a person"
	case "rejected":
		return "Rejected"
	}
	return strings.ReplaceAll(job.Status, "_", " ")
}

// taskOutcomes is the order results are counted in, with the ones that need attention first.
var taskOutcomes = []string{
	"Failed", "Stopped before it ran", "Changed, not confirmed yet", "Ran, but nothing shows a change", "Changed and confirmed", "Not run yet",
	"Did not need it", "Left alone, read-only", "Never checked in",
}

func describeTask(t *store.HealTask) string {
	switch {
	case taskCountsAsFailure(t):
		return "Failed"
	case t.Status == "halted":
		return "Stopped before it ran"
	case t.Status == "succeeded" && t.VerificationStatus == VerificationVerified:
		return "Changed and confirmed"
	case t.Status == "succeeded" && t.VerificationStatus == VerificationUnverifiable:
		return "Ran, but nothing shows a change"
	case t.Status == "succeeded":
		return "Changed, not confirmed yet"
	case t.Status == "skipped_not_applicable":
		return "Did not need it"
	case t.Status == "skipped_readonly" || t.Status == protocol.TaskResultRejectedReadOnly:
		return "Left alone, read-only"
	case t.Status == "expired_offline":
		return "Never checked in"
	}
	return "Not run yet"
}

// tableCell keeps text from an endpoint inside its cell.
func tableCell(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 160 {
		s = string(r[:157]) + "..."
	}
	return strings.ReplaceAll(s, "|", `\|`)
}

// inert makes one line of what somebody typed, that Markdown shows as it is. Otherwise a title could pass for a part of the
// record, or hide what comes after it.
func inert(s string) string {
	return strings.NewReplacer("<", "&lt;", ">", "&gt;", "[", "\\[", "]", "\\]").Replace(strings.Join(strings.Fields(s), " "))
}
