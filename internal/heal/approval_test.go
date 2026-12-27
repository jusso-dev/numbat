package heal

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/secrets"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

const oldSecret, newSecret = "the-first-secret-that-is-long-enough", "the-second-secret-that-is-long-enough"

// sealedRig has endpoints a and b in the canary group and c in the broad one, a secret, and somebody to alert.
func sealedRig(t *testing.T) *rig {
	t.Helper()
	r := emptyRig(t)
	r.st.SetSecretBox(must(secrets.New(oldSecret, "")))
	if err := r.st.UpsertAlertChannel(t.Context(), store.AlertChannel{ID: "ch", Provider: "webhook", Name: "On call", URL: "https://example.org/hook", EventTypes: []string{"heal.approval_invalid"}, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	r.SetNotifier(notify.NewDispatcher(r.st, "", deliver.New(nil, false)))
	r.add(t, "a", protocol.RingCanary, nil)
	r.add(t, "b", protocol.RingCanary, nil)
	r.add(t, "c", protocol.RingBroad, nil)
	return r
}

func (r *rig) exec(t *testing.T, query string) {
	t.Helper()
	if _, err := r.st.DB().ExecContext(t.Context(), query); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) statuses(t *testing.T, job string) string {
	t.Helper()
	j := must(r.st.GetHealJob(t.Context(), job))
	out := []string{j.Status}
	for _, task := range j.Tasks {
		out = append(out, task.Status)
	}
	return strings.Join(out, " ")
}

// waiting is a request, as the page of an approver gets it.
func (r *rig) waiting(t *testing.T) *store.HealJob {
	t.Helper()
	job := must(r.CreateJob(t.Context(), opUser, CreateJobInput{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: folderAccess}))
	jobs := must(r.st.ListHealJobs(t.Context()))
	r.DescribeDispatch(t.Context(), jobs)
	for i := range jobs {
		if jobs[i].ID == job.ID {
			return &jobs[i]
		}
	}
	t.Fatal("it is not listed")
	return nil
}

func TestAnApprovalIsForWhatTheApproverSaw(t *testing.T) {
	for name, change := range map[string]string{
		"another fix":      `UPDATE heal_jobs SET benchmark_fix_id = 'enable_firewall_all'`,
		"another command":  `UPDATE heal_tasks SET command_preview = 'whoami'`,
		"another endpoint": `UPDATE heal_tasks SET device_id = 'c' WHERE device_id = 'a'`,
		"another name":     `UPDATE heal_tasks SET hostname = 'PRINTER' WHERE device_id = 'a'`,
		"another title":    `UPDATE heal_jobs SET title = 'Something else'`,
		"another group":    `UPDATE heal_tasks SET ring = 'canary'`,
		"another person":   `UPDATE heal_jobs SET requested_by = 'boss@example.gov.au'`,
		"a higher limit":   `UPDATE heal_jobs SET failure_threshold_pct = 100`,
		"fewer endpoints":  `DELETE FROM heal_tasks WHERE device_id = 'c'`,
	} {
		t.Run(name, func(t *testing.T) {
			r := sealedRig(t)
			job := r.waiting(t)
			if job.Fingerprint == "" {
				t.Fatal("no fingerprint")
			}
			r.exec(t, change)
			in := ApprovalInput{Fingerprint: job.Fingerprint}
			if _, err := r.ApproveJob(t.Context(), apUser, job.ID, in); !errors.Is(err, ErrChanged) {
				t.Fatalf("it was approved: %v", err)
			}
			if got := r.statuses(t, job.ID); !strings.HasPrefix(got, "pending_approval pending_approval") {
				t.Error(got)
			}
		})
	}
	r := sealedRig(t)
	job := r.waiting(t)
	if _, err := r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{Fingerprint: job.Fingerprint}); err != nil {
		t.Fatal(err)
	}
	jobs := must(r.st.ListHealJobs(t.Context()))
	if r.DescribeDispatch(t.Context(), jobs); jobs[0].Fingerprint != "" {
		t.Error("there is nothing left to approve")
	}
}

// The database fails while an approval is saved. Then nobody approved anything, and they can try again.
func TestAnApprovalIsSavedAsAWhole(t *testing.T) {
	r := sealedRig(t)
	job := r.waiting(t)
	before := r.statuses(t, job.ID)
	r.exec(t, `CREATE TRIGGER broken BEFORE UPDATE ON heal_jobs BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	if _, err := r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{}); !store.IsFault(err) {
		t.Fatalf("%v", err)
	}
	if after := r.statuses(t, job.ID); after != before {
		t.Errorf("%s became %s", before, after)
	}
	r.exec(t, `DROP TRIGGER broken`)
	if _, err := r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{}); err != nil {
		t.Fatal(err)
	}
	if got := r.statuses(t, job.ID); got != "in_progress queued queued pending_approval" {
		t.Error(got)
	}
}

func TestAnOldApprovalStartsNothing(t *testing.T) {
	r := sealedRig(t)
	job := r.waiting(t)
	must(r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{}))
	r.clock = r.clock.Add(approvalLifetime - time.Minute)
	if got := r.poll(t, "a"); len(got) != 1 {
		t.Fatalf("it was still good: %v", got)
	}
	r.clock = r.clock.Add(2 * time.Minute)
	if got := r.poll(t, "b"); len(got) != 0 {
		t.Fatalf("an approval of more than a month old was signed: %+v", got)
	}
	if got := r.statuses(t, job.ID); got != "in_progress dispatched halted halted" {
		t.Error(got)
	}
	entries, _, err := audit.NewLogger(r.st.DB()).List(t.Context(), audit.Filter{Action: "heal.task.approval_expired"})
	if err != nil || len(entries) != 2 {
		t.Errorf("%v, %d entries", err, len(entries))
	}
	if alerts := must(r.st.ListAlertEvents(t.Context(), 10)); len(alerts) != 0 {
		t.Errorf("nobody has tampered with anything: %+v", alerts)
	}
}

func TestATamperedRolloutRaisesOneAlert(t *testing.T) {
	r := sealedRig(t)
	job := r.waiting(t)
	must(r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{}))
	r.exec(t, `UPDATE heal_jobs SET benchmark_fix_id = 'enable_firewall_all'`)
	for _, id := range []string{"a", "b", "c"} {
		if got := r.poll(t, id); len(got) != 0 {
			t.Fatalf("%+v", got)
		}
	}
	if got := r.statuses(t, job.ID); got != "nothing_changed halted halted halted" {
		t.Error(got)
	}
	alerts := must(r.st.ListAlertEvents(t.Context(), 10))
	if len(alerts) != 1 || !strings.Contains(alerts[0].Summary, "3 endpoints") || !strings.Contains(alerts[0].Summary, "was changed afterwards") {
		t.Errorf("%d alerts: %+v", len(alerts), alerts)
	}
}

func TestApprovalsSurviveANewSecret(t *testing.T) {
	r := sealedRig(t)
	good, bad := r.waiting(t), r.waiting(t)
	must(r.ApproveJob(t.Context(), apUser, good.ID, ApprovalInput{}))
	must(r.ApproveJob(t.Context(), apUser, bad.ID, ApprovalInput{}))
	r.exec(t, `UPDATE heal_jobs SET benchmark_fix_id = 'enable_firewall_all' WHERE id = '`+bad.ID+`'`)

	r.st.SetSecretBox(must(secrets.New(newSecret, oldSecret)))
	if n := must(r.ResealApprovals(t.Context())); n != 3 {
		t.Errorf("sealed %d again", n)
	}
	if n := must(r.ResealApprovals(t.Context())); n != 0 {
		t.Errorf("sealed %d again, and there was nothing left to do", n)
	}
	r.st.SetSecretBox(must(secrets.New(newSecret, "")))
	if got := r.poll(t, "a"); len(got) != 1 || got[0].JobID != good.ID {
		t.Fatalf("%+v", got)
	}
	if got := r.statuses(t, good.ID); got != "in_progress dispatched queued pending_approval" {
		t.Error(got)
	}

	// Without the old secret, nobody can tell whether it was approved. Numbat says that, and does not cry wolf.
	r = sealedRig(t)
	job := r.waiting(t)
	must(r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{}))
	r.st.SetSecretBox(must(secrets.New(newSecret, "")))
	if got := r.poll(t, "a"); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	if alerts := must(r.st.ListAlertEvents(t.Context(), 10)); len(alerts) != 1 || !strings.Contains(alerts[0].Summary, "another NUMBAT_SESSION_SECRET") {
		t.Errorf("%+v", alerts)
	}
}

func TestTheChangeRecordSaysWhenAndWhichVersion(t *testing.T) {
	r := sealedRig(t)
	job := must(r.CreateJob(t.Context(), opUser, CreateJobInput{ActionType: protocol.ActionWingetUpgrade, PackageID: "Google.Chrome", PackageName: "Google Chrome", TargetVersion: "131.0.1", PinVersion: true}))
	if record := RenderChangeRecord("Org", "key", job, r.clock); strings.Contains(record, "Approved on") || !strings.Contains(record, "version 131.0.1 and no other") {
		t.Error(record)
	}
	r.clock = r.clock.Add(time.Hour)
	job = must(r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{}))
	if record := RenderChangeRecord("Org", "key", job, r.clock.Add(time.Hour)); !strings.Contains(record, "- **Approved on:** "+when.Time(r.clock)+"\n") {
		t.Error(record)
	}
}
