package heal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

const (
	// manifestLifetime starts when an agent collects a task, so it only has to cover running it.
	manifestLifetime = time.Hour
	// dispatchTimeout is how long a collected task may go unreported before it counts as a failure.
	dispatchTimeout = 2 * time.Hour
	// queueLifetime is how long a task waits for an endpoint that never checks in.
	queueLifetime = 14 * 24 * time.Hour
	// offlineAfter is how long an endpoint can be silent before its ring may move on without it.
	offlineAfter = 24 * time.Hour
	// approvalLifetime is how long an approval can still start something new. After that, someone has to look again.
	approvalLifetime = 30 * 24 * time.Hour
	// overrideLifetime is how long a release from the maintenance window lasts, which is enough to take an urgent fix
	// through every group.
	overrideLifetime = 24 * time.Hour
	// minimumRun is the least time that must be left in a maintenance window to start a change in it.
	minimumRun      = 10 * time.Minute
	maxStoredOutput = 16 << 10
)

// StatusNothingChanged is a rollout that ended without running on any endpoint, for example because none of them
// checked in. Calling that finished would say the fix was made.
const StatusNothingChanged = "nothing_changed"

// ErrResultRefused marks a task result the server will not accept from this agent.
var ErrResultRefused = errors.New("task result refused")

// WindowGate describes whether a job may be handed to agents right now.
type WindowGate struct {
	Open    bool
	Reason  string
	OpensAt time.Time
	// ClosesAt is when the open window closes. It is zero if nothing limits how late work can start.
	ClosesAt time.Time
}

// windowGate checks the job's maintenance window. A job pinned to a window that was deleted or disabled
// stays held, because losing the window must not turn into permission to run at any time. A requester can ask to skip
// the window, but only an approver's written reason does it, and only for a day.
func (e *Engine) windowGate(ctx context.Context, job *store.HealJob) WindowGate {
	now := e.nowFunc()
	if job.WindowOverride {
		if until := approvedAt(job).Add(overrideLifetime); until.Sub(now) >= minimumRun {
			return WindowGate{Open: true, ClosesAt: until}
		}
	}
	if job.MaintenanceWindowID != "" {
		mw, err := e.store.GetMaintenanceWindow(ctx, job.MaintenanceWindowID)
		if err != nil {
			return WindowGate{Reason: "its maintenance window no longer exists"}
		}
		if !mw.Enabled {
			return WindowGate{Reason: fmt.Sprintf("the maintenance window %q is turned off", mw.Name)}
		}
		return gateFor(mw, now)
	}
	windows, err := e.store.ListMaintenanceWindows(ctx)
	if err != nil {
		return WindowGate{Reason: "maintenance windows could not be read"}
	}
	var next, open WindowGate
	enabled := 0
	for i := range windows {
		if !windows[i].Enabled {
			continue
		}
		enabled++
		g := gateFor(&windows[i], now)
		if g.Open {
			// Where windows overlap, the one that closes last is the limit.
			if !open.Open || g.ClosesAt.IsZero() || (!open.ClosesAt.IsZero() && g.ClosesAt.After(open.ClosesAt)) {
				open = g
			}
			continue
		}
		if next.OpensAt.IsZero() || (!g.OpensAt.IsZero() && g.OpensAt.Before(next.OpensAt)) {
			next = g
		}
	}
	switch {
	case len(windows) == 0:
		return WindowGate{Open: true}
	case enabled == 0:
		return WindowGate{Reason: "every maintenance window is turned off"}
	case open.Open:
		return open
	}
	return next
}

// approvedAt is when a rollout was approved. Rollouts from before that was recorded count from when they were asked for.
func approvedAt(job *store.HealJob) time.Time {
	if at, err := time.Parse(time.RFC3339, job.ApprovedAt); err == nil {
		return at
	}
	return job.CreatedAt
}

// checkApprovalAge refuses to start anything new on an approval that nobody has looked at for a month.
func (e *Engine) checkApprovalAge(job *store.HealJob) error {
	if e.nowFunc().Sub(approvedAt(job)) > approvalLifetime {
		return fmt.Errorf("this was approved more than %d days ago, so ask for it again", int(approvalLifetime.Hours()/24))
	}
	return nil
}

func gateFor(mw *store.MaintenanceWindow, now time.Time) WindowGate {
	g := WindowGate{Reason: fmt.Sprintf("it waits for the maintenance window %q", mw.Name)}
	if IsWithinMaintenanceWindow(mw, now) {
		closes := windowClosesAt(mw, now)
		if closes.IsZero() || closes.Sub(now) >= minimumRun {
			return WindowGate{Open: true, ClosesAt: closes}
		}
		g.Reason = fmt.Sprintf("the maintenance window %q is about to close", mw.Name)
		now = closes
	}
	if next, ok := NextWindowOpensAt(mw, now); ok {
		g.OpensAt = next
	}
	return g
}

// DescribeDispatch fills in why queued work is being held, so people can see when it will run.
func (e *Engine) DescribeDispatch(ctx context.Context, jobs []store.HealJob) {
	for i := range jobs {
		j := &jobs[i]
		if j.Status == "ring_completed" {
			j.PromoteHold = missingProof(j)
		}
		if j.ApprovalStatus == "pending" {
			j.Fingerprint = fingerprint(j)
		}
		if j.Status != "pending_approval" && !dispatchableJob(j) {
			continue
		}
		g := e.windowGate(ctx, j)
		if g.Open {
			continue
		}
		j.DispatchHold = g.Reason
		if !g.OpensAt.IsZero() {
			j.DispatchOpensAt = g.OpensAt.UTC().Format(time.RFC3339)
		}
	}
}

func dispatchableJob(j *store.HealJob) bool {
	return j.ApprovalStatus == "approved" && (j.Status == "in_progress" || j.Status == "ring_completed")
}

// readyJob is a rollout with a queued task, and whether it may run now.
type readyJob struct {
	*store.HealJob
	gate WindowGate
}

// readyTasks lists queued tasks this device may collect now: it is opted in on both sides, the job is
// approved and running, and the maintenance window is open.
func (e *Engine) readyTasks(ctx context.Context, dev *store.Device) ([]store.HealTask, map[string]readyJob, error) {
	if !dev.AutoHealOptIn || !dev.AutoHealPermitted {
		return nil, nil, nil
	}
	tasks, err := e.store.ListQueuedTasksForDevice(ctx, dev.ID)
	if err != nil {
		return nil, nil, err
	}
	jobs := map[string]readyJob{}
	ready := tasks[:0]
	for _, t := range tasks {
		if _, seen := jobs[t.JobID]; !seen {
			job, err := e.store.GetHealJob(ctx, t.JobID)
			if err != nil {
				return nil, nil, err
			}
			rj := readyJob{HealJob: job}
			if dispatchableJob(job) && !enrolledAfter(dev, job) {
				rj.gate = e.windowGate(ctx, job)
			}
			jobs[t.JobID] = rj
		}
		if jobs[t.JobID].gate.Open {
			ready = append(ready, t)
		}
	}
	return ready, jobs, nil
}

// PendingTaskCount returns how many tasks the device could collect right now.
func (e *Engine) PendingTaskCount(ctx context.Context, deviceID string) int {
	dev, err := e.store.GetDevice(ctx, deviceID)
	if err != nil {
		return 0
	}
	ready, _, err := e.readyTasks(ctx, dev)
	if err != nil {
		return 0
	}
	return len(ready)
}

// PollSignedTasksForDevice signs and hands over the next task a device may run. It gives out one at a time, so that
// stopping a rollout also stops what an endpoint has not started yet. Signing happens here, not at approval, so no
// usable manifest exists before its maintenance window opens and a laptop that was away for a day does not come
// back to an expired one.
func (e *Engine) PollSignedTasksForDevice(ctx context.Context, deviceID string) ([]protocol.SignedTaskManifest, error) {
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	dev, err := e.store.GetDevice(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	ready, jobs, err := e.readyTasks(ctx, dev)
	if err != nil {
		return nil, err
	}
	for i := range ready {
		t := &ready[i]
		job := jobs[t.JobID]
		if !e.store.Attests(approvedWork(job.HealJob, t), t.ApprovalSeal) {
			if err := e.refuseUnapproved(ctx, job.HealJob); err != nil {
				return nil, err
			}
			continue
		}
		// This comes after the seal, which covers when it was approved.
		if e.checkApprovalAge(job.HealJob) != nil {
			why := fmt.Sprintf("It was approved more than %d days ago, so it did not run. Ask for this fix again.", int(approvalLifetime.Hours()/24))
			if err := e.halt(ctx, job.HealJob, "heal.task.approval_expired", why, func(*store.HealTask) bool { return true }); err != nil {
				return nil, err
			}
			continue
		}
		// Nothing signed for a maintenance window can start after it closes.
		expires := e.nowFunc().UTC().Add(manifestLifetime)
		if closes := job.gate.ClosesAt; !closes.IsZero() && closes.Before(expires) {
			expires = closes
		}
		m, err := e.buildSignedManifest(job.HealJob, t.ID, t.DeviceID, t.CommandPreview, job.ApprovedBy, expires)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(m)
		if err != nil {
			return nil, err
		}
		t.ManifestJSON = string(raw)
		t.VersionBefore = installedVersions(dev, job.HealJob)
		t.DispatchedAt = e.nowFunc().UTC().Format(time.RFC3339)
		claimed, err := e.store.DispatchHealTask(ctx, t)
		if err != nil {
			return nil, err
		}
		if claimed {
			return []protocol.SignedTaskManifest{*m}, nil
		}
	}
	return []protocol.SignedTaskManifest{}, nil
}

// refuseUnapproved stops what is left of a rollout whose approval was not given here, or not for this. It raises one alert,
// however many endpoints there are.
func (e *Engine) refuseUnapproved(ctx context.Context, job *store.HealJob) error {
	why, endpoints := "", 0
	err := e.halt(ctx, job, "heal.task.approval_invalid", "Its approval is missing, or was given for something else, so it did not run. Ask for this fix again.", func(t *store.HealTask) bool {
		if e.store.Attests(approvedWork(job, t), t.ApprovalSeal) {
			return false
		}
		endpoints++
		if _, known := e.store.MadeWith(t.ApprovalSeal); known {
			why = "The fix, or its approval, was changed afterwards. Find out who can write to the database."
		} else if why == "" && t.ApprovalSeal == "" {
			why = "Numbat has no proof of that. If it was approved before you updated Numbat to a version that keeps proof, ask for it again. If not, find out who can write to the database."
		} else if why == "" {
			why = "The proof of that was made with another NUMBAT_SESSION_SECRET. If you changed it without starting Numbat once with the old one in NUMBAT_SESSION_SECRET_PREVIOUS, ask for the fix again. If not, find out who can write to the database."
		}
		return true
	})
	if e.notify != nil && endpoints > 0 {
		where := "1 endpoint"
		if endpoints > 1 {
			where = fmt.Sprintf("%d endpoints", endpoints)
		}
		_, _ = e.notify.Dispatch(ctx, notify.Event{
			EventType: "heal.approval_invalid", Severity: "critical", Title: "Numbat did not run a fix, because its approval does not match",
			Summary:   fmt.Sprintf("%q was about to run on %s. The database says that %s approved it. %s", job.Title, where, firstNonEmpty(job.ApprovedBy, "somebody"), why),
			Facts:     map[string]string{"Endpoints": strconv.Itoa(endpoints), "Fix": job.Title},
			Timestamp: e.nowFunc().UTC(),
		})
	}
	return err
}

// halt stops the tasks of a rollout that have not started and that `which` picks, and records each one.
func (e *Engine) halt(ctx context.Context, job *store.HealJob, action, why string, which func(*store.HealTask) bool) error {
	fresh, err := e.store.GetHealJob(ctx, job.ID)
	if err != nil {
		return err
	}
	var halted []*store.HealTask
	for i := range fresh.Tasks {
		if t := &fresh.Tasks[i]; notStarted(t) && which(t) {
			t.Status, t.ErrorMessage = "halted", why
			halted = append(halted, t)
		}
	}
	if err := e.store.SaveHealJob(ctx, fresh, halted...); err != nil {
		return err
	}
	for _, t := range halted {
		if e.audit != nil {
			_, _ = e.audit.Record(ctx, audit.RecordInput{
				ActorID: "system", ActorEmail: "system@numbat", ActorRole: "system", Action: action, ResourceType: "heal_task", ResourceID: t.ID, Outcome: "denied",
				Details: map[string]any{"job_id": job.ID, "title": job.Title, "hostname": t.Hostname, "claims_approval_by": job.ApprovedBy, "claims_approval_at": job.ApprovedAt},
			})
		}
	}
	return e.evaluateRollout(ctx, fresh)
}

// notStarted reports whether a task still waits: for an approval, for its turn, or for its endpoint.
func notStarted(t *store.HealTask) bool {
	return t.Status == "pending_approval" || t.Status == "queued" || t.Status == "paused"
}

// ResealApprovals seals approvals again that were sealed with the previous secret. After that, the old secret can go. It
// returns how many there were.
func (e *Engine) ResealApprovals(ctx context.Context) (int, error) {
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	jobs, err := e.store.ListHealJobs(ctx)
	if err != nil {
		return 0, err
	}
	total := 0
	for i := range jobs {
		job := &jobs[i]
		var resealed []*store.HealTask
		for j := range job.Tasks {
			t := &job.Tasks[j]
			current, known := e.store.MadeWith(t.ApprovalSeal)
			if work := approvedWork(job, t); known && !current && e.store.Attests(work, t.ApprovalSeal) {
				t.ApprovalSeal = e.store.Attest(work)
				resealed = append(resealed, t)
			}
		}
		if len(resealed) == 0 {
			continue
		}
		if err := e.store.SaveHealJob(ctx, job, resealed...); err != nil {
			return total, err
		}
		total += len(resealed)
	}
	return total, nil
}

// queueRing lets a group start, and returns the tasks that changed.
func (e *Engine) queueRing(job *store.HealJob, ring protocol.RolloutRing) []*store.HealTask {
	var queued []*store.HealTask
	for i := range job.Tasks {
		if t := &job.Tasks[i]; t.Ring == ring && t.Status == "pending_approval" {
			t.Status = "queued"
			t.QueuedAt = e.nowFunc().UTC().Format(time.RFC3339)
			queued = append(queued, t)
		}
	}
	return queued
}

// RecordTaskResult accepts one outcome per collected task, and only from the device it was signed for.
// Repeating a report is harmless, which lets agents retry after a dropped connection.
func (e *Engine) RecordTaskResult(ctx context.Context, res protocol.TaskResultRequest) (*store.HealJob, []store.PSATicket, error) {
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	task, err := e.store.GetHealTask(ctx, res.TaskID)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: unknown task", ErrResultRefused)
	}
	refuse := func(why string) (*store.HealJob, []store.PSATicket, error) {
		if e.audit != nil {
			_, _ = e.audit.Record(ctx, audit.RecordInput{
				ActorID:      res.DeviceID,
				ActorEmail:   "agent@" + res.DeviceID,
				ActorRole:    "agent",
				Action:       "heal.task.result_refused",
				ResourceType: "heal_task",
				ResourceID:   task.ID,
				Outcome:      "denied",
				Details:      map[string]any{"reason": why, "reported_status": clip(res.Status, 64), "assigned_device": task.DeviceID},
			})
		}
		return nil, nil, fmt.Errorf("%w: %s", ErrResultRefused, why)
	}
	if res.DeviceID == "" || res.DeviceID != task.DeviceID {
		// The caller learns nothing about the task it guessed at.
		_, _, _ = refuse("reported by a device the task is not assigned to")
		return nil, nil, fmt.Errorf("%w: unknown task", ErrResultRefused)
	}
	if !protocol.ValidTaskResultStatus(res.Status) {
		return refuse("unrecognised result status")
	}
	if task.DryRun && res.Status == protocol.TaskResultSucceeded {
		return refuse("a dry run cannot report a completed change")
	}
	if task.Status == res.Status && task.CompletedAt != "" {
		job, err := e.store.GetHealJob(ctx, task.JobID)
		return job, nil, err
	}
	if task.Status != "dispatched" && task.Status != "timed_out" {
		return refuse(fmt.Sprintf("task is %s, not waiting for a result", task.Status))
	}

	job, err := e.store.GetHealJob(ctx, task.JobID)
	if err != nil {
		return nil, nil, err
	}
	task.Status = res.Status
	task.ExitCode = res.ExitCode
	task.Output = clip(res.Output, maxStoredOutput)
	task.ErrorMessage = clip(res.ErrorMessage, 2048)
	// Server time, because an endpoint clock can be wrong and this value ends up in evidence.
	task.CompletedAt = e.nowFunc().UTC().Format(time.RFC3339)
	if res.Status == protocol.TaskResultSucceeded {
		task.VerificationStatus = VerificationPending
		task.VerificationDetail = "Waiting for the endpoint's next inventory to confirm the change."
		e.markFindingsInRemediation(ctx, job, task)
	}
	return e.finishTask(ctx, job.ID, task, "heal.task."+res.Status)
}

// finishTask saves a task that reached an end state, raises tickets for failures and re-evaluates the ring.
func (e *Engine) finishTask(ctx context.Context, jobID string, task *store.HealTask, action string) (*store.HealJob, []store.PSATicket, error) {
	if err := e.store.UpdateHealTask(ctx, task); err != nil {
		return nil, nil, err
	}
	job, err := e.store.GetHealJob(ctx, jobID)
	if err != nil {
		return nil, nil, err
	}

	var tickets []store.PSATicket
	if taskCountsAsFailure(task) && e.psa != nil {
		msg := task.ErrorMessage
		if task.VerificationStatus == VerificationNotEffective {
			msg = task.VerificationDetail
		}
		if msg == "" {
			msg = fmt.Sprintf("agent exited with status code %d", task.ExitCode)
		}
		tickets, _ = e.psa.LogFailureTickets(ctx, job, task, msg)
	}

	if err := e.evaluateRollout(ctx, job); err != nil {
		return nil, tickets, err
	}

	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.RecordInput{
			ActorID:      task.DeviceID,
			ActorEmail:   "agent@" + task.Hostname,
			ActorRole:    "agent",
			Action:       action,
			ResourceType: "heal_task",
			ResourceID:   task.ID,
			Outcome:      task.Status,
			Details: map[string]any{
				"job_id":       job.ID,
				"hostname":     task.Hostname,
				"ring":         task.Ring,
				"exit_code":    task.ExitCode,
				"verification": task.VerificationStatus,
				"psa_tickets":  len(tickets),
			},
		})
	}
	return job, tickets, nil
}

// evaluateRollout halts a job whose failures passed its threshold, or marks the ring finished.
func (e *Engine) evaluateRollout(ctx context.Context, job *store.HealJob) error {
	if job.Status != "in_progress" && job.Status != "ring_completed" && job.Status != "completed" {
		return nil
	}
	if ring, failed, total := breachedRing(job); total > 0 {
		job.Status = "halted"
		var halted []*store.HealTask
		for i := range job.Tasks {
			if t := &job.Tasks[i]; notStarted(t) {
				t.Status = "halted"
				halted = append(halted, t)
			}
		}
		if err := e.store.SaveHealJob(ctx, job, halted...); err != nil {
			return err
		}
		if e.notify != nil {
			_, _ = e.notify.Dispatch(ctx, notify.Event{
				EventType: "heal.ring_halted",
				Severity:  "critical",
				Title:     fmt.Sprintf("Rollout stopped after failures: %s", job.Title),
				Summary:   fmt.Sprintf("%d of %d %s endpoints failed, which is over the %d%% limit. The other endpoints were left alone.", failed, total, ring, job.FailureThresholdPct),
				Facts: map[string]string{
					"Group":  ringNames[ring],
					"Failed": fmt.Sprintf("%d of %d", failed, total),
					"Limit":  fmt.Sprintf("%d%%", job.FailureThresholdPct),
				},
				Timestamp: e.nowFunc(),
			})
		}
		return nil
	}
	e.settleJob(job)
	return e.store.SaveHealJob(ctx, job)
}

// settleJob updates the status of a running job once its current ring has nothing left to do.
func (e *Engine) settleJob(job *store.HealJob) {
	if job.Status != "in_progress" && job.Status != "ring_completed" {
		return
	}
	current := ringIndex(job.TargetRings, job.CurrentRing)
	ringBusy, anyBusy := false, false
	for i := range job.Tasks {
		if !taskOutstanding(job.Tasks[i].Status) {
			continue
		}
		anyBusy = true
		if ringIndex(job.TargetRings, job.Tasks[i].Ring) == current {
			ringBusy = true
		}
	}
	_, hasNext := nextTargetRing(job.TargetRings, job.CurrentRing, job.Tasks)
	switch {
	case hasNext && !ringBusy:
		job.Status = "ring_completed"
	case !hasNext && !anyBusy && ranAnywhere(job):
		job.Status = "completed"
	case !hasNext && !anyBusy:
		job.Status = StatusNothingChanged
	default:
		job.Status = "in_progress"
	}
}

// ranAnywhere reports whether any endpoint ran the change, even if it failed there.
func ranAnywhere(job *store.HealJob) bool {
	return slices.ContainsFunc(job.Tasks, func(t store.HealTask) bool {
		return t.Status == protocol.TaskResultSucceeded || taskCountsAsFailure(&t)
	})
}

// ReapStaleTasks closes off work that will never report back, so a rollout cannot hang on one endpoint.
// A task collected but never reported counts as a failure: a machine that goes silent halfway through a
// change is exactly what a canary ring exists to catch.
func (e *Engine) ReapStaleTasks(ctx context.Context) (int, error) {
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	now := e.nowFunc().UTC()
	closed := 0
	dispatched, err := e.store.ListHealTasksByStatus(ctx, "dispatched", "")
	if err != nil {
		return 0, err
	}
	for i := range dispatched {
		t := &dispatched[i]
		if !olderThan(t.DispatchedAt, now, dispatchTimeout) {
			continue
		}
		t.Status = "timed_out"
		t.CompletedAt = now.Format(time.RFC3339)
		t.ErrorMessage = fmt.Sprintf("The endpoint collected this task but did not report a result within %d hours.", int(dispatchTimeout.Hours()))
		if _, _, err := e.finishTask(ctx, t.JobID, t, "heal.task.timed_out"); err != nil {
			return closed, err
		}
		closed++
	}

	queued, err := e.store.ListHealTasksByStatus(ctx, "queued", "")
	if err != nil {
		return closed, err
	}
	for i := range queued {
		t := &queued[i]
		if !olderThan(t.QueuedAt, now, queueLifetime) {
			continue
		}
		t.Status = "expired_offline"
		t.CompletedAt = now.Format(time.RFC3339)
		t.ErrorMessage = fmt.Sprintf("The endpoint did not collect this task within %d days.", int(queueLifetime.Hours()/24))
		if _, _, err := e.finishTask(ctx, t.JobID, t, "heal.task.expired_offline"); err != nil {
			return closed, err
		}
		closed++
	}

	// Deleting an endpoint deletes its tasks, which can leave a rollout waiting for nobody.
	idle, err := e.store.ListIdleHealJobs(ctx)
	if err != nil {
		return closed, err
	}
	for _, id := range idle {
		job, err := e.store.GetHealJob(ctx, id)
		if err != nil {
			return closed, err
		}
		if err := e.evaluateRollout(ctx, job); err != nil {
			return closed, err
		}
	}

	n, err := e.expireVerifications(ctx, now)
	return closed + n, err
}

func olderThan(ts string, now time.Time, limit time.Duration) bool {
	at, err := time.Parse(time.RFC3339, ts)
	return err == nil && now.Sub(at) > limit
}

func taskOutstanding(status string) bool {
	return status == "queued" || status == "dispatched" || status == "paused"
}

// taskCountsAsFailure includes changes that reported success but did not take effect.
func taskCountsAsFailure(t *store.HealTask) bool {
	switch t.Status {
	case protocol.TaskResultFailed, "timed_out", protocol.TaskResultRejectedSignature, protocol.TaskResultRejectedReplay, protocol.TaskResultRejectedDevice:
		return true
	case protocol.TaskResultSucceeded:
		return t.VerificationStatus == VerificationNotEffective
	}
	return false
}

// breachedRing returns the first ring whose failures passed the job's threshold, or a zero total.
func breachedRing(job *store.HealJob) (ring protocol.RolloutRing, failed, total int) {
	for _, r := range job.TargetRings {
		f, n := 0, 0
		for i := range job.Tasks {
			t := &job.Tasks[i]
			if t.Ring != r || strings.HasPrefix(t.Status, "skipped_") || t.Status == "expired_offline" {
				continue
			}
			n++
			if taskCountsAsFailure(t) {
				f++
			}
		}
		if n > 0 && f*100 > job.FailureThresholdPct*n {
			return r, f, n
		}
	}
	return "", 0, 0
}

// ringIndex treats a ring outside the job's list as the first one, so a directly targeted device is
// never skipped.
func ringIndex(rings []protocol.RolloutRing, ring protocol.RolloutRing) int {
	for i, r := range rings {
		if r == ring {
			return i
		}
	}
	return 0
}

func clip(s string, limit int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}

// PauseAfterRestore pauses every rollout if the database is a restored backup. Someone may have stopped one of them since
// the backup was made, and the backup would not know. It returns how many it paused.
func (e *Engine) PauseAfterRestore(ctx context.Context) (int, error) {
	made, restored, err := e.store.GetSetting(ctx, store.BackupMadeKey)
	if err != nil || !restored || made == "" {
		return 0, err
	}
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	jobs, err := e.store.ListHealJobs(ctx)
	if err != nil {
		return 0, err
	}
	paused := 0
	for i := range jobs {
		job := &jobs[i]
		if !dispatchableJob(job) {
			continue
		}
		if _, err := e.pause(ctx, job); err != nil {
			return paused, err
		}
		paused++
	}
	if e.audit != nil {
		if _, err := e.audit.Record(ctx, audit.RecordInput{
			ActorID: "system", ActorEmail: "system", ActorRole: "system", Action: "heal.paused_after_restore", ResourceType: "database", ResourceID: made, Outcome: "paused",
			Details: map[string]any{"backup_made": made, "rollouts_paused": paused},
		}); err != nil {
			return paused, err
		}
	}
	return paused, e.store.SetSettings(ctx, map[string]string{store.BackupMadeKey: ""})
}
