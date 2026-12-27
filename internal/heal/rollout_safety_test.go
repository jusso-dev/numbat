package heal

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// emptyRig has no endpoints, so each test says exactly what is in it.
func emptyRig(t *testing.T) *rig {
	t.Helper()
	st := must(store.Open(":memory:"))
	t.Cleanup(func() { _ = st.Close() })
	r := &rig{Engine: NewEngine(st, audit.NewLogger(st.DB()), NewPSAClient(st, deliver.New(nil, false)), must(st.EnsureSigningKeyPair(t.Context()))), st: st, clock: time.Now().UTC().Truncate(time.Second)}
	r.SetNowFunc(func() time.Time { return r.clock })
	return r
}

func (r *rig) add(t *testing.T, id string, ring protocol.RolloutRing, change func(*store.Device)) {
	t.Helper()
	d := &store.Device{
		ID: id, Hostname: strings.ToUpper(id), OS: "windows", RolloutRing: ring, AutoHealOptIn: true, AutoHealPermitted: true,
		LastSeenAt: r.clock, CreatedAt: r.clock, Software: []protocol.SoftwareItem{{Name: "Google Chrome", Version: "128.0", WingetID: "Google.Chrome"}},
	}
	if change != nil {
		change(d)
	}
	if err := r.st.UpsertDevice(t.Context(), d, ""); err != nil {
		t.Fatal(err)
	}
}

func (r *rig) poll(t *testing.T, id string) []protocol.SignedTaskManifest {
	t.Helper()
	return must(r.PollSignedTasksForDevice(t.Context(), id))
}

func (r *rig) report(t *testing.T, m protocol.SignedTaskManifest, status string) {
	t.Helper()
	if _, _, err := r.RecordTaskResult(t.Context(), protocol.TaskResultRequest{TaskID: m.TaskID, DeviceID: m.DeviceID, Status: status}); err != nil {
		t.Fatal(err)
	}
}

const folderAccess = "enable_controlled_folder_access"

func everywhere(in *CreateJobInput) { in.DeviceIDs = nil }

func TestAStopWinsOverEndpointsCollectingWork(t *testing.T) {
	const n = 120
	for name, stop := range map[string]func(*rig, context.Context, string) error{
		"pause": func(r *rig, ctx context.Context, id string) error {
			_, err := r.PauseJob(ctx, opUser, id, "outage")
			return err
		},
		"stop": func(r *rig, ctx context.Context, id string) error {
			_, err := r.CancelJob(ctx, opUser, id, "outage")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := emptyRig(t)
			for i := range n {
				r.add(t, fmt.Sprintf("c%03d", i), protocol.RingCanary, nil)
			}
			job := r.approvedFix(t, folderAccess, "", everywhere)
			handed := map[string]bool{}
			var wg sync.WaitGroup
			started := make(chan struct{})
			wg.Go(func() {
				for i := range n {
					ms, err := r.PollSignedTasksForDevice(t.Context(), fmt.Sprintf("c%03d", i))
					if err != nil {
						t.Error(err)
					}
					for _, m := range ms {
						handed[m.TaskID] = true
					}
					if i == 20 {
						close(started)
					}
				}
			})
			<-started
			if err := stop(r, t.Context(), job.ID); err != nil {
				t.Fatal(err)
			}
			wg.Wait()
			if len(handed) == n {
				t.Fatal("every endpoint collected the fix before the stop, so this proves nothing")
			}
			for _, task := range must(r.st.GetHealJob(t.Context(), job.ID)).Tasks {
				if handed[task.ID] != (task.Status == "dispatched") {
					t.Fatalf("%s is recorded as %s, but collected=%v", task.Hostname, task.Status, handed[task.ID])
				}
			}
		})
	}
}

func TestOnlyOneDecisionCounts(t *testing.T) {
	for range 25 {
		r := emptyRig(t)
		r.add(t, "c0", protocol.RingCanary, nil)
		job := must(r.CreateJob(t.Context(), opUser, CreateJobInput{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: folderAccess}))
		var wg sync.WaitGroup
		var approved, rejected error
		wg.Go(func() { _, approved = r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{}) })
		wg.Go(func() { _, rejected = r.RejectJob(t.Context(), adminUser, job.ID, "Not this week") })
		wg.Wait()
		if (approved == nil) == (rejected == nil) {
			t.Fatalf("one decision should have been accepted: approve=%v reject=%v", approved, rejected)
		}
		if got := len(r.poll(t, "c0")); (got == 1) != (approved == nil) {
			t.Fatalf("approve=%v, but the endpoint was handed %d fixes", approved, got)
		}
	}
}

func TestAPausedRolloutStaysPaused(t *testing.T) {
	r := emptyRig(t)
	for i := range 4 {
		r.add(t, fmt.Sprintf("c%d", i), protocol.RingCanary, nil)
	}
	job := r.approvedFix(t, folderAccess, "", everywhere)
	r.report(t, r.poll(t, "c0")[0], protocol.TaskResultFailed)
	second := r.poll(t, "c1")[0]
	must(r.PauseJob(t.Context(), opUser, job.ID, "outage"))
	if _, _, err := r.RetryFailedTasks(t.Context(), opUser, job.ID); err == nil {
		t.Fatal("trying again restarted a paused rollout")
	}
	if len(r.poll(t, "c0"))+len(r.poll(t, "c2")) != 0 {
		t.Fatal("a paused rollout handed out work")
	}

	// A second failure arrives during the pause, which takes it over the 25% limit.
	r.report(t, second, protocol.TaskResultFailed)
	if _, err := r.ResumeJob(t.Context(), opUser, job.ID); err == nil || !strings.Contains(err.Error(), "2 of 4") {
		t.Fatalf("resuming should have stopped the rollout and said why: %v", err)
	}
	if got := must(r.st.GetHealJob(t.Context(), job.ID)).Status; got != "halted" {
		t.Fatalf("status = %s, want halted", got)
	}
	if len(r.poll(t, "c2")) != 0 {
		t.Fatal("an endpoint was handed a fix after the failure limit was passed")
	}
}

func TestAFixApprovedForOneRecordNeverRunsOnTheNext(t *testing.T) {
	for name, before := range map[string]func(*rig, *testing.T, *store.HealJob){
		"waiting": func(*rig, *testing.T, *store.HealJob) {},
		"paused": func(r *rig, t *testing.T, job *store.HealJob) {
			must(r.PauseJob(t.Context(), opUser, job.ID, "outage"))
		},
		"failed": func(r *rig, t *testing.T, _ *store.HealJob) {
			r.report(t, r.poll(t, "old")[0], protocol.TaskResultFailed)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := emptyRig(t)
			r.add(t, "old", protocol.RingCanary, nil)
			job := r.approvedFix(t, folderAccess, "", everywhere)
			before(r, t, job)
			r.clock = r.clock.Add(time.Hour)
			r.add(t, "new", protocol.RingCanary, nil)
			if err := r.st.JoinDevices(t.Context(), "new", "old"); err != nil {
				t.Fatal(err)
			}
			_, _ = r.ResumeJob(t.Context(), opUser, job.ID)
			_, _, _ = r.RetryFailedTasks(t.Context(), opUser, job.ID)
			if got := r.poll(t, "new"); len(got) != 0 {
				t.Fatal("the new record was handed a fix that was approved for the old one")
			}
		})
	}
}

func TestStoppingAlsoStopsWhatAnEndpointHasNotStarted(t *testing.T) {
	r := emptyRig(t)
	r.add(t, "c0", protocol.RingCanary, nil)
	r.approvedFix(t, folderAccess, "", everywhere)
	second := r.approvedFix(t, "disable_smbv1", "", everywhere)
	if got := r.poll(t, "c0"); len(got) != 1 {
		t.Fatalf("the endpoint was handed %d fixes at once", len(got))
	}
	must(r.CancelJob(t.Context(), opUser, second.ID, "outage"))
	if len(r.poll(t, "c0")) != 0 {
		t.Fatal("a stopped fix was handed out")
	}
}

func TestInventoryCannotUndoAPersonsDecision(t *testing.T) {
	r := emptyRig(t)
	r.add(t, "c0", protocol.RingCanary, nil)
	uploading := must(r.st.GetDevice(t.Context(), "c0"))
	no, yes, tags := false, true, []string{"payroll"}
	if err := r.st.UpdateDeviceSettings(t.Context(), "c0", protocol.RingBroad, &no, &yes, "critical", &tags); err != nil {
		t.Fatal(err)
	}
	if err := r.st.UpsertDevice(t.Context(), uploading, ""); err != nil {
		t.Fatal(err)
	}
	d := must(r.st.GetDevice(t.Context(), "c0"))
	if d.AutoHealPermitted || d.RolloutRing != protocol.RingBroad || !d.InternetFacing || d.Criticality != "critical" || len(d.Tags) != 1 {
		t.Fatalf("an inventory upload changed what an administrator had set: %+v", d)
	}
}

func TestARolloutThatRanNowhereIsNotFinished(t *testing.T) {
	r := emptyRig(t)
	r.add(t, "c0", protocol.RingCanary, nil)
	job := r.approvedFix(t, folderAccess, "", everywhere)
	r.clock = r.clock.Add(queueLifetime + time.Hour)
	must(r.ReapStaleTasks(t.Context()))
	if got := must(r.st.GetHealJob(t.Context(), job.ID)).Status; got != StatusNothingChanged {
		t.Fatalf("no endpoint checked in, but the rollout is %q", got)
	}

	r = emptyRig(t)
	r.add(t, "c0", protocol.RingCanary, nil)
	job = r.approvedFix(t, folderAccess, "", everywhere)
	if err := r.st.DeleteDevice(t.Context(), "c0"); err != nil {
		t.Fatal(err)
	}
	must(r.ReapStaleTasks(t.Context()))
	if got := must(r.st.GetHealJob(t.Context(), job.ID)).Status; got != StatusNothingChanged {
		t.Fatalf("its only endpoint was deleted, but the rollout is %q", got)
	}
}

func TestGroupsAlwaysRunSmallestRiskFirst(t *testing.T) {
	r := emptyRig(t)
	r.add(t, "b0", protocol.RingBroad, nil)
	r.add(t, "c0", protocol.RingCanary, nil)
	job := r.approvedFix(t, folderAccess, "", func(in *CreateJobInput) {
		in.DeviceIDs, in.TargetRings = nil, []protocol.RolloutRing{protocol.RingBroad, protocol.RingCanary}
	})
	if job.CurrentRing != protocol.RingCanary {
		t.Fatalf("the rollout started with %s", job.CurrentRing)
	}
	if _, err := r.CreateJob(t.Context(), opUser, CreateJobInput{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: folderAccess, TargetRings: []protocol.RolloutRing{"Canary"}}); err == nil {
		t.Fatal("a group that does not exist was accepted")
	}
}

// succeed has an endpoint run its next fix, and its inventory confirm it.
func (r *rig) succeed(t *testing.T, id string) {
	t.Helper()
	m := r.poll(t, id)[0]
	r.report(t, m, protocol.TaskResultSucceeded)
	if err := r.SimulateEndpointChange(t.Context(), must(r.st.GetHealJob(t.Context(), m.JobID)), id); err != nil {
		t.Fatal(err)
	}
	if err := r.VerifyRemediations(t.Context(), id); err != nil {
		t.Fatal(err)
	}
}

func TestTheNextGroupWaitsForProof(t *testing.T) {
	silent := func(d *store.Device) { d.LastSeenAt = d.LastSeenAt.Add(-25 * time.Hour) }
	for name, tc := range map[string]struct {
		canary func(*store.Device)
		then   func(*rig, *testing.T)
		want   string
	}{
		"reported but not checked": {nil, func(r *rig, t *testing.T) { r.report(t, r.poll(t, "c0")[0], protocol.TaskResultSucceeded) }, "has not confirmed it yet"},
		"never checked in":         {silent, func(*rig, *testing.T) {}, "no endpoint in canary"},
		"record deleted": {nil, func(r *rig, t *testing.T) {
			if err := r.st.DeleteDevice(t.Context(), "c0"); err != nil {
				t.Fatal(err)
			}
		}, "no endpoint in canary"},
	} {
		t.Run(name, func(t *testing.T) {
			r := emptyRig(t)
			r.add(t, "c0", protocol.RingCanary, tc.canary)
			r.add(t, "b0", protocol.RingBroad, nil)
			job := r.approvedFix(t, folderAccess, "", everywhere)
			tc.then(r, t)
			if _, err := r.PromoteRing(t.Context(), opUser, job.ID); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("the next group should have waited: %v", err)
			}
			if len(r.poll(t, "b0")) != 0 {
				t.Fatal("the next group was handed an unproven fix")
			}

			// An urgent fix can go on, but not on the word of the person who asked for it, and not without a reason.
			if _, err := r.PromoteWithoutProof(t.Context(), opUser, job.ID, "Attackers are using this now"); err == nil {
				t.Fatal("an operator moved on without proof")
			}
			if _, err := r.PromoteWithoutProof(t.Context(), &auth.Principal{ID: "new", Email: opUser.Email, Role: auth.RoleAdmin}, job.ID, "Attackers are using this now"); err == nil {
				t.Fatal("the requester moved on without proof")
			}
			if _, err := r.PromoteWithoutProof(t.Context(), apUser, job.ID, "urgent"); err == nil {
				t.Fatal("no real reason was needed")
			}
			if _, err := r.PromoteWithoutProof(t.Context(), apUser, job.ID, "Attackers are using this now"); err != nil {
				t.Fatal(err)
			}
			if len(r.poll(t, "b0")) != 1 {
				t.Fatal("the next group did not get the fix after it was released")
			}
		})
	}

	r := emptyRig(t)
	r.add(t, "c0", protocol.RingCanary, nil)
	r.add(t, "b0", protocol.RingBroad, nil)
	job := r.approvedFix(t, folderAccess, "", everywhere)
	r.succeed(t, "c0")
	if _, err := r.PromoteRing(t.Context(), opUser, job.ID); err != nil {
		t.Fatalf("the canary endpoint was confirmed, so the next group should start: %v", err)
	}
}

func nights(r *rig, t *testing.T) *time.Location {
	t.Helper()
	syd := must(time.LoadLocation("Australia/Sydney"))
	r.clock = time.Date(2026, 12, 29, 14, 0, 0, 0, syd)
	if err := r.st.UpsertMaintenanceWindow(t.Context(), store.MaintenanceWindow{ID: "nights", Name: "Nights", Timezone: "Australia/Sydney", StartHour: 22, EndHour: 5, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	return syd
}

func TestOnlyTheApproverCanSkipTheMaintenanceWindow(t *testing.T) {
	r := emptyRig(t)
	nights(r, t)
	r.add(t, "c0", protocol.RingCanary, nil)
	r.add(t, "b0", protocol.RingBroad, nil)
	ask := func() *store.HealJob {
		return must(r.CreateJob(t.Context(), opUser, CreateJobInput{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: folderAccess, RespectMaintenanceWindow: false}))
	}

	// The requester wanted it straight away. A plain approval does not grant that.
	job := ask()
	seen := []store.HealJob{*job}
	r.DescribeDispatch(t.Context(), seen)
	if seen[0].DispatchHold == "" {
		t.Fatal("the approver is not told that this would otherwise wait for a window")
	}
	must(r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{}))
	if len(r.poll(t, "c0")) != 0 {
		t.Fatal("a fix ran in the afternoon because the requester asked it to")
	}
	must(r.CancelJob(t.Context(), opUser, job.ID, ""))

	job = ask()
	if _, err := r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{OutsideWindow: true}); err == nil {
		t.Fatal("skipping the window needed no reason")
	}
	must(r.ApproveJob(t.Context(), apUser, job.ID, ApprovalInput{OutsideWindow: true, Reason: "Attackers are using this now"}))
	r.succeed(t, "c0")

	// The release lasts a day. After that, the next group waits for the window like everything else.
	r.clock = r.clock.Add(25 * time.Hour)
	must(r.PromoteRing(t.Context(), opUser, job.ID))
	if len(r.poll(t, "b0")) != 0 {
		t.Fatal("an old release still skips the window")
	}
}

func TestWorkCannotStartAfterItsWindowCloses(t *testing.T) {
	r := emptyRig(t)
	syd := nights(r, t)
	r.add(t, "c0", protocol.RingCanary, nil)
	r.add(t, "c1", protocol.RingCanary, nil)
	r.approvedFix(t, folderAccess, "", func(in *CreateJobInput) { in.DeviceIDs, in.RespectMaintenanceWindow = nil, true })
	closes := time.Date(2026, 12, 30, 5, 0, 0, 0, syd)

	r.clock = closes.Add(-20 * time.Minute)
	m := r.poll(t, "c0")
	if len(m) != 1 || !m[0].ExpiresAt.Equal(closes) {
		t.Fatalf("work collected at 4:40 should be good until 5:00: %+v", m)
	}
	r.clock = closes.Add(-5 * time.Minute)
	if len(r.poll(t, "c1")) != 0 {
		t.Fatal("work was handed out with five minutes left")
	}
}

func TestAnOldApprovalStartsNothingNew(t *testing.T) {
	r := emptyRig(t)
	r.add(t, "c0", protocol.RingCanary, nil)
	r.add(t, "b0", protocol.RingBroad, nil)
	job := r.approvedFix(t, folderAccess, "", everywhere)
	r.succeed(t, "c0")
	r.clock = r.clock.Add(approvalLifetime + time.Hour)
	if _, err := r.PromoteRing(t.Context(), opUser, job.ID); err == nil || !strings.Contains(err.Error(), "ask for it again") {
		t.Fatalf("an approval from a month ago started a new group: %v", err)
	}
}

func TestAChangedEmailAddressIsStillTheSamePerson(t *testing.T) {
	r := emptyRig(t)
	r.add(t, "c0", protocol.RingCanary, nil)
	job := must(r.CreateJob(t.Context(), opUser, CreateJobInput{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: folderAccess}))
	if _, err := r.ApproveJob(t.Context(), &auth.Principal{ID: opUser.ID, Email: "new.name@example.gov.au", Role: auth.RoleApprover}, job.ID, ApprovalInput{}); err == nil {
		t.Fatal("someone approved their own request after their email address changed")
	}
}

func TestSayingItWorkedIsNotProofThatAnythingChanged(t *testing.T) {
	r := emptyRig(t)
	r.add(t, "c0", protocol.RingCanary, nil)
	r.add(t, "c1", protocol.RingCanary, nil)
	job := r.approvedFix(t, "", "", func(in *CreateJobInput) {
		*in = CreateJobInput{ActionType: protocol.ActionWingetUpgrade, PackageID: "Google.Chrome", PackageName: "Google Chrome"}
	})
	check := func(id, version, want, detail string) {
		t.Helper()
		r.report(t, r.poll(t, id)[0], protocol.TaskResultSucceeded)
		r.add(t, id, protocol.RingCanary, func(d *store.Device) { d.Software[0].Version = version })
		if err := r.VerifyRemediations(t.Context(), id); err != nil {
			t.Fatal(err)
		}
		for _, task := range must(r.st.GetHealJob(t.Context(), job.ID)).Tasks {
			if task.DeviceID == id && (task.VerificationStatus != want || !strings.Contains(task.VerificationDetail, detail)) {
				t.Fatalf("%s: %s, %q", id, task.VerificationStatus, task.VerificationDetail)
			}
		}
	}
	check("c0", "128.0", VerificationUnverifiable, "still at 128.0")
	check("c1", "131.0", VerificationVerified, "went from 128.0 to 131.0")
}

func TestWhatCannotBeReadIsNotAFailure(t *testing.T) {
	r := emptyRig(t)
	unread := func(d *store.Device) { d.SecurityPosture.FailedSections = []string{protocol.SectionAntivirus} }
	r.add(t, "c0", protocol.RingCanary, nil)
	job := r.approvedFix(t, folderAccess, "", everywhere)
	r.report(t, r.poll(t, "c0")[0], protocol.TaskResultSucceeded)
	r.clock = r.clock.Add(time.Hour)
	r.add(t, "c0", protocol.RingCanary, unread)
	if err := r.VerifyRemediations(t.Context(), "c0"); err != nil {
		t.Fatal(err)
	}
	state := func() (string, string) {
		j := must(r.st.GetHealJob(t.Context(), job.ID))
		return j.Status, j.Tasks[0].VerificationStatus
	}
	if _, v := state(); v != VerificationPending {
		t.Fatalf("an unreadable setting was treated as an answer: %s", v)
	}
	r.clock = r.clock.Add(verifyGrace)
	must(r.ReapStaleTasks(t.Context()))
	if s, v := state(); v != VerificationUnverifiable || s == "halted" {
		t.Fatalf("job=%s check=%s", s, v)
	}
}

func TestAVulnerabilityStaysOpenWhenItsFixIsNeverConfirmed(t *testing.T) {
	r := emptyRig(t)
	r.add(t, "c0", protocol.RingCanary, nil)
	if err := r.st.UpsertCVEAdvisory(t.Context(), store.CVEAdvisory{CVEID: "CVE-1", ProductKey: "x"}); err != nil {
		t.Fatal(err)
	}
	if err := r.st.SaveDeviceFindings(t.Context(), "c0", []store.VulnFinding{{DeviceID: "c0", CVEID: "CVE-1", SoftwareName: "Google Chrome", WingetID: "Google.Chrome", Status: "open"}}); err != nil {
		t.Fatal(err)
	}
	r.approvedFix(t, "", "", func(in *CreateJobInput) {
		*in = CreateJobInput{ActionType: protocol.ActionWingetUpgrade, PackageID: "Google.Chrome", PackageName: "Google Chrome", TargetVersion: "131.0", CVEID: "CVE-1"}
	})
	r.report(t, r.poll(t, "c0")[0], protocol.TaskResultSucceeded)
	r.clock = r.clock.Add(verifyGrace + time.Hour)
	must(r.ReapStaleTasks(t.Context()))
	if open := must(r.st.ListVulnFindings(t.Context(), "c0", "", "open", false)); len(open) != 1 {
		t.Fatal("the endpoint went silent, but its vulnerability is not shown as open")
	}
}

func TestARestoredBackupDoesNotRestartWhatWasStopped(t *testing.T) {
	dir := t.TempDir()
	open := func(path string) *rig {
		st := must(store.Open(path))
		t.Cleanup(func() { _ = st.Close() })
		r := &rig{Engine: NewEngine(st, audit.NewLogger(st.DB()), nil, must(st.EnsureSigningKeyPair(t.Context()))), st: st, clock: time.Now().UTC().Truncate(time.Second)}
		r.SetNowFunc(func() time.Time { return r.clock })
		return r
	}
	live := open(filepath.Join(dir, "numbat.db"))
	live.add(t, "c0", protocol.RingCanary, nil)
	job := live.approvedFix(t, folderAccess, "", everywhere)
	if n := must(live.PauseAfterRestore(t.Context())); n != 0 {
		t.Fatal("a database that was never restored had its rollouts paused")
	}
	backup := must(live.st.Backup(t.Context(), filepath.Join(dir, "backups"), 3, live.clock))
	must(live.CancelJob(t.Context(), opUser, job.ID, "It breaks payroll"))

	restored := open(backup.Path)
	if n := must(restored.PauseAfterRestore(t.Context())); n != 1 {
		t.Fatalf("paused %d rollouts", n)
	}
	if len(restored.poll(t, "c0")) != 0 {
		t.Fatal("a rollout that had been stopped started again from the backup")
	}
	must(restored.ResumeJob(t.Context(), opUser, job.ID))
	if n := must(restored.PauseAfterRestore(t.Context())); n != 0 {
		t.Fatal("the next start paused what somebody has looked at and resumed")
	}
	if len(restored.poll(t, "c0")) != 1 {
		t.Fatal("a resumed rollout does not run")
	}
}

func TestAHaltedRolloutLeavesNobodyBehind(t *testing.T) {
	r := emptyRig(t)
	for i := range 4 {
		r.add(t, fmt.Sprintf("c%d", i), protocol.RingCanary, nil)
	}
	r.add(t, "b0", protocol.RingBroad, nil)
	job := r.approvedFix(t, folderAccess, "", everywhere)
	first, second := r.poll(t, "c0")[0], r.poll(t, "c1")[0]
	must(r.PauseJob(t.Context(), opUser, job.ID, "outage"))
	r.report(t, first, protocol.TaskResultFailed)
	r.report(t, second, protocol.TaskResultFailed)
	if _, err := r.ResumeJob(t.Context(), opUser, job.ID); err == nil {
		t.Fatal("half of the group failed")
	}
	if _, _, err := r.RetryFailedTasks(t.Context(), opUser, job.ID); err != nil {
		t.Fatal(err)
	}
	r.clock = r.clock.Add(time.Minute) // each issue of a fix has its own time
	for i := range 4 {
		r.succeed(t, fmt.Sprintf("c%d", i))
	}
	if j := must(r.st.GetHealJob(t.Context(), job.ID)); j.Status != "ring_completed" {
		t.Fatalf("every canary endpoint is done, but the rollout is %s", j.Status)
	}
}

func TestPickedEndpointsRunWhateverTheirGroup(t *testing.T) {
	r := emptyRig(t)
	r.add(t, "b0", protocol.RingBroad, nil)
	r.approvedFix(t, folderAccess, "b0", func(in *CreateJobInput) { in.TargetRings = []protocol.RolloutRing{protocol.RingCanary} })
	if len(r.poll(t, "b0")) != 1 {
		t.Fatal("the endpoint that was picked did not get the fix")
	}
}
