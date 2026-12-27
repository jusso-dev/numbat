package heal

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/secrets"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

type rig struct {
	*Engine
	st    *store.Store
	clock time.Time
}

var (
	opUser    = &auth.Principal{ID: "op", Email: "op@example.gov.au", Role: auth.RoleOperator}
	apUser    = &auth.Principal{ID: "ap", Email: "ap@example.gov.au", Role: auth.RoleApprover}
	adminUser = &auth.Principal{ID: "ad", Email: "ad@example.gov.au", Role: auth.RoleAdmin}
)

func newRig(t *testing.T) *rig {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.SeedDemoEstate(ctx); err != nil {
		t.Fatal(err)
	}
	kp, err := st.EnsureSigningKeyPair(ctx)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{Engine: NewEngine(st, audit.NewLogger(st.DB()), NewPSAClient(st, deliver.New(nil, false)), kp), st: st, clock: time.Now().UTC()}
	r.SetNowFunc(func() time.Time { return r.clock })
	return r
}

func (r *rig) approvedFix(t *testing.T, fix, device string, mut func(*CreateJobInput)) *store.HealJob {
	t.Helper()
	in := CreateJobInput{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: fix, DeviceIDs: []string{device}}
	if mut != nil {
		mut(&in)
	}
	job, err := r.CreateJob(context.Background(), opUser, in)
	if err != nil {
		t.Fatal(err)
	}
	job, err = r.ApproveJob(context.Background(), apUser, job.ID, ApprovalInput{Reason: "Approved by the change board", OutsideWindow: !in.RespectMaintenanceWindow})
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func TestResultsOnlyCountFromTheAssignedDevice(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	job := r.approvedFix(t, "enable_controlled_folder_access", "dev-syd-ws-02", nil)
	task := job.Tasks[0]
	report := func(device, status string) error {
		_, _, err := r.RecordTaskResult(ctx, protocol.TaskResultRequest{TaskID: task.ID, DeviceID: device, Status: status})
		return err
	}

	if err := report("dev-syd-ws-02", "succeeded"); !errors.Is(err, ErrResultRefused) {
		t.Fatalf("a task nobody collected was reported complete: %v", err)
	}
	collect(t, r.Engine, "dev-syd-ws-02")
	if err := report("dev-cbr-srv-01", "succeeded"); !errors.Is(err, ErrResultRefused) {
		t.Fatalf("one device completed another device's task: %v", err)
	}
	if err := report("dev-syd-ws-02", "pending_approval"); !errors.Is(err, ErrResultRefused) {
		t.Fatalf("an agent set an internal workflow status: %v", err)
	}
	if err := report("dev-syd-ws-02", "failed"); err != nil {
		t.Fatal(err)
	}
	before, _ := r.st.ListPSATickets(ctx)
	if err := report("dev-syd-ws-02", "failed"); err != nil {
		t.Fatalf("repeating a report after a dropped connection should be harmless: %v", err)
	}
	if after, _ := r.st.ListPSATickets(ctx); len(after) != len(before) {
		t.Fatal("a repeated report raised a second ticket")
	}
	if err := report("dev-syd-ws-02", "succeeded"); !errors.Is(err, ErrResultRefused) {
		t.Fatalf("a finished task was rewritten: %v", err)
	}
}

func TestQueuedWorkWaitsForTheMaintenanceWindow(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	syd, _ := time.LoadLocation("Australia/Sydney")
	r.clock = time.Date(2026, 12, 29, 14, 0, 0, 0, syd) // Tuesday afternoon
	mw := store.MaintenanceWindow{ID: "mw-test", Name: "Tuesday night", Timezone: "Australia/Sydney", Days: []string{"Tue"}, StartHour: 22, EndHour: 5, Enabled: true}
	if err := r.st.UpsertMaintenanceWindow(ctx, mw); err != nil {
		t.Fatal(err)
	}
	pin := func(in *CreateJobInput) { in.MaintenanceWindowID, in.RespectMaintenanceWindow = mw.ID, true }
	job := r.approvedFix(t, "enable_controlled_folder_access", "dev-syd-ws-02", pin)

	if n := r.PendingTaskCount(ctx, "dev-syd-ws-02"); n != 0 {
		t.Fatalf("agent was told about %d tasks outside the window", n)
	}
	jobs := []store.HealJob{*job}
	r.DescribeDispatch(ctx, jobs)
	if !strings.Contains(jobs[0].DispatchHold, "Tuesday night") || jobs[0].DispatchOpensAt == "" {
		t.Fatalf("held work is not explained: %+v", jobs[0].DispatchHold)
	}

	r.clock = time.Date(2026, 12, 30, 5, 0, 0, 0, syd)
	if n := r.PendingTaskCount(ctx, "dev-syd-ws-02"); n != 0 {
		t.Fatal("a window that ends at 05:00 was still open at 05:00")
	}
	r.clock = time.Date(2026, 12, 30, 1, 30, 0, 0, syd)
	m := collect(t, r.Engine, "dev-syd-ws-02")
	if got := m[0].IssuedAt; !got.Equal(r.clock) {
		t.Fatalf("manifest was signed at %s, not when it was collected", got)
	}

	// Losing the window must hold the work, not free it.
	held := r.approvedFix(t, "restrict_office_macros", "dev-syd-ws-02", pin)
	mw.Enabled = false
	_ = r.st.UpsertMaintenanceWindow(ctx, mw)
	if n := r.PendingTaskCount(ctx, "dev-syd-ws-02"); n != 0 {
		t.Fatalf("disabling the window released job %s", held.ID)
	}
}

func TestSelfApprovalNeedsDeploymentSettingAndReason(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	job, err := r.CreateJob(ctx, adminUser, CreateJobInput{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: "disable_smbv1", DeviceIDs: []string{"dev-cbr-srv-01"}})
	if err != nil {
		t.Fatal(err)
	}
	full := ApprovalInput{Reason: "Only administrator on call", SelfApproval: true}
	if _, err := r.ApproveJob(ctx, adminUser, job.ID, full); err == nil {
		t.Fatal("an admin approved their own request")
	}
	r.SetAllowSelfApproval(true)
	if _, err := r.ApproveJob(ctx, adminUser, job.ID, ApprovalInput{Reason: "Only administrator on call"}); err == nil {
		t.Fatal("self-approval went through without being acknowledged")
	}
	got, err := r.ApproveJob(ctx, adminUser, job.ID, full)
	if err != nil || !got.FourEyesOverride {
		t.Fatalf("documented self-approval should be allowed and flagged: %+v err=%v", got, err)
	}
	if md := RenderChangeRecord("Org", "key", got, time.Now()); !strings.Contains(md, "the same person asked for it and approved it") {
		t.Fatal("the change record hides the self-approval")
	}
}

func TestSilentAndIneffectiveChangesFailTheRing(t *testing.T) {
	r, ctx := newRig(t), context.Background()

	job := r.approvedFix(t, "enable_controlled_folder_access", "dev-syd-ws-02", nil)
	collect(t, r.Engine, "dev-syd-ws-02")
	r.clock = r.clock.Add(dispatchTimeout + time.Minute)
	if n, err := r.ReapStaleTasks(ctx); err != nil || n != 1 {
		t.Fatalf("expected one silent endpoint to time out, got %d err=%v", n, err)
	}
	if got, _ := r.st.GetHealJob(ctx, job.ID); got.Status != "halted" || got.Tasks[0].Status != "timed_out" {
		t.Fatalf("an endpoint that went silent mid-change should halt its ring, got %s/%s", got.Status, got.Tasks[0].Status)
	}

	// The agent says it worked, but the next inventory says otherwise.
	job = r.approvedFix(t, "enable_controlled_folder_access", "dev-syd-ws-02", nil)
	collect(t, r.Engine, "dev-syd-ws-02")
	if _, _, err := r.RecordTaskResult(ctx, protocol.TaskResultRequest{TaskID: job.Tasks[0].ID, DeviceID: "dev-syd-ws-02", Status: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if err := r.VerifyRemediations(ctx, "dev-syd-ws-02"); err != nil {
		t.Fatal(err)
	}
	got, _ := r.st.GetHealJob(ctx, job.ID)
	if got.Status != "halted" || got.Tasks[0].VerificationStatus != VerificationNotEffective {
		t.Fatalf("a change that did not take effect was accepted: %s/%s", got.Status, got.Tasks[0].VerificationStatus)
	}

	// SMBv1 removal can need a restart, so it gets time before being called ineffective.
	job = r.approvedFix(t, "disable_smbv1", "dev-cbr-srv-01", nil)
	collect(t, r.Engine, "dev-cbr-srv-01")
	_, _, _ = r.RecordTaskResult(ctx, protocol.TaskResultRequest{TaskID: job.Tasks[0].ID, DeviceID: "dev-cbr-srv-01", Status: "succeeded"})
	_ = r.VerifyRemediations(ctx, "dev-cbr-srv-01")
	if got, _ := r.st.GetHealTask(ctx, job.Tasks[0].ID); got.VerificationStatus != VerificationPending {
		t.Fatalf("a fix waiting on a restart was judged too early: %s", got.VerificationStatus)
	}
}

func TestSimulationRefusesRealEndpoints(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	dev, _ := r.st.GetDevice(ctx, "dev-syd-ws-02")
	if err := r.st.UpsertDevice(ctx, dev, store.HashSecret("a real agent credential")); err != nil {
		t.Fatal(err)
	}
	job := &store.HealJob{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: "enable_bitlocker"}
	if err := r.SimulateEndpointChange(ctx, job, dev.ID); err == nil {
		t.Fatal("evidence was simulated for an endpoint with a real agent")
	}
}

func TestRotationPublishesProofAgentsCanFollow(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	first := r.SigningPublicKeyBase64()
	for range 3 {
		if _, _, err := r.RotateSigningKey(ctx, adminUser); err != nil {
			t.Fatal(err)
		}
	}
	if err := protocol.VerifyKeyContinuity(first, r.SigningPublicKeyBase64(), r.KeyEndorsements(ctx)); err != nil {
		t.Fatalf("an agent enrolled before three rotations cannot follow them: %v", err)
	}
}

func TestJobsSkipEndpointsThatDoNotNeedTheChange(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	in := CreateJobInput{ActionType: protocol.ActionWingetUpgrade, PackageID: "Google.Chrome", PackageName: "Google Chrome", TargetVersion: "131.0.6778.205"}
	job, err := r.CreateJob(ctx, opUser, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, task := range job.Tasks {
		if task.Hostname == "CBR-EDGE-IIS01" && (task.Status != "skipped_not_applicable" || task.Output == "") {
			t.Fatalf("a server without Chrome was asked to upgrade it: %+v", task)
		}
	}
	in.DeviceIDs = []string{"dev-cbr-srv-01"}
	if _, err := r.CreateJob(ctx, opUser, in); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("expected a clear refusal, got %v", err)
	}
	in.DeviceIDs = []string{"dev-syd-mac-01", "dev-cbr-ws-01"}
	for _, d := range must(r.st.ListDevices(ctx, false)) {
		if d.OS == "darwin" {
			in.DeviceIDs[0] = d.ID
		}
	}
	if _, err := r.CreateJob(ctx, opUser, in); err == nil || !strings.Contains(err.Error(), "only changes Windows") {
		t.Fatalf("a Winget job was accepted for a Mac: %v", err)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestUpgradesInstallTheNewestVersionUnlessPinned(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	in := CreateJobInput{ActionType: protocol.ActionWingetUpgrade, PackageID: "Google.Chrome", PackageName: "Google Chrome", TargetVersion: "131.0.6778.205"}
	for _, pin := range []bool{false, true} {
		in.PinVersion = pin
		job, err := r.CreateJob(ctx, opUser, in)
		if err != nil {
			t.Fatal(err)
		}
		if job, err = r.ApproveJob(ctx, apUser, job.ID, ApprovalInput{Reason: "Approved by the change board"}); err != nil {
			t.Fatal(err)
		}
		if job.PinVersion != pin || job.TargetVersion != in.TargetVersion {
			t.Fatalf("the approved job lost its version: %+v", job)
		}
		for _, task := range job.Tasks {
			if got := strings.Contains(task.CommandPreview, "--version"); got != pin {
				t.Fatalf("pinned=%v, but the approver sees %q", pin, task.CommandPreview)
			}
		}
	}
	in.TargetVersion = ""
	if _, err := r.CreateJob(ctx, opUser, in); err == nil {
		t.Fatal("a pinned job was accepted without a version")
	}
	in.TargetVersion, in.PinVersion = "1.0; calc", false
	if _, err := r.CreateJob(ctx, opUser, in); err == nil {
		t.Fatal("an unsafe version was accepted")
	}
}

func TestAppsThatWingetCannotReachAreLeftAlone(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	id := "dev-cbr-ws-01"
	in := CreateJobInput{ActionType: protocol.ActionWingetUpgrade, PackageID: "Google.Chrome", PackageName: "Google Chrome", TargetVersion: "999.0", DeviceIDs: []string{id}}
	dev := must(r.st.GetDevice(ctx, id))
	at := slices.IndexFunc(dev.Software, func(s protocol.SoftwareItem) bool { return s.Name == "Google Chrome" })
	if at < 0 || CannotChange(dev, in.PackageID, in.PackageName) != "" {
		t.Fatalf("Chrome on %s should be within reach to begin with", dev.Hostname)
	}
	whole := dev.Software[at]
	try := func(change func()) string {
		t.Helper()
		dev = must(r.st.GetDevice(ctx, id))
		change()
		if err := r.st.UpsertDevice(ctx, dev, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := r.CreateJob(ctx, opUser, in); err != nil {
			return err.Error()
		}
		return ""
	}

	if got := try(func() { dev.SecurityPosture.WingetProblem = protocol.WingetMissing }); !strings.Contains(got, "Winget is not installed on it") {
		t.Errorf("no Winget: %q", got)
	}
	if got := try(func() { dev.SecurityPosture.WingetProblem = protocol.WingetBroken }); !strings.Contains(got, "Winget does not start on it") {
		t.Errorf("Winget does not start: %q", got)
	}
	own := whole
	own.InstallSource, own.WingetID = protocol.SourceOneUser, ""
	if got := try(func() {
		dev.SecurityPosture.WingetProblem = ""
		dev.Software[slices.IndexFunc(dev.Software, func(s protocol.SoftwareItem) bool { return s.Name == "Google Chrome" })] = own
	}); !strings.Contains(got, "for one person") {
		t.Errorf("somebody's own copy: %q", got)
	}
	// Beside a copy for the whole computer that is current, the old one that somebody has is still theirs to update.
	current := whole
	current.Version = "999.0"
	if got := try(func() { dev.Software = append(dev.Software, current) }); !strings.Contains(got, "already at 999.0") {
		t.Errorf("both copies: %q", got)
	}
	// Settings do not need Winget.
	dev.SecurityPosture.WingetProblem = protocol.WingetMissing
	if why := notApplicableReason(&CreateJobInput{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: "enable_windows_laps"}, dev); strings.Contains(why, "Winget") {
		t.Error(why)
	}
}

func TestSomebodysOwnCopyDoesNotFailAFix(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	chrome := func(version, source, id string) protocol.SoftwareItem {
		return protocol.SoftwareItem{Name: "Google Chrome", Version: version, InstallSource: source, WingetID: id}
	}
	dev := must(r.st.GetDevice(ctx, "dev-cbr-ws-01"))
	check := func(action protocol.HealActionType, target string, software ...protocol.SoftwareItem) (string, string) {
		dev.Software = software
		job := &store.HealJob{ActionType: action, PackageID: "Google.Chrome", PackageName: "Google Chrome", TargetVersion: target}
		return r.checkEffect(ctx, job, &store.HealTask{VersionBefore: "128.0"}, dev)
	}
	own := chrome("127.0", protocol.SourceOneUser, "")
	if err := r.st.SaveDeviceFindings(ctx, dev.ID, []store.VulnFinding{{DeviceID: dev.ID, CVEID: "CVE-2025-0001", SoftwareName: "Google Chrome", InstalledVersion: "127.0", WingetID: "Google.Chrome", Status: "open"}}); err != nil {
		t.Fatal(err)
	}

	if status, why := check(protocol.ActionAppUninstall, "", own); status != VerificationVerified || !strings.Contains(why, "their own copy, 127.0") {
		t.Errorf("removed for the whole computer: %s, %s", status, why)
	}
	if status, why := check(protocol.ActionWingetUpgrade, "", chrome("140.0", "registry", "Google.Chrome"), own); status != VerificationVerified || !strings.Contains(why, "from 128.0 to 140.0") || !strings.Contains(why, "their own copy") {
		t.Errorf("updated for the whole computer: %s, %s", status, why)
	}
	if status, why := check(protocol.ActionWingetUpgrade, "", chrome("127.0", "registry", "Google.Chrome"), own); status != VerificationNotEffective {
		t.Errorf("the one for the whole computer is still vulnerable: %s, %s", status, why)
	}
	// An earlier agent could give the ID to somebody's own copy.
	dev.Software = []protocol.SoftwareItem{chrome("128.0", "registry", ""), chrome("127.0", protocol.SourceOneUser, "Google.Chrome")}
	if why := CannotChange(dev, "Google.Chrome", "Google Chrome"); why != "" {
		t.Errorf("there is a copy for the whole computer: %s", why)
	}
}

func TestSettingsThatNeedEntraAreOnlyOfferedWhereItIs(t *testing.T) {
	r, ctx := newRig(t), context.Background()
	dev := must(r.st.GetDevice(ctx, "dev-cbr-ws-01"))
	try := func(fix string) string {
		return notApplicableReason(&CreateJobInput{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: fix}, dev)
	}
	dev.SecurityPosture.WindowsLAPSEnabled, dev.SecurityPosture.DiskEncrypted, dev.SecurityPosture.SMBv1Disabled = false, false, false
	for _, fix := range []string{"enable_windows_laps", "enable_bitlocker", "disable_smbv1"} {
		if why := try(fix); why != "" {
			t.Errorf("%s: %s", fix, why)
		}
	}
	dev.EntraDeviceID = ""
	if why := try("enable_bitlocker"); !strings.Contains(why, "keeps the recovery key") {
		t.Errorf("BitLocker: %q", why)
	}
	if why := try("enable_windows_laps"); !strings.Contains(why, "keeps the password") {
		t.Errorf("LAPS: %q", why)
	}
	if why := try("disable_smbv1"); why != "" {
		t.Errorf("SMBv1 needs nothing from Entra ID: %q", why)
	}
	dev.SecurityPosture.FailedSections = []string{protocol.SectionIdentity}
	if why := try("enable_bitlocker"); why != "" {
		t.Errorf("nobody knows whether it is joined, so it may try: %q", why)
	}
	dev.EntraDeviceID, dev.OSName = "id", "Windows Server 2016 Standard"
	if why := try("enable_windows_laps"); !strings.Contains(why, "2019") {
		t.Errorf("LAPS on Windows Server 2016: %q", why)
	}
}

// Somebody who can write to the database, but does not have the server's secret, makes a fix up or changes an approved one.
func TestAChangedDatabaseCannotRunAnything(t *testing.T) {
	const device = "dev-syd-ws-02"
	sealed := func(t *testing.T) *rig {
		r := newRig(t)
		box, err := secrets.New("a-secret-that-is-not-in-the-database-1", "")
		if err != nil {
			t.Fatal(err)
		}
		r.st.SetSecretBox(box)
		return r
	}
	poll := func(t *testing.T, r *rig) []protocol.SignedTaskManifest {
		got, err := r.PollSignedTasksForDevice(t.Context(), device)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	r := sealed(t)
	r.approvedFix(t, "enable_controlled_folder_access", device, nil)
	if got := poll(t, r); len(got) != 1 {
		t.Fatalf("an approved fix did not run: %v", got)
	}

	for name, change := range map[string]string{
		"another action":     `UPDATE heal_jobs SET action_type = 'msi_install', download_url = 'https://evil.example/x.msi', expected_sha256 = '` + strings.Repeat("a", 64) + `'`,
		"another fix":        `UPDATE heal_jobs SET benchmark_fix_id = 'enable_firewall_all'`,
		"another command":    `UPDATE heal_tasks SET command_preview = 'whoami'`,
		"another approver":   `UPDATE heal_jobs SET approved_by = 'boss@example.gov.au'`,
		"a later approval":   `UPDATE heal_jobs SET approved_at = '2030-01-01T00:00:00Z'`,
		"without its window": `UPDATE heal_jobs SET window_override = 1 - window_override`,
		"without a seal":     `UPDATE heal_tasks SET approval_seal = ''`,
	} {
		t.Run(name, func(t *testing.T) {
			r := sealed(t)
			job := r.approvedFix(t, "enable_controlled_folder_access", device, nil)
			if _, err := r.st.DB().ExecContext(t.Context(), change); err != nil {
				t.Fatal(err)
			}
			if got := poll(t, r); len(got) != 0 {
				t.Fatalf("it was signed: %+v", got)
			}
			after, err := r.st.GetHealJob(t.Context(), job.ID)
			if err != nil {
				t.Fatal(err)
			}
			if name != "a later approval" && name != "without its window" && (after.Tasks[0].Status != "halted" || !strings.Contains(after.Tasks[0].ErrorMessage, "approval is missing")) {
				t.Errorf("%+v", after.Tasks[0])
			}
		})
	}

	// One that nobody was ever asked about.
	r = sealed(t)
	job, err := r.CreateJob(t.Context(), opUser, CreateJobInput{ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: "enable_controlled_folder_access", DeviceIDs: []string{device}})
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []string{
		`UPDATE heal_jobs SET approval_status = 'approved', approved_by = 'ap@example.gov.au', status = 'in_progress', window_override = 1, approved_at = '` + r.clock.Format(time.RFC3339) + `' WHERE id = '` + job.ID + `'`,
		`UPDATE heal_tasks SET status = 'queued' WHERE job_id = '` + job.ID + `'`,
	} {
		if _, err := r.st.DB().ExecContext(t.Context(), change); err != nil {
			t.Fatal(err)
		}
	}
	if got := poll(t, r); len(got) != 0 {
		t.Fatalf("a made-up approval was signed: %+v", got)
	}
	entries, _, err := audit.NewLogger(r.st.DB()).List(t.Context(), audit.Filter{Action: "heal.task.approval_invalid"})
	if err != nil || len(entries) != 1 {
		t.Errorf("%v, %d entries", err, len(entries))
	}
}

func TestATitleCannotPassForAPartOfTheRecord(t *testing.T) {
	r := newRig(t)
	in := CreateJobInput{Title: "Harmless\n\n## Who approved it\n\n- **Approved by:** boss <!--", ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: "enable_controlled_folder_access", DeviceIDs: []string{"dev-syd-ws-02"}}
	job, err := r.CreateJob(t.Context(), opUser, in)
	if err != nil {
		t.Fatal(err)
	}
	record := RenderChangeRecord("Org", "key", job, r.clock)
	if strings.Contains(job.Title, "\n") || strings.Count(record, "\n## Who approved it") != 1 || strings.Contains(record, "<!--") {
		t.Errorf("%q\n%s", job.Title, record)
	}
	in.Title = strings.Repeat("a", 201)
	if _, err := r.CreateJob(t.Context(), opUser, in); err == nil {
		t.Error("a title of any length was accepted")
	}
}
