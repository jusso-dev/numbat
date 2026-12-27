package heal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// CreateJobInput captures parameters to create an enterprise-controlled Auto-Heal job or Dry-Run plan.
type CreateJobInput struct {
	Title       string                  `json:"title"`
	ActionType  protocol.HealActionType `json:"action_type"`
	PackageID   string                  `json:"package_id,omitempty"`
	PackageName string                  `json:"package_name,omitempty"`
	// TargetVersion is the oldest version that will do. PinVersion installs exactly that one instead of the newest.
	TargetVersion            string                 `json:"target_version,omitempty"`
	PinVersion               bool                   `json:"pin_version,omitempty"`
	DownloadURL              string                 `json:"download_url,omitempty"`
	ExpectedSHA256           string                 `json:"expected_sha256,omitempty"`
	BenchmarkFixID           string                 `json:"benchmark_fix_id,omitempty"`
	CVEID                    string                 `json:"cve_id,omitempty"`
	DeviceIDs                []string               `json:"device_ids,omitempty"`
	TargetRings              []protocol.RolloutRing `json:"target_rings,omitempty"`
	DryRun                   bool                   `json:"dry_run"`
	MaintenanceWindowID      string                 `json:"maintenance_window_id,omitempty"`
	RespectMaintenanceWindow bool                   `json:"respect_maintenance_window"`
	FailureThresholdPct      int                    `json:"failure_threshold_pct"`
}

// command validates the request and returns the command the agents will run.
func (in *CreateJobInput) command() (string, error) {
	exact := ""
	if in.ActionType == protocol.ActionWingetUpgrade {
		if in.TargetVersion != "" && !protocol.ValidPackageID(in.TargetVersion) {
			return "", fmt.Errorf("invalid version %q", in.TargetVersion)
		}
		if in.PinVersion {
			if in.TargetVersion == "" {
				return "", errors.New("say which version to install, or allow the newest")
			}
			exact = in.TargetVersion
		}
	}
	return BuildCommandPreview(in.ActionType, in.PackageID, in.PackageName, exact, in.DownloadURL, in.ExpectedSHA256, in.BenchmarkFixID)
}

// Engine orchestrates Auto-Heal plans, human approval gates, Ed25519 manifest signing,
// ring-based rollouts (Canary -> Pilot -> Broad), maintenance window checks, and PSA failure ticketing.
type Engine struct {
	store   *store.Store
	audit   *audit.Logger
	psa     *PSAClient
	notify  *notify.Dispatcher
	keysMu  sync.RWMutex
	keys    *protocol.SigningKeyPair
	nowFunc func() time.Time
	// rollouts lets one decision about a rollout finish before the next one reads it. Without it, a stop could be
	// overwritten by an approval or an endpoint collecting work at the same moment. One server owns the database,
	// so a lock in memory is enough.
	rollouts sync.Mutex
	// allowSelfApproval lets an admin approve their own request with a written reason. It is a deployment
	// setting, not an in-app one, so an admin cannot switch it on for themselves.
	allowSelfApproval bool
}

// SetAllowSelfApproval permits documented admin self-approval, for tenants with a single administrator.
func (e *Engine) SetAllowSelfApproval(allow bool) {
	e.allowSelfApproval = allow
}

// SelfApprovalAllowed says whether an admin may approve their own request with a written reason.
func (e *Engine) SelfApprovalAllowed() bool { return e.allowSelfApproval }

// NewEngine creates an Auto-Heal Engine.
func NewEngine(st *store.Store, auditLog *audit.Logger, psa *PSAClient, keys *protocol.SigningKeyPair) *Engine {
	return &Engine{
		store:   st,
		audit:   auditLog,
		psa:     psa,
		keys:    keys,
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

// SetNotifier attaches an optional Microsoft Teams / webhook alert dispatcher.
func (e *Engine) SetNotifier(d *notify.Dispatcher) {
	e.notify = d
}

// SetNowFunc overrides time.Now for deterministic maintenance window and expiry tests.
func (e *Engine) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		e.nowFunc = fn
	}
}

// SigningPublicKeyBase64 returns the tenant's Ed25519 verification public key for agent configuration.
func (e *Engine) SigningPublicKeyBase64() string {
	e.keysMu.RLock()
	defer e.keysMu.RUnlock()
	return e.keys.PublicKeyBase64()
}

// RotateSigningKey generates a fresh tenant Ed25519 key pair, retains the previous public key for auditability,
// persists the new seed securely in SQLite, and records a tamper-evident audit entry.
func (e *Engine) RotateSigningKey(ctx context.Context, actor *auth.Principal) (string, string, error) {
	if actor == nil || !auth.HasPermission(actor.Role, auth.PermSettingsManage) {
		return "", "", errors.New("admin role required to rotate tenant Ed25519 signing keys")
	}
	newKP, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		return "", "", err
	}

	e.keysMu.Lock()
	rotatedAt := e.nowFunc().UTC()
	prevPub := e.keys.PublicKeyBase64()
	newPub := newKP.PublicKeyBase64()
	endorsement, err := protocol.EndorseNextKey(e.keys, newKP.PublicKey, rotatedAt)
	if err != nil {
		e.keysMu.Unlock()
		return "", "", err
	}
	chain := append(e.KeyEndorsements(ctx), endorsement)
	if len(chain) > protocol.MaxKeyEndorsements {
		chain = chain[len(chain)-protocol.MaxKeyEndorsements:]
	}
	chainJSON, err := json.Marshal(chain)
	if err != nil {
		e.keysMu.Unlock()
		return "", "", err
	}
	// The new seed and the proof that lets agents follow it are saved together or not at all.
	if err := e.store.SetSettings(ctx, map[string]string{
		"previous_signing_public_key_b64": prevPub,
		store.SigningSeedKey:              e.store.Seal(store.SigningSeedKey, newKP.SeedBase64()),
		"signing_key_rotated_at":          rotatedAt.Format(time.RFC3339),
		settingKeyEndorsements:            string(chainJSON),
	}); err != nil {
		e.keysMu.Unlock()
		return "", "", err
	}
	e.keys = newKP
	e.keysMu.Unlock()

	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.RecordInput{
			ActorID:      actor.ID,
			ActorEmail:   actor.Email,
			ActorRole:    string(actor.Role),
			Action:       "security.signing_key.rotated",
			ResourceType: "signing_key",
			ResourceID:   "ed25519_tenant_key",
			Outcome:      "success",
			Details: map[string]any{
				"previous_public_key_b64": prevPub,
				"new_public_key_b64":      newPub,
			},
		})
	}
	return newPub, prevPub, nil
}

const settingKeyEndorsements = "signing_key_endorsements"

// KeyEndorsements returns the rotation proofs agents need to follow the signing key from any earlier one.
func (e *Engine) KeyEndorsements(ctx context.Context) []protocol.SigningKeyEndorsement {
	raw, ok, err := e.store.GetSetting(ctx, settingKeyEndorsements)
	if err != nil || !ok {
		return nil
	}
	var chain []protocol.SigningKeyEndorsement
	if json.Unmarshal([]byte(raw), &chain) != nil {
		return nil
	}
	return chain
}

// CreateJob builds a new Auto-Heal job or Dry-Run plan with per-device tasks across rings.
// Endpoints in read-only mode are recorded as skipped_readonly so operators have full visibility.
func (e *Engine) CreateJob(ctx context.Context, actor *auth.Principal, in CreateJobInput) (*store.HealJob, error) {
	if actor == nil {
		return nil, errors.New("authenticated actor required")
	}
	cmdPreview, err := in.command()
	if err != nil {
		return nil, err
	}

	rings, err := rolloutOrder(in.TargetRings)
	if err != nil {
		return nil, err
	}
	if in.FailureThresholdPct <= 0 || in.FailureThresholdPct > 100 {
		in.FailureThresholdPct = 25
	}

	if err := e.checkWindowExists(ctx, &in); err != nil {
		return nil, err
	}
	matchedDevices, err := e.coveredDevices(ctx, &in, rings)
	if err != nil {
		return nil, err
	}
	if len(matchedDevices) == 0 {
		return nil, errors.New("no enrolled endpoint matches this request")
	}

	// Only endpoints where the change would do something get a task. Asking winget to upgrade an app that
	// is not there fails on the endpoint, and enough of those would halt a healthy rollout.
	notApplicable := map[string]string{}
	var applicable []store.Device
	willing := 0
	for i := range matchedDevices {
		if why := notApplicableReason(&in, &matchedDevices[i]); why != "" {
			notApplicable[matchedDevices[i].ID] = why
			continue
		}
		applicable = append(applicable, matchedDevices[i])
		if matchedDevices[i].AutoHealOptIn && matchedDevices[i].AutoHealPermitted {
			willing++
		}
	}
	if len(applicable) == 0 {
		if len(matchedDevices) == 1 {
			return nil, fmt.Errorf("nothing to do on %s: %s", matchedDevices[0].Hostname, notApplicable[matchedDevices[0].ID])
		}
		return nil, fmt.Errorf("nothing to do: none of the %d matching endpoints need this change", len(matchedDevices))
	}
	if willing == 0 && !in.DryRun {
		return nil, errors.New("every endpoint that needs this is read-only; let one accept fixes first, on the Endpoints page")
	}

	if len(in.DeviceIDs) > 0 {
		// Somebody picked these endpoints, so the rollout goes through whichever groups they are in.
		chosen := make([]protocol.RolloutRing, 0, len(applicable))
		for i := range applicable {
			chosen = append(chosen, applicable[i].RolloutRing)
		}
		if rings, err = rolloutOrder(chosen); err != nil {
			return nil, err
		}
	}

	title := strings.Join(strings.Fields(in.Title), " ") // a line break could pass for something else in a change record
	if len([]rune(title)) > maxTitle {
		return nil, fmt.Errorf("the title can have %d characters", maxTitle)
	}
	if title == "" {
		switch in.ActionType {
		case protocol.ActionWingetUpgrade:
			title = "Update " + firstNonEmpty(in.PackageName, in.PackageID)
		case protocol.ActionMSIInstall:
			title = "Install " + firstNonEmpty(in.PackageName, "a package")
		case protocol.ActionAppUninstall:
			title = "Remove " + firstNonEmpty(in.PackageName, in.PackageID)
		case protocol.ActionBenchmarkFix:
			fix, _ := LookupBenchmarkFix(in.BenchmarkFixID)
			title = fix.Title
		}
	}

	// Every change to an endpoint passes a recorded human approval. Only dry-run plans skip it.
	requiresApproval := !in.DryRun

	startRing := firstPresentRing(rings, applicable)
	jobID := uuid.NewString()
	now := e.nowFunc()

	job := &store.HealJob{
		ID:                       jobID,
		Title:                    title,
		ActionType:               in.ActionType,
		PackageID:                in.PackageID,
		PackageName:              in.PackageName,
		TargetVersion:            in.TargetVersion,
		PinVersion:               in.PinVersion,
		DownloadURL:              in.DownloadURL,
		ExpectedSHA256:           in.ExpectedSHA256,
		BenchmarkFixID:           in.BenchmarkFixID,
		CVEID:                    in.CVEID,
		CurrentRing:              startRing,
		TargetRings:              rings,
		DryRun:                   in.DryRun,
		RequiresApproval:         requiresApproval,
		ApprovalStatus:           "pending",
		RequestedBy:              actor.Email,
		RequestedByID:            actor.ID,
		MaintenanceWindowID:      in.MaintenanceWindowID,
		RespectMaintenanceWindow: in.RespectMaintenanceWindow,
		FailureThresholdPct:      in.FailureThresholdPct,
		Status:                   "pending_approval",
		CreatedAt:                now,
		UpdatedAt:                now,
	}

	if in.DryRun {
		job.RequiresApproval = false
		job.ApprovalStatus = "not_required"
		job.Status = "dry_run_planned"
	}

	for _, d := range matchedDevices {
		taskID := uuid.NewString()
		status := "pending_approval"
		var manifestJSON string
		reason := notApplicable[d.ID]

		if reason != "" {
			status = "skipped_not_applicable"
		} else if !d.AutoHealOptIn || !d.AutoHealPermitted {
			status = "skipped_readonly"
		} else if in.DryRun {
			status = "dry_run_ready"
			m, err := e.buildSignedManifest(job, taskID, d.ID, cmdPreview, actor.Email, now.UTC().Add(manifestLifetime))
			if err != nil {
				return nil, err
			}
			raw, _ := json.Marshal(m)
			manifestJSON = string(raw)
		}

		job.Tasks = append(job.Tasks, store.HealTask{
			ID:             taskID,
			JobID:          jobID,
			DeviceID:       d.ID,
			Hostname:       d.Hostname,
			Ring:           d.RolloutRing,
			ActionType:     in.ActionType,
			CommandPreview: cmdPreview,
			DryRun:         in.DryRun,
			Status:         status,
			ManifestJSON:   manifestJSON,
			Output:         reason,
			CreatedAt:      now,
		})
	}

	if err := e.store.CreateHealJob(ctx, job); err != nil {
		return nil, err
	}

	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.RecordInput{
			ActorID:      actor.ID,
			ActorEmail:   actor.Email,
			ActorRole:    string(actor.Role),
			Action:       "heal.job.created",
			ResourceType: "heal_job",
			ResourceID:   job.ID,
			Outcome:      "success",
			Details: map[string]any{
				"title":       job.Title,
				"action_type": job.ActionType,
				"dry_run":     job.DryRun,
				"tasks_count": len(job.Tasks),
				"start_ring":  job.CurrentRing,
			},
		})
	}

	return job, nil
}

// CheckSavedFix refuses a saved fix that could never run.
func (e *Engine) CheckSavedFix(ctx context.Context, pol *store.HealPolicy) error {
	in := CreateJobInput{
		ActionType:          pol.ActionType,
		PackageID:           pol.PackageID,
		PackageName:         pol.PackageName,
		TargetVersion:       pol.TargetVersion,
		PinVersion:          pol.PinVersion,
		BenchmarkFixID:      pol.BenchmarkFixID,
		MaintenanceWindowID: pol.MaintenanceWindowID,
	}
	if in.ActionType == protocol.ActionMSIInstall {
		return errors.New("a package from a web address cannot be saved, because its address and checksum change with each version")
	}
	if _, err := in.command(); err != nil {
		return err
	}
	return e.checkWindowExists(ctx, &in)
}

func (e *Engine) checkWindowExists(ctx context.Context, in *CreateJobInput) error {
	if in.MaintenanceWindowID == "" {
		return nil
	}
	if _, err := e.store.GetMaintenanceWindow(ctx, in.MaintenanceWindowID); err != nil {
		return errors.New("that maintenance window no longer exists; choose another")
	}
	return nil
}

// WindowInUse says why a maintenance window cannot be deleted yet, or returns an empty string.
func (e *Engine) WindowInUse(ctx context.Context, id string) (string, error) {
	policies, err := e.store.ListHealPolicies(ctx)
	if err != nil {
		return "", err
	}
	for i := range policies {
		if policies[i].MaintenanceWindowID == id {
			return fmt.Sprintf("the saved fix %q uses this window", policies[i].Name), nil
		}
	}
	windows, err := e.store.ListMaintenanceWindows(ctx)
	if err != nil {
		return "", err
	}
	jobs, err := e.store.ListHealJobs(ctx)
	if err != nil {
		return "", err
	}
	for i := range jobs {
		j := &jobs[i]
		if slices.Contains([]string{"completed", StatusNothingChanged, "cancelled", "rejected", "dry_run_planned"}, j.Status) {
			continue
		}
		// With no windows left, work that waits for any window would start straight away.
		if j.MaintenanceWindowID == id || (j.MaintenanceWindowID == "" && len(windows) == 1) {
			return fmt.Sprintf("%q has not finished and relies on this window", j.Title), nil
		}
	}
	return "", nil
}

// coveredDevices lists the enrolled endpoints a request is about: the ones named, or everything in the
// chosen rings that the action can run on.
func (e *Engine) coveredDevices(ctx context.Context, in *CreateJobInput, rings []protocol.RolloutRing) ([]store.Device, error) {
	all, err := e.store.ListDevices(ctx, true)
	if err != nil {
		return nil, err
	}
	var covered []store.Device
	var unsupported []string
	for _, d := range all {
		named := slices.Contains(in.DeviceIDs, d.ID)
		if !named && (len(in.DeviceIDs) > 0 || !slices.Contains(rings, d.RolloutRing)) {
			continue
		}
		// Every action runs through Winget, Windows Installer or PowerShell.
		if d.OS != "windows" {
			if named {
				unsupported = append(unsupported, d.Hostname)
			}
			continue
		}
		covered = append(covered, d)
	}
	if len(unsupported) > 0 {
		return nil, fmt.Errorf("Auto-Heal only changes Windows endpoints; leave out %s", strings.Join(unsupported, ", "))
	}
	return covered, nil
}

const maxTitle = 200

// ApprovalInput carries an approver's decision and any exception they are putting their name to.
type ApprovalInput struct {
	Reason string
	// OutsideWindow releases the job straight away instead of holding it for its maintenance window.
	OutsideWindow bool
	// SelfApproval acknowledges that the approver also made the request.
	SelfApproval bool
	// Fingerprint is the one that came with the request that the approver looked at. The page always sends it.
	Fingerprint string
}

// ErrChanged means that a request is not what the approver looked at any more.
var ErrChanged = errors.New("this request has changed since you opened it, so read it again before you approve it")

const minOverrideReason = 10

// ApproveJob approves a pending Auto-Heal job and queues its first ring. Approval can be given at any
// time: queued tasks are only signed and handed to agents while the maintenance window is open. The
// requester cannot approve their own job unless the deployment allows documented admin self-approval.
func (e *Engine) ApproveJob(ctx context.Context, approver *auth.Principal, jobID string, in ApprovalInput) (*store.HealJob, error) {
	if approver == nil || !auth.HasPermission(approver.Role, auth.PermHealApprove) {
		return nil, errors.New("only an approver or admin can approve a fix")
	}
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	job, err := e.store.GetHealJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if job.ApprovalStatus != "pending" {
		return nil, errNotWaiting(job)
	}
	if in.Fingerprint != "" && in.Fingerprint != fingerprint(job) {
		e.recordDenied(ctx, approver, "heal.job.changed_before_approval", job.ID)
		return nil, ErrChanged
	}
	reason := strings.TrimSpace(in.Reason)
	selfApproved := askedForBy(job, approver)
	if selfApproved {
		switch {
		case !e.allowSelfApproval || approver.Role != auth.RoleAdmin:
			e.recordDenied(ctx, approver, "heal.job.self_approval_denied", job.ID)
			return nil, errors.New("you requested this fix, so someone else has to approve it")
		case !in.SelfApproval || len(reason) < minOverrideReason:
			return nil, errors.New("to approve your own request, confirm it and give a written reason")
		}
	}
	if in.OutsideWindow && len(reason) < minOverrideReason {
		return nil, errors.New("running outside the maintenance window needs a written reason")
	}

	job.ApprovedAt = e.nowFunc().UTC().Format(time.RFC3339)
	gateBefore := e.windowGate(ctx, job)
	job.WindowOverride = in.OutsideWindow && !gateBefore.Open
	job.FourEyesOverride = selfApproved
	job.ApprovalStatus = "approved"
	job.ApprovedBy = approver.Email
	job.ApprovalReason = reason
	job.Status = "in_progress"

	var approved []*store.HealTask
	for i := range job.Tasks {
		if t := &job.Tasks[i]; t.Status == "pending_approval" {
			t.ApprovalSeal = e.store.Attest(approvedWork(job, t))
			approved = append(approved, t)
		}
	}
	queuedCount := len(e.queueRing(job, job.CurrentRing))
	if queuedCount == 0 {
		job.Status = StatusNothingChanged
	}
	if err := e.store.SaveHealJob(ctx, job, approved...); err != nil {
		return nil, err
	}

	if e.audit != nil {
		details := map[string]any{
			"title":                job.Title,
			"ring":                 job.CurrentRing,
			"queued_tasks":         queuedCount,
			"reason":               job.ApprovalReason,
			"force_outside_window": job.WindowOverride,
			"four_eyes_override":   job.FourEyesOverride,
		}
		if !job.WindowOverride && !gateBefore.Open {
			details["held_for_window"] = gateBefore.Reason
		}
		_, _ = e.audit.Record(ctx, audit.RecordInput{
			ActorID:      approver.ID,
			ActorEmail:   approver.Email,
			ActorRole:    string(approver.Role),
			Action:       "heal.job.approved",
			ResourceType: "heal_job",
			ResourceID:   job.ID,
			Outcome:      "success",
			Details:      details,
		})
	}
	return e.store.GetHealJob(ctx, job.ID)
}

// approvedWork is everything that an approver put their name to, for one endpoint. It is sealed with a key that is not in the
// database. So somebody who can write to the database, but was never asked, cannot make a fix up or change one.
func approvedWork(job *store.HealJob, t *store.HealTask) string {
	raw, _ := json.Marshal([]any{
		"approved work 1", job.ID, t.ID, t.DeviceID, t.Ring, job.ActionType, job.PackageID, job.PackageName, job.TargetVersion, job.PinVersion,
		job.DownloadURL, job.ExpectedSHA256, job.BenchmarkFixID, t.CommandPreview, job.DryRun,
		job.MaintenanceWindowID, job.RespectMaintenanceWindow, job.WindowOverride,
		job.RequestedBy, job.RequestedByID, job.ApprovedBy, job.ApprovedAt, job.FourEyesOverride,
	})
	return string(raw)
}

// fingerprint stands for everything that an approver sees of a request, and everything that it would do.
func fingerprint(job *store.HealJob) string {
	seen := []any{job.Title, job.CVEID, job.TargetRings, job.CurrentRing, job.FailureThresholdPct}
	for i := range job.Tasks {
		t := &job.Tasks[i]
		seen = append(seen, approvedWork(job, t), t.Hostname, t.Status)
	}
	raw, _ := json.Marshal(seen)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// askedForBy reports whether this person made the request, even if their email address has changed since.
func askedForBy(job *store.HealJob, p *auth.Principal) bool {
	return strings.EqualFold(job.RequestedBy, p.Email) || (job.RequestedByID != "" && job.RequestedByID == p.ID)
}

func errNotWaiting(job *store.HealJob) error {
	return fmt.Errorf("this fix is not waiting for approval: it was already %s", strings.ReplaceAll(job.ApprovalStatus, "_", " "))
}

func (e *Engine) recordDenied(ctx context.Context, actor *auth.Principal, action, jobID string) {
	if e.audit == nil {
		return
	}
	_, _ = e.audit.Record(ctx, audit.RecordInput{
		ActorID:      actor.ID,
		ActorEmail:   actor.Email,
		ActorRole:    string(actor.Role),
		Action:       action,
		ResourceType: "heal_job",
		ResourceID:   jobID,
		Outcome:      "denied",
	})
}

// RejectJob rejects a pending Auto-Heal job and halts all tasks.
func (e *Engine) RejectJob(ctx context.Context, approver *auth.Principal, jobID, reason string) (*store.HealJob, error) {
	if approver == nil || !auth.HasPermission(approver.Role, auth.PermHealApprove) {
		return nil, errors.New("only an approver or admin can turn down a fix")
	}
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	job, err := e.store.GetHealJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if job.ApprovalStatus != "pending" {
		return nil, errNotWaiting(job)
	}
	job.ApprovalStatus = "rejected"
	job.ApprovedBy = approver.Email
	job.ApprovalReason = strings.TrimSpace(reason)
	job.Status = "rejected"

	var halted []*store.HealTask
	for i := range job.Tasks {
		if t := &job.Tasks[i]; t.Status == "pending_approval" {
			t.Status = "halted"
			halted = append(halted, t)
		}
	}
	if err := e.store.SaveHealJob(ctx, job, halted...); err != nil {
		return nil, err
	}

	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.RecordInput{
			ActorID:      approver.ID,
			ActorEmail:   approver.Email,
			ActorRole:    string(approver.Role),
			Action:       "heal.job.rejected",
			ResourceType: "heal_job",
			ResourceID:   job.ID,
			Outcome:      "rejected",
			Details:      map[string]any{"title": job.Title, "reason": job.ApprovalReason},
		})
	}
	return e.store.GetHealJob(ctx, job.ID)
}

// CancelJob immediately aborts a pending, approved, or in-progress Auto-Heal job,
// halting all queued and unstarted ring tasks so agents will no longer poll them.
func (e *Engine) CancelJob(ctx context.Context, actor *auth.Principal, jobID, reason string) (*store.HealJob, error) {
	if actor == nil || !auth.HasPermission(actor.Role, auth.PermHealExecute) {
		return nil, errors.New("only an operator or admin can stop a rollout")
	}
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	job, err := e.store.GetHealJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	switch job.Status {
	case "completed", StatusNothingChanged:
		return nil, errors.New("this rollout has already finished")
	case "rejected", "cancelled":
		return nil, fmt.Errorf("this rollout is already %s", job.Status)
	}
	cleanReason := strings.TrimSpace(reason)
	if cleanReason == "" {
		cleanReason = "No reason given"
	}

	var halted []*store.HealTask
	for i := range job.Tasks {
		if t := &job.Tasks[i]; notStarted(t) || t.Status == "dry_run_ready" {
			t.Status = "halted"
			t.ErrorMessage = fmt.Sprintf("Stopped by %s: %s", actor.Email, cleanReason)
			halted = append(halted, t)
		}
	}
	haltedTasks := len(halted)
	job.Status = "cancelled"
	if err := e.store.SaveHealJob(ctx, job, halted...); err != nil {
		return nil, err
	}

	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.RecordInput{
			ActorID:      actor.ID,
			ActorEmail:   actor.Email,
			ActorRole:    string(actor.Role),
			Action:       "heal.job.cancelled",
			ResourceType: "heal_job",
			ResourceID:   job.ID,
			Outcome:      "cancelled",
			Details:      map[string]any{"title": job.Title, "reason": cleanReason, "halted_tasks": haltedTasks},
		})
	}
	if e.notify != nil {
		_, _ = e.notify.Dispatch(ctx, notify.Event{
			EventType: "heal.ring_halted",
			Severity:  "high",
			Title:     fmt.Sprintf("Rollout stopped: %s", job.Title),
			Summary:   fmt.Sprintf("%s stopped it. Endpoints that had not started: %d. Reason: %s", actor.Email, haltedTasks, cleanReason),
			Facts: map[string]string{
				"Stopped by": actor.Email,
			},
			Timestamp: e.nowFunc(),
		})
	}
	return e.store.GetHealJob(ctx, job.ID)
}

// PauseJob temporarily suspends an active Auto-Heal job so agents do not poll queued tasks until resumed.
func (e *Engine) PauseJob(ctx context.Context, actor *auth.Principal, jobID, reason string) (*store.HealJob, error) {
	if actor == nil || !auth.HasPermission(actor.Role, auth.PermHealExecute) {
		return nil, errors.New("only an operator or admin can pause a rollout")
	}
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	job, err := e.store.GetHealJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if job.Status != "in_progress" && job.Status != "ring_completed" {
		return nil, errors.New("only a running rollout can be paused")
	}
	cleanReason := strings.TrimSpace(reason)
	if cleanReason == "" {
		cleanReason = "No reason given"
	}
	paused, err := e.pause(ctx, job)
	if err != nil {
		return nil, err
	}
	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.RecordInput{
			ActorID:      actor.ID,
			ActorEmail:   actor.Email,
			ActorRole:    string(actor.Role),
			Action:       "heal.job.paused",
			ResourceType: "heal_job",
			ResourceID:   job.ID,
			Outcome:      "paused",
			Details:      map[string]any{"title": job.Title, "reason": cleanReason, "paused_tasks": paused},
		})
	}
	return e.store.GetHealJob(ctx, job.ID)
}

// pause holds everything that has not started, and returns how much that was.
func (e *Engine) pause(ctx context.Context, job *store.HealJob) (int, error) {
	var paused []*store.HealTask
	for i := range job.Tasks {
		if t := &job.Tasks[i]; t.Status == "queued" {
			t.Status = "paused"
			paused = append(paused, t)
		}
	}
	job.Status = "paused"
	return len(paused), e.store.SaveHealJob(ctx, job, paused...)
}

// ResumeJob resumes a paused Auto-Heal job and re-queues suspended tasks with valid Ed25519 manifests.
func (e *Engine) ResumeJob(ctx context.Context, actor *auth.Principal, jobID string) (*store.HealJob, error) {
	if actor == nil || !auth.HasPermission(actor.Role, auth.PermHealExecute) {
		return nil, errors.New("only an operator or admin can resume a rollout")
	}
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	job, err := e.store.GetHealJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if job.Status != "paused" {
		return nil, errors.New("this rollout is not paused")
	}
	if err := e.checkApprovalAge(job); err != nil {
		return nil, err
	}
	// A result can arrive while a rollout is paused, so the failure limit is checked before anything runs again.
	if ring, failed, total := breachedRing(job); total > 0 {
		job.Status = "in_progress"
		if err := e.evaluateRollout(ctx, job); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("%d of %d endpoints in %s failed while this was paused, which is over the %d%% limit, so it has been stopped", failed, total, ringNames[ring], job.FailureThresholdPct)
	}
	var resumed []*store.HealTask
	for i := range job.Tasks {
		if t := &job.Tasks[i]; t.Status == "paused" {
			t.Status = "queued"
			resumed = append(resumed, t)
		}
	}
	job.Status = "in_progress"
	e.settleJob(job)
	if err := e.store.SaveHealJob(ctx, job, resumed...); err != nil {
		return nil, err
	}
	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.RecordInput{
			ActorID:      actor.ID,
			ActorEmail:   actor.Email,
			ActorRole:    string(actor.Role),
			Action:       "heal.job.resumed",
			ResourceType: "heal_job",
			ResourceID:   job.ID,
			Outcome:      "success",
			Details:      map[string]any{"title": job.Title, "resumed_tasks": len(resumed)},
		})
	}
	return e.store.GetHealJob(ctx, job.ID)
}

// RetryFailedTasks re-signs fresh Ed25519 manifests for all failed tasks in an approved Auto-Heal job
// and returns the job to in_progress so endpoints can retry remediation safely.
func (e *Engine) RetryFailedTasks(ctx context.Context, actor *auth.Principal, jobID string) (*store.HealJob, int, error) {
	if actor == nil || !auth.HasPermission(actor.Role, auth.PermHealExecute) {
		return nil, 0, errors.New("only an operator or admin can try failed endpoints again")
	}
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	job, err := e.store.GetHealJob(ctx, jobID)
	if err != nil {
		return nil, 0, err
	}
	if job.ApprovalStatus != "approved" {
		return nil, 0, errors.New("this fix has not been approved")
	}
	if job.Status == "cancelled" || job.Status == "rejected" {
		return nil, 0, fmt.Errorf("this rollout was %s, so ask for it again instead", job.Status)
	}
	if job.Status == "paused" {
		return nil, 0, errors.New("this rollout is paused; resume it first, then try the failed endpoints again")
	}
	if err := e.checkApprovalAge(job); err != nil {
		return nil, 0, err
	}
	replaced, err := e.replacedSince(ctx, job)
	if err != nil {
		return nil, 0, err
	}
	retried := 0
	var changed []*store.HealTask
	for i := range job.Tasks {
		t := &job.Tasks[i]
		if replaced[t.DeviceID] {
			continue
		}
		switch {
		case taskCountsAsFailure(t):
			// The old manifest is dropped. A fresh one is signed when the agent next asks for work.
			t.ManifestJSON, t.DispatchedAt, t.CompletedAt = "", "", ""
			t.VerificationStatus, t.VerificationDetail, t.VerifiedAt = "", "", ""
			t.ExitCode, t.Output, t.ErrorMessage = 0, "", ""
			t.Status = "queued"
			t.QueuedAt = e.nowFunc().UTC().Format(time.RFC3339)
			retried++
		case t.Status == "halted" && ringIndex(job.TargetRings, t.Ring) <= ringIndex(job.TargetRings, job.CurrentRing):
			t.Status, t.ErrorMessage = "queued", ""
			t.QueuedAt = e.nowFunc().UTC().Format(time.RFC3339)
		case t.Status == "halted":
			// Later rings go back to waiting, so the rollout can continue once this ring is healthy.
			t.Status, t.ErrorMessage = "pending_approval", ""
		default:
			continue
		}
		changed = append(changed, t)
	}
	if retried == 0 && len(replaced) > 0 {
		return nil, 0, errors.New("the endpoint that failed has been set up again since this was approved, so ask for the fix again")
	}
	if retried == 0 {
		return nil, 0, errors.New("no endpoint failed, so there is nothing to try again")
	}
	job.Status = "in_progress"
	if err := e.store.SaveHealJob(ctx, job, changed...); err != nil {
		return nil, 0, err
	}
	if e.audit != nil {
		_, _ = e.audit.Record(ctx, audit.RecordInput{
			ActorID:      actor.ID,
			ActorEmail:   actor.Email,
			ActorRole:    string(actor.Role),
			Action:       "heal.job.retried_failed",
			ResourceType: "heal_job",
			ResourceID:   job.ID,
			Outcome:      "success",
			Details:      map[string]any{"title": job.Title, "retried_tasks": retried},
		})
	}
	updated, err := e.store.GetHealJob(ctx, job.ID)
	return updated, retried, err
}

// PromoteRing starts the next group, once the current one has shown that the fix works and few enough of it failed.
func (e *Engine) PromoteRing(ctx context.Context, actor *auth.Principal, jobID string) (*store.HealJob, error) {
	if actor == nil || !auth.HasPermission(actor.Role, auth.PermHealExecute) {
		return nil, errors.New("only an operator or admin can move a rollout on")
	}
	return e.promote(ctx, actor, jobID, "")
}

// PromoteWithoutProof starts the next group before the current one has shown that the fix works. It is for urgent
// fixes, so it takes someone who can approve, who did not ask for the fix, and who gives a reason.
func (e *Engine) PromoteWithoutProof(ctx context.Context, actor *auth.Principal, jobID, reason string) (*store.HealJob, error) {
	if actor == nil || !auth.HasPermission(actor.Role, auth.PermHealApprove) {
		return nil, errors.New("only an approver or admin can move a rollout on without proof")
	}
	if reason = strings.TrimSpace(reason); len(reason) < minOverrideReason {
		return nil, errors.New("moving on without proof needs a written reason")
	}
	return e.promote(ctx, actor, jobID, reason)
}

// missingProof says why a group has not shown that a fix works, or returns "" if it has: at least one endpoint in it
// was seen to have changed, and none is still waiting to be checked.
func missingProof(job *store.HealJob) string {
	proven := 0
	var waiting []string
	for i := range job.Tasks {
		t := &job.Tasks[i]
		if t.Ring != job.CurrentRing || t.Status != protocol.TaskResultSucceeded {
			continue
		}
		switch t.VerificationStatus {
		case VerificationVerified:
			proven++
		case VerificationPending:
			waiting = append(waiting, t.Hostname)
		}
	}
	switch {
	case len(waiting) == 1:
		return waiting[0] + " says it worked, but its next inventory has not confirmed it yet"
	case len(waiting) > 1:
		return fmt.Sprintf("%d endpoints say it worked, but their next inventory has not confirmed it yet", len(waiting))
	case proven == 0:
		return fmt.Sprintf("no endpoint in %s has been seen to have changed", ringNames[job.CurrentRing])
	}
	return ""
}

// promote starts the next group. Without a reason, the current group has to have shown that the fix works.
func (e *Engine) promote(ctx context.Context, actor *auth.Principal, jobID, reason string) (*store.HealJob, error) {
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	job, err := e.store.GetHealJob(ctx, jobID)
	if err != nil {
		return nil, err
	}
	if job.ApprovalStatus != "approved" {
		return nil, errors.New("this fix has not been approved")
	}
	if job.Status == "halted" {
		return nil, errors.New("too many endpoints failed, so this rollout has stopped")
	}

	if job.Status == "paused" || job.Status == "cancelled" {
		return nil, fmt.Errorf("this rollout is %s", job.Status)
	}
	if reason != "" && askedForBy(job, actor) && !e.allowSelfApproval {
		return nil, errors.New("you requested this fix, so someone else has to decide to go on without proof")
	}
	if err := e.checkApprovalAge(job); err != nil {
		return nil, err
	}

	// A ring is ready when nothing is still running and only endpoints that have gone quiet are left.
	// Those keep their queued task and are patched when they next check in.
	carried := 0
	for i := range job.Tasks {
		t := &job.Tasks[i]
		if t.Ring != job.CurrentRing {
			continue
		}
		if t.Status == "dispatched" {
			return nil, fmt.Errorf("%s is still running it", t.Hostname)
		}
		if t.Status == "queued" {
			dev, err := e.store.GetDevice(ctx, t.DeviceID)
			if err == nil && e.nowFunc().Sub(dev.LastSeenAt) < offlineAfter {
				return nil, fmt.Errorf("%s is online and has not run it yet", t.Hostname)
			}
			carried++
		}
	}
	if ring, failed, total := breachedRing(job); total > 0 {
		job.Status = "halted"
		_ = e.store.SaveHealJob(ctx, job)
		return nil, fmt.Errorf("%d of %d %s endpoints failed, which is over the %d%% limit", failed, total, ring, job.FailureThresholdPct)
	}

	nextRing, ok := nextTargetRing(job.TargetRings, job.CurrentRing, job.Tasks)
	if !ok {
		job.Status = "in_progress"
		e.settleJob(job)
		if err := e.store.SaveHealJob(ctx, job); err != nil {
			return nil, err
		}
		return e.store.GetHealJob(ctx, job.ID)
	}

	unproven := missingProof(job)
	if unproven != "" && reason == "" {
		return nil, fmt.Errorf("the next group has to wait: %s", unproven)
	}
	job.CurrentRing = nextRing
	job.Status = "in_progress"
	queued := e.queueRing(job, nextRing)
	if err := e.store.SaveHealJob(ctx, job, queued...); err != nil {
		return nil, err
	}

	if e.audit != nil {
		details := map[string]any{
			"title":                   job.Title,
			"new_ring":                nextRing,
			"queued_tasks":            len(queued),
			"offline_carried_forward": carried,
		}
		if unproven != "" {
			details["without_proof"], details["reason"] = unproven, reason
		}
		_, _ = e.audit.Record(ctx, audit.RecordInput{
			ActorID:      actor.ID,
			ActorEmail:   actor.Email,
			ActorRole:    string(actor.Role),
			Action:       "heal.ring.promoted",
			ResourceType: "heal_job",
			ResourceID:   job.ID,
			Outcome:      "success",
			Details:      details,
		})
	}
	return e.store.GetHealJob(ctx, job.ID)
}

func (e *Engine) buildSignedManifest(job *store.HealJob, taskID, deviceID, cmdPreview, approvedBy string, expires time.Time) (*protocol.SignedTaskManifest, error) {
	now := e.nowFunc().UTC()
	m := &protocol.SignedTaskManifest{
		ProtocolVersion: protocol.ProtocolVersion,
		TaskID:          taskID,
		JobID:           job.ID,
		DeviceID:        deviceID,
		ActionType:      job.ActionType,
		PackageID:       job.PackageID,
		PackageName:     job.PackageName,
		TargetVersion:   job.TargetVersion,
		PinVersion:      job.PinVersion,
		DownloadURL:     job.DownloadURL,
		ExpectedSHA256:  job.ExpectedSHA256,
		BenchmarkFixID:  job.BenchmarkFixID,
		CommandPreview:  cmdPreview,
		DryRun:          job.DryRun,
		IssuedAt:        now,
		ExpiresAt:       expires,
		ApprovedBy:      approvedBy,
	}
	e.keysMu.RLock()
	priv := e.keys.PrivateKey
	e.keysMu.RUnlock()
	if err := protocol.SignTask(m, priv); err != nil {
		return nil, err
	}
	return m, nil
}

// rolloutOrder puts the chosen groups in the order they must run, smallest risk first, whatever order they came in.
func rolloutOrder(chosen []protocol.RolloutRing) ([]protocol.RolloutRing, error) {
	order := []protocol.RolloutRing{protocol.RingCanary, protocol.RingPilot, protocol.RingBroad}
	for _, r := range chosen {
		if !r.Valid() {
			return nil, fmt.Errorf("%q is not a group; use canary, pilot or broad", r)
		}
	}
	if len(chosen) == 0 {
		return order, nil
	}
	return slices.DeleteFunc(order, func(r protocol.RolloutRing) bool { return !slices.Contains(chosen, r) }), nil
}

// replacedSince lists the endpoints in a job whose record is newer than the request. When a computer is set up again
// and its records are joined, its history moves to the new record. The approval was for the old one, so nothing
// approved earlier may run on the new one.
func (e *Engine) replacedSince(ctx context.Context, job *store.HealJob) (map[string]bool, error) {
	devices, err := e.store.ListDevices(ctx, false)
	if err != nil {
		return nil, err
	}
	replaced := map[string]bool{}
	for i := range job.Tasks {
		id := job.Tasks[i].DeviceID
		if slices.ContainsFunc(devices, func(d store.Device) bool { return d.ID == id && enrolledAfter(&d, job) }) {
			replaced[id] = true
		}
	}
	return replaced, nil
}

func enrolledAfter(dev *store.Device, job *store.HealJob) bool {
	return dev.CreatedAt.After(job.CreatedAt)
}

func firstPresentRing(rings []protocol.RolloutRing, devices []store.Device) protocol.RolloutRing {
	has := make(map[protocol.RolloutRing]bool)
	for _, d := range devices {
		if d.AutoHealOptIn && d.AutoHealPermitted {
			has[d.RolloutRing] = true
		}
	}
	for _, r := range rings {
		if has[r] {
			return r
		}
	}
	return rings[0]
}

func nextTargetRing(rings []protocol.RolloutRing, current protocol.RolloutRing, tasks []store.HealTask) (protocol.RolloutRing, bool) {
	foundCurrent := false
	for _, r := range rings {
		if r == current {
			foundCurrent = true
			continue
		}
		if !foundCurrent {
			continue
		}
		for _, t := range tasks {
			if t.Ring == r && t.Status == "pending_approval" {
				return r, true
			}
		}
	}
	return "", false
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
