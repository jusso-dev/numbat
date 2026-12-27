package api

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// seedDemoFixes gives the sample estate one fix at each stage. What each one says it did matches the state
// of the sample endpoints, so nothing on the Auto-Heal page contradicts the rest of the console.
func seedDemoFixes(ctx context.Context, deps Dependencies) error {
	const operator, approver = "liam.callaghan@southerncross.gov.au", "david.patel@southerncross.gov.au"
	now := time.Now().UTC()

	type result struct{ device, status, detail string }
	past := func(fixID, status string, current protocol.RolloutRing, age time.Duration, reason string, results []result) (*store.HealJob, error) {
		fix, _ := heal.LookupBenchmarkFix(fixID)
		asked := now.Add(-age)
		job := &store.HealJob{
			ID: uuid.NewString(), Title: fix.Title, ActionType: protocol.ActionBenchmarkFix, BenchmarkFixID: fixID,
			CurrentRing: current, TargetRings: []protocol.RolloutRing{protocol.RingCanary, protocol.RingPilot, protocol.RingBroad},
			RequiresApproval: true, ApprovalStatus: "approved", RequestedBy: operator, ApprovedBy: approver, ApprovalReason: reason,
			RespectMaintenanceWindow: true, FailureThresholdPct: 25, Status: status, CreatedAt: asked, UpdatedAt: asked,
		}
		for _, r := range results {
			dev, err := deps.Store.GetDevice(ctx, r.device)
			if err != nil {
				return nil, err
			}
			t := store.HealTask{
				ID: uuid.NewString(), JobID: job.ID, DeviceID: dev.ID, Hostname: dev.Hostname, Ring: dev.RolloutRing,
				ActionType: job.ActionType, CommandPreview: fix.CommandPreview, Status: r.status, CreatedAt: asked,
			}
			finished := asked.Add(9 * time.Hour).Format(time.RFC3339)
			switch r.status {
			case protocol.TaskResultSucceeded:
				t.CompletedAt, t.VerificationStatus, t.VerificationDetail, t.VerifiedAt = finished, heal.VerificationVerified, r.detail, finished
			case protocol.TaskResultFailed:
				t.CompletedAt, t.ExitCode, t.ErrorMessage = finished, 1, r.detail
			default:
				t.Output = r.detail
			}
			job.Tasks = append(job.Tasks, t)
		}
		if err := deps.Store.CreateHealJob(ctx, job); err != nil {
			return nil, err
		}
		for i := range job.Tasks {
			if err := deps.Store.UpdateHealTask(ctx, &job.Tasks[i]); err != nil {
				return nil, err
			}
		}
		return job, nil
	}

	const done, already = protocol.TaskResultSucceeded, "this setting is already in place"
	if _, err := past("enable_defender_realtime", "completed", protocol.RingBroad, 9*24*time.Hour, "Change ticket CHG0047702", []result{
		{"dev-cbr-ws-01", done, "Real-time protection is on."},
		{"dev-cbr-srv-01", done, "Real-time protection is on."},
		{"dev-bne-ws-04", done, "Real-time protection is on."},
		{"dev-syd-ws-02", done, "Real-time protection is on."},
		{"dev-per-ws-05", done, "Real-time protection is on."},
		{"dev-mel-ws-03", "skipped_readonly", ""},
	}); err != nil {
		return err
	}
	stopped, err := past("disable_smbv1", "halted", protocol.RingCanary, 3*24*time.Hour, "Change ticket CHG0048115", []result{
		{"dev-cbr-ws-01", done, "SMBv1 is off."},
		{"dev-cbr-srv-01", protocol.TaskResultFailed, "Windows could not remove the feature, because its component store is damaged (0x80073712)."},
		{"dev-bne-ws-04", "skipped_not_applicable", already},
		{"dev-syd-ws-02", "skipped_not_applicable", already},
		{"dev-per-ws-05", "skipped_not_applicable", already},
	})
	if err != nil {
		return err
	}
	if _, err := past("restrict_office_macros", "ring_completed", protocol.RingCanary, 26*time.Hour, "Change ticket CHG0048260", []result{
		{"dev-cbr-ws-01", done, "Macros from the internet are blocked."},
		{"dev-syd-ws-02", "pending_approval", ""},
		{"dev-bne-ws-04", "skipped_not_applicable", already},
		{"dev-per-ws-05", "skipped_not_applicable", already},
	}); err != nil {
		return err
	}
	for i := range stopped.Tasks {
		if t := &stopped.Tasks[i]; t.Status == protocol.TaskResultFailed && deps.Tickets != nil {
			if _, err := deps.Tickets.LogFailureTickets(ctx, stopped, t, t.ErrorMessage); err != nil {
				return err
			}
		}
	}

	_, err = deps.Heal.CreateJob(ctx, &auth.Principal{ID: "demo-operator", Email: operator, Role: auth.RoleOperator}, heal.CreateJobInput{
		ActionType: protocol.ActionWingetUpgrade, PackageID: "7zip.7zip", PackageName: "7-Zip", TargetVersion: "24.09",
		CVEID: "CVE-2025-0411", RespectMaintenanceWindow: true,
	})
	return err
}
