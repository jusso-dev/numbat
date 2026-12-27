package heal

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// PreflightDeviceCheck describes one matched endpoint's Auto-Heal readiness before a job is created.
type PreflightDeviceCheck struct {
	DeviceID        string               `json:"device_id"`
	Hostname        string               `json:"hostname"`
	OS              string               `json:"os"`
	Ring            protocol.RolloutRing `json:"ring"`
	Eligible        bool                 `json:"eligible"`
	ReadOnlySkipped bool                 `json:"read_only_skipped"`
	NotApplicable   bool                 `json:"not_applicable"`
	StaleHeartbeat  bool                 `json:"stale_heartbeat"`
	Reason          string               `json:"reason"`
	LastSeenAt      time.Time            `json:"last_seen_at"`
}

// PreflightReport says what a request would do, without changing anything.
type PreflightReport struct {
	CommandPreview       string `json:"command_preview"`
	MatchedEndpoints     int    `json:"matched_endpoints"`
	EligibleCount        int    `json:"eligible_count"`
	ReadOnlySkippedCount int    `json:"read_only_skipped_count"`
	NotApplicableCount   int    `json:"not_applicable_count"`
	StaleHeartbeatCount  int    `json:"stale_heartbeat_count"`
	// RingBreakdown counts the endpoints that would be changed in each ring.
	RingBreakdown map[string]int `json:"ring_breakdown"`
	// HeldBecause says what an approved job would wait for. It is empty when it would start straight away.
	HeldBecause            string                 `json:"held_because,omitempty"`
	OpensAt                string                 `json:"opens_at,omitempty"`
	Devices                []PreflightDeviceCheck `json:"devices"`
	EstimatedCVEsClosed    int                    `json:"estimated_cves_closed"`
	AffectedCVEIDs         []string               `json:"affected_cve_ids,omitempty"`
	AttackPathsBrokenCount int                    `json:"attack_paths_broken_count"`
	BrokenAttackPathIDs    []string               `json:"broken_attack_path_ids,omitempty"`
	ExposureReductionPct   int                    `json:"exposure_reduction_pct"`
	RollbackGuidance       string                 `json:"rollback_guidance"`
}

// Preflight evaluates a proposed Auto-Heal job against live fleet opt-in posture, heartbeat recency,
// command allowlist validation, and active maintenance windows WITHOUT mutating SQLite or queueing tasks.
func (e *Engine) Preflight(ctx context.Context, in CreateJobInput) (*PreflightReport, error) {
	cmdPreview, err := in.command()
	if err != nil {
		return nil, err
	}

	rings, err := rolloutOrder(in.TargetRings)
	if err != nil {
		return nil, err
	}
	covered, err := e.coveredDevices(ctx, &in, rings)
	if err != nil {
		return nil, err
	}

	now := e.nowFunc().UTC()
	report := &PreflightReport{
		CommandPreview: cmdPreview,
		RingBreakdown:  map[string]int{"canary": 0, "pilot": 0, "broad": 0},
		Devices:        make([]PreflightDeviceCheck, 0),
	}

	for _, d := range covered {
		report.MatchedEndpoints++
		stale := now.Sub(d.LastSeenAt) > 24*time.Hour
		if stale {
			report.StaleHeartbeatCount++
		}

		canRun := d.AutoHealOptIn && d.AutoHealPermitted
		reason := "Would be changed"
		roSkip := false
		notNeeded := notApplicableReason(&in, &d)
		if notNeeded != "" {
			canRun = false
			report.NotApplicableCount++
			reason = notNeeded
		} else if !canRun {
			roSkip = true
			report.ReadOnlySkippedCount++
			if !d.AutoHealOptIn && !d.AutoHealPermitted {
				reason = "Read-only: the agent and Numbat are both set to leave it alone"
			} else if !d.AutoHealOptIn {
				reason = "Read-only: its agent was installed that way"
			} else {
				reason = "Read-only: fixes are not allowed for it on the Endpoints page"
			}
		} else {
			report.EligibleCount++
			report.RingBreakdown[string(d.RolloutRing)]++
		}

		report.Devices = append(report.Devices, PreflightDeviceCheck{
			DeviceID:        d.ID,
			Hostname:        d.Hostname,
			OS:              d.OS,
			Ring:            d.RolloutRing,
			Eligible:        canRun,
			ReadOnlySkipped: roSkip,
			NotApplicable:   notNeeded != "",
			StaleHeartbeat:  stale,
			Reason:          reason,
			LastSeenAt:      d.LastSeenAt,
		})
	}

	sort.Slice(report.Devices, func(i, j int) bool {
		if report.Devices[i].Ring != report.Devices[j].Ring {
			return report.Devices[i].Ring < report.Devices[j].Ring
		}
		return report.Devices[i].Hostname < report.Devices[j].Hostname
	})

	gate := e.windowGate(ctx, &store.HealJob{
		MaintenanceWindowID:      in.MaintenanceWindowID,
		RespectMaintenanceWindow: in.RespectMaintenanceWindow,
	})
	if !gate.Open {
		report.HeldBecause = gate.Reason
		if !gate.OpensAt.IsZero() {
			report.OpensAt = gate.OpensAt.UTC().Format(time.RFC3339)
		}
	}
	report.RollbackGuidance = rollbackGuidance(&in)
	return report, nil
}

// HowToUndo says how to undo a change by hand, for documents that people take to a change board.
func HowToUndo(action protocol.HealActionType, packageID, fixID string) string {
	return rollbackGuidance(&CreateJobInput{ActionType: action, PackageID: packageID, BenchmarkFixID: fixID})
}

// rollbackGuidance says how to undo a change by hand. Numbat does not roll back on its own.
func rollbackGuidance(in *CreateJobInput) string {
	switch in.ActionType {
	case protocol.ActionWingetUpgrade:
		id := firstNonEmpty(in.PackageID, "<package>")
		return fmt.Sprintf("Remove the app, then put the earlier version back with: winget install --id %s --exact --version <earlier version>", id)
	case protocol.ActionAppUninstall:
		return "Install the app again from its original installer. Numbat does not keep a copy."
	case protocol.ActionMSIInstall:
		return "Remove it with: msiexec /x <product code> /qn /norestart"
	}
	switch in.BenchmarkFixID {
	case "disable_smbv1":
		return "If an older device or file share stops working, turn SMBv1 back on for that endpoint only: Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart; Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force"
	case "enable_firewall_all":
		return "If an app loses its connection, add a firewall rule for that app and leave the firewall on."
	case "enable_bitlocker":
		return "If an endpoint asks for a recovery key when it starts, find the key under the device in Microsoft Entra ID. To pause protection for one restart: Suspend-BitLocker -MountPoint C: -RebootCount 1"
	case "enable_defender_asr":
		return "If a business app is blocked, put the rule that blocked it in audit mode: Add-MpPreference -AttackSurfaceReductionRules_Ids <rule ID> -AttackSurfaceReductionRules_Actions AuditMode"
	case "enable_controlled_folder_access":
		return "If a business app cannot save files, allow that app: Add-MpPreference -ControlledFolderAccessAllowedApplications <path to the app>. To go back to only recording: Set-MpPreference -EnableControlledFolderAccess AuditMode"
	case "restrict_office_macros":
		return "If people need a macro from outside, move the file to a trusted location. To undo the setting, set BlockContentExecutionFromInternet back to 0."
	}
	return "Put the setting back by hand on the endpoints it caused trouble for."
}
