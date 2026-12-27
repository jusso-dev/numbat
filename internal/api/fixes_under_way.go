package api

import (
	"slices"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// unfinished are the states of a fix that somebody has asked for and that is not over, furthest along last.
var unfinished = []string{"pending_approval", "halted", "paused", "ring_completed", "in_progress"}

// fixUnderWay is how far Auto-Heal has got with updating or removing an app, so that nobody asks for the same fix
// twice. With a device, it only counts the fixes that include it.
func fixUnderWay(jobs []store.HealJob, deviceID string, remove bool, wingetID, name string) string {
	status := ""
	for _, j := range jobs {
		same := j.ActionType == protocol.ActionWingetUpgrade && wingetID != "" && strings.EqualFold(j.PackageID, wingetID)
		if remove {
			same = j.ActionType == protocol.ActionAppUninstall && strings.EqualFold(j.PackageName, name)
		}
		if !same || j.DryRun || slices.Index(unfinished, j.Status) <= slices.Index(unfinished, status) {
			continue
		}
		if deviceID == "" || slices.ContainsFunc(j.Tasks, func(t store.HealTask) bool { return t.DeviceID == deviceID }) {
			status = j.Status
		}
	}
	return status
}

// withFixes returns a copy of the updates that says which ones Auto-Heal is already dealing with.
func withFixes(updates []vuln.Update, jobs []store.HealJob, deviceID string) []vuln.Update {
	out := slices.Clone(updates)
	for i := range out {
		out[i].FixStatus = fixUnderWay(jobs, deviceID, out[i].Kind == vuln.KindRemove, out[i].WingetID, out[i].InstalledName)
	}
	return out
}
