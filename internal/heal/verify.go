package heal

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// Verification states for a task that reported success.
const (
	VerificationPending      = "pending"
	VerificationVerified     = "verified"
	VerificationNotEffective = "not_effective"
	VerificationUnverifiable = "unverifiable"
)

// Fixes that need a restart get longer to show up in telemetry than fixes that apply straight away.
const (
	verifyGrace        = 24 * time.Hour
	verifyGraceRestart = 7 * 24 * time.Hour
)

// markFindingsInRemediation moves the findings a job targets out of "open" without claiming they are
// fixed. The next evaluation resolves them if the software changed, or reopens them if it did not.
func (e *Engine) markFindingsInRemediation(ctx context.Context, job *store.HealJob, task *store.HealTask) {
	findings, err := e.store.ListVulnFindings(ctx, task.DeviceID, "", "open", false)
	if err != nil {
		return
	}
	for _, f := range findings {
		if findingMatchesJob(&f, job) {
			_ = e.store.UpdateVulnFindingStatus(ctx, f.ID, "in_remediation")
		}
	}
}

// reopenFindings undoes markFindingsInRemediation.
func (e *Engine) reopenFindings(ctx context.Context, task *store.HealTask) error {
	job, err := e.store.GetHealJob(ctx, task.JobID)
	if err != nil {
		return err
	}
	findings, err := e.store.ListVulnFindings(ctx, task.DeviceID, "", "in_remediation", false)
	if err != nil {
		return err
	}
	for i := range findings {
		if findingMatchesJob(&findings[i], job) {
			if err := e.store.UpdateVulnFindingStatus(ctx, findings[i].ID, "open"); err != nil {
				return err
			}
		}
	}
	return nil
}

func findingMatchesJob(f *store.VulnFinding, job *store.HealJob) bool {
	return (job.CVEID != "" && strings.EqualFold(f.CVEID, job.CVEID)) ||
		(job.PackageID != "" && strings.EqualFold(f.WingetID, job.PackageID)) ||
		(job.PackageName != "" && strings.Contains(strings.ToLower(f.SoftwareName), strings.ToLower(job.PackageName)))
}

// VerifyRemediations compares fresh telemetry from a device with what its completed tasks claimed. Call it
// after the device has been saved and its vulnerabilities evaluated again.
func (e *Engine) VerifyRemediations(ctx context.Context, deviceID string) error {
	e.rollouts.Lock()
	defer e.rollouts.Unlock()
	tasks, err := e.store.ListHealTasksByStatus(ctx, protocol.TaskResultSucceeded, deviceID)
	if err != nil {
		return err
	}
	var dev *store.Device
	for i := range tasks {
		t := &tasks[i]
		if t.VerificationStatus != VerificationPending {
			continue
		}
		if dev == nil {
			if dev, err = e.store.GetDevice(ctx, deviceID); err != nil {
				return err
			}
		}
		job, err := e.store.GetHealJob(ctx, t.JobID)
		if err != nil {
			return err
		}
		status, detail := e.checkEffect(ctx, job, t, dev)
		if status == VerificationNotEffective && mayNeedRestart(job, t) && !olderThan(t.CompletedAt, e.nowFunc(), verifyGraceRestart) {
			detail = "Not visible yet. This change can need a restart before it takes effect."
			status = VerificationPending
		}
		if status == VerificationPending {
			if t.VerificationDetail != detail {
				t.VerificationDetail = detail
				if err := e.store.UpdateHealTask(ctx, t); err != nil {
					return err
				}
			}
			continue
		}
		if err := e.settleVerification(ctx, t, status, detail); err != nil {
			return err
		}
	}
	return nil
}

func (e *Engine) settleVerification(ctx context.Context, t *store.HealTask, status, detail string) error {
	t.VerificationStatus = status
	t.VerificationDetail = detail
	t.VerifiedAt = e.nowFunc().UTC().Format(time.RFC3339)
	if status != VerificationVerified {
		// Without proof the vulnerability is still there, even if this endpoint never reports again.
		if err := e.reopenFindings(ctx, t); err != nil {
			return err
		}
	}
	_, _, err := e.finishTask(ctx, t.JobID, t, "heal.task."+status)
	return err
}

// expireVerifications stops waiting for endpoints that never sent the telemetry needed to confirm a fix.
func (e *Engine) expireVerifications(ctx context.Context, now time.Time) (int, error) {
	tasks, err := e.store.ListHealTasksByStatus(ctx, protocol.TaskResultSucceeded, "")
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range tasks {
		t := &tasks[i]
		if t.VerificationStatus != VerificationPending {
			continue
		}
		job, err := e.store.GetHealJob(ctx, t.JobID)
		if err != nil {
			return n, err
		}
		grace := verifyGrace
		if mayNeedRestart(job, t) {
			grace = verifyGraceRestart
		}
		if !olderThan(t.CompletedAt, now, grace) {
			continue
		}
		status, detail := VerificationNotEffective, "The endpoint reported success, but no later inventory confirmed the change."
		if dev, err := e.store.GetDevice(ctx, t.DeviceID); err == nil && reportedSince(dev, t) {
			// It did report, but never on the part that would show the change.
			if s, d := e.checkEffect(ctx, job, t, dev); s == VerificationPending {
				status, detail = VerificationUnverifiable, d
			}
		}
		if err := e.settleVerification(ctx, t, status, detail); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func reportedSince(dev *store.Device, t *store.HealTask) bool {
	at, err := time.Parse(time.RFC3339, t.CompletedAt)
	return err == nil && dev.LastSeenAt.After(at)
}

func mayNeedRestart(job *store.HealJob, t *store.HealTask) bool {
	if job.ActionType == protocol.ActionBenchmarkFix {
		fix, ok := protocol.LookupHardeningScript(job.BenchmarkFixID)
		return ok && fix.MayNeedRestart
	}
	return strings.Contains(t.Output, "needs a restart to finish")
}

// checkEffect decides from inventory alone whether the change is really in place.
func (e *Engine) checkEffect(ctx context.Context, job *store.HealJob, task *store.HealTask, dev *store.Device) (status, detail string) {
	section := protocol.SectionSoftware
	if job.ActionType == protocol.ActionBenchmarkFix {
		section = fixSections[job.BenchmarkFixID]
	}
	if !dev.Knows(section) {
		// What is stored is from before the change, so it would say the fix failed.
		return VerificationPending, "The endpoint could not read this part of its inventory, so the change cannot be checked yet."
	}
	switch job.ActionType {
	case protocol.ActionBenchmarkFix:
		ok, observed := postureSatisfies(job.BenchmarkFixID, dev)
		if ok {
			return VerificationVerified, observed
		}
		return VerificationNotEffective, observed

	case protocol.ActionAppUninstall:
		sw, own := matchSoftware(dev, job)
		if len(sw) > 0 {
			return VerificationNotEffective, fmt.Sprintf("%s %s is still installed.", sw[0].Name, sw[0].Version)
		}
		return VerificationVerified, "The application is no longer in the endpoint's inventory." + stillTheirs(own)

	case protocol.ActionWingetUpgrade, protocol.ActionMSIInstall:
		sw, own := matchSoftware(dev, job)
		if len(sw) == 0 {
			if job.ActionType == protocol.ActionMSIInstall && job.PackageName == "" {
				return VerificationUnverifiable, "The job did not name the product, so inventory cannot confirm it."
			}
			return VerificationNotEffective, "The application is not in the endpoint's inventory."
		}
		if job.TargetVersion != "" {
			for _, s := range sw {
				if vuln.CompareVersions(s.Version, job.TargetVersion) < 0 {
					return VerificationNotEffective, fmt.Sprintf("%s is still at %s, below %s.", s.Name, s.Version, job.TargetVersion)
				}
			}
			return VerificationVerified, fmt.Sprintf("%s is now at %s.", sw[0].Name, sw[0].Version) + stillTheirs(own)
		}
		// These are assessed again from the same inventory before this runs.
		open, err := e.store.ListVulnFindings(ctx, dev.ID, "", store.StatusUnresolved, false)
		if err != nil {
			return VerificationPending, "Vulnerability findings could not be read."
		}
		for i := range open {
			if findingMatchesJob(&open[i], job) && !onlyTheirs(&open[i], sw, own) {
				return VerificationNotEffective, fmt.Sprintf("%s is at %s and %s still applies.", sw[0].Name, sw[0].Version, open[i].CVEID)
			}
		}
		now := installedVersions(dev, job)
		switch {
		case now != task.VersionBefore && task.VersionBefore != "":
			return VerificationVerified, fmt.Sprintf("%s went from %s to %s.", sw[0].Name, task.VersionBefore, now) + stillTheirs(own)
		case now != task.VersionBefore && job.ActionType == protocol.ActionMSIInstall:
			return VerificationVerified, fmt.Sprintf("%s %s is now installed.", sw[0].Name, now)
		}
		return VerificationUnverifiable, fmt.Sprintf("%s is still at %s. It may already have been the newest version, but nothing shows that this changed anything.", sw[0].Name, now)
	}
	return VerificationUnverifiable, "Numbat has no inventory check for this action."
}

// notApplicableReason explains why a change would do nothing on this endpoint, or returns "" if it applies.
func notApplicableReason(in *CreateJobInput, dev *store.Device) string {
	switch in.ActionType {
	case protocol.ActionWingetUpgrade, protocol.ActionAppUninstall:
		sw, own := matchSoftware(dev, &store.HealJob{PackageID: in.PackageID, PackageName: in.PackageName})
		if len(sw)+len(own) == 0 {
			return "the app is not installed"
		}
		if why := CannotChange(dev, in.PackageID, in.PackageName); why != "" {
			return why
		}
		if in.ActionType == protocol.ActionAppUninstall || in.TargetVersion == "" {
			return ""
		}
		for _, s := range sw {
			if vuln.CompareVersions(s.Version, in.TargetVersion) < 0 {
				return ""
			}
		}
		return fmt.Sprintf("%s is already at %s", sw[0].Name, sw[0].Version)
	case protocol.ActionBenchmarkFix:
		if ok, _ := postureSatisfies(in.BenchmarkFixID, dev); ok {
			return "this setting is already in place"
		}
		return CannotSet(in.BenchmarkFixID, dev)
	}
	return ""
}

// CannotChange says why Auto-Heal cannot update or remove an app that is on an endpoint, or nothing if it can try.
func CannotChange(dev *store.Device, packageID, packageName string) string {
	switch dev.SecurityPosture.WingetProblem {
	case protocol.WingetMissing:
		return "Winget is not installed on it"
	case protocol.WingetBroken:
		return "Winget does not start on it"
	}
	if whole, own := matchSoftware(dev, &store.HealJob{PackageID: packageID, PackageName: packageName}); len(whole) == 0 && len(own) > 0 {
		return "it is installed for one person and not for the whole computer, so that person has to change it"
	}
	return ""
}

// CannotSet says why a setting cannot work on an endpoint. Two of them keep a secret in Microsoft Entra ID, and stop when
// there is nowhere to keep it. Others are part of Microsoft Defender, and do nothing where another product is in charge.
func CannotSet(fixID string, dev *store.Device) string {
	keeps := map[string]string{"enable_bitlocker": "recovery key", "enable_windows_laps": "password"}[fixID]
	if keeps != "" && dev.EntraDeviceID == "" && dev.Knows(protocol.SectionIdentity) {
		return "it is not joined to Microsoft Entra ID, which is where this fix keeps the " + keeps
	}
	// https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-overview
	if fixID == "enable_windows_laps" && dev.IsServer() && (strings.Contains(dev.OSName, "2016") || strings.Contains(dev.OSName, "2012")) {
		return "Windows LAPS needs Windows Server 2019 or later"
	}
	av := strings.ToLower(dev.SecurityPosture.AVProduct)
	if fixSections[fixID] == protocol.SectionAntivirus && av != "" && av != "none" && !strings.Contains(av, "defender") {
		return dev.SecurityPosture.AVProduct + " protects it, and this only works where Microsoft Defender does"
	}
	return ""
}

// fixSections is the part of the inventory that shows each hardening fix.
var fixSections = map[string]string{
	"disable_smbv1":                   protocol.SectionHardening,
	"enable_firewall_all":             protocol.SectionFirewall,
	"enable_defender_realtime":        protocol.SectionAntivirus,
	"enable_defender_asr":             protocol.SectionAntivirus,
	"enable_bitlocker":                protocol.SectionEncryption,
	"restrict_office_macros":          protocol.SectionOffice,
	"enable_windows_laps":             protocol.SectionLAPS,
	"enable_controlled_folder_access": protocol.SectionAntivirus,
}

// installedVersions lists the versions of the job's app that are on an endpoint, or "" if it is not there.
func installedVersions(dev *store.Device, job *store.HealJob) string {
	if job.PackageID == "" && job.PackageName == "" {
		return ""
	}
	var versions []string
	whole, _ := matchSoftware(dev, job)
	for _, s := range whole {
		versions = append(versions, firstNonEmpty(s.Version, "an unknown version"))
	}
	slices.SortFunc(versions, vuln.CompareVersions)
	return strings.Join(slices.Compact(versions), " and ")
}

// matchSoftware finds the app of a job on an endpoint. Copies that somebody installed for themselves are apart from the rest,
// because Auto-Heal does not change those.
func matchSoftware(dev *store.Device, job *store.HealJob) (whole, own []protocol.SoftwareItem) {
	find := func(match func(*protocol.SoftwareItem) bool) (whole, own []protocol.SoftwareItem) {
		for i := range dev.Software {
			switch sw := &dev.Software[i]; {
			case !match(sw):
			case sw.InstallSource == protocol.SourceOneUser:
				own = append(own, *sw)
			default:
				whole = append(whole, *sw)
			}
		}
		return whole, own
	}
	if job.PackageID != "" {
		whole, own = find(func(sw *protocol.SoftwareItem) bool { return strings.EqualFold(sw.WingetID, job.PackageID) })
	}
	switch {
	case len(whole) > 0:
		// Winget only gives its ID to the copy for the whole computer.
		_, own = find(func(sw *protocol.SoftwareItem) bool {
			return strings.EqualFold(sw.WingetID, job.PackageID) || strings.EqualFold(sw.Name, whole[0].Name)
		})
		return whole, own
	case len(own) > 0:
		// An earlier agent could give the ID to somebody's own copy, when there was one for the whole computer too.
		same, _ := find(func(sw *protocol.SoftwareItem) bool { return strings.EqualFold(sw.Name, own[0].Name) })
		return same, own
	case job.PackageName == "":
		return nil, nil
	}
	return find(func(sw *protocol.SoftwareItem) bool {
		return strings.Contains(strings.ToLower(sw.Name), strings.ToLower(job.PackageName))
	})
}

// stillTheirs mentions copies that a fix leaves behind, so that nobody thinks the app is dealt with everywhere.
func stillTheirs(own []protocol.SoftwareItem) string {
	if len(own) == 0 {
		return ""
	}
	return fmt.Sprintf(" Somebody also has their own copy, %s, which they have to change themselves.", firstNonEmpty(own[0].Version, "of an unknown version"))
}

// onlyTheirs reports whether a vulnerability is in somebody's own copy and not in the one for the whole computer.
func onlyTheirs(f *store.VulnFinding, whole, own []protocol.SoftwareItem) bool {
	has := func(list []protocol.SoftwareItem) bool {
		return slices.ContainsFunc(list, func(sw protocol.SoftwareItem) bool { return sw.Version == f.InstalledVersion })
	}
	return has(own) && !has(whole)
}

func postureSatisfies(fixID string, dev *store.Device) (bool, string) {
	p := dev.SecurityPosture
	yesNo := func(ok bool, yes, no string) (bool, string) {
		if ok {
			return true, yes
		}
		return false, no
	}
	switch fixID {
	case "disable_smbv1":
		return yesNo(p.SMBv1Disabled, "SMBv1 is off.", "SMBv1 is still on.")
	case "enable_firewall_all":
		return p.FirewallProfilesEnabled >= 3, fmt.Sprintf("%d of 3 firewall profiles are on.", p.FirewallProfilesEnabled)
	case "enable_defender_realtime":
		return yesNo(p.AVEnabled && p.AVRealtimeProtection, "Defender real-time protection is on.", "Defender real-time protection is still off.")
	case "enable_defender_asr":
		want := protocol.ASRBaselineBlockCount()
		return p.ASRRulesCount >= want, fmt.Sprintf("%d ASR rules are in block mode; the baseline sets %d.", p.ASRRulesCount, want)
	case "enable_bitlocker":
		return yesNo(p.DiskEncrypted, "BitLocker protection is on for the system drive.", "BitLocker protection is not on for the system drive.")
	case "restrict_office_macros":
		return yesNo(p.OfficeMacrosRestricted, "Internet macros are blocked by policy.", "Internet macros are not blocked by policy.")
	case "enable_windows_laps":
		return yesNo(p.WindowsLAPSEnabled, "Windows LAPS is backing up the local administrator password.", "Windows LAPS is not backing up a password.")
	case "enable_controlled_folder_access":
		return yesNo(p.ControlledFolderAccess, "Controlled folder access is on.", "Controlled folder access is not on.")
	}
	return false, "Numbat has no inventory check for this fix."
}

// SimulateEndpointChange plays the part of a demo endpoint by changing its stored inventory the way the
// real fix would. It refuses any device with an enrolled agent, so real evidence can never be simulated.
func (e *Engine) SimulateEndpointChange(ctx context.Context, job *store.HealJob, deviceID string) error {
	real, err := e.store.HasEnrolledAgent(ctx, deviceID)
	if err != nil {
		return err
	}
	if real {
		return fmt.Errorf("%s has an enrolled agent, so its results cannot be simulated", deviceID)
	}
	dev, err := e.store.GetDevice(ctx, deviceID)
	if err != nil {
		return err
	}
	p := &dev.SecurityPosture
	switch job.ActionType {
	case protocol.ActionWingetUpgrade, protocol.ActionMSIInstall:
		target := job.TargetVersion
		if target == "" {
			target = latestCatalogueVersion(job.PackageID)
		}
		if target != "" {
			whole, _ := matchSoftware(dev, job)
			for _, sw := range whole {
				for i := range dev.Software {
					if dev.Software[i] == sw && vuln.CompareVersions(sw.Version, target) < 0 {
						dev.Software[i].Version = target
					}
				}
			}
		}
	case protocol.ActionAppUninstall:
		gone := map[protocol.SoftwareItem]bool{}
		whole, _ := matchSoftware(dev, job)
		for _, sw := range whole {
			gone[sw] = true
		}
		kept := make([]protocol.SoftwareItem, 0, len(dev.Software))
		for _, sw := range dev.Software {
			if !gone[sw] {
				kept = append(kept, sw)
			}
		}
		dev.Software = kept
	case protocol.ActionBenchmarkFix:
		switch job.BenchmarkFixID {
		case "disable_smbv1":
			p.SMBv1Disabled = true
			markBenchmarkPassed(dev, "ISM-1962", "SMBv1 disabled")
		case "enable_bitlocker":
			p.DiskEncrypted, p.EncryptionMethod = true, "BitLocker"
			markBenchmarkPassed(dev, "CIS-WIN11-2.3.1", "XTS-AES 256 active")
		case "enable_firewall_all":
			p.FirewallEnabled, p.FirewallProfilesEnabled = true, 3
			markBenchmarkPassed(dev, "CIS-WIN11-9.1", "3/3 profiles active")
		case "enable_defender_realtime":
			p.AVEnabled, p.AVRealtimeProtection, p.AVSignaturesUpToDate = true, true, true
			markBenchmarkPassed(dev, "CIS-WIN11-18.9.47", "Real-time protection on")
		case "enable_defender_asr":
			p.ASREnabled = true
			p.ASRRulesCount = max(p.ASRRulesCount, protocol.ASRBaselineBlockCount())
			markBenchmarkPassed(dev, "CIS-WIN11-18.9", fmt.Sprintf("%d rules in block mode", p.ASRRulesCount))
		case "restrict_office_macros":
			p.OfficeMacrosRestricted = true
			markBenchmarkPassed(dev, "E8-P3-MACRO", "Internet macros blocked")
		case "enable_windows_laps":
			p.WindowsLAPSEnabled = true
			markBenchmarkPassed(dev, "E8-P5-LAPS", "Windows LAPS backing up to Entra ID")
		case "enable_controlled_folder_access":
			p.ControlledFolderAccess = true
			markBenchmarkPassed(dev, "E8-P4-CFA", "Controlled folder access on")
		}
	}
	return e.store.UpsertDevice(ctx, dev, "")
}

func latestCatalogueVersion(wingetID string) string {
	for _, p := range WingetCatalogue() {
		if strings.EqualFold(p.WingetID, wingetID) {
			return p.SampleVersion
		}
	}
	return ""
}

func markBenchmarkPassed(dev *store.Device, checkID, observed string) {
	for i := range dev.Benchmarks {
		if strings.EqualFold(dev.Benchmarks[i].CheckID, checkID) {
			dev.Benchmarks[i].Passed = true
			dev.Benchmarks[i].Observed = observed
		}
	}
}
