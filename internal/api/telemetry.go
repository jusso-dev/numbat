package api

import (
	"slices"
	"time"

	"github.com/jusso-dev/numbat/internal/osinfo"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// applySnapshot updates a device from a fresh inventory. Sections the agent could not read keep their last
// known values. Otherwise a failed read would empty the software list, and every vulnerability on the
// endpoint would be marked as fixed.
func applySnapshot(dev *store.Device, snap *protocol.TelemetrySnapshot, now time.Time) {
	next, last := snap.SecurityPosture, dev.SecurityPosture
	if len(snap.InstalledSoftware) == 0 && len(dev.Software) > 0 && !slices.Contains(next.FailedSections, protocol.SectionSoftware) {
		next.FailedSections = append(next.FailedSections, protocol.SectionSoftware)
	}
	failed := func(section string) bool { return slices.Contains(next.FailedSections, section) }

	if !failed(protocol.SectionOS) && snap.OSName != "" {
		dev.OSName, dev.OSVersion, dev.OSBuild = snap.OSName, snap.OSVersion, snap.OSBuild
	}
	if !failed(protocol.SectionHardware) {
		dev.Hardware = snap.Hardware
	}
	if !failed(protocol.SectionSoftware) {
		dev.Software = snap.InstalledSoftware
	}
	if !failed(protocol.SectionAdmins) {
		dev.LocalAdmins = snap.LocalAdmins
	}
	if failed(protocol.SectionAntivirus) {
		next.AVProduct, next.AVEnabled, next.AVRealtimeProtection = last.AVProduct, last.AVEnabled, last.AVRealtimeProtection
		next.AVSignaturesUpToDate, next.AVSignatureVersion = last.AVSignaturesUpToDate, last.AVSignatureVersion
		next.ASREnabled, next.ASRRulesCount, next.ASRBlockRules = last.ASREnabled, last.ASRRulesCount, last.ASRBlockRules
		next.ControlledFolderAccess = last.ControlledFolderAccess
	}
	if failed(protocol.SectionEncryption) {
		next.DiskEncrypted, next.EncryptionMethod = last.DiskEncrypted, last.EncryptionMethod
	}
	if failed(protocol.SectionFirewall) {
		next.FirewallEnabled, next.FirewallProfilesEnabled = last.FirewallEnabled, last.FirewallProfilesEnabled
	}
	if failed(protocol.SectionHardening) {
		next.SMBv1Disabled, next.HardeningReported = last.SMBv1Disabled, last.HardeningReported
		next.AppControl, next.LSAProtection, next.CredentialGuard = last.AppControl, last.LSAProtection, last.CredentialGuard
		next.MemoryIntegrity, next.NetFramework35, next.PowerShell2 = last.MemoryIntegrity, last.NetFramework35, last.PowerShell2
	}
	if failed(protocol.SectionLAPS) || failed(protocol.SectionHardening) {
		next.WindowsLAPSEnabled = last.WindowsLAPSEnabled
	}
	if failed(protocol.SectionOffice) {
		next.OfficeMacrosRestricted = last.OfficeMacrosRestricted
	}
	if failed(protocol.SectionUpdates) {
		next.OSPatchesPending, next.OSCriticalPending, next.OSLastPatchedAt = last.OSPatchesPending, last.OSCriticalPending, last.OSLastPatchedAt
	}
	if failed(protocol.SectionPorts) {
		next.ListeningPorts = last.ListeningPorts
	}

	dev.Hostname, dev.FQDN, dev.OS, dev.Arch, dev.IPAddress = snap.Hostname, snap.FQDN, snap.OS, snap.Arch, snap.IPAddress
	dev.Benchmarks = snap.BenchmarkResults
	dev.AutoHealOptIn = snap.AutoHealOptIn
	dev.AgentVersion = snap.AgentVersion
	dev.LastSeenAt = now
	if snap.IntuneDeviceID != "" {
		dev.IntuneDeviceID = snap.IntuneDeviceID
	}
	if snap.EntraDeviceID != "" {
		dev.EntraDeviceID = snap.EntraDeviceID
	}
	// Support dates live on the server, so an old agent cannot vouch for an operating system.
	next.OSSupported = osinfo.CheckSupport(dev.OSHost(), now).Status != osinfo.Ended
	dev.SecurityPosture = next
}
