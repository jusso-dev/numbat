package protocol

import "time"

const (
	// ProtocolVersion identifies the open wire protocol shared between
	// numbat-agent, numbat-scanner, and numbat-server.
	ProtocolVersion = "1.0"
)

// RolloutRing represents an enterprise Auto-Heal deployment ring.
type RolloutRing string

const (
	RingCanary RolloutRing = "canary"
	RingPilot  RolloutRing = "pilot"
	RingBroad  RolloutRing = "broad"
)

// Valid reports whether r is one of the rollout rings.
func (r RolloutRing) Valid() bool {
	return r == RingCanary || r == RingPilot || r == RingBroad
}

// HealActionType enumerates the allowlisted Auto-Heal operations an agent may execute.
type HealActionType string

const (
	ActionWingetUpgrade HealActionType = "winget_upgrade"
	ActionMSIInstall    HealActionType = "msi_install"
	ActionAppUninstall  HealActionType = "app_uninstall"
	ActionBenchmarkFix  HealActionType = "benchmark_fix"
)

// Task result statuses an agent may report. The server rejects anything else.
const (
	TaskResultSucceeded         = "succeeded"
	TaskResultFailed            = "failed"
	TaskResultDryRun            = "skipped_dry_run"
	TaskResultRejectedReadOnly  = "rejected_readonly"
	TaskResultRejectedSignature = "rejected_signature"
	TaskResultRejectedReplay    = "rejected_replay"
	TaskResultRejectedDevice    = "rejected_device_mismatch"
)

// ValidTaskResultStatus reports whether status is one an agent is allowed to report.
func ValidTaskResultStatus(status string) bool {
	switch status {
	case TaskResultSucceeded, TaskResultFailed, TaskResultDryRun, TaskResultRejectedReadOnly,
		TaskResultRejectedSignature, TaskResultRejectedReplay, TaskResultRejectedDevice:
		return true
	}
	return false
}

// EnrolRequest is sent by numbat-agent on initial registration using a customer-issued enrolment token.
type EnrolRequest struct {
	ProtocolVersion string      `json:"protocol_version"`
	EnrolmentToken  string      `json:"enrolment_token"`
	Hostname        string      `json:"hostname"`
	OS              string      `json:"os"`
	OSVersion       string      `json:"os_version"`
	Arch            string      `json:"arch"`
	SerialNumber    string      `json:"serial_number"`
	AgentVersion    string      `json:"agent_version"`
	AutoHealOptIn   bool        `json:"auto_heal_opt_in"`
	RequestedRing   RolloutRing `json:"requested_ring,omitempty"`
}

// EnrolResponse returns the agent's credential and the server's Ed25519 public key
// used to cryptographically verify every Auto-Heal task manifest.
type EnrolResponse struct {
	ProtocolVersion     string      `json:"protocol_version"`
	DeviceID            string      `json:"device_id"`
	AgentToken          string      `json:"agent_token"`
	SigningPublicKeyB64 string      `json:"signing_public_key_b64"`
	PollIntervalSeconds int         `json:"poll_interval_seconds"`
	AssignedRing        RolloutRing `json:"assigned_ring"`
	AutoHealPermitted   bool        `json:"auto_heal_permitted"`
}

// HeartbeatRequest is a lightweight periodic liveness check from an enrolled agent.
type HeartbeatRequest struct {
	ProtocolVersion string    `json:"protocol_version"`
	DeviceID        string    `json:"device_id"`
	AgentVersion    string    `json:"agent_version"`
	AutoHealOptIn   bool      `json:"auto_heal_opt_in"`
	UptimeSeconds   int64     `json:"uptime_seconds"`
	ObservedAt      time.Time `json:"observed_at"`
}

// EnrolmentStatus tells an agent that the server knows its endpoint, and which key the server signs fixes with.
type EnrolmentStatus struct {
	DeviceID            string                  `json:"device_id"`
	SigningPublicKeyB64 string                  `json:"signing_public_key_b64"`
	KeyEndorsements     []SigningKeyEndorsement `json:"key_endorsements,omitempty"`
}

// HeartbeatResponse instructs the agent whether tasks are queued and conveys active signing key metadata.
type HeartbeatResponse struct {
	Status              string `json:"status"`
	PendingTasks        int    `json:"pending_tasks"`
	SigningPublicKeyB64 string `json:"signing_public_key_b64"`
	KeyRotatedAt        string `json:"key_rotated_at,omitempty"`
	// KeyEndorsements lets an agent prove a rotated key was approved by the key it already trusts.
	KeyEndorsements []SigningKeyEndorsement `json:"key_endorsements,omitempty"`
}

// TelemetrySnapshot is the complete read-only security and inventory payload collected by numbat-agent.
type TelemetrySnapshot struct {
	ProtocolVersion   string           `json:"protocol_version"`
	DeviceID          string           `json:"device_id"`
	CollectedAt       time.Time        `json:"collected_at"`
	Hostname          string           `json:"hostname"`
	FQDN              string           `json:"fqdn,omitempty"`
	OS                string           `json:"os"`
	OSName            string           `json:"os_name"`
	OSVersion         string           `json:"os_version"`
	OSBuild           string           `json:"os_build"`
	Arch              string           `json:"arch"`
	IPAddress         string           `json:"ip_address"`
	InternetFacing    bool             `json:"internet_facing"`
	Criticality       string           `json:"criticality"` // critical, high, standard
	Hardware          HardwareInfo     `json:"hardware"`
	SecurityPosture   SecurityPosture  `json:"security_posture"`
	LocalAdmins       []string         `json:"local_admins"`
	InstalledSoftware []SoftwareItem   `json:"installed_software"`
	BenchmarkResults  []BenchmarkCheck `json:"benchmark_results"`
	AutoHealOptIn     bool             `json:"auto_heal_opt_in"`
	AgentVersion      string           `json:"agent_version"`
	IntuneDeviceID    string           `json:"intune_device_id,omitempty"`
	EntraDeviceID     string           `json:"entra_device_id,omitempty"`
}

// Inventory sections that can fail on their own.
const (
	SectionOS         = "os"
	SectionHardware   = "hardware"
	SectionAntivirus  = "antivirus"
	SectionEncryption = "encryption"
	SectionFirewall   = "firewall"
	SectionHardening  = "hardening"
	SectionLAPS       = "laps"
	SectionOffice     = "office"
	SectionAdmins     = "admins"
	SectionUpdates    = "updates"
	SectionPorts      = "ports"
	SectionIdentity   = "identity"
	SectionSoftware   = "software"
)

// HardwareInfo captures endpoint hardware metadata.
type HardwareInfo struct {
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	SerialNumber string `json:"serial_number"`
	CPU          string `json:"cpu"`
	RAMGB        int    `json:"ram_gb"`
	DiskTotalGB  int    `json:"disk_total_gb"`
	TPMVersion   string `json:"tpm_version"`
	SecureBoot   bool   `json:"secure_boot"`
}

// ListeningService describes a local TCP/UDP service actively listening on an endpoint.
type ListeningService struct {
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	BindAddress string `json:"bind_address"`
	ProcessName string `json:"process_name,omitempty"`
	Exposure    string `json:"exposure"` // all_interfaces, loopback
}

// SecurityPosture captures antivirus, OS patching, encryption, firewall, listening ports, and anti-ransomware signals.
type SecurityPosture struct {
	AVProduct               string `json:"av_product"`
	AVEnabled               bool   `json:"av_enabled"`
	AVRealtimeProtection    bool   `json:"av_realtime_protection"`
	AVSignaturesUpToDate    bool   `json:"av_signatures_up_to_date"`
	AVSignatureVersion      string `json:"av_signature_version,omitempty"`
	OSPatchesPending        int    `json:"os_patches_pending"`
	OSCriticalPending       int    `json:"os_critical_pending"`
	OSLastPatchedAt         string `json:"os_last_patched_at,omitempty"`
	OSSupported             bool   `json:"os_supported"`
	DiskEncrypted           bool   `json:"disk_encrypted"`
	EncryptionMethod        string `json:"encryption_method"` // BitLocker, FileVault, LUKS, None
	FirewallEnabled         bool   `json:"firewall_enabled"`
	FirewallProfilesEnabled int    `json:"firewall_profiles_enabled"`
	ASREnabled              bool   `json:"asr_enabled"`
	ASRRulesCount           int    `json:"asr_rules_count"`
	ControlledFolderAccess  bool   `json:"controlled_folder_access"`
	SMBv1Disabled           bool   `json:"smbv1_disabled"`
	OfficeMacrosRestricted  bool   `json:"office_macros_restricted"`
	WindowsLAPSEnabled      bool   `json:"windows_laps_enabled"`
	// HardeningReported is set when the agent could read the settings below. Without it, a false value
	// means unknown and not off.
	HardeningReported bool     `json:"hardening_reported,omitempty"`
	AppControl        string   `json:"app_control,omitempty"` // enforced, audit or off
	LSAProtection     bool     `json:"lsa_protection,omitempty"`
	CredentialGuard   bool     `json:"credential_guard,omitempty"`
	MemoryIntegrity   bool     `json:"memory_integrity,omitempty"`
	NetFramework35    bool     `json:"net_framework_35,omitempty"`
	PowerShell2       bool     `json:"powershell_2,omitempty"`
	ASRBlockRules     []string `json:"asr_block_rules,omitempty"`
	// FailedSections names the parts of the inventory the agent could not read this time.
	FailedSections []string `json:"failed_sections,omitempty"`
	// WingetProblem is why the agent cannot use Winget, or empty. Without it, apps cannot be updated or removed.
	WingetProblem  string             `json:"winget_problem,omitempty"`
	ListeningPorts []ListeningService `json:"listening_ports,omitempty"`
}

// Reasons that an agent cannot use Winget.
const (
	WingetMissing = "missing" // Windows Server 2022 and earlier do not come with it
	WingetBroken  = "broken"  // it is there, and does not start
)

// SourceOneUser is the install source of an app that is there for one person only. The agent runs as the system, which
// cannot update somebody's own copy.
const SourceOneUser = "registry_user"

// PackageBuild is what a Linux package was built from, which is what security notices name. The version is only given when
// the package has a different one. Module is the Red Hat module stream it came from, if any.
type PackageBuild struct {
	SourceName    string `json:"source_name,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
	Module        string `json:"module,omitempty"`
}

// SupportEnd says that a vendor no longer fixes flaws in some software. SupportEnded is the last day it did. ReplaceWith is
// what to move to, and is empty if the product itself is gone.
type SupportEnd struct {
	SupportEnded string `json:"support_ended,omitempty"`
	ReplaceWith  string `json:"replace_with,omitempty"`
}

// Build returns what the package was built from. It is empty when that is not known.
func (s *SoftwareItem) Build() PackageBuild {
	if s.PackageBuild == nil {
		return PackageBuild{}
	}
	return *s.PackageBuild
}

// Support returns when support ended. It is empty while the software is supported.
func (s *SoftwareItem) Support() SupportEnd {
	if s.SupportEnd == nil {
		return SupportEnd{}
	}
	return *s.SupportEnd
}

// SoftwareItem represents an installed application or package on an endpoint. A large estate has millions of these, so what
// few of them have is behind a pointer. Read it with Build and Support, which cope with there being none.
type SoftwareItem struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Publisher     string `json:"publisher,omitempty"`
	WingetID      string `json:"winget_id,omitempty"`
	InstallSource string `json:"install_source"` // registry, msi, winget, homebrew, dpkg, rpm, app_bundle
	*PackageBuild
	CPE  string `json:"cpe,omitempty"`
	PURL string `json:"purl,omitempty"`
	// EndOfLife and SupportEnd are worked out by the server, not reported by the agent.
	EndOfLife bool `json:"end_of_life,omitempty"`
	*SupportEnd
	// AvailableVersion is the newer version winget offers, when there is one.
	AvailableVersion string `json:"available_version,omitempty"`
}

// BenchmarkCheck captures a local CIS / Essential Eight / ISM configuration check.
type BenchmarkCheck struct {
	CheckID     string `json:"check_id"`
	Title       string `json:"title"`
	Framework   string `json:"framework"` // CIS, EssentialEight, ISM
	Passed      bool   `json:"passed"`
	Observed    string `json:"observed"`
	Expected    string `json:"expected"`
	Remediation string `json:"remediation,omitempty"`
}

// SignedTaskManifest is a cryptographically signed remediation instruction delivered to an agent.
// Agents MUST verify the Ed25519 signature over CanonicalBytes() and confirm ExpiresAt is in the future
// before executing or simulating any task.
type SignedTaskManifest struct {
	ProtocolVersion string         `json:"protocol_version"`
	TaskID          string         `json:"task_id"`
	JobID           string         `json:"job_id"`
	DeviceID        string         `json:"device_id"`
	ActionType      HealActionType `json:"action_type"`
	PackageID       string         `json:"package_id,omitempty"`
	PackageName     string         `json:"package_name,omitempty"`
	// TargetVersion is the oldest acceptable version. The agent installs the newest one available, unless
	// PinVersion asks for exactly this one.
	TargetVersion  string    `json:"target_version,omitempty"`
	PinVersion     bool      `json:"pin_version,omitempty"`
	DownloadURL    string    `json:"download_url,omitempty"`
	ExpectedSHA256 string    `json:"expected_sha256,omitempty"`
	BenchmarkFixID string    `json:"benchmark_fix_id,omitempty"`
	CommandPreview string    `json:"command_preview"`
	DryRun         bool      `json:"dry_run"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	ApprovedBy     string    `json:"approved_by,omitempty"`
	SignatureB64   string    `json:"signature_b64"`
}

// TaskResultRequest reports the execution outcome of a signed Auto-Heal task back to numbat-server.
type TaskResultRequest struct {
	ProtocolVersion string    `json:"protocol_version"`
	TaskID          string    `json:"task_id"`
	JobID           string    `json:"job_id"`
	DeviceID        string    `json:"device_id"`
	Status          string    `json:"status"` // one of the TaskResult constants
	ExitCode        int       `json:"exit_code"`
	Output          string    `json:"output"`
	ErrorMessage    string    `json:"error_message,omitempty"`
	CompletedAt     time.Time `json:"completed_at"`
}

// CollectorScanUpload allows a customer-hosted numbat-scanner collector to push scan findings.
type CollectorScanUpload struct {
	ProtocolVersion string                 `json:"protocol_version"`
	CollectorName   string                 `json:"collector_name"`
	ScanType        string                 `json:"scan_type"` // external, lan, owasp
	Target          string                 `json:"target"`
	StartedAt       time.Time              `json:"started_at"`
	CompletedAt     time.Time              `json:"completed_at"`
	Summary         map[string]any         `json:"summary"`
	Findings        []CollectorScanFinding `json:"findings"`
}

// CollectorScanFinding represents an individual exposure or misconfiguration finding.
type CollectorScanFinding struct {
	Severity    string         `json:"severity"` // critical, high, medium, low, info
	Category    string         `json:"category"` // port, tls, header, dns_email, lan_host, owasp
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Evidence    string         `json:"evidence"`
	Remediation string         `json:"remediation"`
	Host        string         `json:"host,omitempty"`
	Port        int            `json:"port,omitempty"`
	Protocol    string         `json:"protocol,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}
