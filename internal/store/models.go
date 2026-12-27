package store

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/osinfo"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

// EnrolmentToken represents a scoped token used by Intune or administrators to enrol endpoints.
type EnrolmentToken struct {
	ID            string               `json:"id"`
	Name          string               `json:"name"`
	TokenPrefix   string               `json:"token_prefix"`
	DefaultRing   protocol.RolloutRing `json:"default_ring"`
	AllowAutoHeal bool                 `json:"allow_auto_heal"`
	ExpiresAt     time.Time            `json:"expires_at"`
	CreatedBy     string               `json:"created_by"`
	CreatedAt     time.Time            `json:"created_at"`
	UsesCount     int                  `json:"uses_count"`
	MaxUses       int                  `json:"max_uses"` // 0 is no limit
	Revoked       bool                 `json:"revoked"`
}

// Device represents a managed or discovered endpoint monitored by Numbat.
type Device struct {
	ID                string                    `json:"id"`
	Hostname          string                    `json:"hostname"`
	FQDN              string                    `json:"fqdn"`
	OS                string                    `json:"os"`
	OSName            string                    `json:"os_name"`
	OSVersion         string                    `json:"os_version"`
	OSBuild           string                    `json:"os_build"`
	Arch              string                    `json:"arch"`
	IPAddress         string                    `json:"ip_address"`
	InternetFacing    bool                      `json:"internet_facing"`
	Criticality       string                    `json:"criticality"`
	RolloutRing       protocol.RolloutRing      `json:"rollout_ring"`
	AutoHealOptIn     bool                      `json:"auto_heal_opt_in"`
	AutoHealPermitted bool                      `json:"auto_heal_permitted"`
	AgentVersion      string                    `json:"agent_version"`
	IntuneDeviceID    string                    `json:"intune_device_id,omitempty"`
	EntraDeviceID     string                    `json:"entra_device_id,omitempty"`
	Hardware          protocol.HardwareInfo     `json:"hardware"`
	SecurityPosture   protocol.SecurityPosture  `json:"security_posture"`
	LocalAdmins       []string                  `json:"local_admins"`
	Benchmarks        []protocol.BenchmarkCheck `json:"benchmarks"`
	Tags              []string                  `json:"tags"`
	// Domains are the domains of ASD Essentials that it belongs to. Numbat goes by the kind of system until somebody chooses.
	Domains       []string                `json:"domains"`
	DomainsChosen bool                    `json:"domains_chosen,omitempty"`
	Software      []protocol.SoftwareItem `json:"software,omitempty"`
	OpenVulnCount int                     `json:"open_vuln_count"`
	// Unchecked is why the system could not be checked for vulnerabilities. Then a count of none means nothing.
	Unchecked         string    `json:"unchecked,omitempty"`
	CriticalVulnCount int       `json:"critical_vuln_count"`
	LastSeenAt        time.Time `json:"last_seen_at"`
	CreatedAt         time.Time `json:"created_at"`
}

// HasReported is false between enrolling and the first inventory. Until then nothing is known about the endpoint, which
// is not the same as everything on it being off. Enrolling only gives the kind of system, and an inventory gives its name.
func (d *Device) HasReported() bool {
	return d.OSName != d.OS || d.OSBuild != "" || d.Hardware.CPU != "" || len(d.Software) > 0
}

// IsServer reports whether it runs a server edition. Linux does not say what it is for.
func (d *Device) IsServer() bool {
	return d.OS == "windows" && strings.Contains(strings.ToLower(d.OSName), "server")
}

// usualDomains are what ASD's asset scoping guide says about what Numbat can see: computers that people use, and anything
// that can be reached from the internet. What a server is for, only its owner knows.
func (d *Device) usualDomains() []string {
	out := []string{}
	if d.InternetFacing {
		out = append(out, DomainBoundary)
	}
	if d.OS == "darwin" || d.OS == "windows" && !d.IsServer() {
		out = append(out, DomainUserDevices)
	}
	return out
}

// The two domains that Numbat can recognise.
const (
	DomainBoundary    = "boundary-services"
	DomainUserDevices = "user-devices"
)

// Reasons that a system could not be checked for vulnerabilities.
const (
	UncheckedNoData     = "no_data"     // Numbat covers it, and this server has not downloaded the data
	UncheckedNotCovered = "not_covered" // Numbat has no source of data for it
	UncheckedOldData    = "old_data"    // what this server has for it is from an earlier download than the rest
)

// Knows says whether the endpoint has reported on one part of its set-up, such as protocol.SectionFirewall. Counting
// what nobody could read as "off" would accuse an endpoint of something Numbat has not seen.
func (d *Device) Knows(section string) bool {
	if section == protocol.SectionAntivirus && d.OS == "linux" && (d.SecurityPosture.AVProduct == "" || strings.EqualFold(d.SecurityPosture.AVProduct, "none")) {
		return false // the Linux agent does not look for one
	}
	if section == protocol.SectionLAPS && !d.Knows(protocol.SectionHardening) {
		return false // older agents read it there
	}
	return d.HasReported() && !slices.Contains(d.SecurityPosture.FailedSections, section)
}

// Reported leaves out the endpoints that have enrolled but have not said anything yet.
func Reported(devices []Device) []Device {
	out := make([]Device, 0, len(devices))
	for i := range devices {
		if devices[i].HasReported() {
			out = append(out, devices[i])
		}
	}
	return out
}

// CVEAdvisory represents an entry in Numbat's cached sovereign vulnerability feed.
type CVEAdvisory struct {
	CVEID           string    `json:"cve_id"`
	Title           string    `json:"title"`
	Description     string    `json:"description"`
	ProductKey      string    `json:"product_key"`
	AffectedProduct string    `json:"affected_product"`
	VersionLT       string    `json:"version_lt"`
	FixedVersion    string    `json:"fixed_version"`
	WingetID        string    `json:"winget_id,omitempty"`
	OSFamily        string    `json:"os_family,omitempty"`
	CVSSScore       float64   `json:"cvss_score"`
	CVSSVector      string    `json:"cvss_vector,omitempty"`
	Severity        string    `json:"severity"`
	InKEV           bool      `json:"in_kev"`
	KEVDueDate      string    `json:"kev_due_date,omitempty"`
	EPSSScore       float64   `json:"epss_score"`
	ArtexExploited  bool      `json:"artex_exploited"`
	ArtexContext    string    `json:"artex_context,omitempty"`
	Ransomware      bool      `json:"ransomware,omitempty"`
	Source          string    `json:"source"`
	PublishedAt     string    `json:"published_at"`
	References      []string  `json:"references"`
	UpdatedAt       time.Time `json:"updated_at"`
}

// AffectedVersion is a range of vulnerable versions of one product.
type AffectedVersion struct {
	CVEID, Product, From, Before, Through, Hotpatch, Platform string
}

// OSHost describes the device's operating system for release and support lookups.
func (d *Device) OSHost() osinfo.Host {
	return osinfo.Host{OS: d.OS, Name: d.OSName, Version: d.OSVersion, Build: d.OSBuild}
}

// VulnFinding is one vulnerability on one device, with its risk and the deadline for fixing it.
type VulnFinding struct {
	ID               string    `json:"id"`
	DeviceID         string    `json:"device_id"`
	Hostname         string    `json:"hostname"`
	DeviceOS         string    `json:"device_os,omitempty"`
	RolloutRing      string    `json:"rollout_ring,omitempty"`
	CVEID            string    `json:"cve_id"`
	Title            string    `json:"title,omitempty"`
	SoftwareName     string    `json:"software_name"`
	InstalledVersion string    `json:"installed_version"`
	FixedVersion     string    `json:"fixed_version"`
	WingetID         string    `json:"winget_id,omitempty"`
	CVSSScore        float64   `json:"cvss_score"`
	CVSSVector       string    `json:"cvss_vector,omitempty"`
	EPSSScore        float64   `json:"epss_score"`
	InKEV            bool      `json:"in_kev"`
	ArtexExploited   bool      `json:"artex_exploited"`
	InternetExposed  bool      `json:"internet_exposed"`
	RealRiskScore    float64   `json:"real_risk_score"`
	RiskTier         string    `json:"risk_tier"` // extreme, high, medium, low
	E8Strategy       string    `json:"e8_strategy"`
	SLAWindowHours   int       `json:"sla_window_hours"`
	SLADueAt         time.Time `json:"sla_due_at"`
	SLAStatus        string    `json:"sla_status"` // overdue, due_soon, within_sla, remediated
	Status           string    `json:"status"`     // open, in_remediation, resolved, accepted_risk
	RemediationHint  string    `json:"remediation_hint"`
	FirstDetectedAt  time.Time `json:"first_detected_at"`
	// AlsoFixed counts further CVEs that the same update fixes. They are counted here, not listed.
	AlsoFixed int `json:"also_fixed,omitempty"`
	// UpdateTo is the version that fixes every known CVE in this software, not just this one.
	UpdateTo string `json:"update_to,omitempty"`
	// NewerThan is set instead of UpdateTo when the last version known to be affected is all that has been published.
	NewerThan string `json:"newer_than,omitempty"`
	// PublishedAt is when the CVE was published, or for Microsoft products when the fix was released.
	PublishedAt string    `json:"published_at,omitempty"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// DeadlineText says how long Numbat allows for the fix and whether it is late, such as "48 hours (overdue)".
func (f VulnFinding) DeadlineText() string {
	allowed := fmt.Sprintf("%d hours", f.SLAWindowHours)
	if f.SLAWindowHours > 48 && f.SLAWindowHours%24 == 0 {
		allowed = fmt.Sprintf("%d days", f.SLAWindowHours/24)
	}
	switch f.SLAStatus {
	case "overdue":
		return allowed + " (overdue)"
	case "due_soon":
		return allowed + " (due soon)"
	}
	return allowed
}

// MaintenanceWindow defines allowed remediation hours in a local timezone.
type MaintenanceWindow struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Timezone  string    `json:"timezone"`
	Days      []string  `json:"days"`
	StartHour int       `json:"start_hour"`
	EndHour   int       `json:"end_hour"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

// HealPolicy represents a reusable enterprise Auto-Heal policy template aligned to compliance controls.
type HealPolicy struct {
	ID                  string                  `json:"id"`
	Name                string                  `json:"name"`
	Description         string                  `json:"description"`
	ActionType          protocol.HealActionType `json:"action_type"`
	PackageID           string                  `json:"package_id,omitempty"`
	PackageName         string                  `json:"package_name,omitempty"`
	TargetVersion       string                  `json:"target_version,omitempty"`
	PinVersion          bool                    `json:"pin_version,omitempty"` // exactly that version, and not a newer one
	BenchmarkFixID      string                  `json:"benchmark_fix_id,omitempty"`
	TargetRings         []protocol.RolloutRing  `json:"target_rings"`
	MaintenanceWindowID string                  `json:"maintenance_window_id,omitempty"`
	FailureThresholdPct int                     `json:"failure_threshold_pct"`
	E8Control           string                  `json:"e8_control,omitempty"`
	Enabled             bool                    `json:"enabled"`
	CreatedBy           string                  `json:"created_by"`
	UpdatedAt           time.Time               `json:"updated_at"`
}

// HealJob represents an enterprise-controlled Auto-Heal remediation job with ring rollouts and approval gates.
type HealJob struct {
	ID               string                  `json:"id"`
	Title            string                  `json:"title"`
	ActionType       protocol.HealActionType `json:"action_type"`
	PackageID        string                  `json:"package_id,omitempty"`
	PackageName      string                  `json:"package_name,omitempty"`
	TargetVersion    string                  `json:"target_version,omitempty"`
	PinVersion       bool                    `json:"pin_version,omitempty"`
	DownloadURL      string                  `json:"download_url,omitempty"`
	ExpectedSHA256   string                  `json:"expected_sha256,omitempty"`
	BenchmarkFixID   string                  `json:"benchmark_fix_id,omitempty"`
	CVEID            string                  `json:"cve_id,omitempty"`
	CurrentRing      protocol.RolloutRing    `json:"current_ring"`
	TargetRings      []protocol.RolloutRing  `json:"target_rings"`
	DryRun           bool                    `json:"dry_run"`
	RequiresApproval bool                    `json:"requires_approval"`
	ApprovalStatus   string                  `json:"approval_status"` // pending, approved, rejected, not_required
	RequestedBy      string                  `json:"requested_by"`
	// RequestedByID is the requester's account, which stays the same if their email address changes.
	RequestedByID       string `json:"-"`
	ApprovedBy          string `json:"approved_by,omitempty"`
	ApprovalReason      string `json:"approval_reason,omitempty"`
	ApprovedAt          string `json:"approved_at,omitempty"`
	MaintenanceWindowID string `json:"maintenance_window_id,omitempty"`
	// RespectMaintenanceWindow is false when the requester asked for this to start as soon as it is approved. That is
	// only a wish: it still waits for the window unless the approver releases it.
	RespectMaintenanceWindow bool   `json:"respect_maintenance_window"`
	FailureThresholdPct      int    `json:"failure_threshold_pct"`
	Status                   string `json:"status"` // pending_approval, dry_run_planned, approved_ready, in_progress, ring_completed, completed, nothing_changed, halted, paused, cancelled, rejected
	// WindowOverride records that an approver released this job outside its maintenance window.
	WindowOverride bool `json:"window_override"`
	// FourEyesOverride records that an admin approved their own request with a written reason.
	FourEyesOverride bool `json:"four_eyes_override"`
	// DispatchHold and DispatchOpensAt explain queued work that is waiting. They are worked out on read.
	DispatchHold    string `json:"dispatch_hold,omitempty"`
	DispatchOpensAt string `json:"dispatch_opens_at,omitempty"`
	// PromoteHold says why the next group has to wait. It is worked out on read.
	PromoteHold string `json:"promote_hold,omitempty"`
	// Fingerprint stands for everything about a request that waits for approval. An approver sends it back, so that they
	// approve what they saw. It is worked out on read.
	Fingerprint string     `json:"fingerprint,omitempty"`
	Tasks       []HealTask `json:"tasks,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// HealTask is a per-device signed task within a HealJob.
type HealTask struct {
	ID             string                  `json:"id"`
	JobID          string                  `json:"job_id"`
	DeviceID       string                  `json:"device_id"`
	Hostname       string                  `json:"hostname"`
	Ring           protocol.RolloutRing    `json:"ring"`
	ActionType     protocol.HealActionType `json:"action_type"`
	CommandPreview string                  `json:"command_preview"`
	DryRun         bool                    `json:"dry_run"`
	Status         string                  `json:"status"` // pending_approval, dry_run_ready, queued, paused, dispatched, halted, skipped_readonly, skipped_not_applicable, expired_offline, timed_out, or a protocol.TaskResult status
	ManifestJSON   string                  `json:"manifest_json,omitempty"`
	ExitCode       int                     `json:"exit_code"`
	Output         string                  `json:"output,omitempty"`
	ErrorMessage   string                  `json:"error_message,omitempty"`
	DispatchedAt   string                  `json:"dispatched_at,omitempty"`
	CompletedAt    string                  `json:"completed_at,omitempty"`
	QueuedAt       string                  `json:"queued_at,omitempty"`
	// VerificationStatus is set after an agent reports success: pending until fresh telemetry from the
	// endpoint shows the change took effect (verified) or shows that it did not (not_effective).
	VerificationStatus string `json:"verification_status,omitempty"`
	VerificationDetail string `json:"verification_detail,omitempty"`
	VerifiedAt         string `json:"verified_at,omitempty"`
	// VersionBefore is what the endpoint had when it collected the task, so that "it worked" can be told from "nothing
	// happened". It is empty if the app was not there.
	VersionBefore string `json:"version_before,omitempty"`
	// ApprovalSeal proves that this task was approved the way that it is now. See heal.approvedWork.
	ApprovalSeal string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
}

// ScanRun records an external, internal LAN, or OWASP web app scan.
type ScanRun struct {
	ID            string         `json:"id"`
	ScanType      string         `json:"scan_type"` // external, lan, owasp
	Target        string         `json:"target"`
	CollectorName string         `json:"collector_name"`
	Status        string         `json:"status"`
	StartedAt     time.Time      `json:"started_at"`
	CompletedAt   time.Time      `json:"completed_at"`
	Summary       map[string]any `json:"summary"`
	Findings      []ScanFinding  `json:"findings"`
}

// ScanFinding captures a single finding from an external, LAN, or OWASP scan.
type ScanFinding struct {
	ID          string         `json:"id"`
	ScanRunID   string         `json:"scan_run_id"`
	Severity    string         `json:"severity"`
	Category    string         `json:"category"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Evidence    string         `json:"evidence"`
	Remediation string         `json:"remediation"`
	Host        string         `json:"host,omitempty"`
	Port        int            `json:"port,omitempty"`
	Protocol    string         `json:"protocol,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

// ScanSchedule defines a recurring external, LAN, or OWASP attack surface scan schedule.
type ScanSchedule struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	ScanType      string `json:"scan_type"` // external, lan, owasp
	Target        string `json:"target"`
	IntervalHours int    `json:"interval_hours"`
	Enabled       bool   `json:"enabled"`
	LastRunAt     string `json:"last_run_at,omitempty"`
	NextRunAt     string `json:"next_run_at,omitempty"`
	// LastError says why the last run did not work. It is empty after one that did.
	LastError string    `json:"last_error,omitempty"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// M365SnapshotRecord persists a point-in-time Microsoft 365 / Entra / Intune / Defender sync.
type M365SnapshotRecord struct {
	ID           string    `json:"id"`
	TenantID     string    `json:"tenant_id"`
	TenantName   string    `json:"tenant_name"`
	Mode         string    `json:"mode"`
	SyncedAt     time.Time `json:"synced_at"`
	SnapshotJSON string    `json:"snapshot_json"`
}

// PostureSnapshot captures historical estate posture metrics for executive trend reporting.
type PostureSnapshot struct {
	ID                string    `json:"id"`
	Label             string    `json:"label"`
	RecordedAt        time.Time `json:"recorded_at"`
	ZeroTrustScorePct int       `json:"zero_trust_score_pct"`
	OpenFindings      int       `json:"open_findings"`
	KEVFindings       int       `json:"kev_findings"`
	Overdue48hSLA     int       `json:"overdue_48h_sla"`
	EssentialEightML  string    `json:"essential_eight_ml"`
}

// VulnException records a time-bound, audited vulnerability risk exception with compensating controls.
type VulnException struct {
	ID                  string    `json:"id"`
	CVEID               string    `json:"cve_id"`
	DeviceID            string    `json:"device_id,omitempty"`
	SoftwareName        string    `json:"software_name,omitempty"`
	Reason              string    `json:"reason"`
	CompensatingControl string    `json:"compensating_control"`
	ApprovedBy          string    `json:"approved_by"`
	ExpiresAt           time.Time `json:"expires_at"`
	CreatedAt           time.Time `json:"created_at"`
	Expired             bool      `json:"expired"`
}

// AttackPathScanRecord stores a point-in-time attack path discovery snapshot for drift tracking.
type AttackPathScanRecord struct {
	ID               string    `json:"id"`
	TriggeredBy      string    `json:"triggered_by"`
	Targets          []string  `json:"targets"`
	TotalPaths       int       `json:"total_paths"`
	CriticalPaths    int       `json:"critical_paths"`
	HighPaths        int       `json:"high_paths"`
	ChokePointsCount int       `json:"choke_points_count"`
	ExposureScore    int       `json:"exposure_score"`
	PathIDs          []string  `json:"path_ids"`
	CreatedAt        time.Time `json:"created_at"`
}

// AttackPathProfile stores a reusable 1-click multi-vector Attack Path discovery scan preset.
type AttackPathProfile struct {
	ID               string    `json:"id"`
	Name             string    `json:"name"`
	Description      string    `json:"description"`
	ExternalTarget   string    `json:"external_target"`
	LANCIDR          string    `json:"lan_cidr"`
	OWASPURL         string    `json:"owasp_url"`
	SkipDNS          bool      `json:"skip_dns"`
	SyncM365         bool      `json:"sync_m365"`
	AutoRun          bool      `json:"auto_run"`
	IntervalHours    int       `json:"interval_hours"`
	MaxExposureScore int       `json:"max_exposure_score,omitempty"`
	MaxCriticalPaths int       `json:"max_critical_paths,omitempty"`
	LastRunAt        string    `json:"last_run_at,omitempty"`
	NextRunAt        string    `json:"next_run_at,omitempty"`
	CreatedBy        string    `json:"created_by"`
	CreatedAt        time.Time `json:"created_at"`
}

// AttackPathSuppression records a time-bound, audited acceptance of a specific attack path
// backed by documented compensating controls.
type AttackPathSuppression struct {
	ID                  string    `json:"id"`
	PathID              string    `json:"path_id"`
	PathTitle           string    `json:"path_title,omitempty"`
	Reason              string    `json:"reason"`
	CompensatingControl string    `json:"compensating_control"`
	ApprovedBy          string    `json:"approved_by"`
	ExpiresAt           time.Time `json:"expires_at"`
	CreatedAt           time.Time `json:"created_at"`
	Expired             bool      `json:"expired"`
}

// AttackPathAssignment tracks accountable owner, remediation status, and SLA target for a discovered attack path.
type AttackPathAssignment struct {
	PathID     string    `json:"path_id"`
	OwnerEmail string    `json:"owner_email"`
	Status     string    `json:"status"` // open, investigating, remediating, verified
	DueAt      time.Time `json:"due_at"`
	Notes      string    `json:"notes,omitempty"`
	UpdatedBy  string    `json:"updated_by"`
	UpdatedAt  time.Time `json:"updated_at"`
	Overdue    bool      `json:"overdue"`
}
