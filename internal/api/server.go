package api

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/endpoint"
	"github.com/jusso-dev/numbat/internal/essentials"
	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/osinfo"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

const (
	ServerVersion          = "1.0.0"
	maxAPIRequestBodyBytes = 4 << 20 // 4 MiB hard cap on API request payloads
	maxDatasetUploadBytes  = 64 << 20
)

//go:embed openapi.yaml
var openAPISpec []byte

// StateSyncReporter exposes read-only remote state synchronisation status for the health page.
type StateSyncReporter interface {
	StateSyncStatus() store.StateSyncStatus
}

// Dependencies bundles every domain engine wired into Numbat's HTTP API server.
type Dependencies struct {
	Store        *store.Store
	Audit        *audit.Logger
	Auth         *auth.Service
	Vuln         *vuln.Engine
	Heal         *heal.Engine
	M365         *m365.Connector
	Cloud        *cloud.Connector
	Compliance   *compliance.Engine
	Notify       *notify.Dispatcher
	Tickets      *heal.PSAClient
	WebDir       string
	DownloadsDir string
	// OnlineFeeds is whether vulnerability data is downloaded.
	OnlineFeeds bool
	// BackupDir is where daily copies of the database go, or empty if there are none.
	BackupDir  string
	BackupKeep int
	// ReuseFor is how long slow results are reused while only agents are changing things.
	ReuseFor time.Duration
	// ProxyCount is how many reverse proxies stand between callers and the server.
	ProxyCount int
	// StateSync reports remote state sync status when running on an ephemeral container, or nil when disabled.
	StateSync StateSyncReporter
}

// Server exposes Numbat's sovereign REST API, open agent wire protocol, and React SPA.
type Server struct {
	deps    Dependencies
	mux     *http.ServeMux
	limiter *RateLimiter
	// refusals keeps somebody who is refused again and again from filling the audit log.
	refusals onceIn

	edits          atomic.Int64
	recentPosture  recent[*compliance.PostureSummary]
	recentAnalysis recent[*attackpath.AnalysisResult]
	recentHealth   recent[*vuln.EstateHealth]
	recentUpdates  recent[[]vuln.Update]
}

// NewServer registers all API routes, RBAC checks, rate limiting, and static SPA handlers.
func NewServer(deps Dependencies) *Server {
	s := &Server{
		deps:    deps,
		mux:     http.NewServeMux(),
		limiter: NewRateLimiter(180, 60),
	}
	s.registerRoutes()
	return s
}

// Handler returns the root http.Handler with strict security headers and request size guards applied.
func (s *Server) Handler() http.Handler {
	// Refuses changes requested by a page on another site. Agents and scripts are not browsers, so it leaves them alone.
	sameOrigin := http.NewCrossOriginProtection()
	return behindProxies(s.deps.ProxyCount, securityHeadersMiddleware(sameOrigin.Handler(maxBodyBytesMiddleware(rememberAddress(finishChanges(s.mux))))))
}

func (s *Server) registerRoutes() {
	// Health & auth
	s.mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/openapi.yaml", s.handleOpenAPI)
	s.mux.HandleFunc("GET /api/v1/auth/config", s.handleAuthConfig)
	s.mux.HandleFunc("POST /api/v1/auth/demo-login", s.limiter.Wrap(s.handleDemoLogin))
	s.mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/v1/auth/oidc/login", s.limiter.Wrap(s.handleOIDCLogin))
	s.mux.HandleFunc("GET /api/v1/auth/oidc/callback", s.limiter.Wrap(s.handleOIDCCallback))
	s.mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth("", s.handleAuthMe))
	s.mux.HandleFunc("GET /api/v1/auth/sessions", s.requireAuth(auth.PermSettingsManage, s.handleListSessions))
	s.mux.HandleFunc("DELETE /api/v1/auth/sessions/{id}", s.requireAuth(auth.PermSettingsManage, s.handleEndSession))
	s.mux.HandleFunc("GET /api/v1/auth/tokens", s.requireAuth(auth.PermSettingsManage, s.handleListAPITokens))
	s.mux.HandleFunc("POST /api/v1/auth/tokens", s.requireAuth(auth.PermSettingsManage, s.handleCreateAPIToken))
	s.mux.HandleFunc("DELETE /api/v1/auth/tokens/{id}", s.requireAuth(auth.PermSettingsManage, s.handleRevokeAPIToken))

	// Executive dashboard, Unified Sovereign Search & Attack Path Discovery
	s.mux.HandleFunc("GET /api/v1/dashboard", s.requireAuth(auth.PermDevicesRead, s.handleDashboard))
	s.mux.HandleFunc("GET /api/v1/search", s.requireAuth(auth.PermDevicesRead, s.handleGlobalSearch))
	s.mux.HandleFunc("GET /api/v1/attack-paths", s.requireAuth(auth.PermDevicesRead, s.handleGetAttackPaths))
	s.mux.HandleFunc("GET /api/v1/attack-paths/hosts", s.requireAuth(auth.PermDevicesRead, s.handleAttackPathHosts))
	s.mux.HandleFunc("POST /api/v1/attack-paths/scan", s.requireAuth(auth.PermScansRun, s.handleScanAttackPaths))
	s.mux.HandleFunc("POST /api/v1/attack-paths/simulate", s.requireAuth(auth.PermDevicesRead, s.handleSimulateAttackPaths))
	s.mux.HandleFunc("POST /api/v1/attack-paths/optimize", s.requireAuth(auth.PermDevicesRead, s.handleOptimizeAttackPaths))
	s.mux.HandleFunc("POST /api/v1/attack-paths/plan-remediations", s.requireAuth(auth.PermHealPlan, s.handlePlanAttackPathRemediations))
	s.mux.HandleFunc("POST /api/v1/attack-paths/cab-pack", s.requireAuth(auth.PermReportsExport, s.handleExportCABPack))
	s.mux.HandleFunc("POST /api/v1/attack-paths/work-items", s.requireAuth(auth.PermReportsExport, s.handleExportWorkItemsCSV))
	s.mux.HandleFunc("GET /api/v1/attack-paths/profiles", s.requireAuth(auth.PermDevicesRead, s.handleListAttackPathProfiles))
	s.mux.HandleFunc("POST /api/v1/attack-paths/profiles", s.requireAuth(auth.PermScansRun, s.handleSaveAttackPathProfile))
	s.mux.HandleFunc("DELETE /api/v1/attack-paths/profiles/{id}", s.requireAuth(auth.PermScansRun, s.handleDeleteAttackPathProfile))
	s.mux.HandleFunc("GET /api/v1/attack-paths/suppressions", s.requireAuth(auth.PermDevicesRead, s.handleListAttackPathSuppressions))
	s.mux.HandleFunc("POST /api/v1/attack-paths/suppressions", s.requireAuth(auth.PermRiskAccept, s.handleCreateAttackPathSuppression))
	s.mux.HandleFunc("DELETE /api/v1/attack-paths/suppressions/{id}", s.requireAuth(auth.PermRiskAccept, s.handleDeleteAttackPathSuppression))
	s.mux.HandleFunc("PUT /api/v1/attack-paths/assignments", s.requireAuth(auth.PermDevicesWrite, s.handleUpsertAttackPathAssignment))
	s.mux.HandleFunc("POST /api/v1/attack-paths/assignments/bulk", s.requireAuth(auth.PermDevicesWrite, s.handleBulkUpsertAttackPathAssignments))
	s.mux.HandleFunc("DELETE /api/v1/attack-paths/assignments/{pathId}", s.requireAuth(auth.PermDevicesWrite, s.handleDeleteAttackPathAssignment))
	s.mux.HandleFunc("GET /api/v1/attack-paths/policy", s.requireAuth(auth.PermDevicesRead, s.handleGetAttackPathPolicy))
	s.mux.HandleFunc("PUT /api/v1/attack-paths/policy", s.requireAuth(auth.PermSettingsManage, s.handleUpdateAttackPathPolicy))
	s.mux.HandleFunc("GET /api/v1/attack-paths/export", s.requireAuth(auth.PermReportsExport, s.handleExportAttackPaths))
	s.mux.HandleFunc("GET /api/v1/attack-paths/{pathId}/runbook", s.requireAuth(auth.PermReportsExport, s.handleExportAttackPathRunbook))

	// Devices, inventory & CycloneDX 1.5 SBOM
	s.mux.HandleFunc("GET /api/v1/devices", s.requireAuth(auth.PermDevicesRead, s.handleListDevices))
	s.mux.HandleFunc("POST /api/v1/devices/bulk-update", s.requireAuth(auth.PermDevicesWrite, s.handleBulkUpdateDevices))
	s.mux.HandleFunc("GET /api/v1/devices/{id}", s.requireAuth(auth.PermDevicesRead, s.handleGetDevice))
	s.mux.HandleFunc("GET /api/v1/devices/{id}/sbom", s.requireAuth(auth.PermReportsExport, s.handleExportDeviceSBOM))
	s.mux.HandleFunc("GET /api/v1/devices/{id}/report", s.requireAuth(auth.PermReportsExport, s.handleExportDeviceReport))
	s.mux.HandleFunc("PATCH /api/v1/devices/{id}", s.requireAuth(auth.PermDevicesWrite, s.handleUpdateDevice))
	s.mux.HandleFunc("POST /api/v1/devices/{id}/join-older", s.requireAuth(auth.PermSettingsManage, s.handleJoinOlderRecords))
	s.mux.HandleFunc("DELETE /api/v1/devices/{id}", s.requireAuth(auth.PermSettingsManage, s.handleDeleteDevice))
	s.mux.HandleFunc("GET /api/v1/software", s.requireAuth(auth.PermDevicesRead, s.handleFleetSoftware))
	s.mux.HandleFunc("GET /api/v1/software/sbom", s.requireAuth(auth.PermReportsExport, s.handleExportFleetSBOM))

	// Vulnerabilities, expiring exceptions, exports & feeds
	s.mux.HandleFunc("GET /api/v1/vulns", s.requireAuth(auth.PermVulnsRead, s.handleListVulns))
	s.mux.HandleFunc("GET /api/v1/vulns/updates", s.requireAuth(auth.PermVulnsRead, s.handleListUpdates))
	s.mux.HandleFunc("GET /api/v1/vulns/export", s.requireAuth(auth.PermReportsExport, s.handleExportVulns))
	s.mux.HandleFunc("GET /api/v1/vulns/exceptions", s.requireAuth(auth.PermVulnsRead, s.handleListVulnExceptions))
	s.mux.HandleFunc("POST /api/v1/vulns/exceptions", s.requireAuth(auth.PermRiskAccept, s.handleCreateVulnException))
	s.mux.HandleFunc("DELETE /api/v1/vulns/exceptions/{id}", s.requireAuth(auth.PermRiskAccept, s.handleDeleteVulnException))
	s.mux.HandleFunc("GET /api/v1/vulns/feeds", s.requireAuth(auth.PermVulnsRead, s.handleListFeeds))
	s.mux.HandleFunc("GET /api/v1/vulns/feeds/export", s.requireAuth(auth.PermVulnsRead, s.handleExportFeedBundle))
	s.mux.HandleFunc("POST /api/v1/vulns/feeds/import", s.requireAuth(auth.PermVulnsSync, s.handleImportFeedBundle))
	s.mux.HandleFunc("PUT /api/v1/vulns/dataset", s.requireAuth(auth.PermVulnsSync, s.handleImportDataset))
	s.mux.HandleFunc("POST /api/v1/vulns/advisories", s.requireAuth(auth.PermVulnsSync, s.handleCreateCustomAdvisory))
	s.mux.HandleFunc("POST /api/v1/vulns/sync", s.requireAuth(auth.PermVulnsSync, s.handleSyncFeeds))

	// Auto-Heal remediation, policies, rings, maintenance windows & PSA tickets
	s.mux.HandleFunc("GET /api/v1/heal/catalogues", s.requireAuth(auth.PermHealRead, s.handleHealCatalogues))
	s.mux.HandleFunc("GET /api/v1/heal/policies", s.requireAuth(auth.PermHealRead, s.handleListHealPolicies))
	s.mux.HandleFunc("POST /api/v1/heal/policies", s.requireAuth(auth.PermSettingsManage, s.handleSaveHealPolicy))
	s.mux.HandleFunc("DELETE /api/v1/heal/policies/{id}", s.requireAuth(auth.PermSettingsManage, s.handleDeleteHealPolicy))
	s.mux.HandleFunc("POST /api/v1/heal/policies/{id}/run", s.requireAuth(auth.PermHealPlan, s.handleRunHealPolicy))
	s.mux.HandleFunc("GET /api/v1/heal/jobs", s.requireAuth(auth.PermHealRead, s.handleListHealJobs))
	s.mux.HandleFunc("GET /api/v1/heal/jobs/{id}/evidence", s.requireAuth(auth.PermHealRead, s.handleExportHealJobEvidence))
	s.mux.HandleFunc("POST /api/v1/heal/jobs/preflight", s.requireAuth(auth.PermHealPlan, s.handlePreflightHealJob))
	s.mux.HandleFunc("POST /api/v1/heal/jobs", s.requireAuth(auth.PermHealPlan, s.handleCreateHealJob))
	s.mux.HandleFunc("POST /api/v1/heal/jobs/{id}/approve", s.requireAuth(auth.PermHealApprove, s.handleApproveHealJob))
	s.mux.HandleFunc("POST /api/v1/heal/jobs/{id}/reject", s.requireAuth(auth.PermHealApprove, s.handleRejectHealJob))
	s.mux.HandleFunc("POST /api/v1/heal/jobs/{id}/cancel", s.requireAuth(auth.PermHealExecute, s.handleCancelHealJob))
	s.mux.HandleFunc("POST /api/v1/heal/jobs/{id}/pause", s.requireAuth(auth.PermHealExecute, s.handlePauseHealJob))
	s.mux.HandleFunc("POST /api/v1/heal/jobs/{id}/resume", s.requireAuth(auth.PermHealExecute, s.handleResumeHealJob))
	s.mux.HandleFunc("POST /api/v1/heal/jobs/{id}/retry-failed", s.requireAuth(auth.PermHealExecute, s.handleRetryFailedHealTasks))
	s.mux.HandleFunc("POST /api/v1/heal/jobs/{id}/promote", s.requireAuth(auth.PermHealExecute, s.handlePromoteHealRing))
	s.mux.HandleFunc("POST /api/v1/heal/jobs/{id}/promote-without-proof", s.requireAuth(auth.PermHealApprove, s.handlePromoteWithoutProof))
	s.mux.HandleFunc("POST /api/v1/heal/jobs/{id}/simulate-ring", s.requireAuth(auth.PermHealExecute, s.handleSimulateHealRing))
	s.mux.HandleFunc("GET /api/v1/heal/windows", s.requireAuth(auth.PermHealRead, s.handleListMaintenanceWindows))
	s.mux.HandleFunc("POST /api/v1/heal/windows", s.requireAuth(auth.PermSettingsManage, s.handleSaveMaintenanceWindow))
	s.mux.HandleFunc("DELETE /api/v1/heal/windows/{id}", s.requireAuth(auth.PermSettingsManage, s.handleDeleteMaintenanceWindow))
	s.mux.HandleFunc("GET /api/v1/heal/psa", s.requireAuth(auth.PermHealRead, s.handleGetPSA))
	s.mux.HandleFunc("POST /api/v1/heal/psa", s.requireAuth(auth.PermSettingsManage, s.handleSavePSAConfig))
	s.mux.HandleFunc("DELETE /api/v1/heal/psa/{id}", s.requireAuth(auth.PermSettingsManage, s.handleDeletePSAConfig))
	s.mux.HandleFunc("POST /api/v1/heal/psa/tickets/{id}/retry", s.requireAuth(auth.PermSettingsManage, s.handleRetryTicket))
	s.mux.HandleFunc("POST /api/v1/heal/psa/test", s.requireAuth(auth.PermSettingsManage, s.handleTestPSA))

	// Attack surface scanners (External, LAN, OWASP, Schedules & Collector Upload)
	s.mux.HandleFunc("GET /api/v1/scans", s.requireAuth(auth.PermScansRead, s.handleListScans))
	s.mux.HandleFunc("DELETE /api/v1/scans", s.requireAuth(auth.PermScansRun, s.handleForgetScans))
	s.mux.HandleFunc("GET /api/v1/scans/schedules", s.requireAuth(auth.PermScansRead, s.handleListScanSchedules))
	s.mux.HandleFunc("POST /api/v1/scans/schedules", s.requireAuth(auth.PermScansRun, s.handleSaveScanSchedule))
	s.mux.HandleFunc("POST /api/v1/scans/schedules/{id}/run-now", s.requireAuth(auth.PermScansRun, s.handleRunScanScheduleNow))
	s.mux.HandleFunc("DELETE /api/v1/scans/schedules/{id}", s.requireAuth(auth.PermScansRun, s.handleDeleteScanSchedule))
	s.mux.HandleFunc("POST /api/v1/scans/external", s.requireAuth(auth.PermScansRun, s.handleRunExternalScan))
	s.mux.HandleFunc("POST /api/v1/scans/lan", s.requireAuth(auth.PermScansRun, s.handleRunLANScan))
	s.mux.HandleFunc("POST /api/v1/scans/owasp", s.requireAuth(auth.PermScansRun, s.handleRunOWASPScan))
	s.mux.HandleFunc("POST /api/v1/scans/upload", s.requireAuth(auth.PermScansUpload, s.handleUploadCollectorScan))

	// Microsoft 365, Entra ID, Intune & Defender Hub
	s.mux.HandleFunc("GET /api/v1/cloud", s.requireAuth(auth.PermM365Read, s.handleGetCloud))
	s.mux.HandleFunc("POST /api/v1/cloud/sync", s.requireAuth(auth.PermM365Sync, s.handleSyncCloud))
	s.mux.HandleFunc("GET /api/v1/m365", s.requireAuth(auth.PermM365Read, s.handleGetM365))
	s.mux.HandleFunc("GET /api/v1/m365/ca-templates", s.requireAuth(auth.PermM365Read, s.handleGetM365CATemplates))
	s.mux.HandleFunc("POST /api/v1/m365/sync", s.requireAuth(auth.PermM365Sync, s.handleSyncM365))

	// Compliance & Ultimate Cyber Reports
	s.mux.HandleFunc("GET /api/v1/compliance", s.requireAuth(auth.PermReportsExport, s.handleGetCompliance))
	s.mux.HandleFunc("GET /api/v1/compliance/export", s.requireAuth(auth.PermReportsExport, s.handleExportComplianceCSV))
	s.mux.HandleFunc("GET /api/v1/compliance/attestations", s.requireAuth(auth.PermReportsExport, s.handleListAttestations))
	s.mux.HandleFunc("POST /api/v1/compliance/attestations", s.requireAuth(auth.PermComplianceAttest, s.handleCreateAttestations))
	s.mux.HandleFunc("GET /api/v1/compliance/essentials", s.requireAuth(auth.PermReportsExport, s.handleGetEssentials))
	s.mux.HandleFunc("POST /api/v1/compliance/essentials/ratings", s.requireAuth(auth.PermComplianceAttest, s.handleRateEssentials))
	s.mux.HandleFunc("GET /api/v1/compliance/kql", s.requireAuth(auth.PermReportsExport, s.handleGetKQLPack))
	s.mux.HandleFunc("POST /api/v1/reports", s.requireAuth(auth.PermReportsExport, s.handleReport))
	s.mux.HandleFunc("POST /api/v1/reports/evidence-pack", s.requireAuth(auth.PermAuditRead, s.handleEvidencePack))

	// Intune 1-click packager & enrolment tokens
	s.mux.HandleFunc("GET /api/v1/intune/tokens", s.requireAuth(auth.PermIntunePackage, s.handleListEnrolmentTokens))
	s.mux.HandleFunc("POST /api/v1/intune/tokens", s.requireAuth(auth.PermIntunePackage, s.handleCreateEnrolmentToken))
	s.mux.HandleFunc("POST /api/v1/intune/tokens/{id}/revoke", s.requireAuth(auth.PermIntunePackage, s.handleRevokeEnrolmentToken))
	s.mux.HandleFunc("POST /api/v1/intune/bundle", s.requireAuth(auth.PermIntunePackage, s.handleAgentPackage))
	s.mux.HandleFunc("GET /api/v1/intune/proactive-remediations", s.requireAuth(auth.PermIntunePackage, s.handleListProactiveRemediations))
	s.mux.HandleFunc("GET /api/v1/intune/binaries", s.requireAuth(auth.PermDevicesRead, s.handleListIntuneBinaries))

	// Tamper-evident audit trail
	s.mux.HandleFunc("GET /api/v1/audit", s.requireAuth(auth.PermAuditRead, s.handleListAudit))
	s.mux.HandleFunc("POST /api/v1/audit/verify", s.requireAuth(auth.PermAuditRead, s.handleVerifyAudit))
	s.mux.HandleFunc("GET /api/v1/audit/files/{sha256}", s.requireAuth(auth.PermAuditRead, s.handleCheckFile))
	s.mux.HandleFunc("GET /api/v1/audit/export", s.requireAuth(auth.PermAuditRead, s.handleExportAudit))

	// Settings, Observability & Alerting
	s.mux.HandleFunc("GET /api/v1/metrics", s.requireAuth(auth.PermDevicesRead, s.handleMetrics))
	s.mux.HandleFunc("GET /api/v1/settings", s.requireAuth(auth.PermDevicesRead, s.handleGetSettings))
	s.mux.HandleFunc("GET /api/v1/settings/health", s.requireAuth(auth.PermAuditRead, s.handleHealthChecks))
	s.mux.HandleFunc("GET /api/v1/settings/database-backups", s.requireAuth(auth.PermSettingsManage, s.handleListBackups))
	s.mux.HandleFunc("POST /api/v1/settings/database-backups", s.requireAuth(auth.PermSettingsManage, s.handleMakeBackup))
	s.mux.HandleFunc("POST /api/v1/settings/copy", s.requireAuth(auth.PermSettingsManage, s.handleExportSettings))
	s.mux.HandleFunc("POST /api/v1/settings/compare", s.requireAuth(auth.PermSettingsManage, s.handleCompareSettings))
	s.mux.HandleFunc("POST /api/v1/settings/rotate-signing-key", s.requireAuth(auth.PermSettingsManage, s.handleRotateSigningKey))
	s.mux.HandleFunc("GET /api/v1/alerts", s.requireAuth(auth.PermAuditRead, s.handleListAlerts))
	s.mux.HandleFunc("GET /api/v1/alerts/preview", s.requireAuth(auth.PermAuditRead, s.handlePreviewAlertPayload))
	s.mux.HandleFunc("POST /api/v1/alerts/channels", s.requireAuth(auth.PermSettingsManage, s.handleSaveAlertChannel))
	s.mux.HandleFunc("DELETE /api/v1/alerts/channels/{id}", s.requireAuth(auth.PermSettingsManage, s.handleDeleteAlertChannel))
	s.mux.HandleFunc("POST /api/v1/alerts/events/{id}/retry", s.requireAuth(auth.PermSettingsManage, s.handleRetryAlert))
	s.mux.HandleFunc("POST /api/v1/alerts/test", s.requireAuth(auth.PermSettingsManage, s.handleTestAlert))

	// Open-protocol endpoint agent routes
	s.mux.HandleFunc("POST /api/v1/agent/enrol", s.limiter.Wrap(s.handleAgentEnrol))
	s.mux.HandleFunc("GET /api/v1/agent/enrolment", s.handleAgentEnrolment)
	s.mux.HandleFunc("POST /api/v1/agent/heartbeat", s.handleAgentHeartbeat)
	s.mux.HandleFunc("POST /api/v1/agent/telemetry", s.handleAgentTelemetry)
	s.mux.HandleFunc("GET /api/v1/agent/tasks", s.handleAgentPollTasks)
	s.mux.HandleFunc("POST /api/v1/agent/tasks/{id}/result", s.handleAgentTaskResult)

	// Sovereign in-tenant agent binary downloads (strict allowlist)
	s.mux.HandleFunc("GET /downloads/{filename}", s.handleDownloadAgentBinary)

	// Static React SPA fallback
	s.mux.HandleFunc("/", s.handleSPA)
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		} else {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		}
		next.ServeHTTP(w, r)
	})
}

// finishChanges lets a change run to its end, even if whoever asked for it hangs up halfway. Otherwise part of it could be
// saved, with nobody told and nothing in the audit log.
func finishChanges(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			r = r.WithContext(context.WithoutCancel(r.Context()))
		}
		next.ServeHTTP(w, r)
	})
}

// statusWriter remembers how a request was answered.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func maxBodyBytesMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") && r.Body != nil {
			limit := int64(maxAPIRequestBodyBytes)
			if r.Method == http.MethodPut && r.URL.Path == "/api/v1/vulns/dataset" {
				limit = maxDatasetUploadBytes
			}
			if r.ContentLength > limit {
				writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request body exceeds the %d MiB limit", limit>>20))
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

// weighty lists what a sign-in must be recent for: whatever changes endpoints, lets one in, hides a risk, or says that
// something is fine. Somebody who has lost their role since they signed in must not be able to.
var weighty = map[auth.Permission]bool{
	auth.PermHealApprove: true, auth.PermHealExecute: true, auth.PermSettingsManage: true, auth.PermIntunePackage: true,
	auth.PermDevicesWrite: true, auth.PermRiskAccept: true, auth.PermComplianceAttest: true,
}

// brakes only stop something, or take access away. They have to work when Entra ID does not.
var brakes = map[string]bool{
	"POST /api/v1/heal/jobs/{id}/cancel": true, "POST /api/v1/heal/jobs/{id}/pause": true, "POST /api/v1/heal/jobs/{id}/reject": true,
	"DELETE /api/v1/auth/sessions/{id}": true, "DELETE /api/v1/auth/tokens/{id}": true, "POST /api/v1/intune/tokens/{id}/revoke": true,
}

func (s *Server) requireAuth(perm auth.Permission, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		principal, err := s.deps.Auth.AuthenticateRequest(r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if perm != "" && !auth.HasPermission(principal.Role, perm) {
			// Looking at a page someone cannot use is not worth an entry. Trying to change something is, and so is
			// trying to read who did what, or the settings.
			looking := r.Method == http.MethodGet || r.Method == http.MethodHead
			if !looking || (perm == auth.PermAuditRead || perm == auth.PermSettingsManage) && s.refusals.first(principal.ID+" "+string(perm)) {
				_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
					ActorID: principal.ID, ActorEmail: principal.Email, ActorRole: string(principal.Role), Action: "auth.permission_denied",
					ResourceType: "permission", ResourceID: string(perm), Outcome: "denied", Details: map[string]any{"request": r.Method + " " + r.URL.Path},
				})
			}
			writeError(w, http.StatusForbidden, fmt.Sprintf("role %q lacks required permission %q", principal.Role, perm))
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && weighty[perm] && !brakes[r.Pattern] && s.deps.Auth.MustConfirm(principal) {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error": "you signed in too long ago to do this, so confirm your sign-in first", "code": "confirm_sign_in", "status": http.StatusForbidden,
			})
			return
		}
		ctx := auth.WithPrincipal(r.Context(), principal)
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			s.trackEdits(next)(w, r.WithContext(ctx))
			return
		}
		ctx, entries := audit.WithTally(ctx)
		answer := &statusWriter{ResponseWriter: w}
		crashed := true
		defer func() {
			if (crashed || answer.status >= 500) && entries.Load() == 0 {
				// Part of it may have been saved before it went wrong.
				_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
					ActorID: principal.ID, ActorEmail: principal.Email, ActorRole: string(principal.Role), Action: "request.failed", ResourceType: "request",
					ResourceID: r.Method + " " + r.URL.Path, Outcome: "failure", Details: map[string]any{"status": answer.status, "crashed": crashed},
				})
			}
		}()
		s.trackEdits(next)(answer, r.WithContext(ctx))
		crashed = false
	}
}

// handleHealth answers load balancers and agents. Anyone can call it, so it says nothing about the
// organisation and does no real work.
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if _, _, err := s.deps.Store.GetSetting(r.Context(), "organisation_name"); err != nil {
		writeError(w, http.StatusServiceUnavailable, "the database is not available")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "ok",
		"service":          "numbat-server",
		"version":          ServerVersion,
		"protocol_version": protocol.ProtocolVersion,
		"timestamp":        time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleAuthConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.deps.Auth.ConfigSummary())
}

func (s *Server) handleDemoLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Identifier string `json:"identifier"`
	}
	if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	p, err := s.deps.Auth.DemoPrincipal(body.Identifier)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	tok, err := s.deps.Auth.StartSession(r.Context(), *p, clientIP(r), r.UserAgent())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sign-in failed")
		return
	}
	s.deps.Auth.SetSessionCookie(w, tok)
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "auth.demo_login",
		ResourceType: "session",
		ResourceID:   p.ID,
		Outcome:      "success",
		IPAddress:    clientIP(r),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"principal": p,
		"token":     tok,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if p, err := s.deps.Auth.AuthenticateRequest(r); err == nil && p.SessionID != "" {
		if _, err := s.deps.Store.EndSession(r.Context(), p.SessionID); err != nil {
			writeError(w, http.StatusInternalServerError, "sign-out failed")
			return
		}
		_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
			ActorID:      p.ID,
			ActorEmail:   p.Email,
			ActorRole:    string(p.Role),
			Action:       "auth.logout",
			ResourceType: "session",
			ResourceID:   p.ID,
			Outcome:      "success",
			IPAddress:    clientIP(r),
		})
	}
	s.deps.Auth.ClearSessionCookie(w)
	writeJSON(w, http.StatusOK, map[string]string{"status": "signed_out"})
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	oidc := s.deps.Auth.OIDCClient()
	if oidc == nil {
		writeError(w, http.StatusNotImplemented, "Entra ID OIDC SSO is not configured on this instance")
		return
	}
	start := oidc.StartAuthURL
	if r.URL.Query().Get("confirm") == "true" {
		if p, err := s.deps.Auth.AuthenticateRequest(r); err == nil {
			start = func() (string, string, error) { return oidc.StartConfirmURL(p) }
		}
	}
	authURL, state, err := start()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "sign-in could not start")
		return
	}
	s.deps.Auth.RememberSignIn(w, state)
	http.Redirect(w, r, authURL, http.StatusFound)
}

// handleOIDCCallback finishes a sign-in. The person is looking at a browser, so failures go back to the
// sign-in page with a reason it can explain, and the detail goes to the server's log.
func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	oidc := s.deps.Auth.OIDCClient()
	if oidc == nil {
		writeError(w, http.StatusNotImplemented, "Entra ID OIDC SSO is not configured")
		return
	}
	q := r.URL.Query()
	// Somebody who confirms their sign-in does so in a small window, which tells the page what happened.
	confirms, answer := oidc.Confirms(q.Get("state")), "signin"
	if confirms != "" {
		answer = "confirmed"
	}
	goBack := func(reason string) { http.Redirect(w, r, "/?"+answer+"="+reason, http.StatusFound) }
	if !s.deps.Auth.StartedSignIn(w, r, q.Get("state")) {
		goBack("expired")
		return
	}
	if q.Get("code") == "" {
		log.Printf("Entra ID sign-in: %q: %.300q", q.Get("error"), q.Get("error_description"))
		goBack("cancelled")
		return
	}
	p, err := oidc.ExchangeCode(r.Context(), q.Get("state"), q.Get("code"))
	switch {
	case errors.Is(err, auth.ErrNoAccess), errors.Is(err, auth.ErrTooManyGroups):
		_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
			ActorID: p.ID, ActorEmail: p.Email, ActorRole: "none", Action: "auth.entra_oidc_login", ResourceType: "session",
			ResourceID: p.ID, Outcome: "denied", IPAddress: clientIP(r), Details: map[string]any{"tenant_id": p.TenantID, "reason": err.Error()},
		})
		// Entra ID has just said that they have no role any more, so what they opened before ends too.
		if _, err := s.deps.Store.EndSessionsOf(r.Context(), p.ID); err != nil {
			log.Printf("Entra ID sign-in: end the sessions of somebody without access: %v", err)
		}
		if errors.Is(err, auth.ErrTooManyGroups) {
			goBack("too_many_groups")
		} else {
			goBack("no_access")
		}
		return
	case errors.Is(err, auth.ErrSignInExpired):
		goBack("expired")
		return
	case err != nil:
		log.Printf("Entra ID sign-in: %v", err)
		goBack("failed")
		return
	}
	if confirms != "" && p.ID != confirms {
		goBack("different")
		return
	}
	before, beforeErr := s.deps.Auth.AuthenticateRequest(r)
	tok, err := s.deps.Auth.StartSession(r.Context(), *p, clientIP(r), r.UserAgent())
	if err != nil {
		log.Printf("Entra ID sign-in: %v", err)
		goBack("failed")
		return
	}
	if beforeErr == nil && before.SessionID != "" { // this browser has a new one now, perhaps with another role
		if _, err := s.deps.Store.EndSession(r.Context(), before.SessionID); err != nil {
			log.Printf("Entra ID sign-in: end the earlier session: %v", err)
		}
	}
	s.deps.Auth.SetSessionCookie(w, tok)
	_, _ = s.deps.Audit.Record(r.Context(), audit.RecordInput{
		ActorID: p.ID, ActorEmail: p.Email, ActorRole: string(p.Role), Action: "auth.entra_oidc_login", ResourceType: "session",
		ResourceID: p.ID, Outcome: "success", IPAddress: clientIP(r), Details: map[string]any{"tenant_id": p.TenantID, "confirmed": confirms != ""},
	})
	if confirms != "" {
		goBack("ok")
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.PrincipalFromContext(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"principal": p})
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	includeSW := r.URL.Query().Get("include_software") == "true"
	devices, err := s.deps.Store.ListDevices(r.Context(), includeSW)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	type view struct {
		*store.Device
		Problems []endpoint.Problem `json:"problems"`
	}
	now := time.Now().UTC()
	views := make([]view, len(devices))
	for i := range devices {
		views[i] = view{&devices[i], endpoint.Problems(&devices[i], now)}
		if len(endpoint.EnrolledBefore(&devices[i], devices)) > 0 {
			again := endpoint.Problem{ID: "enrolled-again", Text: "It enrolled again, and its older record is still here"}
			views[i].Problems = append([]endpoint.Problem{again}, views[i].Problems...)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": views})
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	dev, err := s.deps.Store.GetDevice(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	updates, err := s.deps.Vuln.UpdatesFor(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "its vulnerabilities could not be read")
		return
	}
	for i := range updates {
		if u := &updates[i]; dev.OS == "windows" && (u.Kind == vuln.KindApplication || u.Kind == vuln.KindRemove) {
			u.ByHand = heal.CannotChange(dev, u.WingetID, u.InstalledName)
		}
	}
	jobs, err := s.deps.Store.ListHealJobs(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "its fixes could not be read")
		return
	}
	all, err := s.deps.Store.ListDevices(r.Context(), false)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the other endpoints could not be read")
		return
	}
	type record struct {
		ID         string    `json:"id"`
		Hostname   string    `json:"hostname"`
		LastSeenAt time.Time `json:"last_seen_at"`
	}
	older := []record{}
	for _, o := range endpoint.EnrolledBefore(dev, all) {
		older = append(older, record{o.ID, o.Hostname, o.LastSeenAt})
	}
	now := time.Now().UTC()
	problems := endpoint.Problems(dev, now)
	for i := range problems {
		if p := &problems[i]; p.FixID != "" {
			if p.ByHand = heal.CannotSet(p.FixID, dev); p.ByHand != "" {
				p.FixID = ""
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"older_records": older,
		"device":        dev,
		"problems":      problems,
		"updates":       withFixes(updates, jobs, id),
		"os_support":    osinfo.CheckSupport(dev.OSHost(), now),
		// How to install every update on a Linux endpoint.
		"update_command": vuln.UpdateCommand(dev),
	})
}

func (s *Server) handleExportDeviceReport(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, err := s.deps.Store.GetDevice(ctx, r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	updates, err := s.deps.Vuln.UpdatesFor(ctx, dev.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "its vulnerabilities could not be read")
		return
	}
	analysis, err := s.analysis(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "its attack paths could not be worked out")
		return
	}
	orgName, _, _ := s.deps.Store.GetSetting(ctx, "organisation_name")
	p, _ := auth.PrincipalFromContext(ctx)
	now := time.Now().UTC()
	doc, err := endpoint.Report{
		OrganisationName: orgName, PreparedBy: p.Email, At: now, Device: dev,
		Problems: endpoint.Problems(dev, now), Updates: updates, Paths: analysis.Through(dev),
	}.HTML()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "the report could not be made")
		return
	}
	s.sendExport(w, r, "numbat-"+fileSafe(dev.Hostname)+".html", "text/html; charset=utf-8", "device.report.exported",
		map[string]any{"device_id": dev.ID, "hostname": dev.Hostname}, doc)
}

// fileSafe keeps only what every system allows in a file name.
func fileSafe(name string) string {
	safe := strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') {
			return r
		}
		return '-'
	}, strings.ToLower(name))
	if strings.Trim(safe, "-") == "" {
		return "endpoint"
	}
	return safe
}

func (s *Server) handleUpdateDevice(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var body struct {
		RolloutRing       protocol.RolloutRing `json:"rollout_ring"`
		AutoHealPermitted *bool                `json:"auto_heal_permitted"`
		InternetFacing    *bool                `json:"internet_facing"`
		Criticality       string               `json:"criticality"`
		Tags              *[]string            `json:"tags"`
		Domains           *[]string            `json:"domains"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid device update payload")
		return
	}
	if body.RolloutRing != "" && !body.RolloutRing.Valid() {
		writeError(w, http.StatusBadRequest, "rollout_ring must be canary, pilot, or broad")
		return
	}
	if body.Domains != nil {
		domains, err := essentials.Current().EndpointDomains(*body.Domains)
		if err != nil {
			writeRefusal(w, err)
			return
		}
		body.Domains = &domains
	}
	if err := s.deps.Store.UpdateDeviceSettings(r.Context(), id, body.RolloutRing, body.AutoHealPermitted, body.InternetFacing, body.Criticality, body.Tags); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	if body.Domains != nil {
		if err := s.deps.Store.SetDeviceDomains(r.Context(), id, *body.Domains); err != nil {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
	}
	_, _ = s.deps.Vuln.EvaluateDevice(r.Context(), id)
	dev, err := s.deps.Store.GetDevice(r.Context(), id)
	if err != nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	changed := map[string]any{"hostname": dev.Hostname}
	if body.RolloutRing != "" {
		changed["rollout_ring"] = body.RolloutRing
	}
	if body.AutoHealPermitted != nil {
		changed["auto_heal_permitted"] = *body.AutoHealPermitted
	}
	if body.InternetFacing != nil {
		changed["internet_facing"] = *body.InternetFacing
	}
	if body.Criticality != "" {
		changed["criticality"] = body.Criticality
	}
	if body.Tags != nil {
		changed["tags"] = *body.Tags
	}
	if body.Domains != nil {
		changed["asd_essentials_domains"] = *body.Domains
	}
	s.recordAccess(r, "device.settings.updated", "device", id, changed)
	writeJSON(w, http.StatusOK, map[string]any{"device": dev})
}

func (s *Server) handleBulkUpdateDevices(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DeviceIDs         []string             `json:"device_ids"`
		RolloutRing       protocol.RolloutRing `json:"rollout_ring"`
		AutoHealPermitted *bool                `json:"auto_heal_permitted"`
		AddTag            string               `json:"add_tag"`
		RemoveTag         string               `json:"remove_tag"`
		AddDomain         string               `json:"add_domain"`
		RemoveDomain      string               `json:"remove_domain"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid bulk device update payload")
		return
	}
	if len(body.DeviceIDs) == 0 || len(body.DeviceIDs) > 200 {
		writeError(w, http.StatusBadRequest, "device_ids must contain between 1 and 200 endpoints")
		return
	}
	if body.RolloutRing != "" && !body.RolloutRing.Valid() {
		writeError(w, http.StatusBadRequest, "rollout_ring must be canary, pilot, or broad")
		return
	}
	addTag := strings.ToLower(strings.TrimSpace(body.AddTag))
	removeTag := strings.ToLower(strings.TrimSpace(body.RemoveTag))
	for _, domain := range []string{body.AddDomain, body.RemoveDomain} {
		if domain == "" {
			continue
		}
		if _, err := essentials.Current().EndpointDomains([]string{domain}); err != nil {
			writeRefusal(w, err)
			return
		}
	}
	if body.RolloutRing == "" && body.AutoHealPermitted == nil && addTag == "" && removeTag == "" && body.AddDomain == "" && body.RemoveDomain == "" {
		writeError(w, http.StatusBadRequest, "provide at least one field to update (rollout_ring, auto_heal_permitted, add_tag, remove_tag, add_domain or remove_domain)")
		return
	}

	ctx := r.Context()
	seen := map[string]bool{}
	updatedIDs := make([]string, 0, len(body.DeviceIDs))
	notFoundIDs := []string{}

	for _, rawID := range body.DeviceIDs {
		id := strings.TrimSpace(rawID)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		dev, err := s.deps.Store.GetDevice(ctx, id)
		if err != nil {
			notFoundIDs = append(notFoundIDs, id)
			continue
		}
		var nextTags *[]string
		if addTag != "" || removeTag != "" {
			merged := make([]string, 0, len(dev.Tags)+1)
			hasAdd := false
			for _, t := range dev.Tags {
				clean := strings.ToLower(strings.TrimSpace(t))
				if clean == "" || (removeTag != "" && clean == removeTag) {
					continue
				}
				if addTag != "" && clean == addTag {
					hasAdd = true
				}
				merged = append(merged, clean)
			}
			if addTag != "" && !hasAdd {
				merged = append(merged, addTag)
			}
			nextTags = &merged
		}
		if err := s.deps.Store.UpdateDeviceSettings(ctx, id, body.RolloutRing, body.AutoHealPermitted, nil, "", nextTags); err != nil {
			notFoundIDs = append(notFoundIDs, id)
			continue
		}
		if body.AddDomain != "" || body.RemoveDomain != "" {
			domains := slices.DeleteFunc(append(slices.Clone(dev.Domains), body.AddDomain), func(d string) bool { return d == "" || d == body.RemoveDomain })
			domains, err := essentials.Current().EndpointDomains(domains)
			if err == nil {
				err = s.deps.Store.SetDeviceDomains(ctx, id, domains)
			}
			if err != nil {
				notFoundIDs = append(notFoundIDs, id)
				continue
			}
		}
		updatedIDs = append(updatedIDs, id)
	}

	p, _ := auth.PrincipalFromContext(ctx)
	_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
		ActorID:      p.ID,
		ActorEmail:   p.Email,
		ActorRole:    string(p.Role),
		Action:       "devices.bulk_updated",
		ResourceType: "device",
		ResourceID:   fmt.Sprintf("bulk:%d", len(updatedIDs)),
		Outcome:      "success",
		IPAddress:    clientIP(r),
		Details: map[string]any{
			"updated_count":       len(updatedIDs),
			"updated_ids":         updatedIDs,
			"not_found_ids":       notFoundIDs,
			"rollout_ring":        body.RolloutRing,
			"auto_heal_permitted": body.AutoHealPermitted,
			"add_tag":             addTag,
			"remove_tag":          removeTag,
			"add_domain":          body.AddDomain,
			"remove_domain":       body.RemoveDomain,
		},
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"updated":       len(updatedIDs),
		"updated_ids":   updatedIDs,
		"not_found_ids": notFoundIDs,
	})
}

// handleListVulns returns one page of findings, and how many match in total.
// findingFilter reads which vulnerabilities to include. The list and the export use the same one.
func (s *Server) findingFilter(r *http.Request) (store.FindingFilter, error) {
	q := r.URL.Query()
	f := store.FindingFilter{DeviceID: q.Get("device_id"), RiskTier: q.Get("risk_tier"), Status: q.Get("status"), KEVOnly: q.Get("kev_only") == "true", Text: q.Get("q")}
	if q.Get("on_attack_path") == "true" {
		analysis, err := s.analysis(r.Context())
		if err != nil {
			return f, err
		}
		f.CVEs = slices.AppendSeq([]string{}, maps.Keys(analysis.CVEPaths()))
	}
	return f, nil
}

func (s *Server) handleListVulns(w http.ResponseWriter, r *http.Request) {
	filter, err := s.findingFilter(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "attack paths could not be worked out")
		return
	}
	filter.Limit = pageLimit(r, 200, 1000)
	filter.Offset, _ = strconv.Atoi(r.URL.Query().Get("offset"))
	findings, total, err := s.deps.Store.FindVulnFindings(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "findings could not be read")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings": findings, "total": total})
}

// handleListUpdates returns the same findings as the updates that would fix them, most urgent first.
func (s *Server) handleListUpdates(w http.ResponseWriter, r *http.Request) {
	updates, err := s.updates(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "updates could not be listed")
		return
	}
	jobs, err := s.deps.Store.ListHealJobs(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "fixes could not be listed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updates": withFixes(updates, jobs, "")})
}

const maxListedAdvisories = 500

func (s *Server) handleListFeeds(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	all, err := s.deps.Store.ListCVEAdvisories(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "advisories could not be read")
		return
	}
	// The dataset holds tens of thousands of CVEs. Clients ask for the ones they are showing.
	var wanted map[string]bool
	if ids := r.URL.Query().Get("cve"); ids != "" {
		wanted = map[string]bool{}
		for _, id := range strings.Split(ids, ",") {
			wanted[strings.ToUpper(strings.TrimSpace(id))] = true
		}
	}
	kev := 0
	listed := make([]store.CVEAdvisory, 0, min(len(all), maxListedAdvisories))
	for _, a := range all {
		if a.InKEV {
			kev++
		}
		if len(listed) < maxListedAdvisories && (wanted == nil || wanted[a.CVEID]) {
			listed = append(listed, a)
		}
	}
	lastSync, _, _ := s.deps.Store.GetSetting(ctx, "cve_feed_last_sync")
	mode, _, _ := s.deps.Store.GetSetting(ctx, "cve_feed_mode")
	sources := json.RawMessage("[]")
	if raw, ok, _ := s.deps.Store.GetSetting(ctx, "cve_feed_sources"); ok && json.Valid([]byte(raw)) {
		sources = json.RawMessage(raw)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode": mode, "last_sync": lastSync, "sources": sources, "sync": s.deps.Vuln.SyncState(),
		"total": len(all), "known_exploited": kev, "advisories": listed,
	})
}

// handleSyncFeeds re-assesses the estate, or starts a download of the public feeds. A download takes
// several minutes, so it runs in the background and clients follow it through GET /vulns/feeds.
func (s *Server) handleSyncFeeds(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AllowOnline bool `json:"allow_online"`
	}
	if err := decodeJSON(r, &body); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid sync request")
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	record := func(ctx context.Context, outcome string, details map[string]any) {
		_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
			ActorID: p.ID, ActorEmail: p.Email, ActorRole: string(p.Role), Action: "vuln.feeds.synced",
			ResourceType: "cve_feed", ResourceID: "dataset", Outcome: outcome, IPAddress: clientIP(r), Details: details,
		})
	}

	if body.AllowOnline {
		// The download outlives this request.
		ctx := context.WithoutCancel(r.Context())
		err := s.deps.Vuln.StartOnlineSync(ctx, func(d *feeds.Dataset, err error) {
			if err != nil {
				record(ctx, "failure", map[string]any{"online": true, "error": err.Error()})
				return
			}
			record(ctx, "success", map[string]any{"online": true, "advisories": len(d.Advisories), "sources": d.Sources})
		})
		if err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{"sync": s.deps.Vuln.SyncState()})
		return
	}

	type result struct {
		matched int
		err     error
	}
	finished := make(chan result, 1)
	ctx := context.WithoutCancel(r.Context())
	if err := s.deps.Vuln.StartCheck(ctx, func(matched int, err error) {
		outcome, details := "success", map[string]any{"online": false, "matched_findings": matched}
		if err != nil {
			outcome, details["error"] = "failure", err.Error()
		}
		record(ctx, outcome, details)
		finished <- result{matched, err}
	}); err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	// Most estates are done before anybody notices. A large one carries on after the answer.
	select {
	case res := <-finished:
		if res.err != nil {
			writeError(w, http.StatusInternalServerError, "the estate could not be assessed")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"sync": s.deps.Vuln.SyncState(), "matched_findings": res.matched})
	case <-time.After(quickCheck):
		writeJSON(w, http.StatusAccepted, map[string]any{"sync": s.deps.Vuln.SyncState()})
	}
}

// quickCheck is how long to wait for every endpoint to be checked before answering that it will take a while.
const quickCheck = 5 * time.Second

// handleImportDataset takes a file made by numbat-feeds on a connected machine. A bad file is refused at once. Putting
// a good one into use and checking every endpoint again carries on after the answer, like a download.
func (s *Server) handleImportDataset(w http.ResponseWriter, r *http.Request) {
	d, err := s.deps.Vuln.ReadDataset(r.Context(), r.Body)
	if err != nil {
		writeRefusal(w, err)
		return
	}
	p, _ := auth.PrincipalFromContext(r.Context())
	ctx := context.WithoutCancel(r.Context())
	err = s.deps.Vuln.StartImport(ctx, d, func(err error) {
		outcome, details := "success", map[string]any{"advisories": len(d.Advisories), "affected": len(d.Affected), "sources": d.Sources}
		if err != nil {
			outcome, details["error"] = "failure", err.Error()
		}
		_, _ = s.deps.Audit.Record(ctx, audit.RecordInput{
			ActorID: p.ID, ActorEmail: p.Email, ActorRole: string(p.Role), Action: "vuln.dataset.imported",
			ResourceType: "cve_feed", ResourceID: d.GeneratedAt.Format(time.RFC3339), Outcome: outcome, IPAddress: clientIP(r), Details: details,
		})
	})
	if err != nil {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"generated_at": d.GeneratedAt, "advisories": len(d.Advisories), "sources": d.Sources, "sync": s.deps.Vuln.SyncState()})
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusNotFound, "API endpoint not found")
		return
	}
	if s.deps.WebDir == "" {
		writeJSON(w, http.StatusOK, map[string]string{
			"service": "numbat-server",
			"message": "Numbat sovereign API is running. Build web/dist to serve the Command Desk UI.",
		})
		return
	}

	if strings.Contains(r.URL.Path, "..") {
		writeError(w, http.StatusBadRequest, "invalid path")
		return
	}
	absRoot, err := filepath.Abs(s.deps.WebDir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "invalid static web root")
		return
	}
	cleaned := filepath.Clean("/" + r.URL.Path)
	relPath := strings.TrimPrefix(cleaned, "/")
	if relPath != "" && relPath != "." {
		absCandidate, err := filepath.Abs(filepath.Join(absRoot, relPath))
		if err == nil {
			if rel, relErr := filepath.Rel(absRoot, absCandidate); relErr == nil && !strings.HasPrefix(rel, "..") && rel != ".." {
				if info, statErr := os.Stat(absCandidate); statErr == nil && !info.IsDir() {
					http.ServeFile(w, r, absCandidate)
					return
				}
			}
		}
	}
	indexPath := filepath.Join(absRoot, "index.html")
	if _, err := os.Stat(indexPath); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{
			"service": "numbat-server",
			"message": "Numbat API ready; frontend assets not found at " + s.deps.WebDir,
		})
		return
	}
	http.ServeFile(w, r, indexPath)
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"error":  msg,
		"status": status,
	})
}

// writeRefusal answers a request that was not carried out. Mostly the caller can do something about that. If the database let
// Numbat down they cannot, and requireAuth has to know, because part of a change may have been saved.
func writeRefusal(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows):
		writeError(w, http.StatusNotFound, "this does not exist, or not any more")
	case store.IsFault(err):
		writeError(w, http.StatusInternalServerError, "the database failed: "+err.Error())
	default:
		writeError(w, http.StatusBadRequest, err.Error())
	}
}

// clientIP returns the caller's address. behindProxies has already worked it out.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func rememberAddress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(audit.WithAddress(r.Context(), clientIP(r))))
	})
}

// behindProxies finds the caller's real address and public host when there are proxies in front of the server.
// Each proxy adds the address it was called from to the end of X-Forwarded-For and the host it received to the
// end of X-Forwarded-Host, so with one proxy the last entry is right. Entries before those can be made up by the
// caller, and with no proxies the whole headers can.
func behindProxies(proxies int, next http.Handler) http.Handler {
	if proxies <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		copied := false
		clone := func() {
			if !copied {
				r = r.WithContext(r.Context()) // a copy, so the change stays here
				copied = true
			}
		}
		hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
		if i := len(hops) - proxies; i >= 0 {
			if ip := parseHop(hops[i]); ip != nil {
				clone()
				r.RemoteAddr = net.JoinHostPort(ip.String(), "0")
			}
		}
		hostHops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-Host"), ","), ",")
		if i := len(hostHops) - proxies; i >= 0 {
			if host := parseForwardedHost(hostHops[i]); host != "" {
				clone()
				r.Host = host
			}
		}
		next.ServeHTTP(w, r)
	})
}

// parseForwardedHost validates a single X-Forwarded-Host hop as a safe hostname or IP literal (including bracketed
// IPv6) with an optional numeric port in 1..65535. It returns the normalised host or "" if invalid.
func parseForwardedHost(raw string) string {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return ""
		}
	}
	host := strings.Trim(raw, " ")
	if host == "" {
		return ""
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f {
			return ""
		}
		switch c {
		case '/', '\\', '@', '?', '#':
			return ""
		}
	}
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end <= 1 {
			return ""
		}
		ipPart := host[1:end]
		ip := net.ParseIP(ipPart)
		if ip == nil || !strings.Contains(ipPart, ":") {
			return ""
		}
		rest := host[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || !validPort(rest[1:]) {
				return ""
			}
		}
		return strings.ToLower(host)
	}
	if strings.ContainsAny(host, "[]") {
		return ""
	}
	name, port, hasPort := strings.Cut(host, ":")
	if hasPort {
		if strings.Contains(port, ":") || !validPort(port) {
			return ""
		}
	}
	if !validHostName(name) {
		return ""
	}
	return strings.ToLower(host)
}

func validPort(p string) bool {
	if p == "" || p[0] == '0' || len(p) > 5 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

func validHostName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	if ip := net.ParseIP(name); ip != nil && ip.To4() != nil {
		return true
	}
	labels := strings.Split(name, ".")
	allDigits := len(labels) > 1
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isDigit := c >= '0' && c <= '9'
			isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if !isDigit && !isAlpha && c != '-' {
				return false
			}
			if !isDigit {
				allDigits = false
			}
		}
	}
	return !allDigits
}

// parseHop reads one address from X-Forwarded-For. Some proxies, such as Azure Application Gateway, add the port:
// https://learn.microsoft.com/en-us/azure/application-gateway/how-application-gateway-works
func parseHop(hop string) net.IP {
	hop = strings.TrimSpace(hop)
	if host, _, err := net.SplitHostPort(hop); err == nil {
		hop = host
	}
	return net.ParseIP(strings.Trim(hop, "[]"))
}

// BootstrapDemoData seeds the demo estate, loads bundled sovereign CVE feeds, evaluates vulnerabilities,
// syncs the initial M365 posture snapshot, and writes a genesis audit entry if the DB is brand new.
func BootstrapDemoData(ctx context.Context, deps Dependencies) error {
	seeded, err := deps.Store.SeedDemoEstate(ctx)
	if err != nil {
		return err
	}
	if _, err := deps.Vuln.LoadBundledFeeds(ctx); err != nil {
		return err
	}
	if _, err := deps.Vuln.EvaluateEstate(ctx); err != nil {
		return err
	}
	if seeded {
		if err := ageDemoFindings(ctx, deps); err != nil {
			return err
		}
		if err := deps.Store.SaveAttestations(ctx, compliance.DemoAttestations(time.Now().UTC())); err != nil {
			return err
		}
		if err := deps.Store.SaveEssentialsRatings(ctx, compliance.DemoEssentials(time.Now().UTC())...); err != nil {
			return err
		}
		if err := seedDemoFixes(ctx, deps); err != nil {
			return err
		}
	}
	if _, err := deps.M365.Latest(ctx); err != nil {
		return err
	}
	if seeded {
		_, _ = deps.Audit.Record(ctx, audit.RecordInput{
			ActorID:      "system",
			ActorEmail:   "system@southerncross.gov.au",
			ActorRole:    "system",
			Action:       "tenant.initialised",
			ResourceType: "tenant",
			ResourceID:   uuid.NewString(),
			Outcome:      "success",
			Details: map[string]any{
				"organisation": "Southern Cross Civic Services",
				"mode":         "sovereign_single_tenant_demo",
			},
		})
	}
	return nil
}

// ageDemoFindings gives the sample estate a believable history, with some fixes overdue and others due
// soon. Real endpoints only ever get the time their finding was really detected.
func ageDemoFindings(ctx context.Context, deps Dependencies) error {
	devices, err := deps.Store.ListDevices(ctx, true)
	if err != nil {
		return err
	}
	byID := make(map[string]store.Device, len(devices))
	for _, d := range devices {
		byID[d.ID] = d
	}
	findings, err := deps.Store.ListVulnFindings(ctx, "", "", "", false)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	for _, f := range findings {
		d := byID[f.DeviceID]
		eol := false
		for _, sw := range d.Software {
			eol = eol || (sw.Name == f.SoftwareName && sw.EndOfLife)
		}
		var age time.Duration
		switch {
		case d.InternetFacing && (f.InKEV || f.ArtexExploited):
			age = 60 * time.Hour
		case f.E8Strategy == "Patch Operating Systems" && d.SecurityPosture.OSCriticalPending > 0:
			age = 54 * time.Hour
		case eol || f.FixedVersion == "UNINSTALL_EOL":
			age = 16 * 24 * time.Hour
		case f.InKEV:
			age = 34 * time.Hour
		default:
			continue
		}
		if err := deps.Store.SetFindingFirstDetected(ctx, f.ID, now.Add(-age)); err != nil {
			return err
		}
	}
	_, err = deps.Vuln.EvaluateEstate(ctx)
	return err
}
