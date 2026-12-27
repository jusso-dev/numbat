package api

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/internal/when"
)

// healthCheck is one thing about this server that somebody may have to fix.
type healthCheck struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Status string `json:"status"` // pass, warn, fail
	Detail string `json:"detail"`
	Action string `json:"action,omitempty"`
}

// handleHealthChecks reports whether this server is set up properly and working, worst first.
func (s *Server) handleHealthChecks(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	checks := []healthCheck{}
	checkers := []func(context.Context, time.Time) (healthCheck, error){
		s.checkAuditLog, s.checkSignIn, s.checkBackups, s.checkVulnerabilityData, s.checkAlerts, s.checkAgentFiles, s.checkMicrosoft365, s.checkWindows,
	}
	if s.deps.StateSync != nil {
		checkers = append(checkers, s.checkStateSync)
	}
	for _, check := range checkers {
		c, err := check(r.Context(), now)
		if err != nil {
			c.Status, c.Detail, c.Action = "fail", "This could not be checked: "+err.Error()+".", "Check the server's log."
		}
		checks = append(checks, c)
	}
	rank := map[string]int{"fail": 0, "warn": 1, "pass": 2}
	slices.SortStableFunc(checks, func(a, b healthCheck) int { return cmp.Compare(rank[a.Status], rank[b.Status]) })
	writeJSON(w, http.StatusOK, map[string]any{"checked_at": now.UTC().Format(time.RFC3339), "checks": checks})
}

func (s *Server) checkAuditLog(ctx context.Context, _ time.Time) (healthCheck, error) {
	c := healthCheck{ID: "audit-log", Title: "Audit log", Status: "pass"}
	v, err := s.deps.Audit.VerifyChain(ctx)
	if err != nil {
		return c, err
	}
	switch {
	case !v.Valid:
		c.Status = "fail"
		c.Detail = "The audit log was altered: " + v.FailureReason + "."
		c.Action = "Treat this as a security incident. Keep a copy of the database, and compare it with your SIEM and backups."
	case v.SealedTo == 0:
		c.Status = "warn"
		c.Detail = fmt.Sprintf("Its %s intact, but not sealed. Someone with the database could rewrite the whole log without being noticed.", count(v.CheckedEntries, "entry is", "entries are"))
		c.Action = "The log is sealed every 15 minutes, except in the sample estate. If this lasts longer, check the server's log."
	default:
		c.Detail = fmt.Sprintf("Its %s intact, and sealed up to entry %d.", count(v.CheckedEntries, "entry is", "entries are"), v.SealedTo)
	}
	return c, nil
}

func (s *Server) checkSignIn(context.Context, time.Time) (healthCheck, error) {
	c := healthCheck{ID: "sign-in", Title: "Sign-in", Status: "pass", Detail: "People sign in with Microsoft Entra ID."}
	switch {
	case s.deps.Auth.LocalDemoEnabled():
		c.Status, c.Detail = "warn", "This is the sample estate, so anyone who can open it can sign in as anyone."
		c.Action = "Turn off NUMBAT_DEMO_MODE and set up Entra ID before you enrol real endpoints."
	case s.deps.Auth.OIDCClient() == nil:
		c.Status, c.Detail = "fail", "Entra ID is not set up, so nobody can sign in."
		c.Action = "Set NUMBAT_ENTRA_TENANT_ID and NUMBAT_ENTRA_CLIENT_ID."
	}
	return c, nil
}

func (s *Server) checkBackups(_ context.Context, now time.Time) (healthCheck, error) {
	c := healthCheck{ID: "backups", Title: "Backups", Status: "pass"}
	if s.deps.BackupDir == "" {
		c.Status, c.Detail = "warn", "The database is not backed up."
		c.Action = "The sample estate has no backups. Otherwise, set NUMBAT_BACKUP_DIR."
		return c, nil
	}
	backups, err := store.ListBackups(s.deps.BackupDir)
	if err != nil {
		return c, err
	}
	if len(backups) == 0 {
		c.Status, c.Detail = "warn", "There are no backups yet."
		c.Action = "The first is made within a day of starting. Make one now under This server."
		return c, nil
	}
	c.Detail = "The last backup was made on " + when.Day(backups[0].MadeAt) + " at " + when.Clock(backups[0].MadeAt) + "."
	if now.Sub(backups[0].MadeAt) > 3*24*time.Hour {
		c.Status, c.Action = "fail", "Backups are made every day. The server's log says why the last one failed."
	}
	return c, nil
}

func (s *Server) checkVulnerabilityData(ctx context.Context, now time.Time) (healthCheck, error) {
	c := healthCheck{ID: "vulnerability-data", Title: "Vulnerability data", Status: "pass"}
	known, err := s.deps.Store.CountCVEAdvisories(ctx)
	if err != nil {
		return c, err
	}
	const update = "Import a dataset made with numbat-feeds, or turn on NUMBAT_ONLINE_FEEDS."
	age, dated := s.deps.Vuln.FeedAge(ctx, now)
	if known == 0 || !dated {
		c.Status, c.Detail, c.Action = "fail", "There is none, so no vulnerabilities can be found.", update
		return c, nil
	}
	c.Detail = fmt.Sprintf("%d advisories, updated %s.", known, daysAgo(age))
	if age > vuln.StaleAfter {
		c.Status, c.Detail, c.Action = "warn", c.Detail+" Newer vulnerabilities will not be found.", update
	}
	missing, err := s.deps.Vuln.MissingSources(ctx)
	if err != nil {
		return c, err
	}
	if len(missing) > 0 {
		c.Status, c.Detail = "warn", c.Detail+" The latest download could not get: "+strings.Join(missing, "; ")+". Older data is used for these."
		if c.Action == "" {
			c.Action = "Check that the server can reach their addresses, which are listed in the guide to vulnerability data."
		}
	}
	office, err := s.deps.Vuln.OfficeUnchecked(ctx)
	if err != nil {
		return c, err
	}
	if office > 0 {
		c.Status, c.Detail = "warn", c.Detail+fmt.Sprintf(" It has nothing about Microsoft 365 Apps, which %s.", count(office, "endpoint has", "endpoints have"))
		if c.Action == "" {
			c.Action = update
		}
	}
	return c, nil
}

func (s *Server) checkAlerts(ctx context.Context, _ time.Time) (healthCheck, error) {
	c := healthCheck{ID: "alerts", Title: "Alerts", Status: "pass"}
	channels, err := s.deps.Store.ListAlertChannels(ctx)
	if err != nil {
		return c, err
	}
	enabled := 0
	for _, ch := range channels {
		if ch.Enabled {
			enabled++
		}
	}
	if enabled == 0 {
		c.Status, c.Detail, c.Action = "warn", "Nobody is told when something goes wrong.", "Add a Microsoft Teams channel or a webhook under Alerts."
		return c, nil
	}
	c.Detail = fmt.Sprintf("Alerts go to %s.", count(enabled, "place", "places"))
	recent, err := s.deps.Store.ListAlertEvents(ctx, 1)
	if err != nil {
		return c, err
	}
	if len(recent) == 1 && recent[0].Status == "failed" {
		c.Status = "fail"
		c.Detail = fmt.Sprintf("The last alert did not reach %s: %s.", recent[0].ChannelName, cmp.Or(recent[0].Error, "it was refused"))
		c.Action = "Check the address under Alerts, and send a test."
	}
	return c, nil
}

func (s *Server) checkAgentFiles(context.Context, time.Time) (healthCheck, error) {
	c := healthCheck{ID: "agent-files", Title: "Agent files", Status: "pass", Detail: "This server has the agent for Windows, macOS and Linux."}
	have := s.hostedChecksums()
	var missing []string
	for name, meta := range allowedAgentDownloadFiles {
		if meta.OS != "all" && have[name] == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		c.Status, c.Detail = "warn", "Missing: "+strings.Join(missing, ", ")+". Endpoints that need them cannot be enrolled."
		c.Action = "Use the Numbat container image, or put them in the folder set by NUMBAT_DOWNLOADS_DIR."
	}
	return c, nil
}

func (s *Server) checkMicrosoft365(ctx context.Context, _ time.Time) (healthCheck, error) {
	c := healthCheck{ID: "microsoft-365", Title: "Microsoft 365", Status: "pass"}
	if s.deps.Auth.LocalDemoEnabled() {
		c.Detail = "Shows sample results. The sample estate does not contact Microsoft."
		return c, nil
	}
	if !s.deps.M365.Live() {
		c.Status, c.Detail = "warn", "Not connected, so controls in Entra ID, Intune and Defender are not checked."
		c.Action = "Give Numbat read-only Microsoft Graph access. The configuration guide lists the permissions."
		return c, nil
	}
	snap, err := s.deps.M365.Latest(ctx)
	if err != nil {
		return c, err
	}
	var unread []string
	for area, cov := range snap.Coverage {
		if !snap.Covers(area) && cov.Status != "" {
			unread = append(unread, strings.ReplaceAll(area, "_", " "))
		}
	}
	c.Detail = "Connected."
	if len(unread) > 0 {
		slices.Sort(unread)
		c.Status, c.Detail = "warn", "Connected, but some areas could not be read: "+strings.Join(unread, ", ")+"."
		c.Action = "The Microsoft 365 page says why for each one."
	}
	return c, nil
}

func (s *Server) checkWindows(ctx context.Context, _ time.Time) (healthCheck, error) {
	c := healthCheck{ID: "maintenance-windows", Title: "Maintenance windows", Status: "pass"}
	windows, err := s.deps.Store.ListMaintenanceWindows(ctx)
	if err != nil {
		return c, err
	}
	on := 0
	for _, mw := range windows {
		if mw.Enabled {
			on++
		}
	}
	switch {
	case len(windows) == 0:
		c.Status, c.Detail, c.Action = "warn", "There are none, so an approved fix can run at any time.", "Add one under Auto-Heal."
	case on == 0:
		c.Status, c.Detail, c.Action = "warn", "Every one is turned off, so fixes that wait for a window will never run.", "Turn one on under Auto-Heal."
	case on == 1:
		c.Detail = "1 window limits when fixes run."
	default:
		c.Detail = fmt.Sprintf("%d windows limit when fixes run.", on)
	}
	return c, nil
}

func (s *Server) checkStateSync(_ context.Context, _ time.Time) (healthCheck, error) {
	c := healthCheck{ID: "state-sync", Title: "Remote state", Status: "pass"}
	st := s.deps.StateSync.StateSyncStatus()
	switch {
	case st.Fenced:
		c.Status = "fail"
		c.Detail = "The remote state store rejected this server because another instance holds a newer epoch."
		c.Action = "Stop this instance and confirm only the newest instance is running with the current NUMBAT_STATE_EPOCH."
	case st.ConsecutiveFailures >= 2:
		c.Status = "fail"
		c.Detail = fmt.Sprintf("The last %d state uploads failed: %s.", st.ConsecutiveFailures, cmp.Or(st.LastError, "check the server's log"))
		c.Action = "Check connectivity to NUMBAT_STATE_URL and verify NUMBAT_STATE_TOKEN and the gateway logs."
	case st.ConsecutiveFailures == 1:
		c.Status = "warn"
		c.Detail = fmt.Sprintf("The most recent state upload failed: %s.", cmp.Or(st.LastError, "check the server's log"))
		c.Action = "Check the server's log if this continues on the next upload."
	case st.LastSyncAt.IsZero():
		c.Status = "warn"
		if st.RestoredAtBoot {
			c.Detail = "The database was restored at startup, and the first snapshot upload has not run yet."
		} else {
			c.Detail = "The first snapshot upload has not run yet."
		}
		c.Action = "The first upload runs automatically on the sync interval. Check the server's log if this does not clear."
	default:
		sizeText := fmt.Sprintf("%d bytes", st.LastSizeBytes)
		if st.LastSizeBytes >= 1024 {
			sizeText = fmt.Sprintf("%d KiB", (st.LastSizeBytes+1023)>>10)
		}
		c.Detail = fmt.Sprintf("Last synchronised on %s at %s (%s).", when.Day(st.LastSyncAt), when.Clock(st.LastSyncAt), sizeText)
	}
	return c, nil
}

func daysAgo(age time.Duration) string {
	switch days := int(age.Hours() / 24); days {
	case 0:
		return "today"
	case 1:
		return "yesterday"
	default:
		return fmt.Sprintf("%d days ago", days)
	}
}
