package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jusso-dev/numbat/internal/api"
	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/cloud"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/feeds"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/notify"
	"github.com/jusso-dev/numbat/internal/outbound"
	"github.com/jusso-dev/numbat/internal/scheduler"
	"github.com/jusso-dev/numbat/internal/secrets"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
	"github.com/jusso-dev/numbat/internal/when"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func main() {
	var (
		addr         = flag.String("addr", envOr("NUMBAT_ADDR", "127.0.0.1:8480"), "HTTP listen address")
		dbPath       = flag.String("db", envOr("NUMBAT_DB_PATH", "./numbat.db"), "SQLite database path (or :memory:)")
		webDir       = flag.String("web-dir", envOr("NUMBAT_WEB_DIR", "./web/dist"), "Path to built React Command Desk static files")
		downloadsDir = flag.String("downloads-dir", envOr("NUMBAT_DOWNLOADS_DIR", "/app/downloads"), "Path to compiled numbat-agent binaries served on /downloads/")
		demoMode     = flag.Bool("demo-mode", envBool("NUMBAT_DEMO_MODE", false), "Evaluation only: fill the database with a sample estate and let anyone sign in as any role without a password")
		restore      = flag.String("restore", "", "Put a backup in the place of the database, then exit. Takes \"latest\", or the name of one in the backup folder. Stop the server first")
		showVersion  = flag.Bool("version", false, "Print server version and open protocol version")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("numbat-server %s (protocol %s, %s/%s)\n", api.ServerVersion, protocol.ProtocolVersion, runtime.GOOS, runtime.GOARCH)
		return
	}

	ctx := context.Background()
	caCert := os.Getenv("NUMBAT_CA_CERT")
	backupDir := envOr("NUMBAT_BACKUP_DIR", filepath.Join(filepath.Dir(*dbPath), "backups"))
	if *restore != "" {
		if err := restoreBackup(ctx, *dbPath, backupDir, *restore); err != nil {
			log.Fatalf("nothing was restored: %v", err)
		}
		return
	}
	stateSync, stateSyncInterval, err := stateSyncConfigFromEnv(*dbPath, caCert)
	if err != nil {
		log.Fatalf("state sync configuration: %v", err)
	}
	if stateSync != nil {
		restored, err := stateSync.RestoreIfExists(ctx)
		if err != nil {
			log.Fatalf("restore remote state: %v", err)
		}
		if restored {
			log.Printf("restored database from remote state")
		}
	}
	st, err := openDatabase(ctx, *dbPath, *addr, 10*time.Minute, 2*time.Second)
	if err != nil {
		log.Fatalf("open numbat database: %v", err)
	}
	defer st.Close()

	startup := startupOptions{
		Addr:            *addr,
		DemoMode:        *demoMode,
		DemoAllowRemote: envBool("NUMBAT_DEMO_ALLOW_REMOTE", false),
		EntraConfigured: os.Getenv("NUMBAT_ENTRA_TENANT_ID") != "" && os.Getenv("NUMBAT_ENTRA_CLIENT_ID") != "" && os.Getenv("NUMBAT_ENTRA_REDIRECT_URI") != "",
		GraphConfigured: os.Getenv("NUMBAT_GRAPH_CLIENT_SECRET") != "",
		SessionSecret:   os.Getenv("NUMBAT_SESSION_SECRET"),
	}
	if startup.HoldsDemoEstate, err = st.HoldsDemoEstate(ctx); err != nil {
		log.Fatalf("inspect numbat database: %v", err)
	}
	if startup.DeviceCount, err = st.CountDevices(ctx); err != nil {
		log.Fatalf("inspect numbat database: %v", err)
	}
	if err := startup.validate(); err != nil {
		log.Fatalf("refusing to start: %v", err)
	}
	if !*demoMode {
		box, err := secrets.New(startup.SessionSecret, os.Getenv("NUMBAT_SESSION_SECRET_PREVIOUS"))
		if err != nil {
			log.Fatalf("NUMBAT_SESSION_SECRET: %v", err)
		}
		st.SetSecretBox(box)
	}
	if err := when.Use(envOr("NUMBAT_TIMEZONE", "Australia/Sydney")); err != nil {
		log.Fatalf("NUMBAT_TIMEZONE: %v", err)
	}
	for env, setting := range map[string]string{
		"NUMBAT_ORGANISATION_NAME": "organisation_name",
		"NUMBAT_DEPLOYMENT_REGION": "deployment_region",
	} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" && !*demoMode {
			if err := st.SetSetting(ctx, setting, v); err != nil {
				log.Fatalf("save %s: %v", env, err)
			}
		}
	}

	keys, err := st.EnsureSigningKeyPair(ctx)
	if err != nil {
		log.Fatalf("initialise Ed25519 signing keys: %v", err)
	}

	auditLog := audit.NewLogger(st.DB())
	if !*demoMode {
		auditLog.SetSealSecret(os.Getenv("NUMBAT_SESSION_SECRET"), os.Getenv("NUMBAT_SESSION_SECRET_PREVIOUS"))
	}
	entraClient, err := outbound.Client(caCert, 15*time.Second)
	if err != nil {
		log.Fatalf("NUMBAT_CA_CERT: %v", err)
	}
	defaultRole := auth.Role(strings.ToLower(strings.TrimSpace(os.Getenv("NUMBAT_ENTRA_DEFAULT_ROLE"))))
	if defaultRole != "" && defaultRole != auth.RoleViewer {
		log.Fatal("NUMBAT_ENTRA_DEFAULT_ROLE can only be viewer. Give other roles to groups with NUMBAT_ENTRA_GROUP_ROLE_MAP")
	}
	groupRoles, err := auth.ParseGroupRoleMap(os.Getenv("NUMBAT_ENTRA_GROUP_ROLE_MAP"))
	if err != nil {
		log.Fatalf("NUMBAT_ENTRA_GROUP_ROLE_MAP: %v", err)
	}
	proxyCount, err := strconv.Atoi(envOr("NUMBAT_PROXY_COUNT", "0"))
	if err != nil || proxyCount < 0 {
		log.Fatal("NUMBAT_PROXY_COUNT must be a number, such as 1")
	}
	sessionHours, err := strconv.Atoi(envOr("NUMBAT_SESSION_HOURS", "8"))
	if err != nil || sessionHours < 1 || sessionHours > 24 {
		log.Fatal("NUMBAT_SESSION_HOURS must be from 1 to 24")
	}
	historyDays, err := strconv.Atoi(envOr("NUMBAT_HISTORY_DAYS", "400"))
	if err != nil || historyDays < 30 {
		log.Fatal("NUMBAT_HISTORY_DAYS must be at least 30")
	}
	idleMinutes, err := strconv.Atoi(envOr("NUMBAT_SESSION_IDLE_MINUTES", "60"))
	if err != nil || idleMinutes < 5 {
		log.Fatal("NUMBAT_SESSION_IDLE_MINUTES must be at least 5")
	}
	confirmMinutes, err := strconv.Atoi(envOr("NUMBAT_CONFIRM_MINUTES", "60"))
	if err != nil || confirmMinutes < 5 || confirmMinutes > 24*60 {
		log.Fatal("NUMBAT_CONFIRM_MINUTES must be from 5 to 1440")
	}
	authSvc := auth.NewService(st, auth.Config{
		SessionSecret: os.Getenv("NUMBAT_SESSION_SECRET"),
		LocalDemoAuth: *demoMode,
		SessionTTL:    time.Duration(sessionHours) * time.Hour,
		SessionIdle:   time.Duration(idleMinutes) * time.Minute,
		ConfirmAfter:  time.Duration(confirmMinutes) * time.Minute,
		CookieSecure:  envBool("NUMBAT_COOKIE_SECURE", strings.HasPrefix(os.Getenv("NUMBAT_ENTRA_REDIRECT_URI"), "https://")),
		OIDC: auth.OIDCConfig{
			TenantID:      os.Getenv("NUMBAT_ENTRA_TENANT_ID"),
			ClientID:      os.Getenv("NUMBAT_ENTRA_CLIENT_ID"),
			ClientSecret:  os.Getenv("NUMBAT_ENTRA_CLIENT_SECRET"),
			RedirectURI:   os.Getenv("NUMBAT_ENTRA_REDIRECT_URI"),
			AuthorityHost: envOr("NUMBAT_ENTRA_AUTHORITY_HOST", "https://login.microsoftonline.com"),
			GroupRoleMap:  groupRoles,
			DefaultRole:   defaultRole,
			HTTPClient:    entraClient,
		},
	})

	vulnEng := vuln.NewEngine(st)
	feedClient, err := outbound.Client(caCert, 3*time.Minute)
	if err != nil {
		log.Fatalf("NUMBAT_CA_CERT: %v", err)
	}
	builder := feeds.NewBuilder(os.Getenv("NUMBAT_NVD_API_KEY"))
	builder.HTTP = feedClient
	vulnEng.SetBuilder(builder)
	// Alerts and tickets are sent in the background, so a slow system never holds anything else up.
	deliveryTransport := func() *http.Transport { return feedClient.Transport.(*http.Transport).Clone() }
	alertClient := deliver.New(deliveryTransport(), envBool("NUMBAT_ALLOW_ALERT_HTTP", false))
	alertClient.SetSample(*demoMode)
	ticketClient := deliver.New(deliveryTransport(), envBool("NUMBAT_ALLOW_PSA_HTTP", false))
	ticketClient.SetSample(*demoMode)
	queued := make(chan struct{}, 1)
	wake := func() {
		select {
		case queued <- struct{}{}:
		default:
		}
	}
	notifier := notify.NewDispatcher(st, os.Getenv("NUMBAT_ALERT_HMAC_SECRET"), alertClient)
	notifier.OnQueued(wake)
	psaClient := heal.NewPSAClient(st, ticketClient)
	psaClient.OnQueued(wake)
	healEng := heal.NewEngine(st, auditLog, psaClient, keys)
	healEng.SetNotifier(notifier)
	healEng.SetAllowSelfApproval(envBool("NUMBAT_ALLOW_SELF_APPROVAL", false))
	if n, err := healEng.PauseAfterRestore(ctx); err != nil {
		log.Fatalf("pause rollouts after restoring a backup: %v", err)
	} else if n > 0 {
		log.Printf("this database is a restored backup, so %d Auto-Heal rollouts are paused; check each one before resuming it", n)
	}
	if n, err := healEng.ResealApprovals(ctx); err != nil {
		log.Fatalf("seal approvals with the new NUMBAT_SESSION_SECRET: %v", err)
	} else if n > 0 {
		log.Printf("sealed %d approvals again with the new NUMBAT_SESSION_SECRET", n)
	}
	m365Conn := m365.NewConnector(st, m365.GraphConfig{
		TenantID:     os.Getenv("NUMBAT_GRAPH_TENANT_ID"),
		ClientID:     os.Getenv("NUMBAT_GRAPH_CLIENT_ID"),
		ClientSecret: os.Getenv("NUMBAT_GRAPH_CLIENT_SECRET"),
	})
	m365Conn.SetDemoMode(*demoMode)
	atlassian, err := cloud.ParseAtlassianSite(os.Getenv("NUMBAT_ATLASSIAN_SITE"))
	if err != nil {
		log.Fatalf("NUMBAT_ATLASSIAN_SITE: %v", err)
	}
	var azure cloud.AzureConfig
	devops := strings.Trim(strings.TrimSpace(strings.TrimPrefix(os.Getenv("NUMBAT_AZURE_DEVOPS_ORG"), "https://dev.azure.com/")), "/")
	if strings.ContainsAny(devops, "/:? ") {
		log.Fatal("NUMBAT_AZURE_DEVOPS_ORG must be the name of the organisation, which is the part after dev.azure.com/ in its address")
	}
	if envBool("NUMBAT_AZURE", false) || devops != "" {
		azure = cloud.AzureConfig{TenantID: os.Getenv("NUMBAT_GRAPH_TENANT_ID"), ClientID: os.Getenv("NUMBAT_GRAPH_CLIENT_ID"), ClientSecret: os.Getenv("NUMBAT_GRAPH_CLIENT_SECRET")}
		if azure.TenantID == "" || azure.ClientID == "" || azure.ClientSecret == "" {
			log.Fatal("NUMBAT_AZURE and NUMBAT_AZURE_DEVOPS_ORG need the app registration for Microsoft 365 as well: NUMBAT_GRAPH_TENANT_ID, NUMBAT_GRAPH_CLIENT_ID and NUMBAT_GRAPH_CLIENT_SECRET")
		}
	}
	clouds := cloud.Config{DevOps: cloud.DevOpsConfig{Organisation: devops, App: azure}, Atlassian: atlassian}
	if envBool("NUMBAT_AZURE", false) {
		clouds.Azure = azure
	}
	cloudConn := cloud.NewConnector(st, clouds)
	if *demoMode {
		cloudConn.UseSample()
	}
	compEng := compliance.NewEngine(st, vulnEng, m365Conn, auditLog)
	compEng.SetCloud(cloudConn)

	if *dbPath == ":memory:" || *demoMode {
		backupDir = ""
	}
	backupKeep, err := strconv.Atoi(envOr("NUMBAT_BACKUP_KEEP", "14"))
	if err != nil || backupKeep < 1 {
		log.Fatal("NUMBAT_BACKUP_KEEP must be at least 1")
	}

	deps := api.Dependencies{
		Store:        st,
		Audit:        auditLog,
		Auth:         authSvc,
		Vuln:         vulnEng,
		Heal:         healEng,
		M365:         m365Conn,
		Cloud:        cloudConn,
		Compliance:   compEng,
		Notify:       notifier,
		Tickets:      psaClient,
		WebDir:       *webDir,
		DownloadsDir: *downloadsDir,
		ProxyCount:   proxyCount,
		ReuseFor:     time.Minute,
		OnlineFeeds:  envBool("NUMBAT_ONLINE_FEEDS", false),
		BackupDir:    backupDir,
		BackupKeep:   backupKeep,
	}
	if stateSync != nil {
		deps.StateSync = stateSync
	}

	if *demoMode {
		if err := api.BootstrapDemoData(ctx, deps); err != nil {
			log.Fatalf("bootstrap demo estate: %v", err)
		}
	} else {
		if err := vulnEng.LoadBuiltIn(ctx); err != nil {
			log.Fatalf("load vulnerability data: %v", err)
		}
	}

	checkAuditLog(ctx, auditLog)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	runCtx, cancelRunner := context.WithCancel(context.Background())
	defer cancelRunner()
	bgScheduler := &scheduler.Runner{
		Store:       st,
		Vuln:        vulnEng,
		M365:        m365Conn,
		Cloud:       cloudConn,
		Compliance:  compEng,
		Audit:       auditLog,
		Notify:      notifier,
		Heal:        healEng,
		OnlineFeeds: envBool("NUMBAT_ONLINE_FEEDS", false),
		BackupDir:   backupDir,
		BackupKeep:  backupKeep,
		HistoryDays: historyDays,
	}
	bgScheduler.Start(runCtx, 15*time.Minute)
	go deliver.Loop(runCtx, queued, notifier.DeliverDue, psaClient.DeliverDue)

	syncDone := make(chan struct{})
	if stateSync != nil {
		onFenced := func() {
			select {
			case sigCh <- syscall.SIGTERM:
			default:
			}
		}
		go func() {
			defer close(syncDone)
			runStateSyncLoop(runCtx, stateSync, st, stateSyncInterval, onFenced)
		}()
	} else {
		close(syncDone)
	}

	srv := api.NewServer(deps)
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("Numbat sovereign server %s listening on %s (demo_mode=%v, db=%s)", api.ServerVersion, *addr, *demoMode, *dbPath)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	<-sigCh
	log.Printf("Shutting down Numbat server gracefully...")
	cancelRunner()
	<-syncDone
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
	checkAuditLog(shutCtx, auditLog)
	if stateSync != nil {
		if err := flushStateOnShutdown(stateSync, st); err != nil {
			log.Printf("final state sync failed: %v", err)
			_ = st.Close()
			os.Exit(1)
		}
	}
}

// checkAuditLog verifies and seals the audit log. It runs at startup and shutdown, and the scheduler does
// the same while the server is up.
func checkAuditLog(ctx context.Context, l *audit.Logger) {
	res, err := l.VerifyChain(ctx)
	if err == nil && !res.Valid {
		log.Printf("AUDIT LOG ALTERED: %s", res.FailureReason)
	}
	if err == nil {
		err = l.Seal(ctx, res)
	}
	if err != nil {
		log.Printf("audit log check: %v", err)
	}
}

func restoreBackup(ctx context.Context, dbPath, backupDir, name string) error {
	backup, err := store.FindBackup(ctx, backupDir, name)
	if err != nil {
		return err
	}
	kept, err := store.Restore(ctx, dbPath, backup, time.Now())
	if err != nil {
		return err
	}
	if kept == "" {
		log.Printf("%s is already in place. Start Numbat without --restore", backup)
		return nil
	}
	endpoints, err := store.BackupEndpoints(ctx, backup)
	if err != nil {
		return err
	}
	many := "endpoints"
	if endpoints == 1 {
		many = "endpoint"
	}
	log.Printf("Restored %s, which has %d %s. The old database is at %s. Start Numbat without --restore, and with the same NUMBAT_SESSION_SECRET as when the backup was made", backup, endpoints, many, kept)
	return nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	return v == "1" || v == "true" || v == "yes"
}
