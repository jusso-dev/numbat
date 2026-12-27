package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/jusso-dev/numbat/internal/agent"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

func main() {
	var (
		serverURL      = flag.String("server", os.Getenv("NUMBAT_SERVER_URL"), "Sovereign Numbat server base URL (e.g. https://numbat.internal)")
		enrolToken     = flag.String("enrol-token", os.Getenv("NUMBAT_ENROL_TOKEN"), "Customer-issued enrolment token for initial registration")
		stateFile      = flag.String("state-file", defaultStatePath(), "Path to local enrolled agent credential and pinned public key")
		caCertFile     = flag.String("ca-cert", os.Getenv("NUMBAT_CA_CERT"), "Optional path to enterprise internal root CA PEM bundle")
		pinSHA256      = flag.String("pin-sha256", os.Getenv("NUMBAT_PIN_SHA256"), "Optional SHA-256 hex fingerprint (leaf cert or SPKI) to pin the sovereign Numbat server TLS identity")
		localAuditLog  = flag.String("local-audit-log", defaultAuditPath(), "Optional JSONL audit log path for local SIEM/Sentinel forwarding")
		allowAutoHeal  = flag.Bool("allow-auto-heal", false, "Explicitly opt in to cryptographically signed Auto-Heal remediation (default: false, read-only telemetry)")
		ring           = flag.String("ring", "", "Auto-Heal rollout ring: canary, pilot or broad (default: the ring set on the enrolment token)")
		once           = flag.Bool("once", false, "Run a single telemetry and optional task check cycle then exit")
		printTelemetry = flag.Bool("print-telemetry", false, "Print collected telemetry JSON to stdout for audit inspection without transmitting")
		checkSurface   = flag.Bool("check-attack-surface", false, "Run offline pre-enrolment local attack-path precursor check without transmitting")
		jsonOut        = flag.Bool("json", true, "Emit JSON output for --check-attack-surface (set --json=false for human summary)")
		selfCheck      = flag.Bool("self-check", false, "Run local security and server connectivity diagnostics then exit")
		exportDiag     = flag.Bool("export-diagnostics", false, "Export a redacted sovereign readiness & WDAC binary-hash diagnostic JSON bundle then exit")
		diagOut        = flag.String("diagnostics-out", "", "Optional output file path for --export-diagnostics (defaults to stdout)")
		showVersion    = flag.Bool("version", false, "Print agent version and open protocol version")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("numbat-agent %s (protocol %s, %s/%s)\n", agent.AgentVersion, protocol.ProtocolVersion, runtime.GOOS, runtime.GOARCH)
		return
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	collector := agent.NewCollector()

	if *printTelemetry {
		snap, err := collector.Collect(ctx, "audit-preview", *allowAutoHeal)
		if err != nil {
			log.Fatalf("collect telemetry: %v", err)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(snap)
		return
	}

	if *checkSurface {
		snap, err := collector.Collect(ctx, "pre-enrolment-check", *allowAutoHeal)
		if err != nil {
			log.Fatalf("collect telemetry for attack-surface check: %v", err)
		}
		rep := agent.EvaluateLocalAttackSurface(snap)
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
		} else {
			fmt.Print(agent.RenderLocalAttackSurfaceText(rep))
		}
		return
	}

	if *selfCheck {
		runSelfCheck(ctx, *serverURL, *stateFile, *caCertFile, *pinSHA256, *allowAutoHeal)
		return
	}

	if *exportDiag {
		bundle := agent.BuildDiagnostics(ctx, agent.DiagnosticsOptions{
			ServerURL:     *serverURL,
			StateFile:     *stateFile,
			CACertFile:    *caCertFile,
			LocalAuditLog: *localAuditLog,
			AllowAutoHeal: *allowAutoHeal,
		})
		raw, err := json.MarshalIndent(bundle, "", "  ")
		if err != nil {
			log.Fatalf("marshal diagnostics: %v", err)
		}
		if *diagOut != "" {
			if err := os.WriteFile(*diagOut, append(raw, '\n'), 0o600); err != nil {
				log.Fatalf("write diagnostics file: %v", err)
			}
			fmt.Printf("Wrote redacted diagnostics bundle to %s\n", *diagOut)
			return
		}
		fmt.Println(string(raw))
		return
	}

	state, note, err := agent.Enrol(ctx, agent.EnrolOptions{
		ServerURL: *serverURL, Token: *enrolToken, Ring: *ring, StateFile: *stateFile,
		CACertFile: *caCertFile, PinSHA256: *pinSHA256, AllowAutoHeal: *allowAutoHeal,
	})
	if errors.Is(err, agent.ErrNotChecked) && !*once {
		log.Print(err) // a server that is down for now must not stop the agent
	} else if err != nil {
		log.Fatal(err)
	}
	if note != "" {
		log.Print(note)
	}

	pubKey, err := protocol.DecodePublicKeyBase64(state.SigningPublicKeyB64)
	if err != nil {
		log.Fatalf("decode pinned server signing key: %v", err)
	}

	client, err := agent.NewClientWithTLS(state.ServerURL, state.AgentToken, *caCertFile, *pinSHA256)
	if err != nil {
		log.Fatalf("configure agent HTTP client: %v", err)
	}

	replayPath := filepath.Join(filepath.Dir(*stateFile), "executed-tasks.json")
	executor := &agent.Executor{
		AllowAutoHeal: *allowAutoHeal,
		DeviceID:      state.DeviceID,
		PublicKey:     pubKey,
		Runner:        agent.ExecRunner{},
		HTTPClient:    client.Downloads,
		WorkDir:       filepath.Dir(*stateFile),
		ReplayGuard:   agent.NewReplayGuard(replayPath),
		AuditSink:     agent.NewLocalAuditSink(*localAuditLog),
	}

	results := agent.OpenResultBox(filepath.Join(filepath.Dir(*stateFile), "unsent-results.json"))

	sendInventory := func() bool {
		snap, err := collector.Collect(ctx, state.DeviceID, *allowAutoHeal)
		if err != nil {
			log.Printf("telemetry collection error: %v", err)
			return false
		}
		if err := client.SubmitTelemetry(ctx, snap); err != nil {
			log.Printf("telemetry upload error: %v", err)
			return false
		}
		return true
	}

	// runCycle returns an error only when the server does not know this endpoint. Anything else can come right by itself.
	runCycle := func() error {
		// Say what earlier fixes did before anything else, so a fresh inventory is checked against them.
		if err := results.Send(ctx, client.ReportTaskResult); err != nil {
			log.Printf("report task results error: %v", err)
		}
		// A failed inventory upload must not stop signed fixes from being collected.
		sendInventory()
		hb, err := client.Heartbeat(ctx, protocol.HeartbeatRequest{
			ProtocolVersion: protocol.ProtocolVersion,
			DeviceID:        state.DeviceID,
			AgentVersion:    agent.AgentVersion,
			AutoHealOptIn:   *allowAutoHeal,
			ObservedAt:      time.Now().UTC(),
		})
		if agent.Refused(err) {
			return fmt.Errorf("%s does not recognise this endpoint, so nothing it sends is kept. Run the install script again with a new enrolment token", state.ServerURL)
		}
		if err != nil {
			log.Printf("heartbeat error: %v", err)
			return nil
		}
		if rotated, rotErr := agent.SyncSigningKey(state, *stateFile, hb, executor, executor.AuditSink); rotErr != nil {
			log.Printf("signing key sync rejected: %v", rotErr)
		} else if rotated {
			log.Printf("adopted rotated tenant Ed25519 signing key (rotated_at=%s)", state.KeyRotatedAt)
		}
		if *allowAutoHeal && hb.PendingTasks > 0 {
			ran, err := agent.RunFixes(ctx, client, executor, results)
			if err != nil {
				log.Printf("run fixes error: %v", err)
			}
			if ran > 0 {
				// The server only calls a fix verified once fresh inventory shows it, so send some now.
				sendInventory()
			}
		}
		return nil
	}

	if err := runCycle(); err != nil {
		if *once {
			log.Fatal(err)
		}
		log.Print(err)
	}
	if *once {
		return
	}

	interval := time.Duration(state.PollIntervalSeconds) * time.Second
	if interval < 30*time.Second {
		interval = 5 * time.Minute
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Printf("numbat-agent shutting down cleanly")
			return
		case <-ticker.C:
			if err := runCycle(); err != nil {
				log.Print(err)
			}
		}
	}
}

func runSelfCheck(ctx context.Context, serverURL, stateFile, caCertFile, pinSHA256 string, allowAutoHeal bool) {
	report := map[string]any{
		"agent_version":    agent.AgentVersion,
		"protocol_version": protocol.ProtocolVersion,
		"os":               runtime.GOOS,
		"arch":             runtime.GOARCH,
		"mode":             "read_only_telemetry",
		"state_file":       stateFile,
		"tls_pinned":       pinSHA256 != "",
		"enrolled":         false,
		"signing_key_ok":   false,
		"server_reachable": false,
	}
	if allowAutoHeal {
		report["mode"] = "auto_heal_opt_in_signed"
	}

	targetServer := serverURL
	if st, err := agent.LoadState(stateFile); err == nil {
		report["enrolled"] = true
		report["device_id"] = st.DeviceID
		report["assigned_ring"] = st.AssignedRing
		if targetServer == "" {
			targetServer = st.ServerURL
		}
		if _, err := protocol.DecodePublicKeyBase64(st.SigningPublicKeyB64); err == nil {
			report["signing_key_ok"] = true
		}
		if client, err := agent.NewClientWithTLS(targetServer, st.AgentToken, caCertFile, pinSHA256); err == nil {
			if _, err := client.Enrolment(ctx); err == nil {
				report["server_recognises_endpoint"] = true
			} else if agent.Refused(err) {
				report["server_recognises_endpoint"] = false
				report["what_to_do"] = "The server does not recognise this endpoint. Run the install script again with a new enrolment token."
			}
		}
	}

	if targetServer != "" {
		if client, err := agent.NewClientWithTLS(targetServer, "", caCertFile, pinSHA256); err == nil {
			if health, err := client.CheckHealth(ctx); err == nil {
				report["server_reachable"] = true
				report["server_health"] = health
			} else {
				report["server_error"] = err.Error()
			}
		} else {
			report["ca_error"] = err.Error()
		}
	}

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(report)
}

func defaultStatePath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "Numbat", "agent-state.json")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "/var/lib/numbat/agent-state.json"
	}
	return filepath.Join(home, ".numbat", "agent-state.json")
}

func defaultAuditPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "Numbat", "auto-heal-audit.jsonl")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "/var/lib/numbat/auto-heal-audit.jsonl"
	}
	return filepath.Join(home, ".numbat", "auto-heal-audit.jsonl")
}
