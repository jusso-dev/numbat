package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
	"github.com/jusso-dev/numbat/internal/scanner"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/pkg/protocol"
)

type attackPathCLIOptions struct {
	ExternalTarget string
	LANCIDR        string
	OWASPURL       string
	SkipDNS        bool
	SyncM365       bool
	CollectorName  string
	ServerURL      string
	AuthToken      string
	CACertPath     string
	MarkdownOut    string
	HTMLOut        string
	NavigatorOut   string
	CABOut         string
	SARIFOut       string
	RunbooksDir    string
}

type serverAttackPathScanResp struct {
	Analysis *attackpath.AnalysisResult `json:"analysis"`
	Diff     struct {
		NewPathIDs    []string `json:"new_path_ids"`
		BrokenPathIDs []string `json:"broken_path_ids"`
	} `json:"diff"`
}

func main() {
	var (
		scanType       = flag.String("type", "external", "Scan type: external, lan, owasp, or attack-path")
		target         = flag.String("target", "", "Target host, CIDR subnet, or URL to scan")
		externalTarget = flag.String("external", "", "External hostname or IP for --type attack-path")
		lanCIDR        = flag.String("lan", "", "Internal LAN IP or CIDR (max /24) for --type attack-path")
		owaspURL       = flag.String("owasp", "", "Web application URL for --type attack-path")
		skipDNS        = flag.Bool("skip-dns", false, "Skip external DNS SPF/DKIM/DMARC/CAA lookups (useful for local IPs)")
		syncM365       = flag.Bool("sync-m365", false, "Refresh Microsoft 365 / Entra ID posture during server-correlated attack-path scan")
		collectorName  = flag.String("collector-name", defaultCollectorName(), "Human-readable name of this customer-hosted scanner collector")
		serverURL      = flag.String("server", os.Getenv("NUMBAT_SERVER_URL"), "Optional Numbat server URL to upload scan results")
		authToken      = flag.String("token", os.Getenv("NUMBAT_API_TOKEN"), "Optional Bearer token for uploading collector results")
		caCertPath     = flag.String("ca-cert", os.Getenv("NUMBAT_CA_CERT"), "Optional corporate CA PEM file for internal PKI TLS 1.2+ server verification")
		markdownOut    = flag.String("markdown-out", "", "Write every attack path to this file (.md)")
		htmlOut        = flag.String("html-out", "", "Write a summary to print to this file (.html)")
		navigatorOut   = flag.String("navigator-out", "", "Write a layer for ATT&CK Navigator to this file (.json)")
		cabOut         = flag.String("cab-out", "", "Write a change request for the five best fixes to this file (.md)")
		sarifOut       = flag.String("sarif-out", "", "Write a SARIF file for code scanning tools to this file (.sarif.json)")
		runbooksDir    = flag.String("runbooks-dir", "", "Write a runbook for each critical and high path to this folder (.md)")
		failOnCritical = flag.Bool("fail-on-critical", false, "Exit with code 2 if any critical attack path is discovered (--type attack-path)")
		maxCritical    = flag.Int("max-critical", 0, "Exit with code 2 if critical attack path count exceeds this threshold (> 0 enables)")
		maxExposure    = flag.Int("max-exposure", 0, "Exit with code 2 if aggregate exposure score exceeds this threshold (1-99, 0 disables)")
		jsonOut        = flag.Bool("json", true, "Output full scan results as JSON")
		showVersion    = flag.Bool("version", false, "Print scanner version and open protocol version")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("numbat-scanner 1.0.0 (protocol %s, %s/%s)\n", protocol.ProtocolVersion, runtime.GOOS, runtime.GOARCH)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if strings.EqualFold(*scanType, "attack-path") {
		opts := attackPathCLIOptions{
			ExternalTarget: strings.TrimSpace(*externalTarget),
			LANCIDR:        strings.TrimSpace(*lanCIDR),
			OWASPURL:       strings.TrimSpace(*owaspURL),
			SkipDNS:        *skipDNS,
			SyncM365:       *syncM365,
			CollectorName:  *collectorName,
			ServerURL:      strings.TrimSpace(*serverURL),
			AuthToken:      strings.TrimSpace(*authToken),
			CACertPath:     strings.TrimSpace(*caCertPath),
			MarkdownOut:    strings.TrimSpace(*markdownOut),
			HTMLOut:        strings.TrimSpace(*htmlOut),
			NavigatorOut:   strings.TrimSpace(*navigatorOut),
			CABOut:         strings.TrimSpace(*cabOut),
			SARIFOut:       strings.TrimSpace(*sarifOut),
			RunbooksDir:    strings.TrimSpace(*runbooksDir),
		}
		// Convenience fallback: allow --target to route cleanly by shape.
		if t := strings.TrimSpace(*target); t != "" {
			switch {
			case strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://"):
				if opts.OWASPURL == "" {
					opts.OWASPURL = t
				}
			case strings.Contains(t, "/"):
				if opts.LANCIDR == "" {
					opts.LANCIDR = t
				}
			default:
				if opts.ExternalTarget == "" {
					opts.ExternalTarget = t
				}
			}
		}

		res, err := runAttackPathCLI(ctx, opts)
		if err != nil {
			log.Fatalf("attack-path scan failed: %v", err)
		}
		if *jsonOut {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(res)
		} else {
			printAttackPathSummary(res)
		}
		if reason := evaluateAttackPathGate(res, *failOnCritical, *maxExposure, *maxCritical); reason != "" {
			log.Printf("attack path CI gate triggered: %s", reason)
			os.Exit(2)
		}
		return
	}

	if *target == "" {
		log.Fatalf("--target is required (hostname, CIDR, or URL)")
	}

	var (
		run *store.ScanRun
		err error
	)
	switch strings.ToLower(*scanType) {
	case "external":
		run, err = scanner.RunExternalScan(ctx, scanner.ExternalOptions{
			Target:        *target,
			SkipDNS:       *skipDNS,
			CollectorName: *collectorName,
		})
	case "lan":
		run, err = scanner.RunLANScan(ctx, scanner.LANOptions{
			TargetCIDR:    *target,
			CollectorName: *collectorName,
		})
	case "owasp":
		run, err = scanner.RunWebScan(ctx, scanner.WebOptions{
			TargetURL:     *target,
			CollectorName: *collectorName,
		})
	default:
		log.Fatalf("unsupported --type %q (choose external, lan, owasp, or attack-path)", *scanType)
	}
	if err != nil {
		log.Fatalf("scan failed: %v", err)
	}

	// The results are printed even when the server does not take them, so a long scan is not lost.
	var uploadErr error
	if *serverURL != "" {
		httpClient, err := buildHTTPClient(strings.TrimSpace(*caCertPath), 15*time.Second)
		if err == nil {
			err = uploadScan(ctx, httpClient, *serverURL, *authToken, run)
		}
		if uploadErr = err; err == nil {
			log.Printf("uploaded %s scan (%d findings) to %s", run.ScanType, len(run.Findings), *serverURL)
		}
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(run)
	} else {
		fmt.Printf("Scan %s (%s) completed with %d findings\n", run.ScanType, run.Target, len(run.Findings))
	}
	if uploadErr != nil {
		log.Fatalf("%s did not take the results: %v", *serverURL, uploadErr)
	}
}

func runAttackPathCLI(ctx context.Context, opts attackPathCLIOptions) (*attackpath.AnalysisResult, error) {
	if opts.ExternalTarget == "" && opts.LANCIDR == "" && opts.OWASPURL == "" && opts.ServerURL == "" {
		return nil, fmt.Errorf("specify at least one target (--external, --lan, --owasp) or --server to correlate estate attack paths")
	}

	httpClient, err := buildHTTPClient(opts.CACertPath, 30*time.Second)
	if err != nil {
		return nil, fmt.Errorf("configure TLS client: %w", err)
	}

	var localScans []store.ScanRun
	if opts.ExternalTarget != "" {
		run, err := scanner.RunExternalScan(ctx, scanner.ExternalOptions{
			Target:        opts.ExternalTarget,
			SkipDNS:       opts.SkipDNS || opts.ExternalTarget == "127.0.0.1" || opts.ExternalTarget == "localhost",
			CollectorName: opts.CollectorName,
		})
		if err != nil {
			return nil, fmt.Errorf("external scan: %w", err)
		}
		localScans = append(localScans, *run)
		if opts.ServerURL != "" {
			if err := uploadScan(ctx, httpClient, opts.ServerURL, opts.AuthToken, run); err != nil {
				return nil, fmt.Errorf("upload external scan: %w", err)
			}
		}
	}

	if opts.LANCIDR != "" {
		run, err := scanner.RunLANScan(ctx, scanner.LANOptions{
			TargetCIDR:    opts.LANCIDR,
			CollectorName: opts.CollectorName,
		})
		if err != nil {
			return nil, fmt.Errorf("lan scan: %w", err)
		}
		localScans = append(localScans, *run)
		if opts.ServerURL != "" {
			if err := uploadScan(ctx, httpClient, opts.ServerURL, opts.AuthToken, run); err != nil {
				return nil, fmt.Errorf("upload lan scan: %w", err)
			}
		}
	}

	if opts.OWASPURL != "" {
		run, err := scanner.RunWebScan(ctx, scanner.WebOptions{
			TargetURL:     opts.OWASPURL,
			CollectorName: opts.CollectorName,
		})
		if err != nil {
			return nil, fmt.Errorf("owasp scan: %w", err)
		}
		localScans = append(localScans, *run)
		if opts.ServerURL != "" {
			if err := uploadScan(ctx, httpClient, opts.ServerURL, opts.AuthToken, run); err != nil {
				return nil, fmt.Errorf("upload owasp scan: %w", err)
			}
		}
	}

	var result *attackpath.AnalysisResult
	if opts.ServerURL != "" {
		resp, err := triggerServerAttackPathScan(ctx, httpClient, opts.ServerURL, opts.AuthToken, opts.SyncM365)
		if err != nil {
			return nil, err
		}
		result = resp.Analysis
	} else {
		result = attackpath.Analyze(attackpath.Input{
			OrganisationName: "Local Assessment Target",
			Scans:            localScans,
		})
	}

	if opts.MarkdownOut != "" && result != nil {
		md := attackpath.RenderMarkdownBrief("", result)
		if err := os.WriteFile(opts.MarkdownOut, []byte(md), 0o600); err != nil {
			return nil, fmt.Errorf("write markdown brief: %w", err)
		}
	}
	if opts.HTMLOut != "" && result != nil {
		html, err := attackpath.RenderBrief("", result)
		if err != nil {
			return nil, fmt.Errorf("write the summary: %w", err)
		}
		if err := os.WriteFile(opts.HTMLOut, []byte(html), 0o600); err != nil {
			return nil, fmt.Errorf("write executive html brief: %w", err)
		}
	}
	if opts.NavigatorOut != "" && result != nil {
		nav, err := attackpath.RenderATTACKNavigatorJSON("", result)
		if err != nil {
			return nil, fmt.Errorf("render ATT&CK navigator layer: %w", err)
		}
		if err := os.WriteFile(opts.NavigatorOut, nav, 0o600); err != nil {
			return nil, fmt.Errorf("write ATT&CK navigator layer: %w", err)
		}
	}
	if opts.CABOut != "" && result != nil {
		opt := attackpath.ComputeOptimalRemediationPlan(result, 5, false)
		sim := attackpath.Simulate(result, opt.SelectedChokePointIDs)
		cab := attackpath.RenderChangeRequest("", opts.CollectorName, result, sim)
		if err := os.WriteFile(opts.CABOut, []byte(cab), 0o600); err != nil {
			return nil, fmt.Errorf("write CAB change pack: %w", err)
		}
	}
	if opts.SARIFOut != "" && result != nil {
		sarifBytes, err := attackpath.RenderSARIF("", result)
		if err != nil {
			return nil, fmt.Errorf("render SARIF 2.1.0: %w", err)
		}
		if err := os.WriteFile(opts.SARIFOut, sarifBytes, 0o600); err != nil {
			return nil, fmt.Errorf("write SARIF report: %w", err)
		}
	}
	if opts.RunbooksDir != "" && result != nil {
		if err := os.MkdirAll(opts.RunbooksDir, 0o750); err != nil {
			return nil, fmt.Errorf("create runbooks directory: %w", err)
		}
		for i := range result.Paths {
			p := &result.Paths[i]
			if p.Severity != "critical" && p.Severity != "high" {
				continue
			}
			safeName := strings.NewReplacer("/", "-", "\\", "-", "..", "-", " ", "-").Replace(p.ID)
			rbPath := filepath.Join(opts.RunbooksDir, "numbat-runbook-"+safeName+".md")
			rb := attackpath.RenderRunbook("", p, nil)
			if err := os.WriteFile(rbPath, []byte(rb), 0o600); err != nil {
				return nil, fmt.Errorf("write runbook %s: %w", p.ID, err)
			}
		}
	}
	return result, nil
}

// evaluateAttackPathGate returns a non-empty reason string when sovereign CI/CD policy gates fail.
func evaluateAttackPathGate(res *attackpath.AnalysisResult, failOnCritical bool, maxExposure, maxCritical int) string {
	if res == nil {
		return ""
	}
	if failOnCritical && res.Summary.CriticalPaths > 0 {
		return fmt.Sprintf("%d critical attack path(s) discovered", res.Summary.CriticalPaths)
	}
	if maxCritical > 0 && res.Summary.CriticalPaths > maxCritical {
		return fmt.Sprintf("critical attack paths %d exceeds policy threshold %d", res.Summary.CriticalPaths, maxCritical)
	}
	if maxExposure > 0 && res.Summary.AggregateExposureScore > maxExposure {
		return fmt.Sprintf("aggregate exposure score %d/100 exceeds policy threshold %d/100", res.Summary.AggregateExposureScore, maxExposure)
	}
	return ""
}

func buildHTTPClient(caCertPath string, timeout time.Duration) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if strings.TrimSpace(caCertPath) != "" {
		pemBytes, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %s: %w", caCertPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificates parsed from %s", caCertPath)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}, nil
}

func triggerServerAttackPathScan(ctx context.Context, client *http.Client, serverURL, token string, syncM365 bool) (*serverAttackPathScanResp, error) {
	body, _ := json.Marshal(map[string]any{
		"re_evaluate_vulns": true,
		"sync_m365":         syncM365,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(serverURL, "/")+"/api/v1/attack-paths/scan", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("attack-paths scan API returned HTTP %d", resp.StatusCode)
	}
	var out serverAttackPathScanResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if out.Analysis == nil {
		return nil, fmt.Errorf("server returned empty attack path analysis")
	}
	return &out, nil
}

func printAttackPathSummary(res *attackpath.AnalysisResult) {
	if res == nil {
		return
	}
	fmt.Printf("Attack paths: %d (%d critical, %d high, %d medium)\n",
		res.Summary.TotalPaths, res.Summary.CriticalPaths, res.Summary.HighPaths, res.Summary.MediumPaths)
	for i, p := range res.Paths {
		if i == 0 {
			fmt.Println("\nMost serious:")
		}
		if i == 5 {
			break
		}
		fmt.Printf("  %d. %s: %s\n", i+1, p.Severity, p.Title)
	}
	for i, cp := range res.ChokePoints {
		if i == 0 {
			fmt.Println("\nFixes that break the most:")
		}
		if i == 5 {
			break
		}
		paths := "paths"
		if cp.PathsBroken == 1 {
			paths = "path"
		}
		fmt.Printf("  %d. %s (breaks %d %s)\n", i+1, cp.Title, cp.PathsBroken, paths)
	}
}

func uploadScan(ctx context.Context, client *http.Client, serverURL, token string, run *store.ScanRun) error {
	payload := protocol.CollectorScanUpload{
		ProtocolVersion: protocol.ProtocolVersion,
		CollectorName:   run.CollectorName,
		ScanType:        run.ScanType,
		Target:          run.Target,
		StartedAt:       run.StartedAt,
		CompletedAt:     run.CompletedAt,
		Summary:         run.Summary,
	}
	for _, f := range run.Findings {
		payload.Findings = append(payload.Findings, protocol.CollectorScanFinding{
			Severity:    f.Severity,
			Category:    f.Category,
			Title:       f.Title,
			Description: f.Description,
			Evidence:    f.Evidence,
			Remediation: f.Remediation,
			Host:        f.Host,
			Port:        f.Port,
			Protocol:    f.Protocol,
			Metadata:    f.Metadata,
		})
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(serverURL, "/")+"/api/v1/scans/upload", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("server returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func defaultCollectorName() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "numbat-scanner-collector"
	}
	return "collector-" + h
}
