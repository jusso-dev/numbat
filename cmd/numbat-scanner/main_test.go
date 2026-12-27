package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/attackpath"
)

func TestRunAttackPathCLIStandaloneAndMarkdownBrief(t *testing.T) {
	// Vulnerable local web target exposing /.env over HTTP
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("APP_SECRET=demo\n"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer targetSrv.Close()

	tmpDir := t.TempDir()
	briefPath := filepath.Join(tmpDir, "attack-paths-brief.md")
	htmlPath := filepath.Join(tmpDir, "attack-paths-brief.html")
	navPath := filepath.Join(tmpDir, "mitre-attack-navigator.json")
	cabPath := filepath.Join(tmpDir, "cab-change-pack.md")
	sarifPath := filepath.Join(tmpDir, "attack-paths.sarif.json")
	runbooksDir := filepath.Join(tmpDir, "runbooks")

	res, err := runAttackPathCLI(context.Background(), attackPathCLIOptions{
		OWASPURL:      targetSrv.URL,
		CollectorName: "cli-test-collector",
		MarkdownOut:   briefPath,
		HTMLOut:       htmlPath,
		NavigatorOut:  navPath,
		CABOut:        cabPath,
		SARIFOut:      sarifPath,
		RunbooksDir:   runbooksDir,
	})
	if err != nil {
		t.Fatalf("runAttackPathCLI standalone failed: %v", err)
	}
	if res.Summary.TotalPaths < 1 || res.Summary.CriticalPaths < 1 {
		t.Fatalf("expected >= 1 critical web attack path from exposed /.env, got %+v", res.Summary)
	}

	mdBytes, err := os.ReadFile(briefPath)
	if err != nil {
		t.Fatalf("read markdown brief: %v", err)
	}
	if !strings.Contains(string(mdBytes), "only works together with other fixes") || strings.Contains(string(mdBytes), "\u2014") {
		t.Fatalf("unexpected markdown brief:\n%s", string(mdBytes))
	}

	htmlBytes, err := os.ReadFile(htmlPath)
	if err != nil || !strings.Contains(string(htmlBytes), "<html") || strings.Contains(string(htmlBytes), "\u2014") {
		t.Fatalf("unexpected HTML brief (err=%v)", err)
	}
	navBytes, err := os.ReadFile(navPath)
	if err != nil || !strings.Contains(string(navBytes), `"domain": "enterprise-attack"`) {
		t.Fatalf("unexpected ATT&CK Navigator JSON (err=%v): %s", err, string(navBytes))
	}
	cabBytes, err := os.ReadFile(cabPath)
	if err != nil || !strings.Contains(string(cabBytes), "# Change request: close ") || strings.Contains(string(cabBytes), "\u2014") {
		t.Fatalf("unexpected CAB change pack (err=%v): %s", err, string(cabBytes))
	}
	sarifBytes, err := os.ReadFile(sarifPath)
	if err != nil || !strings.Contains(string(sarifBytes), `"version": "2.1.0"`) || strings.Contains(string(sarifBytes), "\u2014") {
		t.Fatalf("unexpected SARIF 2.1.0 output (err=%v): %s", err, string(sarifBytes))
	}
	rbEntries, err := os.ReadDir(runbooksDir)
	if err != nil || len(rbEntries) < 1 {
		t.Fatalf("expected >= 1 generated incident containment runbook in %s, got len=%d err=%v", runbooksDir, len(rbEntries), err)
	}
	rbRaw, err := os.ReadFile(filepath.Join(runbooksDir, rbEntries[0].Name()))
	if err != nil || !strings.Contains(string(rbRaw), "## When it is done") || strings.Contains(string(rbRaw), "\u2014") {
		t.Fatalf("unexpected CLI runbook file %s (err=%v)", rbEntries[0].Name(), err)
	}

	// Verify CI policy gating helper (--fail-on-critical, --max-exposure, and --max-critical)
	if msg := evaluateAttackPathGate(res, true, 0, 0); msg == "" {
		t.Fatal("expected failOnCritical gate to fail when critical paths > 0")
	}
	if msg := evaluateAttackPathGate(res, false, 10, 0); msg == "" {
		t.Fatal("expected maxExposure=10 gate to fail on critical web exposure")
	}
	if msg := evaluateAttackPathGate(res, false, 99, 0); msg != "" {
		t.Fatalf("expected maxExposure=99 gate to pass, got %q", msg)
	}
	// Synthetic critical threshold check
	multiCrit := &attackpath.AnalysisResult{Summary: attackpath.AnalysisSummary{CriticalPaths: 4, AggregateExposureScore: 55}}
	if msg := evaluateAttackPathGate(multiCrit, false, 0, 2); msg == "" {
		t.Fatal("expected maxCritical=2 gate to fail when critical paths = 4")
	}
	if msg := evaluateAttackPathGate(multiCrit, false, 0, 5); msg != "" {
		t.Fatalf("expected maxCritical=5 gate to pass when critical paths = 4, got %q", msg)
	}
}

func TestRunAttackPathCLIServerCorrelatedUploadAndScan(t *testing.T) {
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer targetSrv.Close()

	uploads := 0
	scansTriggered := 0
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/scans/upload":
			uploads++
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/attack-paths/scan":
			scansTriggered++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(serverAttackPathScanResp{
				Analysis: &attackpath.AnalysisResult{
					Summary: attackpath.AnalysisSummary{
						TotalPaths:             3,
						CriticalPaths:          1,
						HighPaths:              2,
						AggregateExposureScore: 54,
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockServer.Close()

	res, err := runAttackPathCLI(context.Background(), attackPathCLIOptions{
		OWASPURL:      targetSrv.URL,
		CollectorName: "cli-test-collector",
		ServerURL:     mockServer.URL,
		AuthToken:     "test-token",
	})
	if err != nil {
		t.Fatalf("runAttackPathCLI server-correlated failed: %v", err)
	}
	if uploads != 1 || scansTriggered != 1 {
		t.Fatalf("expected 1 upload and 1 attack-paths scan trigger, got uploads=%d triggers=%d", uploads, scansTriggered)
	}
	if res.Summary.TotalPaths != 3 || res.Summary.AggregateExposureScore != 54 {
		t.Fatalf("unexpected correlated result: %+v", res.Summary)
	}
}

func TestBuildHTTPClientCustomCorporateCA(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	caPath := filepath.Join(t.TempDir(), "corp-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ts.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write CA pem: %v", err)
	}

	client, err := buildHTTPClient(caPath, time.Minute)
	if err != nil {
		t.Fatalf("buildHTTPClient: %v", err)
	}
	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("expected custom corporate CA TLS request to succeed: %v", err)
	}
	resp.Body.Close()

	badPath := filepath.Join(t.TempDir(), "bad.pem")
	_ = os.WriteFile(badPath, []byte("not-a-pem"), 0o600)
	if _, err := buildHTTPClient(badPath, 5*time.Second); err == nil {
		t.Fatal("expected invalid CA PEM to return error")
	}
}
