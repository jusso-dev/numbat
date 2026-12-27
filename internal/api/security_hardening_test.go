package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/compliance"
	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/m365"
	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/vuln"
)

func TestSecurityHeadersBodyCapPathTraversalRBACAndConcurrentAuditWAL(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// Create a real web directory with a sibling secret file outside WebDir to test traversal resistance.
	webDir := filepath.Join(tmpDir, "webdist")
	if err := os.MkdirAll(webDir, 0o755); err != nil {
		t.Fatalf("mkdir webdist: %v", err)
	}
	if err := os.WriteFile(filepath.Join(webDir, "index.html"), []byte("<!doctype html><html><body>Numbat SPA</body></html>"), 0o644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "secret.txt"), []byte("TOP-SECRET-OUTSIDE-WEBDIR"), 0o644); err != nil {
		t.Fatalf("write secret.txt: %v", err)
	}

	// Use an on-disk WAL SQLite DB to exercise real concurrent WAL locking under -race.
	dbPath := filepath.Join(tmpDir, "numbat-stress.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open sqlite WAL store: %v", err)
	}
	defer st.Close()

	keys, _ := st.EnsureSigningKeyPair(ctx)
	auditLog := audit.NewLogger(st.DB())
	authSvc := auth.NewService(st, auth.Config{
		SessionSecret: "sovereign-security-audit-secret-32b",
		LocalDemoAuth: true,
	})
	vulnEng := vuln.NewEngine(st)
	psaClient := heal.NewPSAClient(st, deliver.New(nil, false))
	healEng := heal.NewEngine(st, auditLog, psaClient, keys)
	m365Conn := m365.NewDemoConnector(st)
	compEng := compliance.NewEngine(st, vulnEng, m365Conn, auditLog)

	deps := Dependencies{
		Store:      st,
		Audit:      auditLog,
		Auth:       authSvc,
		Vuln:       vulnEng,
		Heal:       healEng,
		M365:       m365Conn,
		Compliance: compEng,
		WebDir:     webDir,
	}
	if err := BootstrapDemoData(ctx, deps); err != nil {
		t.Fatalf("bootstrap demo data: %v", err)
	}
	srv := NewServer(deps)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Verify strict security headers on both API and SPA endpoints.
	resp, err := http.Get(ts.URL + "/api/v1/health")
	if err != nil {
		t.Fatalf("GET health: %v", err)
	}
	resp.Body.Close()
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		resp.Header.Get("X-Frame-Options") != "DENY" ||
		resp.Header.Get("Cache-Control") != "no-store" ||
		resp.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" {
		t.Fatalf("missing expected API security headers: %+v", resp.Header)
	}

	spaResp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET SPA root: %v", err)
	}
	spaResp.Body.Close()
	if !strings.Contains(spaResp.Header.Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("expected CSP header on SPA route, got %q", spaResp.Header.Get("Content-Security-Policy"))
	}

	// 2. Verify static SPA handler rejects path traversal outside WebDir.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/../secret.txt", nil)
	srv.handleSPA(rec, req)
	bodyText := rec.Body.String()
	if strings.Contains(bodyText, "TOP-SECRET-OUTSIDE-WEBDIR") {
		t.Fatal("CRITICAL: SPA handler leaked file outside WebDir via path traversal!")
	}
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected traversal attempt to return HTTP 400, got HTTP %d (%q)", rec.Code, bodyText)
	}

	// Helper to authenticate each of the 5 sovereign RBAC personas.
	loginAs := func(identifier string) string {
		r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/auth/demo-login", "", map[string]string{"identifier": identifier})
		if r.StatusCode != http.StatusOK {
			t.Fatalf("login %q failed: HTTP %d", identifier, r.StatusCode)
		}
		var out struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&out)
		r.Body.Close()
		return out.Token
	}

	viewerTok := loginAs("viewer")
	analystTok := loginAs("analyst")
	operatorTok := loginAs("operator")
	approverTok := loginAs("approver")
	adminTok := loginAs("admin")

	// 3. Verify oversized API payload (> 4 MiB) is rejected with 413 Request Entity Too Large.
	bigBody := bytes.Repeat([]byte("A"), maxAPIRequestBodyBytes+1024)
	bigReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/attack-paths/simulate", bytes.NewReader(bigBody))
	bigReq.Header.Set("Authorization", "Bearer "+adminTok)
	bigReq.Header.Set("Content-Type", "application/json")
	bigResp, err := http.DefaultClient.Do(bigReq)
	if err != nil {
		t.Fatalf("oversized request failed: %v", err)
	}
	bigResp.Body.Close()
	if bigResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected HTTP 413 for oversized body, got HTTP %d", bigResp.StatusCode)
	}

	// 4. Verify 5-role RBAC permission matrix across sensitive attack-path, vuln, and admin endpoints.
	rbacCases := []struct {
		name       string
		method     string
		path       string
		token      string
		payload    any
		wantStatus int
	}{
		{"unauthenticated attack-paths rejected", http.MethodGet, "/api/v1/attack-paths", "", nil, http.StatusUnauthorized},
		{"viewer cannot run attack path scan", http.MethodPost, "/api/v1/attack-paths/scan", viewerTok, map[string]any{}, http.StatusForbidden},
		{"viewer cannot suppress attack path", http.MethodPost, "/api/v1/attack-paths/suppressions", viewerTok, map[string]any{"path_id": "AP-1", "reason": "test"}, http.StatusForbidden},
		{"operator cannot accept the risk of a vulnerability", http.MethodPost, "/api/v1/vulns/exceptions", operatorTok, map[string]any{"cve_id": "CVE-2025-0411", "reason": "I would rather not patch", "ttl_days": 30}, http.StatusForbidden},
		{"operator cannot accept the risk of an attack path", http.MethodPost, "/api/v1/attack-paths/suppressions", operatorTok, map[string]any{"path_id": "AP-1", "reason": "test"}, http.StatusForbidden},
		{"analyst cannot stage live non-dry-run heal from choke points", http.MethodPost, "/api/v1/attack-paths/plan-remediations", analystTok, map[string]any{"choke_point_ids": []string{"bench-disable_smbv1"}, "dry_run": false}, http.StatusForbidden},
		{"operator cannot rotate Ed25519 signing key", http.MethodPost, "/api/v1/settings/rotate-signing-key", operatorTok, nil, http.StatusForbidden},
		{"approver cannot run attack path scan", http.MethodPost, "/api/v1/attack-paths/scan", approverTok, map[string]any{}, http.StatusForbidden},
		{"analyst can download the attack paths", http.MethodGet, "/api/v1/attack-paths/export?format=html", analystTok, nil, http.StatusOK},
		{"approver can accept the risk of a vulnerability", http.MethodPost, "/api/v1/vulns/exceptions", approverTok, map[string]any{"cve_id": "CVE-2025-0411", "reason": "Month end, patched on the 3rd", "ttl_days": 14}, http.StatusCreated},
		{"a risk cannot be accepted for ever", http.MethodPost, "/api/v1/vulns/exceptions", approverTok, map[string]any{"cve_id": "CVE-2025-0411", "reason": "Month end, patched on the 3rd", "ttl_days": 3650}, http.StatusBadRequest},
		{"a risk cannot be accepted without a reason", http.MethodPost, "/api/v1/vulns/exceptions", approverTok, map[string]any{"cve_id": "CVE-2025-0411", "ttl_days": 14}, http.StatusBadRequest},
		{"a CVE that is not there cannot be accepted", http.MethodPost, "/api/v1/vulns/exceptions", approverTok, map[string]any{"cve_id": "CVE-1999-0001", "reason": "A typing mistake", "ttl_days": 14}, http.StatusBadRequest},
		{"admin can read audit ledger", http.MethodGet, "/api/v1/audit", adminTok, nil, http.StatusOK},
	}
	for _, tc := range rbacCases {
		r := doAPI(t, tc.method, ts.URL+tc.path, tc.token, tc.payload)
		raw, _ := io.ReadAll(r.Body)
		r.Body.Close()
		if r.StatusCode != tc.wantStatus {
			t.Fatalf("RBAC case %q: got HTTP %d, want %d (body: %s)", tc.name, r.StatusCode, tc.wantStatus, string(raw))
		}
	}

	// 5. Concurrent WAL read/write & tamper-evident SHA-256 hash-chain stress test.
	const workers = 16
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/simulate", analystTok, map[string]any{
					"choke_point_ids": []string{"bench-disable_smbv1"},
				})
				defer r.Body.Close()
				if r.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("worker %d simulate HTTP %d", idx, r.StatusCode)
				}
				return
			}
			r := doAPI(t, http.MethodPost, ts.URL+"/api/v1/attack-paths/profiles", adminTok, map[string]any{
				"name": fmt.Sprintf("Stress Profile %d", idx),
			})
			defer r.Body.Close()
			if r.StatusCode != http.StatusCreated {
				errCh <- fmt.Errorf("worker %d profile save HTTP %d", idx, r.StatusCode)
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}

	vr, err := auditLog.VerifyChain(ctx)
	if err != nil || !vr.Valid {
		t.Fatalf("tamper-evident audit chain corrupted under concurrent load: %+v err=%v", vr, err)
	}

	// 6. One search finds endpoints, vulnerabilities and attack paths, with one line for each CVE.
	sr := doAPI(t, http.MethodGet, ts.URL+"/api/v1/search?q=SYD-EXEC-LT04", viewerTok, nil)
	if sr.StatusCode != http.StatusOK {
		t.Fatalf("global search failed: HTTP %d", sr.StatusCode)
	}
	var searchOut struct {
		Total   int         `json:"total"`
		Results []SearchHit `json:"results"`
	}
	_ = json.NewDecoder(sr.Body).Decode(&searchOut)
	sr.Body.Close()
	seenTypes, seenIDs := map[string]bool{}, map[string]bool{}
	for _, h := range searchOut.Results {
		if seenIDs[h.Type+h.ID] {
			t.Errorf("%s %s is listed twice", h.Type, h.ID)
		}
		seenTypes[h.Type], seenIDs[h.Type+h.ID] = true, true
		if strings.Contains(h.Subtitle, "|") {
			t.Errorf("search result reads like a log line: %q", h.Subtitle)
		}
	}
	if searchOut.Total < 3 || !seenTypes["attack_path"] || !seenTypes["device"] || !seenTypes["vulnerability"] {
		t.Fatalf("expected unified search for SYD-EXEC-LT04 to span attack_path, device, and vulnerability, got %+v", searchOut)
	}
}

func TestAuditorCanReadEverythingAndChangeNothing(t *testing.T) {
	ts, _ := setupTestAPIServer(t)
	auditor, viewer := loginAs(t, ts.URL, "auditor"), loginAs(t, ts.URL, "viewer")
	for _, c := range []struct {
		who, token, method, path string
		want                     int
	}{
		{"auditor", auditor, http.MethodGet, "/api/v1/audit", 200},
		{"auditor", auditor, http.MethodPost, "/api/v1/reports/evidence-pack", 200},
		{"auditor", auditor, http.MethodGet, "/api/v1/compliance", 200},
		{"auditor", auditor, http.MethodPost, "/api/v1/vulns/sync", 403},
		{"auditor", auditor, http.MethodPost, "/api/v1/heal/jobs", 403},
		{"auditor", auditor, http.MethodPost, "/api/v1/attack-paths/scan", 403},
		{"auditor", auditor, http.MethodPost, "/api/v1/compliance/attestations", 403},
		{"viewer", viewer, http.MethodGet, "/api/v1/audit", 403},
		// The pack holds the whole audit log, so it needs the same access.
		{"viewer", viewer, http.MethodPost, "/api/v1/reports/evidence-pack", 403},
	} {
		r := doAPI(t, c.method, ts.URL+c.path, c.token, nil)
		r.Body.Close()
		if r.StatusCode != c.want {
			t.Errorf("%s %s as %s: want %d, got %d", c.method, c.path, c.who, c.want, r.StatusCode)
		}
	}
}

func TestBehindProxiesForwardedHostHardening(t *testing.T) {
	newHandler := func(proxyCount int) http.Handler {
		t.Helper()
		st, err := store.Open(":memory:")
		if err != nil {
			t.Fatalf("open store: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		authSvc := auth.NewService(st, auth.Config{
			SessionSecret: "forwarded-host-test-secret-32b!!",
			LocalDemoAuth: true,
		})
		srv := NewServer(Dependencies{
			Store:      st,
			Audit:      audit.NewLogger(st.DB()),
			Auth:       authSvc,
			ProxyCount: proxyCount,
		})
		return srv.Handler()
	}

	doPost := func(h http.Handler, host string, xfh []string, origin string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://"+host+"/api/v1/auth/logout", nil)
		req.Host = host
		for _, v := range xfh {
			req.Header.Add("X-Forwarded-Host", v)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	t.Run("ProxyCount=1 accepts matching Origin against X-Forwarded-Host without Sec-Fetch-Site", func(t *testing.T) {
		h := newHandler(1)
		if code := doPost(h, "container", []string{"numbat.example"}, "https://numbat.example"); code != http.StatusOK {
			t.Fatalf("got HTTP %d, want 200", code)
		}
		// Rightmost hop wins when a caller injects an earlier value.
		if code := doPost(h, "container", []string{"spoof.example, numbat.example"}, "https://numbat.example"); code != http.StatusOK {
			t.Fatalf("comma-separated rightmost hop: got HTTP %d, want 200", code)
		}
		if code := doPost(h, "container", []string{"spoof.example, numbat.example"}, "https://spoof.example"); code != http.StatusForbidden {
			t.Fatalf("spoofed earlier hop must be rejected: got HTTP %d, want 403", code)
		}
		// Multiple header lines use the same rightmost-hop selection.
		if code := doPost(h, "container", []string{"spoof.example", "numbat.example:8443"}, "https://numbat.example:8443"); code != http.StatusOK {
			t.Fatalf("host with port: got HTTP %d, want 200", code)
		}
		if code := doPost(h, "container", []string{"[::1]:8443"}, "https://[::1]:8443"); code != http.StatusOK {
			t.Fatalf("bracketed IPv6 with port: got HTTP %d, want 200", code)
		}
		if code := doPost(h, "container", []string{"203.0.113.10"}, "https://203.0.113.10"); code != http.StatusOK {
			t.Fatalf("IPv4 literal: got HTTP %d, want 200", code)
		}
		// Mixed-case hostname is normalised so lowercase browser Origin matches.
		if code := doPost(h, "container", []string{"Numbat.Example"}, "https://numbat.example"); code != http.StatusOK {
			t.Fatalf("mixed-case host: got HTTP %d, want 200", code)
		}
	})

	t.Run("ProxyCount=1 rejects mismatched Origin with 403", func(t *testing.T) {
		h := newHandler(1)
		if code := doPost(h, "container", []string{"numbat.example"}, "https://evil.example"); code != http.StatusForbidden {
			t.Fatalf("got HTTP %d, want 403", code)
		}
	})

	t.Run("ProxyCount=2 selects second hop from right", func(t *testing.T) {
		h := newHandler(2)
		if code := doPost(h, "container", []string{"spoof.example, numbat.example, edge.internal"}, "https://numbat.example"); code != http.StatusOK {
			t.Fatalf("got HTTP %d, want 200", code)
		}
		if code := doPost(h, "container", []string{"spoof.example, numbat.example, edge.internal"}, "https://edge.internal"); code != http.StatusForbidden {
			t.Fatalf("wrong hop accepted: got HTTP %d, want 403", code)
		}
		if code := doPost(h, "container", []string{"only-one.example"}, "https://only-one.example"); code != http.StatusForbidden {
			t.Fatalf("fewer hops than ProxyCount must not trust header: got HTTP %d, want 403", code)
		}
	})

	t.Run("ProxyCount=0 never trusts X-Forwarded-Host", func(t *testing.T) {
		h := newHandler(0)
		if code := doPost(h, "container", []string{"evil.example"}, "https://evil.example"); code != http.StatusForbidden {
			t.Fatalf("spoofed X-Forwarded-Host must be rejected when ProxyCount=0: got HTTP %d, want 403", code)
		}
	})

	t.Run("malformed X-Forwarded-Host values are ignored", func(t *testing.T) {
		h := newHandler(1)
		badValues := []string{
			"evil.example/path",
			`evil.example\path`,
			"a b",
			"user@host",
			"evil.example?q=1",
			"evil.example#frag",
			"host:99999",
			"host:0",
			"host:abc",
			"host:",
			":8080",
			"host:80:80",
			"host\r\nX-Injected: 1",
			"host\tvalue",
			"[::1]extra",
			"[127.0.0.1]",
			"bad..example",
			"-bad.example",
			"bad-.example",
			"999.999.999.999",
			"   ",
			"",
		}
		for _, bad := range badValues {
			if code := doPost(h, "container", []string{bad}, "https://container"); code != http.StatusOK {
				t.Errorf("malformed %q overwrote r.Host: got HTTP %d, want 200", bad, code)
			}
			if code := doPost(h, "container", []string{bad}, "https://"+bad); code != http.StatusForbidden {
				t.Errorf("malformed %q was trusted: got HTTP %d, want 403", bad, code)
			}
		}
	})
}
