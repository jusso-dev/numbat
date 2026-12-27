package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

type fakeStateGateway struct {
	mu           sync.Mutex
	data         []byte
	sha256       string
	activeEpoch  string
	token        string
	restoreErr   int
	lastReason   string
	lastLen      int64
	putCount     int
	rejectedPuts int
}

func newFakeStateGateway(t *testing.T, token, epoch string) (*fakeStateGateway, *httptest.Server) {
	t.Helper()
	g := &fakeStateGateway{token: token, activeEpoch: epoch}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+g.token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if g.restoreErr != 0 {
				w.WriteHeader(g.restoreErr)
				return
			}
			if len(g.data) == 0 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set(store.HeaderStateSHA256, g.sha256)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(g.data)
		case http.MethodPut:
			if r.Header.Get(store.HeaderStateEpoch) != g.activeEpoch {
				g.rejectedPuts++
				w.WriteHeader(http.StatusConflict)
				return
			}
			body, err := io.ReadAll(r.Body)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			sum := sha256.Sum256(body)
			sumHex := hex.EncodeToString(sum[:])
			if r.Header.Get(store.HeaderStateSHA256) != sumHex {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			g.data = body
			g.sha256 = sumHex
			g.lastReason = r.Header.Get(store.HeaderStateSyncReason)
			g.lastLen = r.ContentLength
			g.putCount++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return g, srv
}

func TestStateSyncConfigFromEnv(t *testing.T) {
	t.Setenv("NUMBAT_STATE_URL", "")
	client, _, err := stateSyncConfigFromEnv(":memory:", "")
	if err != nil || client != nil {
		t.Fatalf("expected inert client when NUMBAT_STATE_URL is empty, got (%v, %v)", client, err)
	}

	t.Setenv("NUMBAT_STATE_URL", "http://127.0.0.1:9999/db")
	if _, _, err := stateSyncConfigFromEnv(":memory:", ""); err == nil {
		t.Fatal("expected :memory: to be refused when NUMBAT_STATE_URL is set")
	}

	t.Setenv("NUMBAT_STATE_SYNC_INTERVAL", "2s")
	if _, _, err := stateSyncConfigFromEnv(filepath.Join(t.TempDir(), "numbat.db"), ""); err == nil {
		t.Fatal("expected interval below 5s to be rejected")
	}

	t.Setenv("NUMBAT_STATE_SYNC_INTERVAL", "5s")
	t.Setenv("NUMBAT_STATE_URL", "http://state.example.com/db")
	t.Setenv("NUMBAT_STATE_ALLOW_HTTP", "false")
	if _, _, err := stateSyncConfigFromEnv(filepath.Join(t.TempDir(), "numbat.db"), ""); err == nil {
		t.Fatal("expected plain http to public host to be rejected")
	}
}

func TestStateSyncEndToEndPersistenceAndFencing(t *testing.T) {
	if testing.Short() {
		t.Skip("it builds and runs the real numbat-server binary")
	}
	binDir := t.TempDir()
	serverBin := filepath.Join(binDir, "numbat-server")
	if out, err := exec.Command("go", "build", "-o", serverBin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build numbat-server: %v\n%s", err, out)
	}

	const stateToken = "e2e-state-token-do-not-log"
	const secret = "e2e-session-secret-0123456789abcdef0123456789abcdef"
	gateway, gatewaySrv := newFakeStateGateway(t, stateToken, "epoch-1")
	entra := standInForEntra(t)

	freeAddr := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		return addr
	}

	startServer := func(dataDir, addr, epoch, interval string) (*exec.Cmd, *bytes.Buffer, *httptest.Server, *http.Client) {
		front := httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(&url.URL{Scheme: "http", Host: addr})
			r.Out.Host = r.In.Host
			r.SetXForwarded()
		}})
		caFile := filepath.Join(dataDir, "ca.pem")
		// Write self-signed certificate for Entra stand-in and proxy.
		if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		cmd := exec.Command(serverBin)
		cmd.Env = append(os.Environ(),
			"NUMBAT_DEMO_MODE=false",
			"NUMBAT_ADDR="+addr,
			"NUMBAT_DB_PATH="+filepath.Join(dataDir, "numbat.db"),
			"NUMBAT_WEB_DIR="+dataDir,
			"NUMBAT_DOWNLOADS_DIR="+dataDir,
			"NUMBAT_SESSION_SECRET="+secret,
			"NUMBAT_ENTRA_TENANT_ID="+testTenant,
			"NUMBAT_ENTRA_CLIENT_ID=numbat",
			"NUMBAT_ENTRA_CLIENT_SECRET=",
			"NUMBAT_ENTRA_REDIRECT_URI="+front.URL+"/api/v1/auth/oidc/callback",
			"NUMBAT_ENTRA_AUTHORITY_HOST="+entra.URL,
			"NUMBAT_ENTRA_GROUP_ROLE_MAP=admins=admin",
			"NUMBAT_CA_CERT="+caFile,
			"NUMBAT_PROXY_COUNT=1",
			"NUMBAT_ONLINE_FEEDS=false",
			"NUMBAT_BACKUP_DIR=",
			"NUMBAT_GRAPH_TENANT_ID=",
			"NUMBAT_GRAPH_CLIENT_ID=",
			"NUMBAT_GRAPH_CLIENT_SECRET=",
			"NUMBAT_STATE_URL="+gatewaySrv.URL+"/db",
			"NUMBAT_STATE_TOKEN="+stateToken,
			"NUMBAT_STATE_EPOCH="+epoch,
			"NUMBAT_STATE_SYNC_INTERVAL="+interval,
		)
		cmd.Stdout, cmd.Stderr = &logs, &logs
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		client := front.Client()
		client.Jar, _ = cookiejar.New(nil)
		return cmd, &logs, front, client
	}

	waitHealthy := func(addr string, logs *bytes.Buffer) {
		t.Helper()
		for range 150 {
			if resp, err := http.Get("http://" + addr + "/api/v1/health"); err == nil {
				_ = resp.Body.Close()
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("server did not become healthy:\n%s", logs.String())
	}

	apiCall := func(client *http.Client, baseURL, method, path string, body, into any) int {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
		}
		req, err := http.NewRequest(method, baseURL+"/api/v1"+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", baseURL)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if into != nil {
			if err := json.Unmarshal(raw, into); err != nil {
				t.Fatalf("%s %s: HTTP %d %.300s", method, path, resp.StatusCode, raw)
			}
		}
		return resp.StatusCode
	}

	signIn := func(client *http.Client, baseURL string) {
		t.Helper()
		resp, err := client.Get(baseURL + "/api/v1/auth/oidc/login")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}

	// 1. First boot against empty gateway (404), create data, SIGTERM, confirm snapshot uploaded.
	dir1 := t.TempDir()
	addr1 := freeAddr()
	cmd1, logs1, front1, person1 := startServer(dir1, addr1, "epoch-1", "30s")
	defer front1.Close()
	waitHealthy(addr1, logs1)
	signIn(person1, front1.URL)

	if code := apiCall(person1, front1.URL, http.MethodPost, "/intune/tokens", map[string]any{
		"name":         "cf-ephemeral-token",
		"default_ring": "canary",
		"ttl_days":     7,
	}, nil); code != http.StatusCreated {
		t.Fatalf("create token: HTTP %d\n%s", code, logs1.String())
	}

	var health1 struct {
		Checks []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if code := apiCall(person1, front1.URL, http.MethodGet, "/settings/health", nil, &health1); code != http.StatusOK {
		t.Fatalf("health: HTTP %d", code)
	}
	foundSync := false
	for _, c := range health1.Checks {
		if c.ID == "state-sync" {
			foundSync = true
			if c.Status != "warn" {
				t.Fatalf("expected state-sync=warn before first upload, got %q", c.Status)
			}
		}
	}
	if !foundSync {
		t.Fatalf("expected state-sync health check when NUMBAT_STATE_URL is set")
	}

	if err := cmd1.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd1.Wait(); err != nil {
		t.Fatalf("first server exit: %v\n%s", err, logs1.String())
	}
	if strings.Contains(logs1.String(), stateToken) {
		t.Fatalf("state token leaked in server logs")
	}

	gateway.mu.Lock()
	snapSHA1 := gateway.sha256
	snapLen1 := gateway.lastLen
	snapData1Len := int64(len(gateway.data))
	snapReason1 := gateway.lastReason
	puts1 := gateway.putCount
	gateway.mu.Unlock()

	if puts1 != 1 || snapReason1 != "shutdown" || snapSHA1 == "" || snapLen1 != snapData1Len {
		t.Fatalf("unexpected upload after SIGTERM: puts=%d reason=%q len=%d actual=%d sha=%q\n%s",
			puts1, snapReason1, snapLen1, snapData1Len, snapSHA1, logs1.String())
	}

	// 2. Delete local temp dir and cold-boot a fresh server from remote state.
	_ = os.RemoveAll(dir1)
	dir2 := t.TempDir()
	addr2 := freeAddr()
	cmd2, logs2, front2, person2 := startServer(dir2, addr2, "epoch-1", "5s")
	defer front2.Close()
	waitHealthy(addr2, logs2)
	signIn(person2, front2.URL)

	var tokens struct {
		Tokens []struct {
			Name string `json:"name"`
		} `json:"tokens"`
	}
	if code := apiCall(person2, front2.URL, http.MethodGet, "/intune/tokens", nil, &tokens); code != http.StatusOK {
		t.Fatalf("list tokens after restore: HTTP %d", code)
	}
	foundToken := false
	for _, tok := range tokens.Tokens {
		if tok.Name == "cf-ephemeral-token" {
			foundToken = true
		}
	}
	if !foundToken {
		t.Fatalf("restored database missing enrolment token: %+v", tokens.Tokens)
	}
	var auditRes struct {
		Valid bool `json:"valid"`
	}
	if code := apiCall(person2, front2.URL, http.MethodPost, "/audit/verify", nil, &auditRes); code != http.StatusOK || !auditRes.Valid {
		t.Fatalf("audit chain invalid after restore: HTTP %d %+v", code, auditRes)
	}

	// Advance the gateway epoch to simulate a newer instance taking over.
	// On the next periodic tick (5s), the stale server must receive 409, trigger graceful shutdown
	// on its own, exit non-zero, and never overwrite remote state.
	gateway.mu.Lock()
	gateway.activeEpoch = "epoch-2"
	gateway.mu.Unlock()

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd2.Wait() }()
	select {
	case err := <-waitCh:
		if err == nil {
			t.Fatalf("expected fenced server to exit non-zero\n%s", logs2.String())
		}
	case <-time.After(15 * time.Second):
		_ = cmd2.Process.Kill()
		<-waitCh
		t.Fatalf("stale server did not shut down after 409 fencing:\n%s", logs2.String())
	}

	gateway.mu.Lock()
	snapSHA2 := gateway.sha256
	puts2 := gateway.putCount
	rejected := gateway.rejectedPuts
	gateway.mu.Unlock()
	if snapSHA2 != snapSHA1 || puts2 != puts1 || rejected != 1 {
		t.Fatalf("fenced server must not overwrite or retry state: sha=%q/%q puts=%d/%d rejected=%d\n%s",
			snapSHA2, snapSHA1, puts2, puts1, rejected, logs2.String())
	}

	// 3. Verify 500 on restore refuses to boot (fail closed).
	gateway.mu.Lock()
	gateway.restoreErr = http.StatusInternalServerError
	gateway.activeEpoch = "epoch-3"
	gateway.mu.Unlock()

	dir3 := t.TempDir()
	addr3 := freeAddr()
	cmd3, logs3, front3, _ := startServer(dir3, addr3, "epoch-3", "30s")
	defer front3.Close()
	if err := cmd3.Wait(); err == nil {
		t.Fatalf("expected server to refuse to boot on HTTP 500 restore\n%s", logs3.String())
	}
	if _, err := os.Stat(filepath.Join(dir3, "numbat.db")); !os.IsNotExist(err) {
		t.Fatalf("fail-closed boot must not create local database")
	}
	if strings.Contains(logs3.String(), stateToken) {
		t.Fatalf("state token leaked in fail-closed logs")
	}
}
