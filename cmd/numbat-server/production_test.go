package main

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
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
	"testing"
	"time"
)

const testTenant = "11111111-2222-3333-4444-555555555555"

// production runs the server as a customer does: the real program, set up for Entra ID, behind a proxy that has the
// certificate. The rest of the tests use sample data or call the code directly.
type production struct {
	t       *testing.T
	bin     string
	data    string
	addr    string
	front   *httptest.Server // the address that people and agents use
	entra   *httptest.Server
	ca      string
	person  *http.Client
	process *exec.Cmd
	log     bytes.Buffer
}

func (p *production) env() []string {
	return append(os.Environ(), "NUMBAT_DEMO_MODE=false", "NUMBAT_ADDR="+p.addr, "NUMBAT_DB_PATH="+filepath.Join(p.data, "numbat.db"), "NUMBAT_WEB_DIR="+p.data, "NUMBAT_DOWNLOADS_DIR="+p.data,
		"NUMBAT_SESSION_SECRET="+strings.Repeat("for-this-test-only-", 3), "NUMBAT_ENTRA_TENANT_ID="+testTenant, "NUMBAT_ENTRA_CLIENT_ID=numbat", "NUMBAT_ENTRA_CLIENT_SECRET=",
		"NUMBAT_ENTRA_REDIRECT_URI="+p.front.URL+"/api/v1/auth/oidc/callback", "NUMBAT_ENTRA_AUTHORITY_HOST="+p.entra.URL, "NUMBAT_ENTRA_GROUP_ROLE_MAP=admins=admin", "NUMBAT_CA_CERT="+p.ca,
		"NUMBAT_PROXY_COUNT=1", "NUMBAT_ONLINE_FEEDS=false", "NUMBAT_BACKUP_DIR=", "NUMBAT_GRAPH_TENANT_ID=", "NUMBAT_GRAPH_CLIENT_ID=", "NUMBAT_GRAPH_CLIENT_SECRET=")
}

func (p *production) start() {
	p.t.Helper()
	p.process = exec.Command(filepath.Join(p.bin, "numbat-server"))
	p.process.Env, p.process.Stdout, p.process.Stderr = p.env(), &p.log, &p.log
	if err := p.process.Start(); err != nil {
		p.t.Fatal(err)
	}
	for range 150 {
		if resp, err := http.Get("http://" + p.addr + "/api/v1/health"); err == nil {
			_ = resp.Body.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	p.t.Fatalf("the server did not start:\n%s", p.log.String())
}

func (p *production) stop() {
	_ = p.process.Process.Signal(os.Interrupt)
	_ = p.process.Wait()
}

// call uses the API as the person who is signed in.
func (p *production) call(method, path string, body, into any) int {
	p.t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest(method, p.front.URL+"/api/v1"+path, bytes.NewReader(raw))
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", p.front.URL)
	resp, err := p.person.Do(req)
	if err != nil {
		p.t.Fatal(err)
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(resp.Body)
	if into != nil {
		if err := json.Unmarshal(answer, into); err != nil {
			p.t.Fatalf("%s %s: HTTP %d %.300s", method, path, resp.StatusCode, answer)
		}
	}
	return resp.StatusCode
}

// agent runs the real agent once, with a token when it is being installed.
func (p *production) agent(token string) (string, error) {
	args := []string{"--state-file", filepath.Join(p.data, "agent", "state.json"), "--local-audit-log", filepath.Join(p.data, "agent", "audit.jsonl"), "--ca-cert", p.ca, "--once"}
	if token != "" {
		args = append(args, "--server", p.front.URL)
	}
	cmd := exec.Command(filepath.Join(p.bin, "numbat-agent"), args...)
	cmd.Env = append(os.Environ(), "NUMBAT_ENROL_TOKEN="+token, "NUMBAT_SERVER_URL=")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (p *production) endpoints() (ids []string) {
	p.t.Helper()
	var list struct {
		Devices []struct {
			ID string `json:"id"`
		} `json:"devices"`
	}
	if code := p.call(http.MethodGet, "/devices", nil, &list); code != http.StatusOK {
		p.t.Fatalf("the endpoints could not be listed: HTTP %d", code)
	}
	for _, d := range list.Devices {
		ids = append(ids, d.ID)
	}
	return ids
}

func (p *production) enrolmentToken() string {
	p.t.Helper()
	var made struct {
		Token string `json:"plaintext_token"`
	}
	if code := p.call(http.MethodPost, "/intune/tokens", map[string]any{"name": "servers", "default_ring": "canary", "ttl_days": 1}, &made); code != http.StatusCreated || made.Token == "" {
		p.t.Fatalf("no enrolment token: HTTP %d", code)
	}
	return made.Token
}

// standInForEntra signs in one administrator.
func standInForEntra(t *testing.T) *httptest.Server {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	nonce := ""
	var entra *httptest.Server
	entra = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/authorize"):
			q := r.URL.Query()
			nonce = q.Get("nonce")
			http.Redirect(w, r, q.Get("redirect_uri")+"?code=c&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
		case strings.HasSuffix(r.URL.Path, "/keys"):
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kid": "k", "kty": "RSA", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
		default:
			header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k"})
			claims, _ := json.Marshal(map[string]any{"iss": entra.URL + "/" + testTenant + "/v2.0", "aud": "numbat", "tid": testTenant, "oid": "o", "name": "Alex Tran", "preferred_username": "alex.tran@agency.example",
				"groups": []string{"admins"}, "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce})
			input := b64(header) + "." + b64(claims)
			sum := sha256.Sum256([]byte(input))
			sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": input + "." + b64(sig)})
		}
	}))
	t.Cleanup(entra.Close)
	return entra
}

func newProduction(t *testing.T) *production {
	t.Helper()
	p := &production{t: t, bin: t.TempDir(), data: t.TempDir(), entra: standInForEntra(t)}
	for _, program := range []string{"numbat-server", "numbat-agent"} {
		if out, err := exec.Command("go", "build", "-o", filepath.Join(p.bin, program), "../"+program).CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", program, err, out)
		}
	}
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p.addr = free.Addr().String()
	_ = free.Close()

	p.front = httptest.NewTLSServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(&url.URL{Scheme: "http", Host: p.addr})
		r.Out.Host = r.In.Host
		r.SetXForwarded()
	}})
	t.Cleanup(p.front.Close)
	// Both test servers have the same certificate, which signs itself.
	p.ca = filepath.Join(p.data, "ca.pem")
	if err := os.WriteFile(p.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.front.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	p.person = p.front.Client()
	p.person.Jar, _ = cookiejar.New(nil)
	p.start()
	t.Cleanup(p.stop)
	return p
}

func (p *production) signIn() {
	p.t.Helper()
	resp, err := p.person.Get(p.front.URL + "/api/v1/auth/oidc/login")
	if err != nil {
		p.t.Fatal(err)
	}
	_ = resp.Body.Close()
	var who struct {
		Principal struct{ Role, Email string } `json:"principal"`
	}
	if code := p.call(http.MethodGet, "/auth/me", nil, &who); code != http.StatusOK || who.Principal.Role != "admin" {
		p.t.Fatalf("not signed in: HTTP %d %+v\n%s", code, who, p.log.String())
	}
}

func TestProductionFromInstallToRestore(t *testing.T) {
	if testing.Short() {
		t.Skip("it builds and runs the real programs")
	}
	p := newProduction(t)
	if code := p.call(http.MethodGet, "/devices", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("somebody who has not signed in got HTTP %d", code)
	}
	p.signIn()

	// Install the agent, and again as an upgrade.
	for range 2 {
		if out, err := p.agent(p.enrolmentToken()); err != nil {
			t.Fatalf("install: %v\n%s", err, out)
		}
	}
	first := p.endpoints()
	if len(first) != 1 {
		t.Fatalf("one computer is %d endpoints", len(first))
	}
	var backup struct {
		Backup struct{ Path string } `json:"backup"`
	}
	if code := p.call(http.MethodPost, "/settings/database-backups", nil, &backup); code >= 300 || backup.Backup.Path == "" {
		t.Fatalf("no backup: HTTP %d", code)
	}

	// Removed in Numbat, its agent says so. Installing it again brings it back.
	if code := p.call(http.MethodDelete, "/devices/"+first[0], nil, nil); code != http.StatusOK {
		t.Fatalf("remove: HTTP %d", code)
	}
	if out, err := p.agent(""); err == nil || !strings.Contains(out, "does not recognise this endpoint") {
		t.Errorf("a removed endpoint should fail, and say why: %v\n%s", err, out)
	}
	if out, err := p.agent(p.enrolmentToken()); err != nil {
		t.Fatalf("install after removal: %v\n%s", err, out)
	}
	second := p.endpoints()
	if len(second) != 1 || second[0] == first[0] {
		t.Fatalf("it did not enrol again: %v, then %v", first, second)
	}

	// Restore the backup. The server refuses while it runs, and brings back the first endpoint afterwards.
	restore := func() (string, error) {
		cmd := exec.Command(filepath.Join(p.bin, "numbat-server"), "--restore", "latest")
		cmd.Env = p.env()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := restore(); err == nil || !strings.Contains(out, "Stop it first") {
		t.Fatalf("it restored under a running server: %v\n%s", err, out)
	}
	p.stop()
	if out, err := restore(); err != nil || !strings.Contains(out, "which has 1 endpoint.") {
		t.Fatalf("restore: %v\n%s", err, out)
	}
	p.start()
	p.signIn()
	if back := p.endpoints(); len(back) != 1 || back[0] != first[0] {
		t.Errorf("the restored server has %v, and the backup had %v", back, first)
	}
	if out, err := p.agent(p.enrolmentToken()); err != nil {
		t.Fatalf("install after a restore: %v\n%s", err, out)
	}
	if both := p.endpoints(); len(both) != 2 {
		t.Errorf("the endpoint that enrolled after the backup is missing: %v", both)
	}
	var audit struct {
		Valid bool `json:"valid"`
	}
	if p.call(http.MethodPost, "/audit/verify", nil, &audit); !audit.Valid {
		t.Error("the audit log did not survive")
	}
}
