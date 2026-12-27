package api

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/audit"
	"github.com/jusso-dev/numbat/internal/auth"
	"github.com/jusso-dev/numbat/internal/heal"
	"github.com/jusso-dev/numbat/internal/store"
)

const testTenant, testClient = "11111111-2222-3333-4444-555555555555", "numbat-app"

// fakeEntra signs in whoever claims describes.
type fakeEntra struct {
	*httptest.Server
	key    *rsa.PrivateKey
	nonce  string
	claims map[string]any
}

func newFakeEntra(t *testing.T) *fakeEntra {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	f := &fakeEntra{key: key}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/keys") {
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kid": "k", "kty": "RSA", "n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes())}}})
			return
		}
		claims := map[string]any{
			"iss": f.URL + "/" + testTenant + "/v2.0", "aud": testClient, "tid": testTenant, "oid": "oid-1", "name": "Alex Tran",
			"preferred_username": "alex.tran@agency.gov.au", "exp": time.Now().Add(time.Hour).Unix(), "nonce": f.nonce,
		}
		for k, v := range f.claims {
			claims[k] = v
		}
		header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k"})
		body, _ := json.Marshal(claims)
		input := b64(header) + "." + b64(body)
		sum := sha256.Sum256([]byte(input))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": input + "." + b64(sig)})
	}))
	t.Cleanup(f.Close)
	return f
}

type signInRig struct {
	entra *fakeEntra
	app   *httptest.Server
	log   *audit.Logger
	store *store.Store
	auth  *auth.Service
}

func newSignInRig(t *testing.T, defaultRole auth.Role, change ...func(*auth.Config)) *signInRig {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	rig := &signInRig{entra: newFakeEntra(t), log: audit.NewLogger(st.DB()), store: st}
	cfg := auth.Config{SessionSecret: "secret", OIDC: auth.OIDCConfig{
		TenantID: testTenant, ClientID: testClient, RedirectURI: "https://numbat.example/callback", AuthorityHost: rig.entra.URL,
		GroupRoleMap: map[string]auth.Role{"approvers": auth.RoleApprover}, DefaultRole: defaultRole,
	}}
	for _, f := range change {
		f(&cfg)
	}
	svc := auth.NewService(st, cfg)
	rig.auth = svc
	rig.app = httptest.NewServer(NewServer(Dependencies{Store: st, Audit: rig.log, Auth: svc, Heal: heal.NewEngine(st, rig.log, nil, must(st.EnsureSigningKeyPair(t.Context())))}).Handler())
	t.Cleanup(rig.app.Close)
	return rig
}

func browser(t *testing.T) *http.Client {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func visit(t *testing.T, c *http.Client, u string) (int, string) {
	t.Helper()
	resp, err := c.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

// start begins a sign-in and returns the address Entra ID would send the browser back to.
func (r *signInRig) start(t *testing.T, c *http.Client) string {
	t.Helper()
	_, to := visit(t, c, r.app.URL+"/api/v1/auth/oidc/login")
	u, err := url.Parse(to)
	if err != nil {
		t.Fatal(err)
	}
	r.entra.nonce = u.Query().Get("nonce")
	return r.app.URL + "/api/v1/auth/oidc/callback?code=c&state=" + url.QueryEscape(u.Query().Get("state"))
}

// startConfirming is start, for somebody who is signed in already.
func (r *signInRig) startConfirming(t *testing.T, c *http.Client) string {
	t.Helper()
	_, to := visit(t, c, r.app.URL+"/api/v1/auth/oidc/login?confirm=true")
	u, err := url.Parse(to)
	if err != nil || u.Query().Get("login_hint") != "alex.tran@agency.gov.au" {
		t.Fatalf("%v, sent to %s", err, to)
	}
	r.entra.nonce = u.Query().Get("nonce")
	return r.app.URL + "/api/v1/auth/oidc/callback?code=c&state=" + url.QueryEscape(u.Query().Get("state"))
}

func (r *signInRig) signedIn(t *testing.T, c *http.Client) bool {
	t.Helper()
	code, _ := visit(t, c, r.app.URL+"/api/v1/auth/me")
	return code == http.StatusOK
}

func TestOnlyPeopleWithARoleGetIn(t *testing.T) {
	for _, c := range []struct {
		name        string
		defaultRole auth.Role
		claims      map[string]any
		want        string
	}{
		{"mapped group", "", map[string]any{"groups": []string{"other", "approvers"}}, "/"},
		{"app role", "", map[string]any{"roles": []string{"Analyst"}}, "/"},
		{"no group", "", nil, "/?signin=no_access"},
		{"unknown role", "", map[string]any{"roles": []string{"superuser"}}, "/?signin=no_access"},
		{"no group, but everyone may view", auth.RoleViewer, nil, "/"},
		{"too many groups to list", "", map[string]any{"_claim_names": map[string]string{"groups": "src1"}}, "/?signin=too_many_groups"},
		{"another tenant", auth.RoleViewer, map[string]any{"tid": "99999999-0000-0000-0000-000000000000"}, "/?signin=failed"},
		{"no tenant", auth.RoleViewer, map[string]any{"tid": ""}, "/?signin=failed"},
		{"another app", auth.RoleViewer, map[string]any{"aud": "other"}, "/?signin=failed"},
		{"replayed token", auth.RoleViewer, map[string]any{"nonce": "from-another-sign-in"}, "/?signin=failed"},
		{"expired token", auth.RoleViewer, map[string]any{"exp": 1}, "/?signin=failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rig, b := newSignInRig(t, c.defaultRole), browser(t)
			rig.entra.claims = c.claims
			if _, to := visit(t, b, rig.start(t, b)); to != c.want {
				t.Fatalf("sent to %q, want %q", to, c.want)
			}
			if got := rig.signedIn(t, b); got != (c.want == "/") {
				t.Fatalf("signed in: %v", got)
			}
			entries, _, err := rig.log.List(t.Context(), audit.Filter{Action: "auth.entra_oidc_login", Outcome: "denied"})
			if refused := strings.Contains(c.want, "no_access") || strings.Contains(c.want, "too_many"); err != nil || (len(entries) == 1) != refused {
				t.Fatalf("refusal recorded: %d entries, err=%v", len(entries), err)
			}
		})
	}
}

func TestASignInOnlyWorksInTheBrowserThatStartedIt(t *testing.T) {
	rig := newSignInRig(t, auth.RoleViewer)
	attacker, victim := browser(t), browser(t)
	link := rig.start(t, attacker)
	if _, to := visit(t, victim, link); to != "/?signin=expired" || rig.signedIn(t, victim) {
		t.Fatalf("a victim who opened the attacker's link was signed in as the attacker (%s)", to)
	}
	if _, to := visit(t, attacker, link); to != "/" {
		t.Fatalf("the browser that started was sent to %q", to)
	}
	if _, to := visit(t, attacker, link); to != "/?signin=expired" {
		t.Fatal("a sign-in could be used twice")
	}
}

func TestPagesOnOtherSitesCannotMakeChanges(t *testing.T) {
	rig := newSignInRig(t, "")
	for origin, want := range map[string]int{"https://evil.example": http.StatusForbidden, "": http.StatusOK} {
		req, _ := http.NewRequest(http.MethodPost, rig.app.URL+"/api/v1/auth/logout", nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("origin %q: got %d, want %d", origin, resp.StatusCode, want)
		}
	}
}

func TestCallersCannotChooseTheirOwnAddress(t *testing.T) {
	for _, c := range []struct {
		proxies   int
		forwarded []string
		want      string
	}{
		{0, []string{"203.0.113.9"}, "192.0.2.1"},
		{1, []string{"203.0.113.9"}, "203.0.113.9"},
		{1, []string{"1.1.1.1, 203.0.113.9"}, "203.0.113.9"},
		{1, []string{"1.1.1.1", "203.0.113.9"}, "203.0.113.9"},
		{2, []string{"1.1.1.1, 203.0.113.9, 10.0.0.5"}, "203.0.113.9"},
		{2, []string{"203.0.113.9"}, "192.0.2.1"},
		{1, nil, "192.0.2.1"},
		{1, []string{"nonsense"}, "192.0.2.1"},
		{1, []string{"2001:db8::1"}, "2001:db8::1"},
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "192.0.2.1:1234"
		for _, v := range c.forwarded {
			r.Header.Add("X-Forwarded-For", v)
		}
		got := ""
		behindProxies(c.proxies, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = clientIP(r) })).ServeHTTP(nil, r)
		if got != c.want {
			t.Errorf("%d proxies, %q: got %s, want %s", c.proxies, c.forwarded, got, c.want)
		}
	}
}

func TestAdminsCanSignPeopleOutAndMintTokens(t *testing.T) {
	ts, deps := setupTestAPIServer(t)
	admin, operator := loginAs(t, ts.URL, "admin"), loginAs(t, ts.URL, "operator")
	call := func(method, path, token string, body, out any) int {
		t.Helper()
		resp := doAPI(t, method, ts.URL+path, token, body)
		defer resp.Body.Close()
		if out != nil {
			_ = json.NewDecoder(resp.Body).Decode(out)
		}
		return resp.StatusCode
	}

	var list struct {
		Sessions []store.Session `json:"sessions"`
	}
	if code := call(http.MethodGet, "/api/v1/auth/sessions", operator, nil, nil); code != http.StatusForbidden {
		t.Fatalf("an operator could see who is signed in: %d", code)
	}
	if code := call(http.MethodGet, "/api/v1/auth/sessions", admin, nil, &list); code != http.StatusOK || len(list.Sessions) != 2 {
		t.Fatalf("got %d, %+v", code, list)
	}
	for _, s := range list.Sessions {
		if s.Role == "operator" && call(http.MethodDelete, "/api/v1/auth/sessions/"+s.ID+"?everywhere=true", admin, nil, nil) != http.StatusOK {
			t.Fatal("the session could not be ended")
		}
	}
	if code := call(http.MethodGet, "/api/v1/auth/me", operator, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("still signed in: %d", code)
	}

	for name, body := range map[string]map[string]any{
		"admin role": {"name": "x", "role": "admin", "days": 1}, "no name": {"role": "viewer", "days": 1}, "no expiry": {"name": "x", "role": "viewer"},
	} {
		if code := call(http.MethodPost, "/api/v1/auth/tokens", admin, body, nil); code != http.StatusBadRequest {
			t.Errorf("%s: got %d", name, code)
		}
	}
	var made struct {
		Token  store.APIToken `json:"token"`
		Secret string         `json:"secret"`
	}
	if code := call(http.MethodPost, "/api/v1/auth/tokens", admin, map[string]any{"name": "Canberra", "role": "collector", "days": 90}, &made); code != http.StatusCreated {
		t.Fatalf("got %d", code)
	}
	if code := call(http.MethodGet, "/api/v1/devices", made.Secret, nil, nil); code != http.StatusForbidden {
		t.Fatalf("a collector could read the inventory: %d", code)
	}
	if code := call(http.MethodPost, "/api/v1/scans/upload", made.Secret, map[string]any{}, nil); code == http.StatusForbidden || code == http.StatusUnauthorized {
		t.Fatalf("a collector could not upload: %d", code)
	}
	if code := call(http.MethodDelete, "/api/v1/auth/tokens/"+made.Token.ID, admin, nil, nil); code != http.StatusOK {
		t.Fatalf("got %d", code)
	}
	if code := call(http.MethodPost, "/api/v1/scans/upload", made.Secret, map[string]any{}, nil); code != http.StatusUnauthorized {
		t.Fatalf("a revoked token still works: %d", code)
	}

	// Signing out ends the session, not only the cookie.
	if code := call(http.MethodPost, "/api/v1/auth/logout", admin, nil, nil); code != http.StatusOK {
		t.Fatalf("got %d", code)
	}
	if code := call(http.MethodGet, "/api/v1/auth/me", admin, nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("a signed-out token still works: %d", code)
	}
	if entries, _, _ := deps.Audit.List(t.Context(), audit.Filter{ResourceType: "api_token"}); len(entries) != 2 {
		t.Fatalf("token changes recorded: %d", len(entries))
	}
}

// Entra ID only says which role somebody has when they sign in, so an old sign-in is not enough to approve something.
func TestAnOldSignInHasToBeConfirmed(t *testing.T) {
	approver := map[string]any{"groups": []string{"approvers"}}
	setUp := func(t *testing.T) (*signInRig, *http.Client) {
		rig, b := newSignInRig(t, "", func(c *auth.Config) { c.ConfirmAfter = time.Nanosecond }), browser(t)
		rig.entra.claims = approver
		if _, to := visit(t, b, rig.start(t, b)); to != "/" {
			t.Fatal(to)
		}
		return rig, b
	}
	try := func(rig *signInRig, b *http.Client, method, path string) string {
		req, _ := http.NewRequestWithContext(t.Context(), method, rig.app.URL+"/api/v1"+path, strings.NewReader("{}"))
		resp, err := b.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.Code
	}
	entries := func(rig *signInRig, outcome string) int {
		_, n, err := rig.log.List(t.Context(), audit.Filter{Action: "auth.entra_oidc_login", Outcome: outcome})
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	rig, b := setUp(t)
	if got := try(rig, b, http.MethodPost, "/heal/jobs/x/approve"); got != "confirm_sign_in" || !rig.signedIn(t, b) {
		t.Fatalf("an old sign-in was enough to decide about a fix: %q", got)
	}
	admin := browser(t)
	boss := newSignInRig(t, "", func(c *auth.Config) { c.ConfirmAfter, c.OIDC.GroupRoleMap["bosses"] = time.Nanosecond, auth.RoleAdmin })
	boss.entra.claims = map[string]any{"groups": []string{"bosses"}}
	visit(t, admin, boss.start(t, admin))
	for path, want := range map[string]bool{
		"POST /heal/jobs/x/promote": true, "POST /heal/jobs/x/resume": true, "POST /heal/jobs/x/retry-failed": true, "POST /heal/jobs/x/promote-without-proof": true,
		"POST /intune/tokens": true, "POST /intune/bundle": true, "PATCH /devices/x": true, "POST /devices/bulk-update": true,
		"POST /vulns/exceptions": true, "POST /attack-paths/suppressions": true, "POST /compliance/attestations": true, "POST /compliance/essentials/ratings": true,
		"PUT /attack-paths/policy": true, "POST /auth/tokens": true,
		// These stop something, so they work when Entra ID does not.
		"DELETE /auth/sessions/x": false, "DELETE /auth/tokens/x": false, "POST /intune/tokens/x/revoke": false,
		"POST /heal/jobs/x/cancel": false, "POST /heal/jobs/x/pause": false, "POST /heal/jobs/x/reject": false,
	} {
		method, path, _ := strings.Cut(path, " ")
		if got := try(boss, admin, method, path) == "confirm_sign_in"; got != want {
			t.Errorf("%s %s: %v", method, path, got)
		}
	}
	before := rig.jar(b)
	if _, to := visit(t, b, rig.startConfirming(t, b)); to != "/?confirmed=ok" || !rig.signedIn(t, b) || entries(rig, "success") != 2 {
		t.Fatalf("sent to %s, %d entries", to, entries(rig, "success"))
	}
	if after := rig.jar(b); after == before {
		t.Error("the browser still has the old session")
	}
	if rig.works(t, before) {
		t.Error("the session from before still works")
	}

	// Somebody else signs in, in the small window.
	rig.entra.claims = map[string]any{"groups": []string{"approvers"}, "oid": "oid-2"}
	if _, to := visit(t, b, rig.startConfirming(t, b)); to != "/?confirmed=different" || !rig.signedIn(t, b) {
		t.Errorf("sent to %s", to)
	}
	// They have lost their role, so every session of theirs ends.
	elsewhere := browser(t)
	rig.entra.claims = approver
	visit(t, elsewhere, rig.start(t, elsewhere))
	rig.entra.claims = nil
	if _, to := visit(t, b, rig.startConfirming(t, b)); to != "/?confirmed=no_access" || rig.signedIn(t, b) || rig.signedIn(t, elsewhere) {
		t.Errorf("sent to %s, still signed in here %v and elsewhere %v", to, rig.signedIn(t, b), rig.signedIn(t, elsewhere))
	}

	// A recent sign-in needs nothing.
	fresh := auth.NewService(rig.store, auth.Config{SessionSecret: "secret"})
	for age, want := range map[time.Duration]bool{0: false, 59 * time.Minute: false, 61 * time.Minute: true} {
		p := &auth.Principal{AuthProvider: "entra_oidc", IssuedAt: time.Now().Add(-age).Unix()}
		if fresh.MustConfirm(p) != want {
			t.Errorf("after %s: %v", age, !want)
		}
	}
}

func (r *signInRig) jar(c *http.Client) string {
	u, _ := url.Parse(r.app.URL)
	for _, k := range c.Jar.Cookies(u) {
		if k.Name == "numbat_session" {
			return k.Value
		}
	}
	return ""
}

func (r *signInRig) works(t *testing.T, token string) bool {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, r.app.URL+"/api/v1/auth/me", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
