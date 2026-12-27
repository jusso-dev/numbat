package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

func newTestService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return NewService(st, Config{SessionSecret: "test-signing-secret-32-bytes-minimum", LocalDemoAuth: true}), st
}

func bearer(token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

func TestSessionsCanBeEnded(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	p, err := svc.DemoPrincipal("approver")
	if err != nil || p.Role != RoleApprover {
		t.Fatalf("got %+v, %v", p, err)
	}
	signIn := func() (string, *Principal) {
		t.Helper()
		tok, err := svc.StartSession(ctx, *p, "192.0.2.1", "test")
		if err != nil {
			t.Fatal(err)
		}
		got, err := svc.AuthenticateRequest(bearer(tok))
		if err != nil || got.Email != p.Email || got.Role != RoleApprover {
			t.Fatalf("got %+v, %v", got, err)
		}
		return tok, got
	}
	works := func(tok string) bool {
		_, err := svc.AuthenticateRequest(bearer(tok))
		return err == nil
	}

	laptop, onLaptop := signIn()
	phone, _ := signIn()
	if open, _ := svc.OpenSessions(ctx); len(open) != 2 {
		t.Fatalf("%d open sessions, want 2", len(open))
	}
	if works(laptop+"x") || works("nonsense") {
		t.Fatal("a changed token was accepted")
	}
	if _, err := st.EndSession(ctx, onLaptop.SessionID); err != nil || works(laptop) || !works(phone) {
		t.Fatal("ending one session should end only that one")
	}
	if n, err := st.EndSessionsOf(ctx, p.ID); err != nil || n != 1 || works(phone) {
		t.Fatalf("ended %d, %v", n, err)
	}

	// Left alone too long.
	idle, onIdle := signIn()
	if err := st.TouchSession(ctx, onIdle.SessionID, time.Now().Add(-2*time.Hour)); err != nil || works(idle) {
		t.Fatal("an unused session was still open")
	}
	// A database copy or a different server secret is not enough to make a token.
	other := NewService(st, Config{SessionSecret: "another"})
	fresh, _ := signIn()
	if _, err := other.AuthenticateRequest(bearer(fresh)); err == nil {
		t.Fatal("a token signed with another secret was accepted")
	}
}

func TestAPITokensAreLimitedAndRevocable(t *testing.T) {
	ctx := context.Background()
	svc, st := newTestService(t)
	mint := func(role Role, life time.Duration) (string, string) {
		t.Helper()
		tok, secret, err := st.CreateAPIToken(ctx, "Canberra collector", string(role), "admin@example.gov.au", life)
		if err != nil {
			t.Fatal(err)
		}
		return tok.ID, secret
	}
	id, secret := mint(RoleCollector, time.Hour)
	p, err := svc.AuthenticateRequest(bearer(secret))
	if err != nil {
		t.Fatal(err)
	}
	if !HasPermission(p.Role, PermScansUpload) || HasPermission(p.Role, PermDevicesRead) || HasPermission(p.Role, PermScansRun) {
		t.Fatalf("a collector should only upload: %v", p.Permissions)
	}
	if _, err := st.RevokeAPIToken(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AuthenticateRequest(bearer(secret)); err == nil {
		t.Fatal("a revoked token still works")
	}
	_, expired := mint(RoleViewer, -time.Minute)
	_, tooStrong := mint(RoleAdmin, time.Hour)
	for name, tok := range map[string]string{"expired": expired, "admin": tooStrong, "unknown": store.APITokenPrefix + "_x"} {
		if _, err := svc.AuthenticateRequest(bearer(tok)); err == nil {
			t.Errorf("an %s token was accepted", name)
		}
	}
	for _, role := range TokenRoles {
		for _, perm := range []Permission{PermHealRequest, PermHealApprove, PermHealExecute, PermDevicesWrite, PermSettingsManage, PermComplianceAttest} {
			if HasPermission(role, perm) {
				t.Errorf("API tokens with the %s role can use %s", role, perm)
			}
		}
	}
}

func TestEntraOIDCVerifyRS256AndGroupMapping(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	kid := "entra-key-1"
	tenantID := "11111111-2222-3333-4444-555555555555"
	clientID := "numbat-app-client-id"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/"+tenantID+"/discovery/v2.0/keys" {
			eBytes := big.NewInt(int64(priv.PublicKey.E)).Bytes()
			doc := jwkDocument{
				Keys: []jwkKey{{
					Kid: kid,
					Kty: "RSA",
					Alg: "RS256",
					Use: "sig",
					N:   base64.RawURLEncoding.EncodeToString(priv.PublicKey.N.Bytes()),
					E:   base64.RawURLEncoding.EncodeToString(eBytes),
				}},
			}
			_ = json.NewEncoder(w).Encode(doc)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	client := NewOIDCClient(OIDCConfig{
		TenantID:      tenantID,
		ClientID:      clientID,
		RedirectURI:   "https://numbat.internal/api/v1/auth/oidc/callback",
		AuthorityHost: srv.URL,
		GroupRoleMap: map[string]Role{
			"grp-sec-approvers": RoleApprover,
		},
		DefaultRole: RoleViewer,
	})

	now := time.Now().UTC()
	hdrJSON, _ := json.Marshal(jwtHeader{Alg: "RS256", Kid: kid, Typ: "JWT"})
	claimsJSON, _ := json.Marshal(IDTokenClaims{
		Iss:               srv.URL + "/" + tenantID + "/v2.0",
		Aud:               clientID,
		OID:               "oid-user-99",
		TID:               tenantID,
		PreferredUsername: "sarah.connor@agency.gov.au",
		Name:              "Sarah Connor",
		Groups:            []string{"grp-sec-approvers"},
		Exp:               now.Add(10 * time.Minute).Unix(),
		Nbf:               now.Add(-1 * time.Minute).Unix(),
	})

	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(claimsJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	rawJWT := signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)

	claims, err := client.VerifyIDToken(context.Background(), rawJWT, now)
	if err != nil {
		t.Fatalf("VerifyIDToken failed: %v", err)
	}
	principal := client.PrincipalFromClaims(claims)
	if principal.Role != RoleApprover {
		t.Fatalf("expected mapped approver role, got %s", principal.Role)
	}
	if principal.Email != "sarah.connor@agency.gov.au" {
		t.Fatalf("unexpected email %s", principal.Email)
	}
}

func TestParseGroupRoleMap(t *testing.T) {
	m, err := ParseGroupRoleMap(" grp-admin=Admin , grp-ap=approver; grp-op = operator ,\n grp-au=auditor , ")
	want := map[string]Role{"grp-admin": RoleAdmin, "grp-ap": RoleApprover, "grp-op": RoleOperator, "grp-au": RoleAuditor}
	if err != nil || !maps.Equal(m, want) {
		t.Fatalf("got %v, %v", m, err)
	}
	if m, err := ParseGroupRoleMap("   "); err != nil || len(m) != 0 {
		t.Fatalf("nothing set should be allowed, got %v, %v", m, err)
	}
	for _, bad := range []string{"grp-1", "=admin", "grp-1=", "grp-1=superroot", "grp-1=admin,grp-2=viewr", "grp-1=collector"} {
		if _, err := ParseGroupRoleMap(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestAuditorReadsTheAuditLogAndChangesNothing(t *testing.T) {
	want := append(PermissionsForRole(RoleViewer), PermAuditRead)
	slices.Sort(want)
	got := PermissionsForRole(RoleAuditor)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("an auditor should have a viewer's permissions and the audit log, got %v", got)
	}
	if HasPermission(RoleViewer, PermAuditRead) {
		t.Fatal("a viewer should not read the audit log")
	}
}
