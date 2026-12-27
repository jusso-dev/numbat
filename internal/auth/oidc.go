package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OIDCConfig configures Microsoft Entra ID OIDC SSO and group-to-role mapping.
type OIDCConfig struct {
	TenantID      string
	ClientID      string
	ClientSecret  string
	RedirectURI   string
	AuthorityHost string          // defaults to https://login.microsoftonline.com
	GroupRoleMap  map[string]Role // Entra Group Object ID -> Numbat Role
	// DefaultRole is for people in your tenant who match no group or app role. Leave it empty to refuse them.
	DefaultRole Role
	HTTPClient  *http.Client // for networks that inspect TLS
}

// Enabled reports whether Entra ID OIDC SSO has the required parameters configured.
func (c OIDCConfig) Enabled() bool {
	return c.TenantID != "" && c.ClientID != "" && c.RedirectURI != ""
}

// ParseGroupRoleMap reads which role each Entra group gives, such as "guid-1=admin,guid-2=approver". A mistake is an
// error, because skipping it would leave a whole group unable to sign in with nothing to say why.
func ParseGroupRoleMap(raw string) (map[string]Role, error) {
	out := make(map[string]Role)
	for _, entry := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ';' || r == '\n' }) {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		group, name, ok := strings.Cut(entry, "=")
		group, role := strings.TrimSpace(group), Role(strings.ToLower(strings.TrimSpace(name)))
		if !ok || group == "" {
			return nil, fmt.Errorf("%q is not in the form groupObjectId=role", entry)
		}
		if roleRank[role] == 0 {
			return nil, fmt.Errorf("%q is not a role. Use viewer, auditor, analyst, operator, approver or admin", name)
		}
		out[group] = role
	}
	return out, nil
}

// roleRank decides which role someone gets when several apply.
var roleRank = map[Role]int{RoleViewer: 1, RoleAuditor: 2, RoleAnalyst: 3, RoleOperator: 4, RoleApprover: 5, RoleAdmin: 6}

const entraProvider = "entra_oidc"

type pkceState struct {
	Verifier  string
	Nonce     string
	CreatedAt time.Time
	Confirms  string // the ID of somebody who is signed in, and has to show that they still may be
}

// signInLifetime is how long someone has to finish signing in.
const signInLifetime = 15 * time.Minute

// Reasons a sign-in is refused that the person can do something about.
var (
	ErrNoAccess      = errors.New("this account has not been given access to Numbat")
	ErrTooManyGroups = errors.New("this account is in too many groups for Entra ID to list, so its role is unknown")
	ErrSignInExpired = errors.New("this sign-in expired, or was started in another browser")
)

type jwkDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

// IDTokenClaims captures the Microsoft Entra ID v2.0 OIDC ID token claims.
type IDTokenClaims struct {
	Iss               string   `json:"iss"`
	Aud               string   `json:"aud"`
	Sub               string   `json:"sub"`
	OID               string   `json:"oid"`
	TID               string   `json:"tid"`
	PreferredUsername string   `json:"preferred_username"`
	Email             string   `json:"email"`
	Name              string   `json:"name"`
	Groups            []string `json:"groups"`
	Roles             []string `json:"roles"`
	Exp               int64    `json:"exp"`
	Nbf               int64    `json:"nbf"`
	Nonce             string   `json:"nonce"`

	// Entra ID leaves out the groups of someone who is in more than about 200, and sends one of these instead.
	HasGroups  bool              `json:"hasgroups"`
	ClaimNames map[string]string `json:"_claim_names"`
}

// OIDCClient handles Microsoft Entra ID OAuth2 + OIDC PKCE sign-in and RS256 JWKS verification.
type OIDCClient struct {
	cfg        OIDCConfig
	httpClient *http.Client

	mu         sync.Mutex
	states     map[string]pkceState
	jwksCache  map[string]*rsa.PublicKey
	jwksExpiry time.Time
}

// NewOIDCClient creates an Entra ID OIDC client.
func NewOIDCClient(cfg OIDCConfig) *OIDCClient {
	if cfg.AuthorityHost == "" {
		cfg.AuthorityHost = "https://login.microsoftonline.com"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &OIDCClient{
		cfg:        cfg,
		httpClient: client,
		states:     make(map[string]pkceState),
		jwksCache:  make(map[string]*rsa.PublicKey),
	}
}

// StartAuthURL builds the Entra ID sign-in address. The caller must also give the state to the browser in a
// cookie, and check it when the browser returns, so that nobody can be signed in to someone else's account.
func (c *OIDCClient) StartAuthURL() (authURL, state string, err error) { return c.startAuthURL("", "") }

// StartConfirmURL is for somebody who is signed in already. Entra ID usually answers without asking them anything.
func (c *OIDCClient) StartConfirmURL(p *Principal) (authURL, state string, err error) {
	return c.startAuthURL(p.ID, p.Email)
}

// Confirms returns whose sign-in a state is there to confirm, or nothing for an ordinary sign-in.
func (c *OIDCClient) Confirms(state string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.states[state].Confirms
}

func (c *OIDCClient) startAuthURL(confirms, email string) (authURL, state string, err error) {
	state, verifier, nonce := rand.Text(), rand.Text()+rand.Text(), rand.Text()
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	c.mu.Lock()
	c.states[state] = pkceState{Verifier: verifier, Nonce: nonce, CreatedAt: time.Now().UTC(), Confirms: confirms}
	for k, v := range c.states {
		if time.Since(v.CreatedAt) > signInLifetime {
			delete(c.states, k)
		}
	}
	c.mu.Unlock()

	q := url.Values{}
	q.Set("client_id", c.cfg.ClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", c.cfg.RedirectURI)
	q.Set("response_mode", "query")
	q.Set("scope", "openid profile email")
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if email != "" {
		q.Set("login_hint", email)
	}

	authURL = fmt.Sprintf("%s/%s/oauth2/v2.0/authorize?%s",
		strings.TrimRight(c.cfg.AuthorityHost, "/"),
		url.PathEscape(c.cfg.TenantID),
		q.Encode(),
	)
	return authURL, state, nil
}

// ExchangeCode finishes a sign-in. With ErrNoAccess and ErrTooManyGroups it also returns who was refused.
func (c *OIDCClient) ExchangeCode(ctx context.Context, state, code string) (*Principal, error) {
	c.mu.Lock()
	st, ok := c.states[state]
	delete(c.states, state)
	c.mu.Unlock()
	if !ok || time.Since(st.CreatedAt) > signInLifetime {
		return nil, ErrSignInExpired
	}

	form := url.Values{}
	form.Set("client_id", c.cfg.ClientID)
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.cfg.RedirectURI)
	form.Set("code_verifier", st.Verifier)
	if c.cfg.ClientSecret != "" {
		form.Set("client_secret", c.cfg.ClientSecret)
	}

	tokenEndpoint := fmt.Sprintf("%s/%s/oauth2/v2.0/token",
		strings.TrimRight(c.cfg.AuthorityHost, "/"),
		url.PathEscape(c.cfg.TenantID),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("entra token exchange failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("entra token endpoint returned status %d", resp.StatusCode)
	}

	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tokenResp); err != nil {
		return nil, fmt.Errorf("decode entra token response: %w", err)
	}
	if tokenResp.IDToken == "" {
		return nil, errors.New("entra token response missing id_token")
	}

	claims, err := c.VerifyIDToken(ctx, tokenResp.IDToken, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(st.Nonce)) != 1 {
		return nil, errors.New("the id_token was issued for a different sign-in")
	}
	p := c.PrincipalFromClaims(claims)
	if p.Role == "" {
		if claims.HasGroups || claims.ClaimNames["groups"] != "" {
			return p, ErrTooManyGroups
		}
		return p, ErrNoAccess
	}
	return p, nil
}

// VerifyIDToken validates RS256 signature via Entra JWKS and checks issuer, audience, tenant, and expiry.
func (c *OIDCClient) VerifyIDToken(ctx context.Context, rawJWT string, now time.Time) (*IDTokenClaims, error) {
	parts := strings.Split(rawJWT, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed JWT")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("decode JWT header: %w", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, fmt.Errorf("unmarshal JWT header: %w", err)
	}
	if hdr.Alg != "RS256" {
		return nil, fmt.Errorf("unsupported JWT algorithm %q", hdr.Alg)
	}

	pubKey, err := c.lookupKey(ctx, hdr.Kid)
	if err != nil {
		return nil, err
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("decode JWT signature: %w", err)
	}
	signingInput := parts[0] + "." + parts[1]
	digest := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return nil, fmt.Errorf("verify RS256 JWT signature: %w", err)
	}

	claimBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode JWT claims: %w", err)
	}
	var claims IDTokenClaims
	if err := json.Unmarshal(claimBytes, &claims); err != nil {
		return nil, fmt.Errorf("unmarshal JWT claims: %w", err)
	}

	expectedIssuer := fmt.Sprintf("%s/%s/v2.0", strings.TrimRight(c.cfg.AuthorityHost, "/"), c.cfg.TenantID)
	if claims.Iss != expectedIssuer {
		return nil, fmt.Errorf("unexpected issuer %q, want %q", claims.Iss, expectedIssuer)
	}
	if claims.Aud != c.cfg.ClientID {
		return nil, fmt.Errorf("unexpected audience %q", claims.Aud)
	}
	if claims.TID != c.cfg.TenantID {
		return nil, fmt.Errorf("unexpected tenant id %q", claims.TID)
	}
	if now.Unix() >= claims.Exp {
		return nil, errors.New("id_token expired")
	}
	if claims.Nbf > 0 && now.Add(2*time.Minute).Unix() < claims.Nbf {
		return nil, errors.New("id_token not yet valid")
	}
	return &claims, nil
}

// PrincipalFromClaims maps verified Entra ID claims to a Numbat Principal and highest granted RBAC role.
func (c *OIDCClient) PrincipalFromClaims(claims *IDTokenClaims) *Principal {
	email := claims.Email
	if email == "" {
		email = claims.PreferredUsername
	}
	id := claims.OID
	if id == "" {
		id = claims.Sub
	}
	role := c.resolveRole(claims.Roles, claims.Groups)
	return &Principal{
		ID:           id,
		Email:        email,
		DisplayName:  claims.Name,
		Role:         role,
		AuthProvider: entraProvider,
		TenantID:     claims.TID,
		Permissions:  PermissionsForRole(role),
	}
}

func (c *OIDCClient) resolveRole(appRoles, groups []string) Role {
	best := c.cfg.DefaultRole
	for _, r := range appRoles {
		candidate := Role(strings.ToLower(strings.TrimSpace(r)))
		if roleRank[candidate] > roleRank[best] {
			best = candidate
		}
	}
	for _, g := range groups {
		if mapped, ok := c.cfg.GroupRoleMap[g]; ok {
			if roleRank[mapped] > roleRank[best] {
				best = mapped
			}
		}
	}
	return best
}

func (c *OIDCClient) lookupKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	c.mu.Lock()
	if time.Now().UTC().Before(c.jwksExpiry) {
		if k, ok := c.jwksCache[kid]; ok {
			c.mu.Unlock()
			return k, nil
		}
	}
	c.mu.Unlock()

	jwksURL := fmt.Sprintf("%s/%s/discovery/v2.0/keys",
		strings.TrimRight(c.cfg.AuthorityHost, "/"),
		url.PathEscape(c.cfg.TenantID),
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch entra JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("entra JWKS endpoint returned status %d", resp.StatusCode)
	}
	var doc jwkDocument
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode entra JWKS: %w", err)
	}

	parsed := make(map[string]*rsa.PublicKey)
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.N == "" || k.E == "" {
			continue
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			continue
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			continue
		}
		n := new(big.Int).SetBytes(nb)
		e := int(new(big.Int).SetBytes(eb).Int64())
		parsed[k.Kid] = &rsa.PublicKey{N: n, E: e}
	}

	c.mu.Lock()
	c.jwksCache = parsed
	c.jwksExpiry = time.Now().UTC().Add(1 * time.Hour)
	k, ok := c.jwksCache[kid]
	c.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("signing key %q not found in Entra JWKS", kid)
	}
	return k, nil
}
