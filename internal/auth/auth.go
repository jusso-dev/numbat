package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/jusso-dev/numbat/internal/store"
)

// Role enumerates Numbat's RBAC roles.
type Role string

const (
	RoleViewer Role = "viewer"
	// RoleAuditor sees everything a viewer does, and the audit log as well. It cannot change anything.
	RoleAuditor  Role = "auditor"
	RoleAnalyst  Role = "analyst"
	RoleOperator Role = "operator"
	RoleApprover Role = "approver"
	RoleAdmin    Role = "admin"
	// RoleCollector is only for API tokens. A network collector runs on many sites, so its token can upload
	// results and nothing else.
	RoleCollector Role = "collector"
)

// TokenRoles are the roles an API token can have. Nothing that changes endpoints or approves changes is
// here, because those need a person.
var TokenRoles = []Role{RoleCollector, RoleViewer, RoleAuditor, RoleAnalyst}

// Permission identifies a granular RBAC capability.
type Permission string

const (
	PermDevicesRead    Permission = "devices:read"
	PermDevicesWrite   Permission = "devices:write"
	PermVulnsRead      Permission = "vulns:read"
	PermVulnsSync      Permission = "vulns:sync"
	PermScansRead      Permission = "scans:read"
	PermScansRun       Permission = "scans:run"
	PermScansUpload    Permission = "scans:upload"
	PermHealRead       Permission = "heal:read"
	PermHealPlan       Permission = "heal:plan"
	PermHealRequest    Permission = "heal:request"
	PermHealApprove    Permission = "heal:approve"
	PermHealExecute    Permission = "heal:execute"
	PermM365Read       Permission = "m365:read"
	PermM365Sync       Permission = "m365:sync"
	PermReportsExport  Permission = "reports:export"
	PermIntunePackage  Permission = "intune:package"
	PermAuditRead      Permission = "audit:read"
	PermSettingsManage Permission = "settings:manage"
	// PermComplianceAttest lets someone vouch for a control Numbat cannot check. It sits with the governance
	// roles, so the people who run changes do not also sign off on them.
	PermComplianceAttest Permission = "compliance:attest"
	// PermRiskAccept lets someone decide not to fix a problem for now. Operators do not have it, for the same reason.
	PermRiskAccept Permission = "risk:accept"
)

var rolePermissions = map[Role]map[Permission]bool{
	RoleCollector: {
		PermScansUpload: true,
	},
	RoleViewer: {
		PermDevicesRead:   true,
		PermVulnsRead:     true,
		PermScansRead:     true,
		PermHealRead:      true,
		PermM365Read:      true,
		PermReportsExport: true,
	},
	RoleAuditor: {
		PermDevicesRead:   true,
		PermVulnsRead:     true,
		PermScansRead:     true,
		PermHealRead:      true,
		PermM365Read:      true,
		PermReportsExport: true,
		PermAuditRead:     true,
	},
	RoleAnalyst: {
		PermDevicesRead:   true,
		PermVulnsRead:     true,
		PermVulnsSync:     true,
		PermScansRead:     true,
		PermScansRun:      true,
		PermScansUpload:   true,
		PermHealRead:      true,
		PermHealPlan:      true,
		PermM365Read:      true,
		PermReportsExport: true,
		PermAuditRead:     true,
	},
	RoleOperator: {
		PermDevicesRead:   true,
		PermDevicesWrite:  true,
		PermVulnsRead:     true,
		PermVulnsSync:     true,
		PermScansRead:     true,
		PermScansRun:      true,
		PermScansUpload:   true,
		PermHealRead:      true,
		PermHealPlan:      true,
		PermHealRequest:   true,
		PermHealExecute:   true,
		PermM365Read:      true,
		PermM365Sync:      true,
		PermReportsExport: true,
		PermIntunePackage: true,
		PermAuditRead:     true,
	},
	RoleApprover: {
		PermDevicesRead:      true,
		PermVulnsRead:        true,
		PermScansRead:        true,
		PermHealRead:         true,
		PermHealPlan:         true,
		PermHealApprove:      true,
		PermM365Read:         true,
		PermReportsExport:    true,
		PermAuditRead:        true,
		PermComplianceAttest: true,
		PermRiskAccept:       true,
	},
	RoleAdmin: {
		PermDevicesRead:      true,
		PermDevicesWrite:     true,
		PermVulnsRead:        true,
		PermVulnsSync:        true,
		PermScansRead:        true,
		PermScansRun:         true,
		PermScansUpload:      true,
		PermHealRead:         true,
		PermHealPlan:         true,
		PermHealRequest:      true,
		PermHealApprove:      true,
		PermHealExecute:      true,
		PermM365Read:         true,
		PermM365Sync:         true,
		PermReportsExport:    true,
		PermIntunePackage:    true,
		PermAuditRead:        true,
		PermSettingsManage:   true,
		PermComplianceAttest: true,
		PermRiskAccept:       true,
	},
}

// HasPermission reports whether a role grants the requested capability.
func HasPermission(role Role, perm Permission) bool {
	perms, ok := rolePermissions[role]
	if !ok {
		return false
	}
	return perms[perm]
}

// PermissionsForRole returns a sorted list of permissions granted to a role.
func PermissionsForRole(role Role) []Permission {
	perms := rolePermissions[role]
	out := make([]Permission, 0, len(perms))
	for p, ok := range perms {
		if ok {
			out = append(out, p)
		}
	}
	return out
}

// Principal represents an authenticated user (via Entra ID OIDC or local demo mode).
type Principal struct {
	ID           string       `json:"id"`
	Email        string       `json:"email"`
	DisplayName  string       `json:"display_name"`
	Role         Role         `json:"role"`
	AuthProvider string       `json:"auth_provider"` // entra_oidc, local_demo, api_token
	SessionID    string       `json:"session_id,omitempty"`
	TenantID     string       `json:"tenant_id,omitempty"`
	Permissions  []Permission `json:"permissions"`
	IssuedAt     int64        `json:"iat"`
	ExpiresAt    int64        `json:"exp"`
}

// DemoPersona describes a preconfigured local dev/demo account for testing RBAC and four-eyes approvals.
type DemoPersona struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	Role        Role   `json:"role"`
	Title       string `json:"title"`
}

// DemoPersonas returns the built-in local demo personas.
func DemoPersonas() []DemoPersona {
	return []DemoPersona{
		{ID: "demo-admin", Email: "claire.henderson@southerncross.gov.au", DisplayName: "Claire Henderson", Role: RoleAdmin, Title: "Head of Cyber Security (Admin)"},
		{ID: "demo-approver", Email: "david.patel@southerncross.gov.au", DisplayName: "David Patel", Role: RoleApprover, Title: "Change Advisory Approver (Approver)"},
		{ID: "demo-operator", Email: "liam.callaghan@southerncross.gov.au", DisplayName: "Liam Callaghan", Role: RoleOperator, Title: "Endpoint Operations Lead (Operator)"},
		{ID: "demo-analyst", Email: "maya.nguyen@southerncross.gov.au", DisplayName: "Maya Nguyen", Role: RoleAnalyst, Title: "Vulnerability Analyst (Analyst)"},
		{ID: "demo-auditor", Email: "assessor@example.org", DisplayName: "External Assessor", Role: RoleAuditor, Title: "Independent assessor (Auditor)"},
		{ID: "demo-viewer", Email: "priya.shah@southerncross.gov.au", DisplayName: "Priya Shah", Role: RoleViewer, Title: "Service desk (Viewer)"},
	}
}

// Config configures authentication for Numbat.
type Config struct {
	SessionSecret string
	LocalDemoAuth bool
	OIDC          OIDCConfig
	SessionTTL    time.Duration // how long a session lasts, however busy
	SessionIdle   time.Duration // how long it lasts unused
	ConfirmAfter  time.Duration // how old a sign-in can be to approve fixes and change settings
	CookieSecure  bool
	CookieName    string
}

// Service manages Entra ID OIDC login flows, local demo login, and signed session tokens.
type Service struct {
	store      *store.Store
	cfg        Config
	secret     []byte
	oidcClient *OIDCClient
}

// NewService constructs an authentication Service.
func NewService(st *store.Store, cfg Config) *Service {
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 8 * time.Hour
	}
	if cfg.SessionIdle <= 0 {
		cfg.SessionIdle = time.Hour
	}
	if cfg.ConfirmAfter <= 0 {
		cfg.ConfirmAfter = time.Hour
	}
	if cfg.CookieName == "" {
		cfg.CookieName = "numbat_session"
	}
	if cfg.CookieSecure {
		// Browsers only accept this prefix over HTTPS from this exact host, so a neighbouring site cannot plant one.
		cfg.CookieName = "__Host-" + cfg.CookieName
	}
	var secret []byte
	if cfg.SessionSecret != "" {
		secret = []byte(cfg.SessionSecret)
	} else {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret)
	}
	var oidcClient *OIDCClient
	if cfg.OIDC.Enabled() {
		oidcClient = NewOIDCClient(cfg.OIDC)
	}
	return &Service{
		store:      st,
		cfg:        cfg,
		secret:     secret,
		oidcClient: oidcClient,
	}
}

// ConfigSummary returns non-sensitive auth configuration state for the UI and API.
func (s *Service) ConfigSummary() map[string]any {
	personas := []DemoPersona{}
	if s.cfg.LocalDemoAuth {
		personas = DemoPersonas()
	}
	return map[string]any{
		"local_demo_auth_enabled": s.cfg.LocalDemoAuth,
		"entra_oidc_enabled":      s.cfg.OIDC.Enabled(),
		"entra_tenant_id":         s.cfg.OIDC.TenantID,
		"role_matrix": map[string][]Permission{
			string(RoleViewer):   PermissionsForRole(RoleViewer),
			string(RoleAuditor):  PermissionsForRole(RoleAuditor),
			string(RoleAnalyst):  PermissionsForRole(RoleAnalyst),
			string(RoleOperator): PermissionsForRole(RoleOperator),
			string(RoleApprover): PermissionsForRole(RoleApprover),
			string(RoleAdmin):    PermissionsForRole(RoleAdmin),
		},
		"demo_personas": personas,
	}
}

// LocalDemoEnabled reports whether built-in local demo auth is enabled.
func (s *Service) LocalDemoEnabled() bool {
	return s.cfg.LocalDemoAuth
}

// SignInHost returns the Entra ID server people sign in through, or nothing in demo mode.
func (s *Service) SignInHost() string {
	if s.oidcClient == nil {
		return ""
	}
	u, err := url.Parse(s.oidcClient.cfg.AuthorityHost)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// OIDCClient returns the configured Entra ID OIDC client, if enabled.
func (s *Service) OIDCClient() *OIDCClient {
	return s.oidcClient
}

// StartSession signs someone in and returns the token for their browser. The token is signed with a secret
// that is not in the database, and the session is recorded so that it can be ended early.
func (s *Service) StartSession(ctx context.Context, p Principal, ip, userAgent string) (string, error) {
	now := time.Now().UTC()
	p.SessionID = uuid.NewString()
	p.IssuedAt = now.Unix()
	p.ExpiresAt = now.Add(s.cfg.SessionTTL).Unix()
	p.Permissions = nil

	raw, err := json.Marshal(p)
	if err != nil {
		return "", fmt.Errorf("marshal principal: %w", err)
	}
	if len(userAgent) > 300 {
		userAgent = userAgent[:300]
	}
	err = s.store.CreateSession(ctx, store.Session{
		ID: p.SessionID, PrincipalID: p.ID, Email: p.Email, DisplayName: p.DisplayName, Role: string(p.Role), IPAddress: ip, UserAgent: userAgent,
		CreatedAt: now, LastSeenAt: now, ExpiresAt: now.Add(s.cfg.SessionTTL),
	})
	if err != nil {
		return "", fmt.Errorf("record session: %w", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + s.sign(payload), nil
}

func (s *Service) sign(payload string) string {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// OpenSessions returns everyone who is signed in.
func (s *Service) OpenSessions(ctx context.Context) ([]store.Session, error) {
	return s.store.ListSessions(ctx, time.Now().Add(-s.cfg.SessionIdle))
}

// verifyToken checks a token's signature and that its session is still open.
func (s *Service) verifyToken(ctx context.Context, token string) (*Principal, error) {
	payload, sig, ok := strings.Cut(token, ".")
	if !ok || !hmac.Equal([]byte(sig), []byte(s.sign(payload))) {
		return nil, errors.New("invalid session token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, fmt.Errorf("decode session payload: %w", err)
	}
	var p Principal
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("unmarshal principal: %w", err)
	}
	now := time.Now().UTC()
	if now.Unix() > p.ExpiresAt {
		return nil, errors.New("session expired")
	}
	sess, err := s.store.GetSession(ctx, p.SessionID)
	if err != nil {
		return nil, fmt.Errorf("read session: %w", err)
	}
	if sess == nil || sess.Ended || now.Sub(sess.LastSeenAt) > s.cfg.SessionIdle {
		return nil, errors.New("session ended")
	}
	if now.Sub(sess.LastSeenAt) > time.Minute {
		if err := s.store.TouchSession(ctx, sess.ID, now); err != nil {
			return nil, fmt.Errorf("update session: %w", err)
		}
	}
	p.Permissions = PermissionsForRole(p.Role)
	return &p, nil
}

func (s *Service) verifyAPIToken(ctx context.Context, secret string) (*Principal, error) {
	t, err := s.store.UseAPIToken(ctx, secret)
	if err != nil {
		return nil, fmt.Errorf("read API token: %w", err)
	}
	if t == nil || !slices.Contains(TokenRoles, Role(t.Role)) {
		return nil, errors.New("unknown, expired or revoked API token")
	}
	role := Role(t.Role)
	return &Principal{
		ID: "api-token:" + t.ID, Email: "API token: " + t.Name, DisplayName: t.Name, Role: role, AuthProvider: "api_token",
		Permissions: PermissionsForRole(role), IssuedAt: t.CreatedAt.Unix(), ExpiresAt: t.ExpiresAt.Unix(),
	}, nil
}

// DemoPrincipal returns one of the sample people, by ID, email or role. It only works in demo mode.
func (s *Service) DemoPrincipal(identifier string) (*Principal, error) {
	if !s.cfg.LocalDemoAuth {
		return nil, errors.New("local demo authentication is disabled")
	}
	id := strings.ToLower(strings.TrimSpace(identifier))
	if id == "" {
		id = "demo-admin"
	}
	for _, persona := range DemoPersonas() {
		if id == persona.ID || id == strings.ToLower(persona.Email) || id == string(persona.Role) {
			return &Principal{
				ID:           persona.ID,
				Email:        persona.Email,
				DisplayName:  persona.DisplayName,
				Role:         persona.Role,
				AuthProvider: "local_demo",
				TenantID:     "demo-southerncross-tenant",
				Permissions:  PermissionsForRole(persona.Role),
			}, nil
		}
	}
	return nil, fmt.Errorf("unknown demo persona %q", identifier)
}

// SetSessionCookie writes an HttpOnly SameSite=Lax cookie for browser sessions.
func (s *Service) SetSessionCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(s.cfg.SessionTTL.Seconds()),
	})
}

func (s *Service) signInCookie() string { return s.cfg.CookieName + "_signin" }

// RememberSignIn ties a sign-in to this browser. Lax is needed because Entra ID sends the browser back from
// another site.
func (s *Service) RememberSignIn(w http.ResponseWriter, state string) {
	http.SetCookie(w, &http.Cookie{
		Name: s.signInCookie(), Value: state, Path: "/", HttpOnly: true, Secure: s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(signInLifetime.Seconds()),
	})
}

// StartedSignIn reports whether this browser started the sign-in, and forgets it.
func (s *Service) StartedSignIn(w http.ResponseWriter, r *http.Request, state string) bool {
	c, err := r.Cookie(s.signInCookie())
	http.SetCookie(w, &http.Cookie{Name: s.signInCookie(), Path: "/", HttpOnly: true, Secure: s.cfg.CookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	return err == nil && state != "" && subtle.ConstantTimeCompare([]byte(c.Value), []byte(state)) == 1
}

// MustConfirm reports whether somebody signed in too long ago to approve a fix or change a setting. Entra ID only says which
// role somebody has when they sign in, so this is how long a role that was taken away can still be used for that.
func (s *Service) MustConfirm(p *Principal) bool {
	return p.AuthProvider == entraProvider && time.Since(time.Unix(p.IssuedAt, 0)) > s.cfg.ConfirmAfter
}

// ClearSessionCookie removes the session cookie.
func (s *Service) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
}

// AuthenticateRequest extracts and verifies a principal from Authorization Bearer or cookie.
func (s *Service) AuthenticateRequest(r *http.Request) (*Principal, error) {
	if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		tok = strings.TrimSpace(tok)
		if strings.HasPrefix(tok, store.APITokenPrefix+"_") {
			return s.verifyAPIToken(r.Context(), tok)
		}
		return s.verifyToken(r.Context(), tok)
	}
	if c, err := r.Cookie(s.cfg.CookieName); err == nil && c.Value != "" {
		return s.verifyToken(r.Context(), c.Value)
	}
	return nil, errors.New("unauthenticated")
}

type contextKey string

const principalContextKey contextKey = "numbat_principal"

// WithPrincipal attaches an authenticated principal to a request context.
func WithPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, principalContextKey, p)
}

// PrincipalFromContext retrieves the authenticated principal from a context.
func PrincipalFromContext(ctx context.Context) (*Principal, bool) {
	p, ok := ctx.Value(principalContextKey).(*Principal)
	return p, ok && p != nil
}
