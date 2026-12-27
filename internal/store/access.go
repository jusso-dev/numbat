package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
)

// Session is one signed-in browser.
type Session struct {
	ID          string    `json:"id"`
	PrincipalID string    `json:"principal_id"`
	Email       string    `json:"email"`
	DisplayName string    `json:"display_name"`
	Role        string    `json:"role"`
	IPAddress   string    `json:"ip_address"`
	UserAgent   string    `json:"user_agent"`
	CreatedAt   time.Time `json:"created_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	Ended       bool      `json:"-"`
}

const sessionColumns = `id, principal_id, email, display_name, role, ip_address, user_agent, created_at, last_seen_at, expires_at, ended`

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func scanSession(r rowScanner) (*Session, error) {
	var s Session
	var created, seen, expires string
	if err := r.Scan(&s.ID, &s.PrincipalID, &s.Email, &s.DisplayName, &s.Role, &s.IPAddress, &s.UserAgent, &created, &seen, &expires, &s.Ended); err != nil {
		return nil, err
	}
	s.CreatedAt, _ = time.Parse(time.RFC3339, created)
	s.LastSeenAt, _ = time.Parse(time.RFC3339, seen)
	s.ExpiresAt, _ = time.Parse(time.RFC3339, expires)
	return &s, nil
}

// CreateSession saves a new session, and clears out ones that ended over a month ago.
func (s *Store) CreateSession(ctx context.Context, in Session) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at < ?`, stamp(in.CreatedAt.AddDate(0, -1, 0))); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO sessions (`+sessionColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)`,
		in.ID, in.PrincipalID, in.Email, in.DisplayName, in.Role, in.IPAddress, in.UserAgent, stamp(in.CreatedAt), stamp(in.LastSeenAt), stamp(in.ExpiresAt))
	return err
}

// GetSession returns a session, or nil if there is none.
func (s *Store) GetSession(ctx context.Context, id string) (*Session, error) {
	out, err := scanSession(s.db.QueryRowContext(ctx, `SELECT `+sessionColumns+` FROM sessions WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return out, err
}

// TouchSession records that a session is in use.
func (s *Store) TouchSession(ctx context.Context, id string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE id = ?`, stamp(at), id)
	return err
}

// EndSession signs out one browser, and returns the session or nil if it had already ended.
func (s *Store) EndSession(ctx context.Context, id string) (*Session, error) {
	found, err := s.GetSession(ctx, id)
	if err != nil || found == nil || found.Ended {
		return nil, err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE sessions SET ended = 1 WHERE id = ?`, id)
	return found, err
}

// EndSessionsOf signs a person out of every browser, and returns how many there were.
func (s *Store) EndSessionsOf(ctx context.Context, principalID string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE sessions SET ended = 1 WHERE principal_id = ? AND ended = 0 AND expires_at > ?`, principalID, stamp(time.Now()))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListSessions returns sessions that are still open and have been used since the given time, newest first.
func (s *Store) ListSessions(ctx context.Context, usedSince time.Time) ([]Session, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+sessionColumns+` FROM sessions WHERE ended = 0 AND expires_at > ? AND last_seen_at >= ? ORDER BY last_seen_at DESC`,
		stamp(time.Now()), stamp(usedSince))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Session, 0)
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *sess)
	}
	return out, rows.Err()
}

// APIToken lets a scanner or pipeline use the API without a person signing in. Only its hash is stored.
type APIToken struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Prefix     string    `json:"prefix"`
	Role       string    `json:"role"`
	CreatedBy  string    `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	LastUsedAt time.Time `json:"last_used_at,omitzero"`
	Revoked    bool      `json:"revoked"`
}

// APITokenPrefix marks an API token, so that a leaked one is easy to recognise.
const APITokenPrefix = "nbt_api"

// CreateAPIToken returns the new token and its secret, which cannot be read again.
func (s *Store) CreateAPIToken(ctx context.Context, name, role, createdBy string, lifetime time.Duration) (*APIToken, string, error) {
	secret, err := GenerateToken(APITokenPrefix)
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC().Truncate(time.Second)
	t := &APIToken{ID: uuid.NewString(), Name: name, Prefix: secret[:len(APITokenPrefix)+7], Role: role, CreatedBy: createdBy, CreatedAt: now, ExpiresAt: now.Add(lifetime)}
	_, err = s.db.ExecContext(ctx, `INSERT INTO api_tokens (id, name, token_hash, token_prefix, role, created_by, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		t.ID, t.Name, HashSecret(secret), t.Prefix, t.Role, t.CreatedBy, stamp(t.CreatedAt), stamp(t.ExpiresAt))
	return t, secret, err
}

const apiTokenColumns = `id, name, token_prefix, role, created_by, created_at, expires_at, last_used_at, revoked`

func scanAPIToken(r rowScanner) (*APIToken, error) {
	var t APIToken
	var created, expires, used string
	if err := r.Scan(&t.ID, &t.Name, &t.Prefix, &t.Role, &t.CreatedBy, &created, &expires, &used, &t.Revoked); err != nil {
		return nil, err
	}
	t.CreatedAt, _ = time.Parse(time.RFC3339, created)
	t.ExpiresAt, _ = time.Parse(time.RFC3339, expires)
	t.LastUsedAt, _ = time.Parse(time.RFC3339, used)
	return &t, nil
}

// UseAPIToken returns the token for a secret, or nil if it is unknown, revoked or expired.
func (s *Store) UseAPIToken(ctx context.Context, secret string) (*APIToken, error) {
	t, err := scanAPIToken(s.db.QueryRowContext(ctx, `SELECT `+apiTokenColumns+` FROM api_tokens WHERE token_hash = ?`, HashSecret(secret)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	now := time.Now()
	if err != nil || t.Revoked || now.After(t.ExpiresAt) {
		return nil, err
	}
	if now.Sub(t.LastUsedAt) > time.Minute {
		_, err = s.db.ExecContext(ctx, `UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, stamp(now), t.ID)
	}
	return t, err
}

// ListAPITokens returns every token, newest first.
func (s *Store) ListAPITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+apiTokenColumns+` FROM api_tokens ORDER BY revoked, created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]APIToken, 0)
	for rows.Next() {
		t, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// RevokeAPIToken stops a token working, and returns it or nil if there was nothing to revoke.
func (s *Store) RevokeAPIToken(ctx context.Context, id string) (*APIToken, error) {
	t, err := scanAPIToken(s.db.QueryRowContext(ctx, `SELECT `+apiTokenColumns+` FROM api_tokens WHERE id = ? AND revoked = 0`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE api_tokens SET revoked = 1 WHERE id = ?`, id)
	return t, err
}
