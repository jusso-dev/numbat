package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/jusso-dev/numbat/internal/lifecycle"
	"github.com/jusso-dev/numbat/internal/secrets"
	"github.com/jusso-dev/numbat/pkg/protocol"
	"modernc.org/sqlite"
)

// Store provides transactional SQLite persistence for Numbat.
type Store struct {
	db *sql.DB
	// advisoryRevision changes whenever advisories do, so cached indexes know to rebuild.
	advisoryRevision atomic.Int64
	fullDevices      memo[Device]
	unresolved       memo[VulnFinding]
	box              *secrets.Box // nil leaves secrets unencrypted, which only the sample estate does
}

// Open initialises a SQLite database (file path or :memory:) and applies schema migrations.
func Open(dsn string) (*Store, error) {
	if dsn == "" {
		dsn = ":memory:"
	}
	if err := prepareFile(dsn); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dsn, err)
	}
	// One connection, which holds the database for as long as the server runs. See lockForThisServer.
	db.SetMaxOpenConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	if err := lockForThisServer(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("apply numbat schema: %w", err)
	}
	if err := ensureColumnExists(db, "devices", "tags_json", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate devices.tags_json: %w", err)
	}
	for _, col := range [][2]string{
		{"auto_run", "INTEGER NOT NULL DEFAULT 0"},
		{"interval_hours", "INTEGER NOT NULL DEFAULT 24"},
		{"max_exposure_score", "INTEGER NOT NULL DEFAULT 0"},
		{"max_critical_paths", "INTEGER NOT NULL DEFAULT 0"},
		{"last_run_at", "TEXT NOT NULL DEFAULT ''"},
		{"next_run_at", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := ensureColumnExists(db, "attack_path_profiles", col[0], col[1]); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("migrate attack_path_profiles.%s: %w", col[0], err)
		}
	}
	for _, col := range [][3]string{
		{"audit_log", "hash_version", "INTEGER NOT NULL DEFAULT 1"},
		{"alert_events", "attempts", "INTEGER NOT NULL DEFAULT 0"},
		{"alert_events", "next_attempt_at", "TEXT NOT NULL DEFAULT ''"},
		{"alert_events", "last_error", "TEXT NOT NULL DEFAULT ''"},
		{"psa_tickets", "config_id", "TEXT NOT NULL DEFAULT ''"},
		{"psa_tickets", "attempts", "INTEGER NOT NULL DEFAULT 0"},
		{"psa_tickets", "next_attempt_at", "TEXT NOT NULL DEFAULT ''"},
		{"psa_tickets", "last_error", "TEXT NOT NULL DEFAULT ''"},
		{"psa_configs", "auth_user", "TEXT NOT NULL DEFAULT ''"},
		{"psa_configs", "auth_secret", "TEXT NOT NULL DEFAULT ''"},
		{"psa_configs", "issue_type", "TEXT NOT NULL DEFAULT ''"},
		{"cve_advisories", "ransomware", "INTEGER NOT NULL DEFAULT 0"},
		{"cve_advisories", "cvss_vector", "TEXT NOT NULL DEFAULT ''"},
		{"vuln_findings", "newer_than", "TEXT NOT NULL DEFAULT ''"},
		{"vuln_findings", "also_fixed", "INTEGER NOT NULL DEFAULT 0"},
		{"vuln_findings", "update_to", "TEXT NOT NULL DEFAULT ''"},
		{"devices", "unchecked", "TEXT NOT NULL DEFAULT ''"},
		{"devices", "domains", "TEXT NOT NULL DEFAULT ''"},
		{"distro_fixes", "as_of", "TEXT NOT NULL DEFAULT ''"},
		{"device_software", "available_version", "TEXT NOT NULL DEFAULT ''"},
		{"device_software", "source_name", "TEXT NOT NULL DEFAULT ''"},
		{"device_software", "source_version", "TEXT NOT NULL DEFAULT ''"},
		{"device_software", "module", "TEXT NOT NULL DEFAULT ''"},
		{"cve_advisories", "generation", "INTEGER NOT NULL DEFAULT 0"},
		{"cve_advisories", "in_data", "INTEGER NOT NULL DEFAULT 0"},
		{"scan_schedules", "last_error", "TEXT NOT NULL DEFAULT ''"},
		{"heal_jobs", "pin_version", "INTEGER NOT NULL DEFAULT 0"},
		{"enrolment_tokens", "max_uses", "INTEGER NOT NULL DEFAULT 0"},
		{"heal_policies", "pin_version", "INTEGER NOT NULL DEFAULT 0"},
		{"heal_jobs", "window_override", "INTEGER NOT NULL DEFAULT 0"},
		{"heal_jobs", "four_eyes_override", "INTEGER NOT NULL DEFAULT 0"},
		{"heal_jobs", "approved_at", "TEXT NOT NULL DEFAULT ''"},
		{"heal_jobs", "requested_by_id", "TEXT NOT NULL DEFAULT ''"},
		{"heal_tasks", "version_before", "TEXT NOT NULL DEFAULT ''"},
		{"heal_tasks", "queued_at", "TEXT NOT NULL DEFAULT ''"},
		{"heal_tasks", "approval_seal", "TEXT NOT NULL DEFAULT ''"},
		{"heal_tasks", "verification_status", "TEXT NOT NULL DEFAULT ''"},
		{"heal_tasks", "verification_detail", "TEXT NOT NULL DEFAULT ''"},
		{"heal_tasks", "verified_at", "TEXT NOT NULL DEFAULT ''"},
	} {
		if err := ensureColumnExists(db, col[0], col[1], col[2]); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("migrate %s.%s: %w", col[0], col[1], err)
		}
	}
	if err := dropColumn(db, "posture_snapshots", "compliance_pct"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate posture_snapshots.compliance_pct: %w", err)
	}
	if err := revokePredictableDemoTokens(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("revoke predictable demo agent tokens: %w", err)
	}
	return &Store{db: db}, nil
}

// revokePredictableDemoTokens clears credentials that early demo seeds derived from the device ID, which
// anyone could have worked out and used to post inventory.
func revokePredictableDemoTokens(db *sql.DB) error {
	rows, err := db.Query(`SELECT id, agent_token_hash FROM devices WHERE agent_token_hash != ''`)
	if err != nil {
		return err
	}
	var revoke []string
	for rows.Next() {
		var id, hash string
		if err := rows.Scan(&id, &hash); err != nil {
			_ = rows.Close()
			return err
		}
		if hash == HashSecret("demo-agent-token-"+id) {
			revoke = append(revoke, id)
		}
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, id := range revoke {
		if _, err := db.Exec(`UPDATE devices SET agent_token_hash = '' WHERE id = ?`, id); err != nil {
			return err
		}
	}
	return nil
}

func ensureColumnExists(db *sql.DB, table, column, columnDef string) error {
	if exists, err := columnExists(db, table, column); err != nil || exists {
		return err
	}
	_, err := db.Exec(fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, columnDef))
	return err
}

// dropColumn removes a column that earlier versions wrote and nothing reads any more.
func dropColumn(db *sql.DB, table, column string) error {
	if exists, err := columnExists(db, table, column); err != nil || !exists {
		return err
	}
	_, err := db.Exec(fmt.Sprintf("ALTER TABLE %s DROP COLUMN %s", table, column))
	return err
}

func columnExists(db *sql.DB, table, column string) (bool, error) {
	var n int
	err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ? COLLATE NOCASE", table, column).Scan(&n)
	return n > 0, err
}

func sanitizeTags(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, raw := range in {
		t := strings.ToLower(strings.TrimSpace(raw))
		if t == "" {
			continue
		}
		if len(t) > 48 {
			t = t[:48]
		}
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
		if len(out) >= 16 {
			break
		}
	}
	return out
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// DB exposes the raw *sql.DB for components such as the hash-chained audit logger.
func (s *Store) DB() *sql.DB {
	return s.db
}

// HashSecret returns a hex-encoded SHA-256 hash of a bearer or enrolment token.
func HashSecret(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateToken returns a cryptographically random URL-safe token with a readable prefix.
func GenerateToken(prefix string) (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + "_" + base64.RawURLEncoding.EncodeToString(b), nil
}

// GetSetting reads a setting value by key.
func (s *Store) GetSetting(ctx context.Context, key string) (string, bool, error) {
	var val string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

// SetSetting writes or updates a setting key.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
	`, key, value, time.Now().UTC().Format(time.RFC3339))
	return err
}

// DefaultOrganisationName is shown until the deployment sets its own name.
const DefaultOrganisationName = "Your organisation"

const settingEstateOrigin = "estate_origin"

// HoldsDemoEstate reports whether this database was filled with the sample estate. Databases seeded
// before that was recorded are recognised by the sample devices themselves.
func (s *Store) HoldsDemoEstate(ctx context.Context) (bool, error) {
	origin, ok, err := s.GetSetting(ctx, settingEstateOrigin)
	if err != nil || ok {
		return origin == "demo", err
	}
	var n int
	err = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices WHERE id IN ('dev-cbr-ws-01', 'dev-syd-ws-02', 'dev-cbr-srv-01')`).Scan(&n)
	return n == 3, err
}

// CountDevices returns how many devices are enrolled.
func (s *Store) CountDevices(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM devices`).Scan(&n)
	return n, err
}

// SetSettings writes several settings in one transaction, so related values can never be half saved.
func (s *Store) SetSettings(ctx context.Context, values map[string]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC().Format(time.RFC3339)
	for key, value := range values {
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
		`, key, value, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// HasEnrolledAgent reports whether a real agent holds credentials for this device. Seeded demo devices
// have none, which is what allows their agent to be simulated.
func (s *Store) HasEnrolledAgent(ctx context.Context, deviceID string) (bool, error) {
	var hash string
	err := s.db.QueryRowContext(ctx, `SELECT agent_token_hash FROM devices WHERE id = ?`, deviceID).Scan(&hash)
	return hash != "", err
}

// EnsureSigningKeyPair loads or creates the persistent tenant Ed25519 signing key pair.
func (s *Store) EnsureSigningKeyPair(ctx context.Context) (*protocol.SigningKeyPair, error) {
	seedB64, err := s.getSecret(ctx, SigningSeedKey)
	if err != nil {
		return nil, fmt.Errorf("Auto-Heal signing key: %w", err)
	}
	if seedB64 != "" {
		return protocol.KeyPairFromSeedBase64(seedB64)
	}
	kp, err := protocol.GenerateSigningKeyPair()
	if err != nil {
		return nil, err
	}
	if err := s.SetSetting(ctx, SigningSeedKey, s.Seal(SigningSeedKey, kp.SeedBase64())); err != nil {
		return nil, err
	}
	return kp, nil
}

// CreateEnrolmentToken generates and stores a hashed agent enrolment token, returning the plaintext once.
func (s *Store) CreateEnrolmentToken(ctx context.Context, name string, ring protocol.RolloutRing, allowAutoHeal bool, ttl time.Duration, createdBy string) (*EnrolmentToken, string, error) {
	return s.CreateLimitedEnrolmentToken(ctx, name, ring, allowAutoHeal, ttl, 0, createdBy)
}

// CreateLimitedEnrolmentToken is CreateEnrolmentToken for a token that lets a number of endpoints in, and no more. With 0
// there is no limit.
func (s *Store) CreateLimitedEnrolmentToken(ctx context.Context, name string, ring protocol.RolloutRing, allowAutoHeal bool, ttl time.Duration, maxUses int, createdBy string) (*EnrolmentToken, string, error) {
	if ring == "" {
		ring = protocol.RingPilot
	}
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	plaintext, err := GenerateToken("nbt_enrol")
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	tok := &EnrolmentToken{
		ID:            uuid.NewString(),
		Name:          name,
		TokenPrefix:   plaintext[:16],
		DefaultRing:   ring,
		AllowAutoHeal: allowAutoHeal,
		ExpiresAt:     exp,
		CreatedBy:     createdBy,
		CreatedAt:     now,
		MaxUses:       maxUses,
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO enrolment_tokens (id, name, token_hash, token_prefix, default_ring, allow_auto_heal, expires_at, created_by, created_at, max_uses)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, tok.ID, tok.Name, HashSecret(plaintext), tok.TokenPrefix, string(tok.DefaultRing), boolInt(tok.AllowAutoHeal), exp.Format(time.RFC3339), createdBy, now.Format(time.RFC3339), maxUses)
	if err != nil {
		return nil, "", err
	}
	return tok, plaintext, nil
}

// ValidateEnrolmentToken verifies a plaintext enrolment token and increments its usage count.
func (s *Store) ValidateEnrolmentToken(ctx context.Context, plaintext string) (*EnrolmentToken, error) {
	var tok EnrolmentToken
	var expStr, createdStr, ringStr string
	var allowHeal, revoked int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, token_prefix, default_ring, allow_auto_heal, expires_at, created_by, created_at, uses_count, revoked, max_uses
		FROM enrolment_tokens WHERE token_hash = ?
	`, HashSecret(plaintext)).Scan(
		&tok.ID, &tok.Name, &tok.TokenPrefix, &ringStr, &allowHeal, &expStr, &tok.CreatedBy, &createdStr, &tok.UsesCount, &revoked, &tok.MaxUses,
	)
	if err == sql.ErrNoRows {
		return nil, errors.New("invalid enrolment token")
	}
	if err != nil {
		return nil, err
	}
	tok.DefaultRing = protocol.RolloutRing(ringStr)
	tok.AllowAutoHeal = allowHeal == 1
	tok.Revoked = revoked == 1
	tok.ExpiresAt, _ = time.Parse(time.RFC3339, expStr)
	tok.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)

	if tok.Revoked {
		return nil, errors.New("enrolment token has been revoked")
	}
	if time.Now().UTC().After(tok.ExpiresAt) {
		return nil, errors.New("enrolment token has expired")
	}
	// Checked and counted in one step, so that two endpoints cannot both have the last place.
	res, err := s.db.ExecContext(ctx, `UPDATE enrolment_tokens SET uses_count = uses_count + 1 WHERE id = ? AND (max_uses = 0 OR uses_count < max_uses)`, tok.ID)
	if err != nil {
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return nil, errors.New("enrolment token has let in as many endpoints as it may")
	}
	tok.UsesCount++
	return &tok, nil
}

// ListEnrolmentTokens returns configured enrolment tokens (hashes are never exposed).
func (s *Store) ListEnrolmentTokens(ctx context.Context) ([]EnrolmentToken, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, token_prefix, default_ring, allow_auto_heal, expires_at, created_by, created_at, uses_count, revoked, max_uses
		FROM enrolment_tokens ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]EnrolmentToken, 0)
	for rows.Next() {
		var tok EnrolmentToken
		var expStr, createdStr, ringStr string
		var allowHeal, revoked int
		if err := rows.Scan(&tok.ID, &tok.Name, &tok.TokenPrefix, &ringStr, &allowHeal, &expStr, &tok.CreatedBy, &createdStr, &tok.UsesCount, &revoked, &tok.MaxUses); err != nil {
			return nil, err
		}
		tok.DefaultRing = protocol.RolloutRing(ringStr)
		tok.AllowAutoHeal = allowHeal == 1
		tok.Revoked = revoked == 1
		tok.ExpiresAt, _ = time.Parse(time.RFC3339, expStr)
		tok.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, tok)
	}
	return out, rows.Err()
}

// RevokeEnrolmentToken immediately invalidates an enrolment token so it can no longer enrol endpoints.
func (s *Store) RevokeEnrolmentToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE enrolment_tokens SET revoked = 1 WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DeleteDevice permanently decommissions a device and cascade-deletes its software inventory, findings, and tasks.
func (s *Store) DeleteDevice(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM devices WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpsertDevice creates a device record, or updates what the endpoint reports about itself. On an existing record it
// leaves alone what people decide: the group, whether fixes are allowed, how important it is, whether the internet can
// reach it, and its tags. An inventory that was read before such a change would otherwise undo it when it is saved.
// Use UpdateDeviceSettings for those.
func (s *Store) UpsertDevice(ctx context.Context, d *Device, agentTokenHash string) error {
	now := time.Now().UTC()
	if d.ID == "" {
		d.ID = uuid.NewString()
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = now
	}
	if d.LastSeenAt.IsZero() {
		d.LastSeenAt = now
	}
	if d.RolloutRing == "" {
		d.RolloutRing = protocol.RingPilot
	}
	if d.Criticality == "" {
		d.Criticality = "standard"
	}

	hwJSON, _ := json.Marshal(d.Hardware)
	postureJSON, _ := json.Marshal(d.SecurityPosture)
	adminsJSON, _ := json.Marshal(d.LocalAdmins)
	benchJSON, _ := json.Marshal(d.Benchmarks)
	d.Tags = sanitizeTags(d.Tags)
	tagsJSON, _ := json.Marshal(d.Tags)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO devices (
			id, hostname, fqdn, os, os_name, os_version, os_build, arch, ip_address,
			internet_facing, criticality, rollout_ring, auto_heal_opt_in, auto_heal_permitted,
			agent_version, agent_token_hash, intune_device_id, entra_device_id,
			hardware_json, posture_json, local_admins_json, benchmarks_json, tags_json, last_seen_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			hostname = excluded.hostname,
			fqdn = excluded.fqdn,
			os = excluded.os,
			os_name = excluded.os_name,
			os_version = excluded.os_version,
			os_build = excluded.os_build,
			arch = excluded.arch,
			ip_address = excluded.ip_address,
			auto_heal_opt_in = excluded.auto_heal_opt_in,
			agent_version = excluded.agent_version,
			agent_token_hash = CASE WHEN excluded.agent_token_hash != '' THEN excluded.agent_token_hash ELSE devices.agent_token_hash END,
			intune_device_id = CASE WHEN excluded.intune_device_id != '' THEN excluded.intune_device_id ELSE devices.intune_device_id END,
			entra_device_id = CASE WHEN excluded.entra_device_id != '' THEN excluded.entra_device_id ELSE devices.entra_device_id END,
			hardware_json = excluded.hardware_json,
			posture_json = excluded.posture_json,
			local_admins_json = excluded.local_admins_json,
			benchmarks_json = excluded.benchmarks_json,
			last_seen_at = excluded.last_seen_at
	`,
		d.ID, d.Hostname, d.FQDN, d.OS, d.OSName, d.OSVersion, d.OSBuild, d.Arch, d.IPAddress,
		boolInt(d.InternetFacing), d.Criticality, string(d.RolloutRing), boolInt(d.AutoHealOptIn), boolInt(d.AutoHealPermitted),
		d.AgentVersion, agentTokenHash, d.IntuneDeviceID, d.EntraDeviceID,
		string(hwJSON), string(postureJSON), string(adminsJSON), string(benchJSON), string(tagsJSON),
		d.LastSeenAt.UTC().Format(time.RFC3339), d.CreatedAt.UTC().Format(time.RFC3339),
	)
	if err != nil {
		return fmt.Errorf("upsert device %s: %w", d.Hostname, err)
	}

	if d.Software != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM device_software WHERE device_id = ?`, d.ID); err != nil {
			return err
		}
		for _, sw := range d.Software {
			build := sw.Build()
			_, err := tx.ExecContext(ctx, `
				INSERT INTO device_software (id, device_id, name, version, publisher, winget_id, install_source, cpe, purl, available_version, source_name, source_version, module)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, uuid.NewString(), d.ID, sw.Name, sw.Version, sw.Publisher, sw.WingetID, sw.InstallSource, sw.CPE, sw.PURL, sw.AvailableVersion, build.SourceName, build.SourceVersion, build.Module)
			if err != nil {
				return fmt.Errorf("insert device software %s: %w", sw.Name, err)
			}
		}
	}

	return tx.Commit()
}

// UpdateDeviceSettings updates administrative settings such as rollout ring, Auto-Heal permission, or business tags.
func (s *Store) UpdateDeviceSettings(ctx context.Context, deviceID string, ring protocol.RolloutRing, autoHealPermitted *bool, internetFacing *bool, criticality string, tags *[]string) error {
	sets := []string{}
	args := []any{}
	if ring != "" {
		sets = append(sets, "rollout_ring = ?")
		args = append(args, string(ring))
	}
	if autoHealPermitted != nil {
		sets = append(sets, "auto_heal_permitted = ?")
		args = append(args, boolInt(*autoHealPermitted))
	}
	if internetFacing != nil {
		sets = append(sets, "internet_facing = ?")
		args = append(args, boolInt(*internetFacing))
	}
	if criticality != "" {
		sets = append(sets, "criticality = ?")
		args = append(args, criticality)
	}
	if tags != nil {
		clean := sanitizeTags(*tags)
		b, _ := json.Marshal(clean)
		sets = append(sets, "tags_json = ?")
		args = append(args, string(b))
	}
	if len(sets) == 0 {
		return nil
	}
	args = append(args, deviceID)
	res, err := s.db.ExecContext(ctx, "UPDATE devices SET "+strings.Join(sets, ", ")+" WHERE id = ?", args...)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// noDomain is stored when somebody decided that an endpoint is in no domain, which is not the same as not having chosen.
const noDomain = "none"

// SetDeviceDomains says which domains of ASD Essentials an endpoint belongs to, instead of what Numbat would go by.
func (s *Store) SetDeviceDomains(ctx context.Context, deviceID string, domains []string) error {
	value := strings.Join(domains, " ")
	if value == "" {
		value = noDomain
	}
	res, err := s.db.ExecContext(ctx, `UPDATE devices SET domains = ? WHERE id = ?`, value, deviceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ErrUnknownAgent means that no endpoint has this credential. An agent that is told so gives the credential up, so no other
// problem may be reported this way.
var ErrUnknownAgent = errors.New("invalid agent token")

// AuthenticateAgent resolves an enrolled device from its bearer agent token.
func (s *Store) AuthenticateAgent(ctx context.Context, token string) (*Device, error) {
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM devices WHERE agent_token_hash = ?`, HashSecret(token)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUnknownAgent
	}
	if err != nil {
		return nil, err
	}
	dev, err := s.GetDevice(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUnknownAgent
	}
	return dev, err
}

// RecordHeartbeat updates last_seen_at and agent_version on a device.
func (s *Store) RecordHeartbeat(ctx context.Context, deviceID, agentVersion string, autoHealOptIn bool) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE devices SET last_seen_at = ?, agent_version = ?, auto_heal_opt_in = ? WHERE id = ?
	`, time.Now().UTC().Format(time.RFC3339), agentVersion, boolInt(autoHealOptIn), deviceID)
	return err
}

// ListDevices returns all devices with open vulnerability counts and optional software inventory.
func (s *Store) ListDevices(ctx context.Context, includeSoftware bool) ([]Device, error) {
	if includeSoftware {
		return s.fullDevices.get(ctx, s, func() ([]Device, error) { return s.loadDevices(ctx, true) })
	}
	return s.loadDevices(ctx, false)
}

func (s *Store) loadDevices(ctx context.Context, includeSoftware bool) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id, d.hostname, d.fqdn, d.os, d.os_name, d.os_version, d.os_build, d.arch, d.ip_address,
		       d.internet_facing, d.criticality, d.rollout_ring, d.auto_heal_opt_in, d.auto_heal_permitted,
		       d.agent_version, d.intune_device_id, d.entra_device_id,
		       d.hardware_json, d.posture_json, d.local_admins_json, d.benchmarks_json, d.tags_json,
		       d.last_seen_at, d.created_at,
		       COALESCE((SELECT SUM(1 + vf.also_fixed) FROM vuln_findings vf WHERE vf.device_id = d.id AND vf.status IN ('open','in_remediation')), 0),
		       COALESCE((SELECT COUNT(*) FROM vuln_findings vf WHERE vf.device_id = d.id AND vf.status IN ('open','in_remediation') AND vf.risk_tier IN ('extreme','high')), 0),
		       d.unchecked, d.domains
		FROM devices d
		ORDER BY d.hostname ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	devices := make([]Device, 0)
	for rows.Next() {
		d, err := scanDeviceRow(rows)
		if err != nil {
			return nil, err
		}
		devices = append(devices, d)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	if includeSoftware {
		if err := s.addSoftware(ctx, devices); err != nil {
			return nil, err
		}
	}
	return devices, nil
}

const softwareColumns = `name, version, publisher, winget_id, install_source, cpe, purl, available_version`

// checkSupport works out today whether the vendor still fixes flaws in some software. It is not stored, because the
// answer changes with the date.
func checkSupport(d *Device, sw *protocol.SoftwareItem, now time.Time) {
	if image, kernel := strings.CutPrefix(strings.Replace(sw.Name, "-unsigned", "", 1), "linux-image-"); kernel && image != d.OSBuild {
		return // an old kernel that is not running is only taking up space
	}
	sw.SupportEnd = lifecycle.Check(d.OS, sw.Name, sw.Version, now)
	sw.EndOfLife = sw.SupportEnd != nil
}

// addSoftware fills in what is installed on every device with one query. It leaves out what Linux packages were built from,
// which only assessing one endpoint needs.
func (s *Store) addSoftware(ctx context.Context, devices []Device) error {
	at := make(map[string]int, len(devices))
	for i := range devices {
		at[devices[i].ID] = i
		devices[i].Software = []protocol.SoftwareItem{}
	}
	counts, err := s.db.QueryContext(ctx, `SELECT device_id, COUNT(*) FROM device_software GROUP BY device_id`)
	if err != nil {
		return err
	}
	for counts.Next() {
		var id string
		var n int
		if err := counts.Scan(&id, &n); err != nil {
			_ = counts.Close()
			return err
		}
		if i, ok := at[id]; ok {
			devices[i].Software = make([]protocol.SoftwareItem, 0, n) // growing millions of these would take twice the memory
		}
	}
	if err := counts.Close(); err != nil {
		return err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT device_id, `+softwareColumns+` FROM device_software ORDER BY device_id, name`)
	if err != nil {
		return err
	}
	defer rows.Close()
	now := time.Now()
	// Most software is on many devices, so each distinct text is kept once.
	seen := map[string]string{}
	keep := func(v *string) {
		if same, ok := seen[*v]; ok {
			*v = same
		} else {
			seen[*v] = *v
		}
	}
	for rows.Next() {
		var id string
		var sw protocol.SoftwareItem
		if err := rows.Scan(&id, &sw.Name, &sw.Version, &sw.Publisher, &sw.WingetID, &sw.InstallSource, &sw.CPE, &sw.PURL, &sw.AvailableVersion); err != nil {
			return err
		}
		if i, ok := at[id]; ok {
			for _, v := range []*string{&sw.Name, &sw.Version, &sw.Publisher, &sw.WingetID, &sw.InstallSource, &sw.CPE, &sw.PURL, &sw.AvailableVersion} {
				keep(v)
			}
			checkSupport(&devices[i], &sw, now)
			devices[i].Software = append(devices[i].Software, sw)
		}
	}
	return rows.Err()
}

// Revision changes whenever anything in the database does.
func (s *Store) Revision(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&n)
	return n, err
}

// GetDevice returns a single device including its installed software inventory.
func (s *Store) GetDevice(ctx context.Context, deviceID string) (*Device, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT d.id, d.hostname, d.fqdn, d.os, d.os_name, d.os_version, d.os_build, d.arch, d.ip_address,
		       d.internet_facing, d.criticality, d.rollout_ring, d.auto_heal_opt_in, d.auto_heal_permitted,
		       d.agent_version, d.intune_device_id, d.entra_device_id,
		       d.hardware_json, d.posture_json, d.local_admins_json, d.benchmarks_json, d.tags_json,
		       d.last_seen_at, d.created_at,
		       COALESCE((SELECT SUM(1 + vf.also_fixed) FROM vuln_findings vf WHERE vf.device_id = d.id AND vf.status IN ('open','in_remediation')), 0),
		       COALESCE((SELECT COUNT(*) FROM vuln_findings vf WHERE vf.device_id = d.id AND vf.status IN ('open','in_remediation') AND vf.risk_tier IN ('extreme','high')), 0),
		       d.unchecked, d.domains
		FROM devices d WHERE d.id = ?
	`, deviceID)
	d, err := scanDeviceRow(row)
	if err != nil {
		return nil, err
	}
	sw, err := s.listDeviceSoftware(ctx, &d)
	if err != nil {
		return nil, err
	}
	d.Software = sw
	return &d, nil
}

func (s *Store) listDeviceSoftware(ctx context.Context, d *Device) ([]protocol.SoftwareItem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+softwareColumns+`, source_name, source_version, module FROM device_software WHERE device_id = ? ORDER BY name ASC`, d.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now()
	out := make([]protocol.SoftwareItem, 0)
	for rows.Next() {
		var sw protocol.SoftwareItem
		var build protocol.PackageBuild
		if err := rows.Scan(&sw.Name, &sw.Version, &sw.Publisher, &sw.WingetID, &sw.InstallSource, &sw.CPE, &sw.PURL, &sw.AvailableVersion, &build.SourceName, &build.SourceVersion, &build.Module); err != nil {
			return nil, err
		}
		if build != (protocol.PackageBuild{}) {
			sw.PackageBuild = &build
		}
		checkSupport(d, &sw, now)
		out = append(out, sw)
	}
	return out, rows.Err()
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanDeviceRow(r rowScanner) (Device, error) {
	var d Device
	var ringStr, hwJSON, postureJSON, adminsJSON, benchJSON, tagsJSON, lastSeenStr, createdStr, domains string
	var internetFacing, optIn, permitted int
	err := r.Scan(
		&d.ID, &d.Hostname, &d.FQDN, &d.OS, &d.OSName, &d.OSVersion, &d.OSBuild, &d.Arch, &d.IPAddress,
		&internetFacing, &d.Criticality, &ringStr, &optIn, &permitted,
		&d.AgentVersion, &d.IntuneDeviceID, &d.EntraDeviceID,
		&hwJSON, &postureJSON, &adminsJSON, &benchJSON, &tagsJSON,
		&lastSeenStr, &createdStr, &d.OpenVulnCount, &d.CriticalVulnCount, &d.Unchecked, &domains,
	)
	if err != nil {
		return d, err
	}
	d.InternetFacing = internetFacing == 1
	d.AutoHealOptIn = optIn == 1
	d.AutoHealPermitted = permitted == 1
	d.RolloutRing = protocol.RolloutRing(ringStr)
	_ = json.Unmarshal([]byte(hwJSON), &d.Hardware)
	_ = json.Unmarshal([]byte(postureJSON), &d.SecurityPosture)
	_ = json.Unmarshal([]byte(adminsJSON), &d.LocalAdmins)
	_ = json.Unmarshal([]byte(benchJSON), &d.Benchmarks)
	_ = json.Unmarshal([]byte(tagsJSON), &d.Tags)
	switch d.DomainsChosen = domains != ""; domains {
	case "":
		d.Domains = d.usualDomains()
	case noDomain:
		d.Domains = []string{}
	default:
		d.Domains = strings.Fields(domains)
	}
	if d.LocalAdmins == nil {
		d.LocalAdmins = []string{}
	}
	if d.Benchmarks == nil {
		d.Benchmarks = []protocol.BenchmarkCheck{}
	}
	if d.Tags == nil {
		d.Tags = []string{}
	}
	d.LastSeenAt, _ = time.Parse(time.RFC3339, lastSeenStr)
	d.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	return d, nil
}

// SaveOwnAdvisories saves advisories that people wrote. They can change their own, and not a CVE that the vulnerability data
// has: that would hide it on every endpoint, without anybody accepting the risk. It leaves those out, and returns which they
// were. It does not matter who was first: once the data has a CVE, the data says how bad it is.
func (s *Store) SaveOwnAdvisories(ctx context.Context, own ...CVEAdvisory) (known []string, err error) {
	defer s.advisoryRevision.Add(1)
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		for _, a := range own {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_advisories WHERE cve_id = ? AND (product_key = '' OR in_data = 1)`, a.CVEID).Scan(&n); err != nil {
				return err
			}
			if n > 0 {
				known = append(known, a.CVEID)
				continue
			}
			if err := saveAdvisory(ctx, tx, a); err != nil {
				return err
			}
		}
		return nil
	})
	return known, err
}

// UpsertCVEAdvisory inserts or updates a cached CVE advisory in the sovereign feed store.
func (s *Store) UpsertCVEAdvisory(ctx context.Context, a CVEAdvisory) error {
	defer s.advisoryRevision.Add(1)
	return saveAdvisory(ctx, s.db, a)
}

func saveAdvisory(ctx context.Context, db execer, a CVEAdvisory) error {
	refsJSON, _ := json.Marshal(a.References)
	now := time.Now().UTC()
	if a.UpdatedAt.IsZero() {
		a.UpdatedAt = now
	}
	_, err := db.ExecContext(ctx, `
		INSERT INTO cve_advisories (
			cve_id, title, description, product_key, affected_product, version_lt, fixed_version,
			winget_id, os_family, cvss_score, severity, in_kev, kev_due_date, epss_score,
			artex_exploited, artex_context, source, published_at, references_json, updated_at, ransomware, cvss_vector
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(cve_id) DO UPDATE SET
			title = excluded.title,
			description = excluded.description,
			product_key = excluded.product_key,
			affected_product = excluded.affected_product,
			version_lt = excluded.version_lt,
			fixed_version = excluded.fixed_version,
			winget_id = excluded.winget_id,
			os_family = excluded.os_family,
			cvss_score = excluded.cvss_score,
			cvss_vector = excluded.cvss_vector,
			severity = excluded.severity,
			in_kev = excluded.in_kev,
			kev_due_date = excluded.kev_due_date,
			epss_score = excluded.epss_score,
			artex_exploited = excluded.artex_exploited,
			artex_context = excluded.artex_context,
			source = excluded.source,
			published_at = excluded.published_at,
			references_json = excluded.references_json,
			updated_at = excluded.updated_at
	`,
		a.CVEID, a.Title, a.Description, a.ProductKey, a.AffectedProduct, a.VersionLT, a.FixedVersion,
		a.WingetID, a.OSFamily, a.CVSSScore, a.Severity, boolInt(a.InKEV), a.KEVDueDate, a.EPSSScore,
		boolInt(a.ArtexExploited), a.ArtexContext, a.Source, a.PublishedAt, string(refsJSON), a.UpdatedAt.UTC().Format(time.RFC3339), boolInt(a.Ransomware), a.CVSSVector,
	)
	return err
}

// AdvisoryRevision identifies the current state of the advisories.
func (s *Store) AdvisoryRevision() int64 { return s.advisoryRevision.Load() }

// CountCVEAdvisories returns how many CVEs Numbat knows about.
func (s *Store) CountCVEAdvisories(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM cve_advisories`).Scan(&n)
	return n, err
}

// EachAffected calls fn for every affected version range in the current dataset.
func (s *Store) EachAffected(ctx context.Context, fn func(AffectedVersion)) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT cve_id, product, version_from, version_before, version_through, hotpatch, platform FROM cve_affected
		WHERE generation = COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key = 'cve_generation'), 0)
	`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var a AffectedVersion
		if err := rows.Scan(&a.CVEID, &a.Product, &a.From, &a.Before, &a.Through, &a.Hotpatch, &a.Platform); err != nil {
			return err
		}
		fn(a)
	}
	return rows.Err()
}

// DatasetSource says what a dataset leaves out, so that what was found through those parts does not look fixed.
type DatasetSource struct {
	AsOf string // when it was made
	// KeepProducts and KeepReleases leave whatever the dataset has nothing about as it was: the products, and the releases
	// of Linux distributions.
	KeepProducts, KeepReleases bool
	// Keep lists products to leave as they were, when the dataset has nothing about them on purpose.
	Keep []string
}

// ReplaceDataset swaps in a new vulnerability dataset. Rows are written in batches under a new generation
// number, so endpoints can keep reporting while it loads, and nothing sees it until the final switch.
// Advisories you added yourself are kept.
func (s *Store) ReplaceDataset(ctx context.Context, advisories []CVEAdvisory, ranges []AffectedVersion, distros map[string][]byte, from DatasetSource, settings map[string]string) error {
	var generation int64
	raw, _, err := s.GetSetting(ctx, "cve_generation")
	if err != nil {
		return err
	}
	generation, _ = strconv.ParseInt(raw, 10, 64)
	generation++
	// Left over if an earlier load was interrupted.
	for _, table := range []string{"cve_affected", "distro_fixes"} {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE generation = ?`, generation); err != nil {
			return err
		}
	}
	for release, fixes := range distros {
		if _, err := s.db.ExecContext(ctx, `INSERT INTO distro_fixes (release, fixes, generation, as_of) VALUES (?, ?, ?, ?)`, release, fixes, generation, from.AsOf); err != nil {
			return err
		}
	}

	const batch = 4000
	for part := range slices.Chunk(ranges, batch) {
		if err := s.inTx(ctx, func(tx *sql.Tx) error {
			stmt, err := tx.PrepareContext(ctx, `INSERT INTO cve_affected (cve_id, product, version_from, version_before, version_through, hotpatch, platform, generation) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, a := range part {
				if _, err := stmt.ExecContext(ctx, a.CVEID, a.Product, a.From, a.Before, a.Through, a.Hotpatch, a.Platform, generation); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}
	for part := range slices.Chunk(advisories, batch) {
		if err := s.inTx(ctx, func(tx *sql.Tx) error {
			// An advisory someone wrote by hand has a product key. Which products it is for stays as they wrote it. How bad
			// it is comes from the data, so nobody can play a CVE down before it is published.
			stmt, err := tx.PrepareContext(ctx, `
				INSERT INTO cve_advisories (cve_id, title, description, product_key, affected_product, cvss_score, cvss_vector, severity, in_kev, kev_due_date, epss_score, artex_exploited, ransomware, source, published_at, updated_at, generation, in_data)
				VALUES (?, ?, '', '', '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
				ON CONFLICT(cve_id) DO UPDATE SET in_data = 1,
					title = excluded.title, cvss_score = excluded.cvss_score, cvss_vector = excluded.cvss_vector, severity = excluded.severity, in_kev = excluded.in_kev,
					kev_due_date = excluded.kev_due_date, epss_score = excluded.epss_score, artex_exploited = excluded.artex_exploited,
					ransomware = excluded.ransomware, source = excluded.source, published_at = excluded.published_at, updated_at = excluded.updated_at, generation = excluded.generation`)
			if err != nil {
				return err
			}
			defer stmt.Close()
			for _, a := range part {
				if _, err := stmt.ExecContext(ctx, a.CVEID, a.Title, a.CVSSScore, a.CVSSVector, a.Severity, boolInt(a.InKEV), a.KEVDueDate, a.EPSSScore, boolInt(a.ArtexExploited), boolInt(a.Ransomware), a.Source, a.PublishedAt, a.UpdatedAt.UTC().Format(time.RFC3339), generation); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
	}

	var steps []string
	if from.KeepProducts {
		steps = append(steps, `INSERT INTO cve_affected (cve_id, product, version_from, version_before, version_through, hotpatch, platform, generation)
				SELECT cve_id, product, version_from, version_before, version_through, hotpatch, platform, ?1 FROM cve_affected
				WHERE generation = ?1 - 1 AND (product NOT IN (SELECT product FROM cve_affected WHERE generation = ?1) OR cve_id NOT IN (SELECT cve_id FROM cve_affected WHERE generation = ?1))`)
	}
	if len(from.Keep) > 0 && !from.KeepProducts {
		keep, _ := json.Marshal(from.Keep)
		if _, err := s.db.ExecContext(ctx, `INSERT INTO cve_affected (cve_id, product, version_from, version_before, version_through, hotpatch, platform, generation)
				SELECT cve_id, product, version_from, version_before, version_through, hotpatch, platform, ?1 FROM cve_affected
				WHERE generation = ?1 - 1 AND product IN (SELECT value FROM json_each(?2)) AND product NOT IN (SELECT product FROM cve_affected WHERE generation = ?1)`, generation, string(keep)); err != nil {
			return err
		}
		steps = append(steps, `UPDATE cve_advisories SET generation = ?1 WHERE generation < ?1 AND cve_id IN (SELECT cve_id FROM cve_affected WHERE generation = ?1)`)
	}
	if from.KeepReleases {
		steps = append(steps, `INSERT INTO distro_fixes (release, fixes, generation, as_of)
				SELECT release, fixes, ?1, as_of FROM distro_fixes WHERE generation = ?1 - 1 AND release NOT IN (SELECT release FROM distro_fixes WHERE generation = ?1)`)
	}
	if len(steps) > 0 {
		// Their details are needed too. A few that nothing refers to any more do no harm.
		steps = append(steps, `UPDATE cve_advisories SET generation = ?1 WHERE generation < ?1`)
	}
	for _, step := range steps {
		if _, err := s.db.ExecContext(ctx, step, generation); err != nil {
			return err
		}
	}

	merged := maps.Clone(settings)
	merged["cve_generation"] = strconv.FormatInt(generation, 10)
	if err := s.SetSettings(ctx, merged); err != nil {
		return err
	}
	s.advisoryRevision.Add(1)
	for _, table := range []string{"cve_affected", "distro_fixes"} {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE generation < ?`, generation); err != nil {
			return err
		}
	}
	for _, step := range []string{
		`DELETE FROM cve_advisories WHERE product_key = '' AND generation < ? AND cve_id NOT IN (SELECT cve_id FROM vuln_findings)`,
		// What the data has dropped belongs to whoever wrote it again.
		`UPDATE cve_advisories SET in_data = 0 WHERE in_data = 1 AND generation < ?`,
	} {
		if _, err := s.db.ExecContext(ctx, step, generation); err != nil {
			return err
		}
	}
	return nil
}

// DistroFixes returns the current fixes for one release of a Linux distribution, as they were stored.
func (s *Store) DistroFixes(ctx context.Context, release string) (fixes []byte, asOf string, err error) {
	err = s.db.QueryRowContext(ctx, `
		SELECT fixes, as_of FROM distro_fixes WHERE release = ?
			AND generation = COALESCE((SELECT CAST(value AS INTEGER) FROM settings WHERE key = 'cve_generation'), 0)
	`, release).Scan(&fixes, &asOf)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	return fixes, asOf, err
}

// IsFault reports whether an error means that the database failed, and not that a request was wrong.
func IsFault(err error) bool {
	var fault *sqlite.Error
	return errors.As(err, &fault) || errors.Is(err, sql.ErrConnDone) || errors.Is(err, sql.ErrTxDone)
}

func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// ListCVEAdvisories returns all cached CVE advisories.
func (s *Store) ListCVEAdvisories(ctx context.Context) ([]CVEAdvisory, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT cve_id, title, description, product_key, affected_product, version_lt, fixed_version,
		       winget_id, os_family, cvss_score, severity, in_kev, kev_due_date, epss_score,
		       artex_exploited, artex_context, source, published_at, references_json, updated_at, ransomware, cvss_vector
		FROM cve_advisories ORDER BY in_kev DESC, cvss_score DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]CVEAdvisory, 0)
	for rows.Next() {
		var a CVEAdvisory
		var inKEV, artex, ransomware int
		var refsJSON, updatedStr string
		if err := rows.Scan(
			&a.CVEID, &a.Title, &a.Description, &a.ProductKey, &a.AffectedProduct, &a.VersionLT, &a.FixedVersion,
			&a.WingetID, &a.OSFamily, &a.CVSSScore, &a.Severity, &inKEV, &a.KEVDueDate, &a.EPSSScore,
			&artex, &a.ArtexContext, &a.Source, &a.PublishedAt, &refsJSON, &updatedStr, &ransomware, &a.CVSSVector,
		); err != nil {
			return nil, err
		}
		a.InKEV = inKEV == 1
		a.ArtexExploited = artex == 1
		a.Ransomware = ransomware == 1
		_ = json.Unmarshal([]byte(refsJSON), &a.References)
		a.UpdatedAt, _ = time.Parse(time.RFC3339, updatedStr)
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetUnchecked records whether an endpoint's system could be checked for vulnerabilities, and why not.
func (s *Store) SetUnchecked(ctx context.Context, dev *Device, why string) error {
	if dev.Unchecked == why {
		return nil
	}
	dev.Unchecked = why
	_, err := s.db.ExecContext(ctx, `UPDATE devices SET unchecked = ? WHERE id = ?`, why, dev.ID)
	return err
}

// SetSystemUpdates records how many system updates an endpoint is missing, for one that cannot say so itself. A Linux agent
// only knows what its package manager last downloaded, and most have no way to tell which updates are for security.
func (s *Store) SetSystemUpdates(ctx context.Context, dev *Device, waiting, critical int) error {
	p := &dev.SecurityPosture
	if dev.Knows(protocol.SectionUpdates) && p.OSPatchesPending == waiting && p.OSCriticalPending == critical {
		return nil
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var raw string
		if err := tx.QueryRowContext(ctx, `SELECT posture_json FROM devices WHERE id = ?`, dev.ID).Scan(&raw); errors.Is(err, sql.ErrNoRows) {
			return nil // removed since it was read
		} else if err != nil {
			return err
		}
		// Only these fields change, because the endpoint can have checked in since it was read.
		var latest protocol.SecurityPosture
		if err := json.Unmarshal([]byte(raw), &latest); err != nil {
			return err
		}
		latest.OSPatchesPending, latest.OSCriticalPending = waiting, critical
		latest.FailedSections = slices.DeleteFunc(latest.FailedSections, func(section string) bool { return section == protocol.SectionUpdates })
		out, err := json.Marshal(latest)
		if err != nil {
			return err
		}
		*p = latest
		_, err = tx.ExecContext(ctx, `UPDATE devices SET posture_json = ? WHERE id = ?`, string(out), dev.ID)
		return err
	})
}

// SaveDeviceFindings records the outcome of assessing one device. Findings that are no longer present are
// marked resolved. It is one transaction, so nobody sees a half-assessed device.
func (s *Store) SaveDeviceFindings(ctx context.Context, deviceID string, findings []VulnFinding) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		upsert, err := tx.PrepareContext(ctx, `
			INSERT INTO vuln_findings (
				id, device_id, cve_id, software_name, installed_version, fixed_version, winget_id,
				cvss_score, epss_score, in_kev, artex_exploited, internet_exposed, real_risk_score,
				risk_tier, e8_strategy, sla_window_hours, sla_due_at, sla_status, status,
				remediation_hint, first_detected_at, updated_at, also_fixed, update_to, newer_than
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(device_id, cve_id, software_name) DO UPDATE SET
				installed_version = excluded.installed_version,
				fixed_version = excluded.fixed_version,
				winget_id = excluded.winget_id,
				cvss_score = excluded.cvss_score,
				epss_score = excluded.epss_score,
				in_kev = excluded.in_kev,
				artex_exploited = excluded.artex_exploited,
				internet_exposed = excluded.internet_exposed,
				real_risk_score = excluded.real_risk_score,
				risk_tier = excluded.risk_tier,
				e8_strategy = excluded.e8_strategy,
				sla_window_hours = excluded.sla_window_hours,
				sla_due_at = excluded.sla_due_at,
				sla_status = excluded.sla_status,
				status = excluded.status,
				remediation_hint = excluded.remediation_hint,
				first_detected_at = CASE WHEN vuln_findings.status = 'resolved' THEN excluded.first_detected_at ELSE vuln_findings.first_detected_at END,
				also_fixed = excluded.also_fixed,
				update_to = excluded.update_to,
				newer_than = excluded.newer_than,
				updated_at = excluded.updated_at
		`)
		if err != nil {
			return err
		}
		defer upsert.Close()
		present := make(map[string]bool, len(findings))
		for _, f := range findings {
			present[f.CVEID+"|"+f.SoftwareName] = true
			if _, err := upsert.ExecContext(ctx,
				uuid.NewString(), deviceID, f.CVEID, f.SoftwareName, f.InstalledVersion, f.FixedVersion, f.WingetID,
				f.CVSSScore, f.EPSSScore, boolInt(f.InKEV), boolInt(f.ArtexExploited), boolInt(f.InternetExposed), f.RealRiskScore,
				f.RiskTier, f.E8Strategy, f.SLAWindowHours, f.SLADueAt.UTC().Format(time.RFC3339), f.SLAStatus, f.Status,
				f.RemediationHint, f.FirstDetectedAt.UTC().Format(time.RFC3339), f.UpdatedAt.UTC().Format(time.RFC3339), f.AlsoFixed, f.UpdateTo, f.NewerThan,
			); err != nil {
				return err
			}
		}

		rows, err := tx.QueryContext(ctx, `SELECT id, cve_id, software_name FROM vuln_findings WHERE device_id = ? AND status <> 'resolved'`, deviceID)
		if err != nil {
			return err
		}
		var gone []string
		for rows.Next() {
			var id, cve, software string
			if err := rows.Scan(&id, &cve, &software); err != nil {
				_ = rows.Close()
				return err
			}
			if !present[cve+"|"+software] {
				gone = append(gone, id)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		now := time.Now().UTC().Format(time.RFC3339)
		for _, id := range gone {
			if _, err := tx.ExecContext(ctx, `UPDATE vuln_findings SET status = 'resolved', sla_status = 'remediated', updated_at = ? WHERE id = ?`, now, id); err != nil {
				return err
			}
		}
		return nil
	})
}

// StatusUnresolved selects findings that are still present, including those with a fix waiting to be verified.
const StatusUnresolved = "unresolved"

// ListVulnFindings returns matched vulnerability findings ordered by Real-Risk score descending.
func (s *Store) ListVulnFindings(ctx context.Context, deviceID, riskTier, status string, kevOnly bool) ([]VulnFinding, error) {
	if status == StatusUnresolved && deviceID == "" && riskTier == "" && !kevOnly {
		return s.unresolved.get(ctx, s, func() ([]VulnFinding, error) { return s.loadVulnFindings(ctx, FindingFilter{Status: status}) })
	}
	return s.loadVulnFindings(ctx, FindingFilter{DeviceID: deviceID, RiskTier: riskTier, Status: status, KEVOnly: kevOnly})
}

// FindingFilter chooses which findings to return, and which page of them.
type FindingFilter struct {
	DeviceID, RiskTier string
	Status             string // empty for all, or StatusUnresolved
	KEVOnly            bool
	Text               string   // in the CVE, software, endpoint or title
	CVEs               []string // only these, if not nil
	Limit, Offset      int      // no limit if Limit is 0
}

func (f FindingFilter) where() (string, []any) {
	where, args := []string{"1=1"}, []any{}
	add := func(clause string, values ...any) {
		where = append(where, clause)
		args = append(args, values...)
	}
	if f.DeviceID != "" {
		add("vf.device_id = ?", f.DeviceID)
	}
	if f.RiskTier != "" {
		add("vf.risk_tier = ?", f.RiskTier)
	}
	switch f.Status {
	case "":
	case StatusUnresolved:
		add("vf.status IN ('open', 'in_remediation')")
	default:
		add("vf.status = ?", f.Status)
	}
	if f.KEVOnly {
		add("(vf.in_kev = 1 OR vf.artex_exploited = 1)")
	}
	if text := strings.TrimSpace(f.Text); text != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(text) + "%"
		add(`(vf.cve_id LIKE ? ESCAPE '\' OR vf.software_name LIKE ? ESCAPE '\' OR d.hostname LIKE ? ESCAPE '\' OR ca.title LIKE ? ESCAPE '\')`, like, like, like, like)
	}
	if f.CVEs != nil {
		list, _ := json.Marshal(f.CVEs)
		add("vf.cve_id IN (SELECT value FROM json_each(?))", string(list))
	}
	return strings.Join(where, " AND "), args
}

const findingTables = ` FROM vuln_findings vf JOIN devices d ON d.id = vf.device_id LEFT JOIN cve_advisories ca ON ca.cve_id = vf.cve_id WHERE `

// FindVulnFindings returns a page of findings, highest risk first, and how many match in total.
func (s *Store) FindVulnFindings(ctx context.Context, f FindingFilter) ([]VulnFinding, int, error) {
	where, args := f.where()
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*)`+findingTables+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	list, err := s.loadVulnFindings(ctx, f)
	return list, total, err
}

func (s *Store) loadVulnFindings(ctx context.Context, f FindingFilter) ([]VulnFinding, error) {
	where, args := f.where()
	page := ""
	if f.Limit > 0 {
		page = " LIMIT ? OFFSET ?"
		args = append(args, f.Limit, max(f.Offset, 0))
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT vf.id, vf.device_id, d.hostname, d.os, d.rollout_ring, vf.cve_id, COALESCE(ca.title, ''),
		       vf.software_name, vf.installed_version, vf.fixed_version, vf.winget_id,
		       vf.cvss_score, vf.epss_score, vf.in_kev, vf.artex_exploited, vf.internet_exposed,
		       vf.real_risk_score, vf.risk_tier, vf.e8_strategy, vf.sla_window_hours, vf.sla_due_at,
		       vf.sla_status, vf.status, vf.remediation_hint, vf.first_detected_at, vf.updated_at,
		       vf.also_fixed, vf.update_to, vf.newer_than, COALESCE(ca.published_at, ''), COALESCE(ca.cvss_vector, '')`+findingTables+where+`
		ORDER BY CASE vf.risk_tier WHEN 'extreme' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END,
		         vf.real_risk_score DESC, vf.cvss_score DESC, vf.id`+page, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]VulnFinding, 0)
	for rows.Next() {
		var f VulnFinding
		var inKEV, artex, exposed int
		var dueStr, firstStr, updStr string
		if err := rows.Scan(
			&f.ID, &f.DeviceID, &f.Hostname, &f.DeviceOS, &f.RolloutRing, &f.CVEID, &f.Title,
			&f.SoftwareName, &f.InstalledVersion, &f.FixedVersion, &f.WingetID,
			&f.CVSSScore, &f.EPSSScore, &inKEV, &artex, &exposed,
			&f.RealRiskScore, &f.RiskTier, &f.E8Strategy, &f.SLAWindowHours, &dueStr,
			&f.SLAStatus, &f.Status, &f.RemediationHint, &firstStr, &updStr,
			&f.AlsoFixed, &f.UpdateTo, &f.NewerThan, &f.PublishedAt, &f.CVSSVector,
		); err != nil {
			return nil, err
		}
		f.InKEV = inKEV == 1
		f.ArtexExploited = artex == 1
		f.InternetExposed = exposed == 1
		f.SLADueAt, _ = time.Parse(time.RFC3339, dueStr)
		f.FirstDetectedAt, _ = time.Parse(time.RFC3339, firstStr)
		f.UpdatedAt, _ = time.Parse(time.RFC3339, updStr)
		out = append(out, f)
	}
	return out, rows.Err()
}

// SetFindingFirstDetected overrides when a finding was first seen. Only the demo estate uses it, to show
// a history that would otherwise take weeks to build up.
func (s *Store) SetFindingFirstDetected(ctx context.Context, findingID string, at time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE vuln_findings SET first_detected_at = ? WHERE id = ?`, at.UTC().Format(time.RFC3339), findingID)
	return err
}

// UpdateVulnFindingStatus sets the workflow status (open, in_remediation, resolved, accepted_risk) on a finding.
func (s *Store) UpdateVulnFindingStatus(ctx context.Context, findingID, status string) error {
	slaStatus := ""
	if status == "resolved" {
		slaStatus = ", sla_status = 'remediated'"
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE vuln_findings SET status = ?`+slaStatus+`, updated_at = ? WHERE id = ?
	`, status, time.Now().UTC().Format(time.RFC3339), findingID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpsertMaintenanceWindow saves a maintenance window.
func (s *Store) UpsertMaintenanceWindow(ctx context.Context, mw MaintenanceWindow) error {
	if mw.ID == "" {
		mw.ID = uuid.NewString()
	}
	if mw.CreatedAt.IsZero() {
		mw.CreatedAt = time.Now().UTC()
	}
	daysJSON, _ := json.Marshal(mw.Days)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO maintenance_windows (id, name, timezone, days_json, start_hour, end_hour, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			timezone = excluded.timezone,
			days_json = excluded.days_json,
			start_hour = excluded.start_hour,
			end_hour = excluded.end_hour,
			enabled = excluded.enabled
	`, mw.ID, mw.Name, mw.Timezone, string(daysJSON), mw.StartHour, mw.EndHour, boolInt(mw.Enabled), mw.CreatedAt.UTC().Format(time.RFC3339))
	return err
}

// ListMaintenanceWindows returns all configured maintenance windows.
func (s *Store) ListMaintenanceWindows(ctx context.Context) ([]MaintenanceWindow, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, timezone, days_json, start_hour, end_hour, enabled, created_at
		FROM maintenance_windows ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MaintenanceWindow, 0)
	for rows.Next() {
		var mw MaintenanceWindow
		var daysJSON, createdStr string
		var enabled int
		if err := rows.Scan(&mw.ID, &mw.Name, &mw.Timezone, &daysJSON, &mw.StartHour, &mw.EndHour, &enabled, &createdStr); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(daysJSON), &mw.Days)
		mw.Enabled = enabled == 1
		mw.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, mw)
	}
	return out, rows.Err()
}

// GetMaintenanceWindow fetches a single maintenance window by ID.
func (s *Store) GetMaintenanceWindow(ctx context.Context, id string) (*MaintenanceWindow, error) {
	var mw MaintenanceWindow
	var daysJSON, createdStr string
	var enabled int
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, timezone, days_json, start_hour, end_hour, enabled, created_at
		FROM maintenance_windows WHERE id = ?
	`, id).Scan(&mw.ID, &mw.Name, &mw.Timezone, &daysJSON, &mw.StartHour, &mw.EndHour, &enabled, &createdStr)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(daysJSON), &mw.Days)
	mw.Enabled = enabled == 1
	mw.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	return &mw, nil
}

// DeleteMaintenanceWindow removes a maintenance window.
func (s *Store) DeleteMaintenanceWindow(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM maintenance_windows WHERE id = ?`, id)
	return err
}

// DeleteHealPolicy removes a saved fix. Rollouts already asked for with it are not affected.
func (s *Store) DeleteHealPolicy(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM heal_policies WHERE id = ?`, id)
	return err
}

// UpsertHealPolicy persists a reusable Auto-Heal policy template.
func (s *Store) UpsertHealPolicy(ctx context.Context, p HealPolicy) error {
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	if len(p.TargetRings) == 0 {
		p.TargetRings = []protocol.RolloutRing{protocol.RingCanary, protocol.RingPilot, protocol.RingBroad}
	}
	if p.FailureThresholdPct <= 0 {
		p.FailureThresholdPct = 25
	}
	p.UpdatedAt = time.Now().UTC()
	ringsJSON, _ := json.Marshal(p.TargetRings)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO heal_policies (
			id, name, description, action_type, package_id, package_name, target_version, pin_version, benchmark_fix_id,
			target_rings_json, maintenance_window_id, failure_threshold_pct, e8_control, enabled, created_by, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			description = excluded.description,
			action_type = excluded.action_type,
			package_id = excluded.package_id,
			package_name = excluded.package_name,
			target_version = excluded.target_version,
			pin_version = excluded.pin_version,
			benchmark_fix_id = excluded.benchmark_fix_id,
			target_rings_json = excluded.target_rings_json,
			maintenance_window_id = excluded.maintenance_window_id,
			failure_threshold_pct = excluded.failure_threshold_pct,
			e8_control = excluded.e8_control,
			enabled = excluded.enabled,
			updated_at = excluded.updated_at
	`, p.ID, p.Name, p.Description, string(p.ActionType), p.PackageID, p.PackageName, p.TargetVersion, boolInt(p.PinVersion), p.BenchmarkFixID,
		string(ringsJSON), p.MaintenanceWindowID, p.FailureThresholdPct, p.E8Control, boolInt(p.Enabled), p.CreatedBy, p.UpdatedAt.Format(time.RFC3339))
	return err
}

const healPolicyColumns = `id, name, description, action_type, package_id, package_name, target_version, pin_version, benchmark_fix_id,
	target_rings_json, maintenance_window_id, failure_threshold_pct, e8_control, enabled, created_by, updated_at`

func scanHealPolicy(r rowScanner) (HealPolicy, error) {
	var p HealPolicy
	var actionStr, ringsJSON, updStr string
	var pinned, enabled int
	err := r.Scan(
		&p.ID, &p.Name, &p.Description, &actionStr, &p.PackageID, &p.PackageName, &p.TargetVersion, &pinned, &p.BenchmarkFixID,
		&ringsJSON, &p.MaintenanceWindowID, &p.FailureThresholdPct, &p.E8Control, &enabled, &p.CreatedBy, &updStr,
	)
	p.ActionType = protocol.HealActionType(actionStr)
	_ = json.Unmarshal([]byte(ringsJSON), &p.TargetRings)
	p.PinVersion, p.Enabled = pinned == 1, enabled == 1
	p.UpdatedAt, _ = time.Parse(time.RFC3339, updStr)
	return p, err
}

// ListHealPolicies returns every saved fix.
func (s *Store) ListHealPolicies(ctx context.Context) ([]HealPolicy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+healPolicyColumns+` FROM heal_policies ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]HealPolicy, 0)
	for rows.Next() {
		p, err := scanHealPolicy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetHealPolicy returns one saved fix.
func (s *Store) GetHealPolicy(ctx context.Context, id string) (*HealPolicy, error) {
	p, err := scanHealPolicy(s.db.QueryRowContext(ctx, `SELECT `+healPolicyColumns+` FROM heal_policies WHERE id = ?`, id))
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// CreateHealJob stores a HealJob and its initial tasks transactionally.
func (s *Store) CreateHealJob(ctx context.Context, job *HealJob) error {
	now := time.Now().UTC()
	if job.ID == "" {
		job.ID = uuid.NewString()
	}
	if job.CreatedAt.IsZero() {
		job.CreatedAt = now
	}
	job.UpdatedAt = now
	ringsJSON, _ := json.Marshal(job.TargetRings)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO heal_jobs (
			id, title, action_type, package_id, package_name, target_version, download_url, expected_sha256,
			benchmark_fix_id, cve_id, current_ring, target_rings_json, dry_run, requires_approval,
			approval_status, requested_by, approved_by, approval_reason, maintenance_window_id,
			respect_maintenance_window, failure_threshold_pct, status, created_at, updated_at, pin_version, requested_by_id, approved_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		job.ID, job.Title, string(job.ActionType), job.PackageID, job.PackageName, job.TargetVersion, job.DownloadURL, job.ExpectedSHA256,
		job.BenchmarkFixID, job.CVEID, string(job.CurrentRing), string(ringsJSON), boolInt(job.DryRun), boolInt(job.RequiresApproval),
		job.ApprovalStatus, job.RequestedBy, job.ApprovedBy, job.ApprovalReason, job.MaintenanceWindowID,
		boolInt(job.RespectMaintenanceWindow), job.FailureThresholdPct, job.Status, job.CreatedAt.UTC().Format(time.RFC3339), job.UpdatedAt.UTC().Format(time.RFC3339), boolInt(job.PinVersion), job.RequestedByID, job.ApprovedAt,
	)
	if err != nil {
		return err
	}

	for i := range job.Tasks {
		t := &job.Tasks[i]
		if t.ID == "" {
			t.ID = uuid.NewString()
		}
		t.JobID = job.ID
		if t.CreatedAt.IsZero() {
			t.CreatedAt = now
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO heal_tasks (
				id, job_id, device_id, hostname, ring, action_type, command_preview, dry_run,
				status, manifest_json, exit_code, output, error_message, dispatched_at, completed_at, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			t.ID, t.JobID, t.DeviceID, t.Hostname, string(t.Ring), string(t.ActionType), t.CommandPreview, boolInt(t.DryRun),
			t.Status, t.ManifestJSON, t.ExitCode, t.Output, t.ErrorMessage, t.DispatchedAt, t.CompletedAt, t.CreatedAt.UTC().Format(time.RFC3339),
		)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SaveHealJob saves how a job and some of its tasks have changed, all of it or nothing. A rollout that was saved by half
// could run on an endpoint while it says that nobody approved it, or could not be approved again.
func (s *Store) SaveHealJob(ctx context.Context, job *HealJob, changed ...*HealTask) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		for _, t := range changed {
			if err := updateHealTask(ctx, tx, t); err != nil {
				return err
			}
		}
		return updateHealJob(ctx, tx, job)
	})
}

// UpdateHealTask saves how a task has changed.
func (s *Store) UpdateHealTask(ctx context.Context, t *HealTask) error {
	return updateHealTask(ctx, s.db, t)
}

type execer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func updateHealJob(ctx context.Context, db execer, job *HealJob) error {
	job.UpdatedAt = time.Now().UTC()
	_, err := db.ExecContext(ctx, `
		UPDATE heal_jobs
		SET current_ring = ?, approval_status = ?, approved_by = ?, approval_reason = ?, status = ?, updated_at = ?,
		    window_override = ?, four_eyes_override = ?, approved_at = ?
		WHERE id = ?
	`, string(job.CurrentRing), job.ApprovalStatus, job.ApprovedBy, job.ApprovalReason, job.Status, job.UpdatedAt.UTC().Format(time.RFC3339),
		boolInt(job.WindowOverride), boolInt(job.FourEyesOverride), job.ApprovedAt, job.ID)
	return err
}

func updateHealTask(ctx context.Context, db execer, t *HealTask) error {
	_, err := db.ExecContext(ctx, `
		UPDATE heal_tasks
		SET status = ?, manifest_json = ?, exit_code = ?, output = ?, error_message = ?, dispatched_at = ?, completed_at = ?,
		    queued_at = ?, verification_status = ?, verification_detail = ?, verified_at = ?, approval_seal = ?
		WHERE id = ?
	`, t.Status, t.ManifestJSON, t.ExitCode, t.Output, t.ErrorMessage, t.DispatchedAt, t.CompletedAt,
		t.QueuedAt, t.VerificationStatus, t.VerificationDetail, t.VerifiedAt, t.ApprovalSeal, t.ID)
	return err
}

// ListHealJobs returns all Auto-Heal jobs along with their per-device tasks.
func (s *Store) ListHealJobs(ctx context.Context) ([]HealJob, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, title, action_type, package_id, package_name, target_version, download_url, expected_sha256,
		       benchmark_fix_id, cve_id, current_ring, target_rings_json, dry_run, requires_approval,
		       approval_status, requested_by, approved_by, approval_reason, maintenance_window_id,
		       respect_maintenance_window, failure_threshold_pct, status, created_at, updated_at, window_override, four_eyes_override, pin_version, requested_by_id, approved_at
		FROM heal_jobs ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	jobs := make([]HealJob, 0)
	for rows.Next() {
		j, err := scanHealJobRow(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range jobs {
		tasks, err := s.ListHealTasksByJob(ctx, jobs[i].ID)
		if err != nil {
			return nil, err
		}
		jobs[i].Tasks = tasks
	}
	return jobs, nil
}

// GetHealJob retrieves a single HealJob and its tasks.
func (s *Store) GetHealJob(ctx context.Context, jobID string) (*HealJob, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT id, title, action_type, package_id, package_name, target_version, download_url, expected_sha256,
		       benchmark_fix_id, cve_id, current_ring, target_rings_json, dry_run, requires_approval,
		       approval_status, requested_by, approved_by, approval_reason, maintenance_window_id,
		       respect_maintenance_window, failure_threshold_pct, status, created_at, updated_at, window_override, four_eyes_override, pin_version, requested_by_id, approved_at
		FROM heal_jobs WHERE id = ?
	`, jobID)
	j, err := scanHealJobRow(row)
	if err != nil {
		return nil, err
	}
	tasks, err := s.ListHealTasksByJob(ctx, j.ID)
	if err != nil {
		return nil, err
	}
	j.Tasks = tasks
	return &j, nil
}

const healTaskColumns = `id, job_id, device_id, hostname, ring, action_type, command_preview, dry_run,
	status, manifest_json, exit_code, output, error_message, dispatched_at, completed_at, created_at,
	queued_at, verification_status, verification_detail, verified_at, version_before, approval_seal`

// ListHealTasksByJob returns tasks belonging to a job.
func (s *Store) ListHealTasksByJob(ctx context.Context, jobID string) ([]HealTask, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+healTaskColumns+`
		FROM heal_tasks WHERE job_id = ? ORDER BY created_at ASC, hostname ASC
	`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanHealTasks(rows)
}

// GetHealTask returns a single task by ID.
func (s *Store) GetHealTask(ctx context.Context, taskID string) (*HealTask, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+healTaskColumns+`
		FROM heal_tasks WHERE id = ?
	`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list, err := scanHealTasks(rows)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, sql.ErrNoRows
	}
	return &list[0], nil
}

// ListQueuedTasksForDevice returns signed tasks queued for polling by a specific enrolled agent.
func (s *Store) ListQueuedTasksForDevice(ctx context.Context, deviceID string) ([]HealTask, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+healTaskColumns+`
		FROM heal_tasks WHERE device_id = ? AND status = 'queued' ORDER BY created_at ASC
	`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanHealTasks(rows)
}

// DispatchHealTask marks a queued task as collected and saves what was signed for it in the same step, so a task is
// never collected twice and a crash cannot leave one marked as running with no record of when.
func (s *Store) DispatchHealTask(ctx context.Context, t *HealTask) (bool, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE heal_tasks SET status = 'dispatched', manifest_json = ?, dispatched_at = ?, version_before = ? WHERE id = ? AND status = 'queued'
	`, t.ManifestJSON, t.DispatchedAt, t.VersionBefore, t.ID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// ListIdleHealJobs returns the running rollouts that have no task left to wait for.
func (s *Store) ListIdleHealJobs(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id FROM heal_jobs j WHERE status = 'in_progress' AND NOT EXISTS (
			SELECT 1 FROM heal_tasks t WHERE t.job_id = j.id AND t.status IN ('queued', 'dispatched', 'paused'))
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// ListHealTasksByStatus returns tasks in one status across every job, optionally for one device.
func (s *Store) ListHealTasksByStatus(ctx context.Context, status, deviceID string) ([]HealTask, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+healTaskColumns+`
		FROM heal_tasks WHERE status = ? AND (? = '' OR device_id = ?) ORDER BY created_at ASC
	`, status, deviceID, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanHealTasks(rows)
}

func scanHealJobRow(r rowScanner) (HealJob, error) {
	var j HealJob
	var actionStr, ringStr, ringsJSON, createdStr, updStr string
	var dryRun, reqApproval, respectMW, windowOverride, fourEyesOverride int
	err := r.Scan(
		&j.ID, &j.Title, &actionStr, &j.PackageID, &j.PackageName, &j.TargetVersion, &j.DownloadURL, &j.ExpectedSHA256,
		&j.BenchmarkFixID, &j.CVEID, &ringStr, &ringsJSON, &dryRun, &reqApproval,
		&j.ApprovalStatus, &j.RequestedBy, &j.ApprovedBy, &j.ApprovalReason, &j.MaintenanceWindowID,
		&respectMW, &j.FailureThresholdPct, &j.Status, &createdStr, &updStr, &windowOverride, &fourEyesOverride, &j.PinVersion, &j.RequestedByID, &j.ApprovedAt,
	)
	if err != nil {
		return j, err
	}
	j.WindowOverride = windowOverride == 1
	j.FourEyesOverride = fourEyesOverride == 1
	j.ActionType = protocol.HealActionType(actionStr)
	j.CurrentRing = protocol.RolloutRing(ringStr)
	_ = json.Unmarshal([]byte(ringsJSON), &j.TargetRings)
	j.DryRun = dryRun == 1
	j.RequiresApproval = reqApproval == 1
	j.RespectMaintenanceWindow = respectMW == 1
	j.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	j.UpdatedAt, _ = time.Parse(time.RFC3339, updStr)
	return j, nil
}

func scanHealTasks(rows *sql.Rows) ([]HealTask, error) {
	out := make([]HealTask, 0)
	for rows.Next() {
		var t HealTask
		var ringStr, actionStr, createdStr string
		var dryRun int
		if err := rows.Scan(
			&t.ID, &t.JobID, &t.DeviceID, &t.Hostname, &ringStr, &actionStr, &t.CommandPreview, &dryRun,
			&t.Status, &t.ManifestJSON, &t.ExitCode, &t.Output, &t.ErrorMessage, &t.DispatchedAt, &t.CompletedAt, &createdStr,
			&t.QueuedAt, &t.VerificationStatus, &t.VerificationDetail, &t.VerifiedAt, &t.VersionBefore, &t.ApprovalSeal); err != nil {
			return nil, err
		}
		t.Ring = protocol.RolloutRing(ringStr)
		t.ActionType = protocol.HealActionType(actionStr)
		t.DryRun = dryRun == 1
		t.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, t)
	}
	return out, rows.Err()
}

// SaveScanRun persists a scan run and all its findings.
func (s *Store) SaveScanRun(ctx context.Context, run *ScanRun) error {
	if run.ID == "" {
		run.ID = uuid.NewString()
	}
	if run.StartedAt.IsZero() {
		run.StartedAt = time.Now().UTC()
	}
	if run.CompletedAt.IsZero() {
		run.CompletedAt = time.Now().UTC()
	}
	if run.Status == "" {
		run.Status = "completed"
	}
	summaryJSON, _ := json.Marshal(run.Summary)

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO scan_runs (id, scan_type, target, collector_name, status, started_at, completed_at, summary_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, run.ID, run.ScanType, run.Target, run.CollectorName, run.Status, run.StartedAt.UTC().Format(time.RFC3339), run.CompletedAt.UTC().Format(time.RFC3339), string(summaryJSON))
	if err != nil {
		return err
	}

	for i := range run.Findings {
		f := &run.Findings[i]
		if f.ID == "" {
			f.ID = uuid.NewString()
		}
		f.ScanRunID = run.ID
		metaJSON, _ := json.Marshal(f.Metadata)
		_, err = tx.ExecContext(ctx, `
			INSERT INTO scan_findings (id, scan_run_id, severity, category, title, description, evidence, remediation, host, port, protocol, metadata_json)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, f.ID, f.ScanRunID, f.Severity, f.Category, f.Title, f.Description, f.Evidence, f.Remediation, f.Host, f.Port, f.Protocol, string(metaJSON))
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

const scanRunColumns = `SELECT id, scan_type, target, collector_name, status, started_at, completed_at, summary_json FROM scan_runs`

// ListScanRuns returns scan runs newest first, with optional scan_type filter.
func (s *Store) ListScanRuns(ctx context.Context, scanType string) ([]ScanRun, error) {
	return s.queryScanRuns(ctx, scanRunColumns+` WHERE ? IN ('', scan_type) ORDER BY completed_at DESC, rowid DESC`, scanType)
}

// LatestScanRuns returns only the newest scan of each target. Anything that asks what is true now has to use
// this one: an older scan still lists the problems that have been fixed since.
func (s *Store) LatestScanRuns(ctx context.Context) ([]ScanRun, error) {
	return s.queryScanRuns(ctx, scanRunColumns+` WHERE id IN (
		SELECT id FROM (
			SELECT id, ROW_NUMBER() OVER (PARTITION BY scan_type, lower(target) ORDER BY completed_at DESC, rowid DESC) AS newest
			FROM scan_runs
		) WHERE newest = 1
	) ORDER BY completed_at DESC, rowid DESC`)
}

func (s *Store) queryScanRuns(ctx context.Context, query string, args ...any) ([]ScanRun, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	runs := make([]ScanRun, 0)
	for rows.Next() {
		var r ScanRun
		var startStr, compStr, sumJSON string
		if err := rows.Scan(&r.ID, &r.ScanType, &r.Target, &r.CollectorName, &r.Status, &startStr, &compStr, &sumJSON); err != nil {
			return nil, err
		}
		r.StartedAt, _ = time.Parse(time.RFC3339, startStr)
		r.CompletedAt, _ = time.Parse(time.RFC3339, compStr)
		_ = json.Unmarshal([]byte(sumJSON), &r.Summary)
		runs = append(runs, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range runs {
		findings, err := s.ListScanFindings(ctx, runs[i].ID)
		if err != nil {
			return nil, err
		}
		runs[i].Findings = findings
	}
	return runs, nil
}

// DeleteScanRuns removes every scan of a target, and says how many there were.
func (s *Store) DeleteScanRuns(ctx context.Context, scanType, target string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scan_runs WHERE scan_type = ? AND lower(target) = lower(?)`, scanType, target)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ListScanFindings returns all findings belonging to a scan run.
func (s *Store) ListScanFindings(ctx context.Context, scanRunID string) ([]ScanFinding, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_run_id, severity, category, title, description, evidence, remediation, host, port, protocol, metadata_json
		FROM scan_findings WHERE scan_run_id = ? ORDER BY
			CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, title ASC
	`, scanRunID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ScanFinding, 0)
	for rows.Next() {
		var f ScanFinding
		var metaJSON string
		if err := rows.Scan(&f.ID, &f.ScanRunID, &f.Severity, &f.Category, &f.Title, &f.Description, &f.Evidence, &f.Remediation, &f.Host, &f.Port, &f.Protocol, &metaJSON); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(metaJSON), &f.Metadata)
		out = append(out, f)
	}
	return out, rows.Err()
}

// UpsertScanSchedule creates or updates a recurring attack surface scan schedule.
func (s *Store) UpsertScanSchedule(ctx context.Context, sc ScanSchedule) error {
	now := time.Now().UTC()
	if sc.ID == "" {
		sc.ID = uuid.NewString()
	}
	if sc.IntervalHours <= 0 {
		sc.IntervalHours = 24
	}
	if sc.CreatedAt.IsZero() {
		sc.CreatedAt = now
	}
	if sc.NextRunAt == "" {
		sc.NextRunAt = now.Add(time.Duration(sc.IntervalHours) * time.Hour).Format(time.RFC3339)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO scan_schedules (id, name, scan_type, target, interval_hours, enabled, last_run_at, next_run_at, last_error, created_by, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			scan_type = excluded.scan_type,
			target = excluded.target,
			interval_hours = excluded.interval_hours,
			enabled = excluded.enabled,
			last_run_at = excluded.last_run_at,
			next_run_at = excluded.next_run_at,
			last_error = excluded.last_error
	`, sc.ID, sc.Name, sc.ScanType, sc.Target, sc.IntervalHours, boolInt(sc.Enabled), sc.LastRunAt, sc.NextRunAt, sc.LastError, sc.CreatedBy, sc.CreatedAt.Format(time.RFC3339))
	return err
}

// ListScanSchedules returns configured recurring scan schedules.
func (s *Store) ListScanSchedules(ctx context.Context) ([]ScanSchedule, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, scan_type, target, interval_hours, enabled, last_run_at, next_run_at, last_error, created_by, created_at
		FROM scan_schedules ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ScanSchedule, 0)
	for rows.Next() {
		var sc ScanSchedule
		var enabled int
		var createdStr string
		if err := rows.Scan(&sc.ID, &sc.Name, &sc.ScanType, &sc.Target, &sc.IntervalHours, &enabled, &sc.LastRunAt, &sc.NextRunAt, &sc.LastError, &sc.CreatedBy, &createdStr); err != nil {
			return nil, err
		}
		sc.Enabled = enabled == 1
		sc.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, sc)
	}
	return out, rows.Err()
}

// DeleteScanSchedule removes a scan schedule by ID.
func (s *Store) DeleteScanSchedule(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM scan_schedules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// GetScanSchedule fetches a single scan schedule by ID.
func (s *Store) GetScanSchedule(ctx context.Context, id string) (*ScanSchedule, error) {
	var sc ScanSchedule
	var enabled int
	var createdStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, name, scan_type, target, interval_hours, enabled, last_run_at, next_run_at, last_error, created_by, created_at
		FROM scan_schedules WHERE id = ?
	`, id).Scan(&sc.ID, &sc.Name, &sc.ScanType, &sc.Target, &sc.IntervalHours, &enabled, &sc.LastRunAt, &sc.NextRunAt, &sc.LastError, &sc.CreatedBy, &createdStr)
	if err != nil {
		return nil, err
	}
	sc.Enabled = enabled == 1
	sc.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	return &sc, nil
}

// SaveM365Snapshot stores a Microsoft 365 / Entra / Intune / Defender snapshot.
func (s *Store) SaveM365Snapshot(ctx context.Context, rec *M365SnapshotRecord) error {
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	if rec.SyncedAt.IsZero() {
		rec.SyncedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO m365_snapshots (id, tenant_id, tenant_name, mode, synced_at, snapshot_json)
		VALUES (?, ?, ?, ?, ?, ?)
	`, rec.ID, rec.TenantID, rec.TenantName, rec.Mode, rec.SyncedAt.UTC().Format(time.RFC3339), rec.SnapshotJSON)
	if err != nil {
		return err
	}
	// Snapshots of a large tenant run to megabytes, and only the newest one is ever read back.
	_, err = s.db.ExecContext(ctx, `
		DELETE FROM m365_snapshots WHERE id NOT IN (SELECT id FROM m365_snapshots ORDER BY synced_at DESC, rowid DESC LIMIT 10)
	`)
	return err
}

// LatestM365Snapshot returns the most recently synced M365 snapshot, or nil if none exists.
func (s *Store) LatestM365Snapshot(ctx context.Context) (*M365SnapshotRecord, error) {
	var rec M365SnapshotRecord
	var syncedStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, tenant_id, tenant_name, mode, synced_at, snapshot_json
		FROM m365_snapshots ORDER BY synced_at DESC, rowid DESC LIMIT 1
	`).Scan(&rec.ID, &rec.TenantID, &rec.TenantName, &rec.Mode, &syncedStr, &rec.SnapshotJSON)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	rec.SyncedAt, _ = time.Parse(time.RFC3339, syncedStr)
	return &rec, nil
}

// SavePostureSnapshot persists a point-in-time estate health and Essential Eight snapshot.
func (s *Store) SavePostureSnapshot(ctx context.Context, p PostureSnapshot) error {
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	if p.RecordedAt.IsZero() {
		p.RecordedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO posture_snapshots (
			id, label, recorded_at, zero_trust_score_pct,
			open_findings, kev_findings, overdue_48h_sla, essential_eight_ml
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			zero_trust_score_pct = excluded.zero_trust_score_pct,
			open_findings = excluded.open_findings,
			kev_findings = excluded.kev_findings,
			overdue_48h_sla = excluded.overdue_48h_sla,
			essential_eight_ml = excluded.essential_eight_ml
	`, p.ID, p.Label, p.RecordedAt.UTC().Format(time.RFC3339), p.ZeroTrustScorePct, p.OpenFindings, p.KEVFindings, p.Overdue48hSLA, p.EssentialEightML)
	return err
}

// ListPostureSnapshots returns the most recent snapshots, oldest first.
func (s *Store) ListPostureSnapshots(ctx context.Context, limit int) ([]PostureSnapshot, error) {
	if limit <= 0 || limit > 90 {
		limit = 12
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, label, recorded_at, zero_trust_score_pct,
		       open_findings, kev_findings, overdue_48h_sla, essential_eight_ml
		FROM posture_snapshots ORDER BY recorded_at DESC LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]PostureSnapshot, 0)
	for rows.Next() {
		var p PostureSnapshot
		var recStr string
		if err := rows.Scan(&p.ID, &p.Label, &recStr, &p.ZeroTrustScorePct, &p.OpenFindings, &p.KEVFindings, &p.Overdue48hSLA, &p.EssentialEightML); err != nil {
			return nil, err
		}
		p.RecordedAt, _ = time.Parse(time.RFC3339, recStr)
		out = append(out, p)
	}
	slices.Reverse(out)
	return out, rows.Err()
}

// CreateVulnException accepts the risk of a vulnerability until a date, and says how many findings that covers.
// Nothing is saved if it covers none.
func (s *Store) CreateVulnException(ctx context.Context, ex *VulnException) (covered int64, err error) {
	now := time.Now().UTC()
	if ex.ID == "" {
		ex.ID = uuid.NewString()
	}
	ex.CVEID = strings.ToUpper(strings.TrimSpace(ex.CVEID))
	if ex.CreatedAt.IsZero() {
		ex.CreatedAt = now
	}
	err = s.inTx(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM vuln_findings WHERE cve_id = ? AND ? IN ('', device_id) AND lower(?) IN ('', lower(software_name)) AND status <> 'resolved'
		`, ex.CVEID, ex.DeviceID, ex.SoftwareName).Scan(&covered); err != nil || covered == 0 {
			return err
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO vuln_exceptions (id, cve_id, device_id, software_name, reason, compensating_control, approved_by, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		`, ex.ID, ex.CVEID, ex.DeviceID, ex.SoftwareName, ex.Reason, ex.CompensatingControl, ex.ApprovedBy, ex.ExpiresAt.UTC().Format(time.RFC3339), ex.CreatedAt.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
		return applyExceptions(ctx, tx, now)
	})
	return covered, err
}

// ApplyVulnExceptions makes every finding match the risks that are accepted now. It runs often, so that a risk
// whose time is up comes back even if its endpoint is offline.
func (s *Store) ApplyVulnExceptions(ctx context.Context, now time.Time) error {
	return s.inTx(ctx, func(tx *sql.Tx) error { return applyExceptions(ctx, tx, now) })
}

func applyExceptions(ctx context.Context, tx *sql.Tx, now time.Time) error {
	const accepted = `EXISTS (
		SELECT 1 FROM vuln_exceptions e
		WHERE e.cve_id = vuln_findings.cve_id AND e.device_id IN ('', vuln_findings.device_id)
		  AND lower(e.software_name) IN ('', lower(vuln_findings.software_name)) AND e.expires_at > ?)`
	at := now.UTC().Format(time.RFC3339)
	if _, err := tx.ExecContext(ctx, `UPDATE vuln_findings SET status = 'accepted_risk', updated_at = ? WHERE status IN ('open', 'in_remediation') AND `+accepted, at, at); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE vuln_findings SET status = 'open', updated_at = ? WHERE status = 'accepted_risk' AND NOT `+accepted, at, at)
	return err
}

// ListVulnExceptions returns all configured vulnerability exceptions with live expiry status.
func (s *Store) ListVulnExceptions(ctx context.Context) ([]VulnException, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, cve_id, device_id, software_name, reason, compensating_control, approved_by, expires_at, created_at
		FROM vuln_exceptions ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	out := make([]VulnException, 0)
	for rows.Next() {
		var ex VulnException
		var expStr, createdStr string
		if err := rows.Scan(&ex.ID, &ex.CVEID, &ex.DeviceID, &ex.SoftwareName, &ex.Reason, &ex.CompensatingControl, &ex.ApprovedBy, &expStr, &createdStr); err != nil {
			return nil, err
		}
		ex.ExpiresAt, _ = time.Parse(time.RFC3339, expStr)
		ex.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		ex.Expired = now.After(ex.ExpiresAt)
		out = append(out, ex)
	}
	return out, rows.Err()
}

// GetVulnException retrieves a single vulnerability exception by ID.
func (s *Store) GetVulnException(ctx context.Context, id string) (*VulnException, error) {
	var ex VulnException
	var expStr, createdStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, cve_id, device_id, software_name, reason, compensating_control, approved_by, expires_at, created_at
		FROM vuln_exceptions WHERE id = ?
	`, id).Scan(&ex.ID, &ex.CVEID, &ex.DeviceID, &ex.SoftwareName, &ex.Reason, &ex.CompensatingControl, &ex.ApprovedBy, &expStr, &createdStr)
	if err != nil {
		return nil, err
	}
	ex.ExpiresAt, _ = time.Parse(time.RFC3339, expStr)
	ex.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	ex.Expired = time.Now().UTC().After(ex.ExpiresAt)
	return &ex, nil
}

// DeleteVulnException stops accepting a risk, and reopens what it covered.
func (s *Store) DeleteVulnException(ctx context.Context, id string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `DELETE FROM vuln_exceptions WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return sql.ErrNoRows
		}
		return applyExceptions(ctx, tx, time.Now())
	})
}

// SaveAttackPathScan persists an attack path discovery scan summary for historical drift tracking.
func (s *Store) SaveAttackPathScan(ctx context.Context, rec *AttackPathScanRecord) error {
	if rec.ID == "" {
		rec.ID = uuid.NewString()
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	targetsJSON, _ := json.Marshal(rec.Targets)
	pathIDsJSON, _ := json.Marshal(rec.PathIDs)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO attack_path_scans (
			id, triggered_by, targets_json, total_paths, critical_paths, high_paths,
			choke_points_count, exposure_score, path_ids_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, rec.ID, rec.TriggeredBy, string(targetsJSON), rec.TotalPaths, rec.CriticalPaths, rec.HighPaths,
		rec.ChokePointsCount, rec.ExposureScore, string(pathIDsJSON), rec.CreatedAt.UTC().Format(time.RFC3339))
	return err
}

// ListAttackPathScans returns recent attack path discovery scans newest first.
func (s *Store) ListAttackPathScans(ctx context.Context, limit int) ([]AttackPathScanRecord, error) {
	if limit <= 0 || limit > 50 {
		limit = 10
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, triggered_by, targets_json, total_paths, critical_paths, high_paths,
		       choke_points_count, exposure_score, path_ids_json, created_at
		FROM attack_path_scans ORDER BY created_at DESC, rowid DESC LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AttackPathScanRecord, 0)
	for rows.Next() {
		var r AttackPathScanRecord
		var targetsJSON, idsJSON, createdStr string
		if err := rows.Scan(&r.ID, &r.TriggeredBy, &targetsJSON, &r.TotalPaths, &r.CriticalPaths, &r.HighPaths,
			&r.ChokePointsCount, &r.ExposureScore, &idsJSON, &createdStr); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(targetsJSON), &r.Targets)
		_ = json.Unmarshal([]byte(idsJSON), &r.PathIDs)
		r.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetAttackPathScan fetches a single recorded Attack Path discovery scan by ID.
func (s *Store) GetAttackPathScan(ctx context.Context, id string) (*AttackPathScanRecord, error) {
	var r AttackPathScanRecord
	var targetsJSON, idsJSON, createdStr string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, triggered_by, targets_json, total_paths, critical_paths, high_paths,
		       choke_points_count, exposure_score, path_ids_json, created_at
		FROM attack_path_scans WHERE id = ?
	`, id).Scan(&r.ID, &r.TriggeredBy, &targetsJSON, &r.TotalPaths, &r.CriticalPaths, &r.HighPaths,
		&r.ChokePointsCount, &r.ExposureScore, &idsJSON, &createdStr)
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(targetsJSON), &r.Targets)
	_ = json.Unmarshal([]byte(idsJSON), &r.PathIDs)
	r.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
	return &r, nil
}

// UpsertAttackPathProfile saves or updates a reusable multi-vector Attack Path scan preset.
func (s *Store) UpsertAttackPathProfile(ctx context.Context, prof *AttackPathProfile) error {
	now := time.Now().UTC()
	if prof.ID == "" {
		prof.ID = uuid.NewString()
	}
	if prof.CreatedAt.IsZero() {
		prof.CreatedAt = now
	}
	if prof.IntervalHours <= 0 {
		prof.IntervalHours = 24
	}
	if prof.AutoRun && prof.NextRunAt == "" {
		prof.NextRunAt = now.Add(time.Duration(prof.IntervalHours) * time.Hour).Format(time.RFC3339)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO attack_path_profiles (
			id, name, description, external_target, lan_cidr, owasp_url, skip_dns, sync_m365,
			auto_run, interval_hours, max_exposure_score, max_critical_paths, last_run_at, next_run_at, created_by, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			name = excluded.name,
			description = excluded.description,
			external_target = excluded.external_target,
			lan_cidr = excluded.lan_cidr,
			owasp_url = excluded.owasp_url,
			skip_dns = excluded.skip_dns,
			sync_m365 = excluded.sync_m365,
			auto_run = excluded.auto_run,
			interval_hours = excluded.interval_hours,
			max_exposure_score = excluded.max_exposure_score,
			max_critical_paths = excluded.max_critical_paths,
			last_run_at = CASE WHEN excluded.last_run_at != '' THEN excluded.last_run_at ELSE attack_path_profiles.last_run_at END,
			next_run_at = excluded.next_run_at
	`, prof.ID, prof.Name, prof.Description, prof.ExternalTarget, prof.LANCIDR, prof.OWASPURL,
		boolInt(prof.SkipDNS), boolInt(prof.SyncM365), boolInt(prof.AutoRun), prof.IntervalHours,
		prof.MaxExposureScore, prof.MaxCriticalPaths,
		prof.LastRunAt, prof.NextRunAt, prof.CreatedBy, prof.CreatedAt.UTC().Format(time.RFC3339))
	return err
}

// ListAttackPathProfiles returns saved Attack Path discovery scan profiles ordered by name.
func (s *Store) ListAttackPathProfiles(ctx context.Context) ([]AttackPathProfile, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, name, description, external_target, lan_cidr, owasp_url, skip_dns, sync_m365,
		       auto_run, interval_hours, max_exposure_score, max_critical_paths, last_run_at, next_run_at, created_by, created_at
		FROM attack_path_profiles ORDER BY created_at ASC, name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AttackPathProfile, 0)
	for rows.Next() {
		var p AttackPathProfile
		var skipDNS, syncM365, autoRun int
		var createdStr string
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.ExternalTarget, &p.LANCIDR, &p.OWASPURL,
			&skipDNS, &syncM365, &autoRun, &p.IntervalHours, &p.MaxExposureScore, &p.MaxCriticalPaths,
			&p.LastRunAt, &p.NextRunAt, &p.CreatedBy, &createdStr); err != nil {
			return nil, err
		}
		p.SkipDNS = skipDNS == 1
		p.SyncM365 = syncM365 == 1
		p.AutoRun = autoRun == 1
		if p.IntervalHours <= 0 {
			p.IntervalHours = 24
		}
		p.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteAttackPathProfile deletes a saved Attack Path scan profile by ID.
func (s *Store) DeleteAttackPathProfile(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM attack_path_profiles WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// CreateAttackPathSuppression records a time-bound, audited attack path suppression.
func (s *Store) CreateAttackPathSuppression(ctx context.Context, sup *AttackPathSuppression) error {
	now := time.Now().UTC()
	if sup.ID == "" {
		sup.ID = uuid.NewString()
	}
	sup.PathID = strings.TrimSpace(sup.PathID)
	if sup.CreatedAt.IsZero() {
		sup.CreatedAt = now
	}
	if sup.ExpiresAt.IsZero() {
		sup.ExpiresAt = now.Add(30 * 24 * time.Hour)
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO attack_path_suppressions (id, path_id, path_title, reason, compensating_control, approved_by, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, sup.ID, sup.PathID, sup.PathTitle, sup.Reason, sup.CompensatingControl, sup.ApprovedBy, sup.ExpiresAt.UTC().Format(time.RFC3339), sup.CreatedAt.UTC().Format(time.RFC3339))
	return err
}

// ListAttackPathSuppressions returns all attack path suppressions ordered newest first with live expiry state.
func (s *Store) ListAttackPathSuppressions(ctx context.Context) ([]AttackPathSuppression, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, path_id, path_title, reason, compensating_control, approved_by, expires_at, created_at
		FROM attack_path_suppressions ORDER BY created_at DESC, rowid DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	out := make([]AttackPathSuppression, 0)
	for rows.Next() {
		var sup AttackPathSuppression
		var expStr, createdStr string
		if err := rows.Scan(&sup.ID, &sup.PathID, &sup.PathTitle, &sup.Reason, &sup.CompensatingControl, &sup.ApprovedBy, &expStr, &createdStr); err != nil {
			return nil, err
		}
		sup.ExpiresAt, _ = time.Parse(time.RFC3339, expStr)
		sup.CreatedAt, _ = time.Parse(time.RFC3339, createdStr)
		sup.Expired = now.After(sup.ExpiresAt)
		out = append(out, sup)
	}
	return out, rows.Err()
}

// DeleteAttackPathSuppression removes an attack path suppression by ID.
func (s *Store) DeleteAttackPathSuppression(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM attack_path_suppressions WHERE id = ?`, id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpsertAttackPathAssignment creates or updates the accountable owner and remediation SLA for an attack path.
func (s *Store) UpsertAttackPathAssignment(ctx context.Context, a *AttackPathAssignment) error {
	now := time.Now().UTC()
	a.PathID = strings.TrimSpace(a.PathID)
	a.OwnerEmail = strings.TrimSpace(a.OwnerEmail)
	if a.Status == "" {
		a.Status = "investigating"
	}
	if a.DueAt.IsZero() {
		a.DueAt = now.Add(48 * time.Hour)
	}
	a.UpdatedAt = now
	a.Overdue = a.Status != "verified" && now.After(a.DueAt)
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO attack_path_assignments (path_id, owner_email, status, due_at, notes, updated_by, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(path_id) DO UPDATE SET
			owner_email = excluded.owner_email,
			status = excluded.status,
			due_at = excluded.due_at,
			notes = excluded.notes,
			updated_by = excluded.updated_by,
			updated_at = excluded.updated_at
	`, a.PathID, a.OwnerEmail, a.Status, a.DueAt.UTC().Format(time.RFC3339), a.Notes, a.UpdatedBy, a.UpdatedAt.UTC().Format(time.RFC3339))
	return err
}

// ListAttackPathAssignments returns all active attack path owner/SLA assignments.
func (s *Store) ListAttackPathAssignments(ctx context.Context) ([]AttackPathAssignment, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT path_id, owner_email, status, due_at, notes, updated_by, updated_at
		FROM attack_path_assignments ORDER BY due_at ASC, path_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	now := time.Now().UTC()
	out := make([]AttackPathAssignment, 0)
	for rows.Next() {
		var a AttackPathAssignment
		var dueStr, updStr string
		if err := rows.Scan(&a.PathID, &a.OwnerEmail, &a.Status, &dueStr, &a.Notes, &a.UpdatedBy, &updStr); err != nil {
			return nil, err
		}
		a.DueAt, _ = time.Parse(time.RFC3339, dueStr)
		a.UpdatedAt, _ = time.Parse(time.RFC3339, updStr)
		a.Overdue = a.Status != "verified" && now.After(a.DueAt)
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteAttackPathAssignment clears the owner assignment for an attack path.
func (s *Store) DeleteAttackPathAssignment(ctx context.Context, pathID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM attack_path_assignments WHERE path_id = ?`, pathID)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// DatabaseStats captures lightweight SQLite storage and table volume metrics for operational diagnostics.
type DatabaseStats struct {
	PageCount          int64  `json:"page_count"`
	PageSize           int64  `json:"page_size"`
	EstimatedSizeBytes int64  `json:"estimated_size_bytes"`
	JournalMode        string `json:"journal_mode"`
	AuditEntries       int    `json:"audit_entries"`
	ScanRuns           int    `json:"scan_runs"`
	AttackPathScans    int    `json:"attack_path_scans"`
	AlertEvents        int    `json:"alert_events"`
	PostureSnapshots   int    `json:"posture_snapshots"`
}

// GetDatabaseStats inspects SQLite PRAGMA metrics and telemetry history table counts.
func (s *Store) GetDatabaseStats(ctx context.Context) (*DatabaseStats, error) {
	stats := &DatabaseStats{}
	_ = s.db.QueryRowContext(ctx, `PRAGMA page_count`).Scan(&stats.PageCount)
	_ = s.db.QueryRowContext(ctx, `PRAGMA page_size`).Scan(&stats.PageSize)
	_ = s.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&stats.JournalMode)
	stats.EstimatedSizeBytes = stats.PageCount * stats.PageSize

	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log`).Scan(&stats.AuditEntries)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scan_runs`).Scan(&stats.ScanRuns)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM attack_path_scans`).Scan(&stats.AttackPathScans)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM alert_events`).Scan(&stats.AlertEvents)
	_ = s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM posture_snapshots`).Scan(&stats.PostureSnapshots)
	return stats, nil
}

// PruneResult counts what PruneOldHistory removed.
type PruneResult struct {
	ScanRunsDeleted        int
	AttackPathScansDeleted int
	AlertEventsDeleted     int
}

// PruneOldHistory removes old scans and alerts. The newest scan of each target stays, however old, so the next one has
// something to be compared with. The audit log and the daily snapshots are never removed.
func (s *Store) PruneOldHistory(ctx context.Context, keepDays int, now time.Time) (*PruneResult, error) {
	if keepDays < 30 {
		return nil, fmt.Errorf("history has to be kept for at least 30 days, not %d", keepDays)
	}
	cutoff := now.UTC().AddDate(0, 0, -keepDays).Format(time.RFC3339)
	res := &PruneResult{}

	// 1. Prune expired scan_runs while preserving the newest scan per (scan_type, target) for drift diffing.
	if r, err := s.db.ExecContext(ctx, `
		DELETE FROM scan_runs
		WHERE completed_at < ?
		  AND id NOT IN (
			SELECT id FROM (
				SELECT id, ROW_NUMBER() OVER (PARTITION BY scan_type, lower(target) ORDER BY completed_at DESC, rowid DESC) AS rn
				FROM scan_runs
			) WHERE rn = 1
		  )
	`, cutoff); err == nil {
		n, _ := r.RowsAffected()
		res.ScanRunsDeleted = int(n)
	} else {
		return nil, err
	}

	// 2. Prune expired attack_path_scans while preserving at least the 2 newest scans for side-by-side comparison.
	if r, err := s.db.ExecContext(ctx, `
		DELETE FROM attack_path_scans
		WHERE created_at < ?
		  AND id NOT IN (
			SELECT id FROM attack_path_scans ORDER BY created_at DESC LIMIT 2
		  )
	`, cutoff); err == nil {
		n, _ := r.RowsAffected()
		res.AttackPathScansDeleted = int(n)
	} else {
		return nil, err
	}

	// 3. Prune expired alert_events.
	if r, err := s.db.ExecContext(ctx, `DELETE FROM alert_events WHERE created_at < ?`, cutoff); err == nil {
		n, _ := r.RowsAffected()
		res.AlertEventsDeleted = int(n)
	} else {
		return nil, err
	}
	return res, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Attestation outcomes.
const (
	AttestedMet           = "met"
	AttestedNotMet        = "not_met"
	AttestedNotApplicable = "not_applicable"
)

// Attestation records a person vouching for a control that Numbat cannot check for itself.
type Attestation struct {
	ID          string    `json:"id"`
	Control     string    `json:"control"`
	Outcome     string    `json:"outcome"`
	Statement   string    `json:"statement"`
	EvidenceRef string    `json:"evidence_ref,omitempty"`
	AttestedBy  string    `json:"attested_by"`
	CreatedAt   time.Time `json:"created_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// Expired reports whether the attestation is past its review date.
func (a Attestation) Expired(now time.Time) bool {
	return !a.ExpiresAt.After(now)
}

// SaveAttestations stores a batch in one transaction. Earlier attestations are kept as history.
func (s *Store) SaveAttestations(ctx context.Context, list []Attestation) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for i := range list {
		a := &list[i]
		if a.ID == "" {
			a.ID = uuid.NewString()
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO compliance_attestations (id, control, outcome, statement, evidence_ref, attested_by, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		`, a.ID, a.Control, a.Outcome, a.Statement, a.EvidenceRef, a.AttestedBy, a.CreatedAt.UTC().Format(time.RFC3339Nano), a.ExpiresAt.UTC().Format(time.RFC3339)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListAttestations returns every attestation, newest first.
func (s *Store) ListAttestations(ctx context.Context) ([]Attestation, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, control, outcome, statement, evidence_ref, attested_by, created_at, expires_at
		FROM compliance_attestations ORDER BY created_at DESC, rowid DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Attestation{}
	for rows.Next() {
		var a Attestation
		var created, expires string
		if err := rows.Scan(&a.ID, &a.Control, &a.Outcome, &a.Statement, &a.EvidenceRef, &a.AttestedBy, &created, &expires); err != nil {
			return nil, err
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		a.ExpiresAt, _ = time.Parse(time.RFC3339, expires)
		out = append(out, a)
	}
	return out, rows.Err()
}
