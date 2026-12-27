package store

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// HeaderStateSHA256 carries the lowercase hex SHA-256 digest of the SQLite snapshot.
	HeaderStateSHA256 = "X-Numbat-Sha256"
	// HeaderStateEpoch carries an optional monotonic fencing string owned by the control plane.
	HeaderStateEpoch = "X-Numbat-Epoch"
	// HeaderStateSyncReason carries "periodic" or "shutdown" on PUT uploads.
	HeaderStateSyncReason = "X-Numbat-Sync-Reason"

	// DefaultStateSyncInterval is how often changed databases are uploaded while running.
	DefaultStateSyncInterval = 30 * time.Second
	// MinStateSyncInterval stops misconfiguration from flooding the remote state gateway.
	MinStateSyncInterval = 5 * time.Second

	minSQLiteHeaderBytes = 100
	sqliteHeaderMagic    = "SQLite format 3\x00"
	stateSyncPartName    = ".numbat-sync.part"
	stateRestoreSuffix   = ".restore.part"
	stateSyncTimeout     = 2 * time.Minute
)

// ErrStateFenced means the remote state gateway rejected this server because its epoch is stale.
var ErrStateFenced = errors.New("remote state rejected this server because its epoch is stale")

// StateSyncConfig configures HTTP snapshot restore and upload for an ephemeral container.
type StateSyncConfig struct {
	Endpoint   string
	DBPath     string
	Token      string
	Epoch      string
	AllowHTTP  bool
	HTTPClient *http.Client
}

// StateSyncStatus is a safe read-only snapshot of remote state synchronisation status.
// It never includes bearer tokens, credentials or query parameters.
type StateSyncStatus struct {
	Enabled             bool      `json:"enabled"`
	LastSyncAt          time.Time `json:"last_sync_at,omitempty"`
	LastAttemptAt       time.Time `json:"last_attempt_at,omitempty"`
	LastSizeBytes       int64     `json:"last_size_bytes,omitempty"`
	LastSHA256          string    `json:"last_sha256,omitempty"`
	LastError           string    `json:"last_error,omitempty"`
	ConsecutiveFailures int       `json:"consecutive_failures,omitempty"`
	Fenced              bool      `json:"fenced,omitempty"`
	RestoredAtBoot      bool      `json:"restored_at_boot,omitempty"`
}

type fileStamp struct {
	exists  bool
	size    int64
	modTime time.Time
}

type dbFingerprint struct {
	main fileStamp
	wal  fileStamp
}

// StateSyncClient restores a SQLite database before startup and uploads verified atomic snapshots
// to an HTTP state gateway without weakening SQLite's exclusive WAL locking.
type StateSyncClient struct {
	endpoint   string
	dbPath     string
	token      string
	epoch      string
	httpClient *http.Client

	pushMu          sync.Mutex
	statusMu        sync.RWMutex
	status          StateSyncStatus
	hasPushed       bool
	lastFingerprint dbFingerprint
}

// ValidateStateURL verifies that the remote state URL is well formed, contains no embedded credentials,
// and only uses plain HTTP for .internal hosts, localhost, 127.0.0.1, ::1, or when allowHTTP is true.
func ValidateStateURL(raw string, allowHTTP bool) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("state URL must not be empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("state URL is not valid")
	}
	if u.User != nil {
		return nil, errors.New("state URL must not contain embedded credentials")
	}
	if u.Fragment != "" {
		return nil, errors.New("state URL must not contain a fragment")
	}
	host := u.Hostname()
	if u.Host == "" || host == "" {
		return nil, errors.New("state URL must include a host")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if allowHTTP || isInternalStateHost(host) {
			return u, nil
		}
		return nil, fmt.Errorf("plain http:// state URL is refused for non-internal host %q; use https://, a .internal/loopback host, or set NUMBAT_STATE_ALLOW_HTTP=true", host)
	default:
		return nil, fmt.Errorf("state URL scheme %q is not supported; use https:// or internal http://", u.Scheme)
	}
}

func isInternalStateHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	return strings.HasSuffix(h, ".internal") && len(h) > len(".internal")
}

// NewStateSyncClient validates configuration and returns a client ready for RestoreIfExists and Push.
func NewStateSyncClient(cfg StateSyncConfig) (*StateSyncClient, error) {
	dbPath := strings.TrimSpace(cfg.DBPath)
	if dbPath == "" || dbPath == ":memory:" || strings.HasPrefix(strings.ToLower(dbPath), "file:") {
		return nil, errors.New("remote state sync requires a file database path and cannot be used with :memory: or URI paths")
	}
	u, err := ValidateStateURL(cfg.Endpoint, cfg.AllowHTTP)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(cfg.Token)
	if strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("NUMBAT_STATE_TOKEN must not contain newlines")
	}
	epoch := strings.TrimSpace(cfg.Epoch)
	if strings.ContainsAny(epoch, "\r\n") {
		return nil, errors.New("NUMBAT_STATE_EPOCH must not contain newlines")
	}
	client := cloneStateHTTPClient(cfg.HTTPClient)
	return &StateSyncClient{
		endpoint:   u.String(),
		dbPath:     dbPath,
		token:      token,
		epoch:      epoch,
		httpClient: client,
		status:     StateSyncStatus{Enabled: true},
	}, nil
}

func cloneStateHTTPClient(base *http.Client) *http.Client {
	var c http.Client
	if base != nil {
		c = *base
	} else {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		c = http.Client{
			Timeout:   stateSyncTimeout,
			Transport: transport,
		}
	}
	// Never follow redirects automatically so bearer tokens cannot leak to another host
	// and unexpected 3xx responses fail closed.
	c.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &c
}

// StateSyncStatus returns a copy of the current remote state sync status.
func (c *StateSyncClient) StateSyncStatus() StateSyncStatus {
	c.statusMu.RLock()
	defer c.statusMu.RUnlock()
	return c.status
}

func (c *StateSyncClient) isFenced() bool {
	c.statusMu.RLock()
	defer c.statusMu.RUnlock()
	return c.status.Fenced
}

func (c *StateSyncClient) setAuthHeaders(req *http.Request) {
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.epoch != "" {
		req.Header.Set(HeaderStateEpoch, c.epoch)
	}
}

// RestoreIfExists fetches the remote database before Store.Open is called.
// It returns (true, nil) when a verified snapshot was placed at DBPath, (false, nil) on 404,
// and an error (fail closed) on any other status, transport error, checksum mismatch or corrupt SQLite file.
func (c *StateSyncClient) RestoreIfExists(ctx context.Context) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint, nil)
	if err != nil {
		return false, c.redactError("prepare restore request", err)
	}
	c.setAuthHeaders(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		err = c.redactError("restore remote state", err)
		c.recordFailure(err.Error(), false)
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusNotFound:
		return false, nil
	case http.StatusConflict:
		c.recordFailure(ErrStateFenced.Error(), true)
		return false, ErrStateFenced
	case http.StatusOK:
	default:
		err := fmt.Errorf("restore remote state: unexpected HTTP %d", resp.StatusCode)
		c.recordFailure(err.Error(), false)
		return false, err
	}

	dir := filepath.Dir(c.dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		err = fmt.Errorf("restore remote state: create database folder: %w", err)
		c.recordFailure(err.Error(), false)
		return false, err
	}

	partPath := c.dbPath + stateRestoreSuffix
	defer func() {
		_ = os.Remove(partPath)
		_ = os.Remove(partPath + "-wal")
		_ = os.Remove(partPath + "-shm")
	}()

	written, gotSHA, err := streamResponseToFile(resp.Body, partPath)
	if err != nil {
		err = c.redactError("restore remote state", err)
		c.recordFailure(err.Error(), false)
		return false, err
	}
	if wantSHA := strings.TrimSpace(resp.Header.Get(HeaderStateSHA256)); wantSHA != "" && gotSHA != wantSHA {
		err = errors.New("restore remote state: SHA-256 checksum mismatch")
		c.recordFailure(err.Error(), false)
		return false, err
	}
	if err := verifySQLiteFile(ctx, partPath, written); err != nil {
		err = fmt.Errorf("restore remote state: %w", err)
		c.recordFailure(err.Error(), false)
		return false, err
	}
	// Remove stale WAL and SHM files so SQLite never replays old frames over the restored snapshot.
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(c.dbPath + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			err = fmt.Errorf("restore remote state: remove stale %s file: %w", suffix, err)
			c.recordFailure(err.Error(), false)
			return false, err
		}
	}
	if err := os.Chmod(partPath, 0o600); err != nil {
		err = fmt.Errorf("restore remote state: set file permissions: %w", err)
		c.recordFailure(err.Error(), false)
		return false, err
	}
	if err := os.Rename(partPath, c.dbPath); err != nil {
		err = fmt.Errorf("restore remote state: replace database file: %w", err)
		c.recordFailure(err.Error(), false)
		return false, err
	}
	syncDir(dir)

	c.statusMu.Lock()
	c.status.RestoredAtBoot = true
	c.status.LastSizeBytes = written
	c.status.LastSHA256 = gotSHA
	c.status.LastError = ""
	c.status.ConsecutiveFailures = 0
	c.statusMu.Unlock()
	return true, nil
}

// Push takes a consistent VACUUM INTO snapshot of st, verifies it with PRAGMA integrity_check(1),
// computes its SHA-256 digest and streams it via PUT with an explicit Content-Length.
// Periodic pushes are skipped when neither DBPath nor DBPath-wal changed since the last upload.
// It returns (true, nil) when an upload succeeded and (false, nil) when a periodic push was skipped.
func (c *StateSyncClient) Push(ctx context.Context, st *Store, reason string) (bool, error) {
	if st == nil {
		return false, errors.New("push remote state: store is nil")
	}
	c.pushMu.Lock()
	defer c.pushMu.Unlock()

	if c.isFenced() {
		return false, ErrStateFenced
	}
	if reason == "" {
		reason = "periodic"
	}

	// Capture the fingerprint before VACUUM INTO so writes arriving during snapshot creation
	// trigger another upload on the next periodic tick.
	fp := captureDBFingerprint(c.dbPath)
	if reason == "periodic" {
		c.statusMu.RLock()
		unchanged := c.hasPushed && fp == c.lastFingerprint
		c.statusMu.RUnlock()
		if unchanged {
			return false, nil
		}
	}

	now := time.Now().UTC()
	c.statusMu.Lock()
	c.status.LastAttemptAt = now
	c.statusMu.Unlock()

	dir := filepath.Dir(c.dbPath)
	tmpPath := filepath.Join(dir, stateSyncPartName)
	defer func() {
		_ = os.Remove(tmpPath)
		_ = os.Remove(tmpPath + "-wal")
		_ = os.Remove(tmpPath + "-shm")
	}()

	size, sumHex, err := st.writeVerifiedSnapshot(ctx, tmpPath)
	if err != nil {
		err = c.redactError("push remote state", err)
		c.recordFailure(err.Error(), false)
		return false, err
	}

	f, err := os.Open(tmpPath)
	if err != nil {
		err = fmt.Errorf("push remote state: open snapshot: %w", err)
		c.recordFailure(err.Error(), false)
		return false, err
	}
	defer f.Close()

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.endpoint, f)
	if err != nil {
		err = c.redactError("prepare push request", err)
		c.recordFailure(err.Error(), false)
		return false, err
	}
	req.ContentLength = size
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(HeaderStateSHA256, sumHex)
	req.Header.Set(HeaderStateSyncReason, reason)
	c.setAuthHeaders(req)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		err = c.redactError("push remote state", err)
		c.recordFailure(err.Error(), false)
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		c.statusMu.Lock()
		c.hasPushed = true
		c.lastFingerprint = fp
		c.status.LastSyncAt = now
		c.status.LastSizeBytes = size
		c.status.LastSHA256 = sumHex
		c.status.LastError = ""
		c.status.ConsecutiveFailures = 0
		c.status.Fenced = false
		c.statusMu.Unlock()
		return true, nil
	case http.StatusConflict:
		c.recordFailure(ErrStateFenced.Error(), true)
		return false, ErrStateFenced
	default:
		err := fmt.Errorf("push remote state: unexpected HTTP %d", resp.StatusCode)
		c.recordFailure(err.Error(), false)
		return false, err
	}
}

func (s *Store) writeVerifiedSnapshot(ctx context.Context, tmpPath string) (int64, string, error) {
	_ = os.Remove(tmpPath)
	if _, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return 0, "", fmt.Errorf("write snapshot: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o600); err != nil {
		return 0, "", fmt.Errorf("set snapshot permissions: %w", err)
	}
	info, err := os.Stat(tmpPath)
	if err != nil {
		return 0, "", fmt.Errorf("stat snapshot: %w", err)
	}
	if err := verifySQLiteFile(ctx, tmpPath, info.Size()); err != nil {
		return 0, "", err
	}
	sumHex, err := hashFileSHA256(tmpPath)
	if err != nil {
		return 0, "", fmt.Errorf("hash snapshot: %w", err)
	}
	return info.Size(), sumHex, nil
}

func streamResponseToFile(body io.Reader, dst string) (int64, string, error) {
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, "", fmt.Errorf("create temp file: %w", err)
	}
	hasher := sha256.New()
	written, err := io.Copy(io.MultiWriter(f, hasher), body)
	if err != nil {
		_ = f.Close()
		return 0, "", fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return 0, "", fmt.Errorf("sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return 0, "", fmt.Errorf("close temp file: %w", err)
	}
	return written, hex.EncodeToString(hasher.Sum(nil)), nil
}

func verifySQLiteFile(ctx context.Context, path string, size int64) error {
	if size < minSQLiteHeaderBytes {
		return errors.New("snapshot is too small to be a SQLite database")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	var magic [16]byte
	_, readErr := io.ReadFull(f, magic[:])
	_ = f.Close()
	if readErr != nil || string(magic[:]) != sqliteHeaderMagic {
		return errors.New("snapshot is not a valid SQLite database")
	}
	return checkBackup(ctx, path)
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func captureDBFingerprint(dbPath string) dbFingerprint {
	return dbFingerprint{
		main: statFileStamp(dbPath),
		wal:  statFileStamp(dbPath + "-wal"),
	}
}

func statFileStamp(path string) fileStamp {
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{
		exists:  true,
		size:    info.Size(),
		modTime: info.ModTime(),
	}
}

func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	_ = d.Sync()
	_ = d.Close()
}

func (c *StateSyncClient) recordFailure(msg string, fenced bool) {
	c.statusMu.Lock()
	defer c.statusMu.Unlock()
	c.status.LastError = c.scrubSecret(msg)
	c.status.ConsecutiveFailures++
	if fenced {
		c.status.Fenced = true
	}
}

func (c *StateSyncClient) redactError(action string, err error) error {
	var msg string
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Err != nil {
		msg = uerr.Op + ": " + uerr.Err.Error()
	} else {
		msg = err.Error()
	}
	return fmt.Errorf("%s: %s", action, c.scrubSecret(msg))
}

func (c *StateSyncClient) scrubSecret(msg string) string {
	if c.token != "" {
		msg = strings.ReplaceAll(msg, c.token, "[redacted]")
	}
	return msg
}
