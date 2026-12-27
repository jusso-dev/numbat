package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// LocalState persists the enrolled agent credential and pinned server Ed25519 public key.
type LocalState struct {
	ServerURL           string               `json:"server_url"`
	DeviceID            string               `json:"device_id"`
	AgentToken          string               `json:"agent_token"`
	SigningPublicKeyB64 string               `json:"signing_public_key_b64"`
	KeyRotatedAt        string               `json:"key_rotated_at,omitempty"`
	AssignedRing        protocol.RolloutRing `json:"assigned_ring"`
	PollIntervalSeconds int                  `json:"poll_interval_seconds"`
	EnrolledAt          time.Time            `json:"enrolled_at"`
}

// SyncSigningKey moves the pinned server signing key to a rotated one, but only when the heartbeat
// carries an unbroken chain of endorsements signed by the key this agent already trusts. A server, proxy
// or database that swaps the key without the old private key is refused, and the refusal is written to
// the local audit log. Recovering from a lost key means enrolling the device again.
func SyncSigningKey(state *LocalState, statePath string, hb *protocol.HeartbeatResponse, exec *Executor, sink *LocalAuditSink) (bool, error) {
	if state == nil || hb == nil {
		return false, nil
	}
	nextB64 := strings.TrimSpace(hb.SigningPublicKeyB64)
	if nextB64 == "" || nextB64 == state.SigningPublicKeyB64 {
		return false, nil
	}
	oldFP, newFP := keyFingerprint(state.SigningPublicKeyB64), keyFingerprint(nextB64)
	if err := protocol.VerifyKeyContinuity(state.SigningPublicKeyB64, nextB64, hb.KeyEndorsements); err != nil {
		if sink != nil {
			_ = sink.Write(LocalAuditEvent{
				Timestamp:    time.Now().UTC(),
				EventType:    "agent.signing_key.rejected",
				DeviceID:     state.DeviceID,
				Status:       "rejected",
				ExitCode:     1,
				Details:      fmt.Sprintf("pinned_key_fingerprint=%s offered=%s", oldFP, newFP),
				ErrorMessage: err.Error(),
			})
		}
		return false, fmt.Errorf("refused unendorsed signing key %s, still trusting %s: %w", newFP, oldFP, err)
	}
	nextKey, err := protocol.DecodePublicKeyBase64(nextB64)
	if err != nil {
		return false, fmt.Errorf("decode rotated signing key: %w", err)
	}

	updated := *state
	updated.SigningPublicKeyB64 = nextB64
	updated.KeyRotatedAt = hb.KeyRotatedAt
	if updated.KeyRotatedAt == "" {
		updated.KeyRotatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if statePath != "" {
		if err := SaveState(statePath, &updated); err != nil {
			return false, fmt.Errorf("persist rotated signing key state: %w", err)
		}
	}
	*state = updated
	if exec != nil {
		exec.SetPublicKey(nextKey)
	}
	if sink != nil {
		_ = sink.Write(LocalAuditEvent{
			Timestamp: time.Now().UTC(),
			EventType: "agent.signing_key.updated",
			DeviceID:  state.DeviceID,
			Status:    "rotated",
			ExitCode:  0,
			Details:   fmt.Sprintf("pinned_key_fingerprint=%s->%s rotated_at=%s", oldFP, newFP, state.KeyRotatedAt),
		})
	}
	return true, nil
}

func keyFingerprint(b64 string) string {
	sum := sha256.Sum256([]byte(b64))
	return hex.EncodeToString(sum[:8])
}

// Client speaks Numbat's open, auditable HTTPS wire protocol with TLS 1.2+ and retry backoff.
type Client struct {
	ServerURL  string
	AgentToken string
	HTTPClient *http.Client
	// Downloads is for installers. It trusts the same authorities, but the pin is for Numbat's own certificate, and a big
	// file on a slow link takes longer than an answer from Numbat.
	Downloads     *http.Client
	MaxRetries    int
	RetryBaseWait time.Duration
}

// NewClient creates a protocol client targeting a sovereign Numbat server.
func NewClient(serverURL, agentToken string) *Client {
	return &Client{
		ServerURL:     strings.TrimRight(serverURL, "/"),
		AgentToken:    agentToken,
		HTTPClient:    &http.Client{Timeout: 15 * time.Second},
		MaxRetries:    3,
		RetryBaseWait: 150 * time.Millisecond,
	}
}

// NewClientWithCA creates a protocol client enforcing TLS 1.2+ and trusting an optional internal corporate CA PEM.
func NewClientWithCA(serverURL, agentToken, caCertPath string) (*Client, error) {
	return NewClientWithTLS(serverURL, agentToken, caCertPath, "")
}

// NewClientWithTLS creates a protocol client enforcing TLS 1.2+, optional internal corporate CA PEM,
// and optional leaf certificate or SubjectPublicKeyInfo (SPKI) SHA-256 fingerprint pinning.
func NewClientWithTLS(serverURL, agentToken, caCertPath, pinSHA256 string) (*Client, error) {
	c := NewClient(serverURL, agentToken)
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caCertPath != "" {
		pemBytes, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read custom CA bundle %q: %w", caCertPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("no valid PEM certificates found in %q", caCertPath)
		}
		tlsCfg.RootCAs = pool
	}
	c.Downloads = &http.Client{Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment, TLSClientConfig: tlsCfg.Clone(), TLSHandshakeTimeout: 30 * time.Second, ResponseHeaderTimeout: 2 * time.Minute,
	}}
	if normPin := normalizeSHA256Pin(pinSHA256); pinSHA256 != "" {
		if len(normPin) != 64 {
			return nil, fmt.Errorf("invalid TLS SHA-256 pin (expected 64 hex characters)")
		}
		expectedBytes, err := hex.DecodeString(normPin)
		if err != nil {
			return nil, fmt.Errorf("invalid hex in TLS SHA-256 pin: %w", err)
		}
		tlsCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("server presented no TLS peer certificates for pin verification")
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("parse leaf certificate for pin verification: %w", err)
			}
			leafSum := sha256.Sum256(leaf.Raw)
			spkiSum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(leafSum[:], expectedBytes) == 1 ||
				subtle.ConstantTimeCompare(spkiSum[:], expectedBytes) == 1 {
				return nil
			}
			return fmt.Errorf("server TLS certificate SHA-256 pin mismatch (leaf=%s spki=%s)", hex.EncodeToString(leafSum[:8]), hex.EncodeToString(spkiSum[:8]))
		}
	}
	c.HTTPClient = &http.Client{
		Timeout:   15 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: tlsCfg},
	}
	return c, nil
}

func normalizeSHA256Pin(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "sha256:")
	s = strings.TrimPrefix(s, "sha-256:")
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// LoadState reads agent enrolment state from disk.
func LoadState(path string) (*LocalState, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var st LocalState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// SaveState persists agent enrolment state with strict 0600 permissions.
func SaveState(path string, st *LocalState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

// writeFileAtomic replaces path in one step, so a crash or full disk never leaves a half-written
// credential or replay journal behind.
func writeFileAtomic(path string, raw []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".numbat-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// CheckHealth probes /api/v1/health on the sovereign Numbat server for --self-check diagnostics.
func (c *Client) CheckHealth(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	err := c.doWithRetry(ctx, http.MethodGet, "/api/v1/health", nil, &out, false)
	return out, err
}

// Enrol exchanges a customer-issued enrolment token for an agent token and Ed25519 verification key.
func (c *Client) Enrol(ctx context.Context, req protocol.EnrolRequest) (*protocol.EnrolResponse, error) {
	var resp protocol.EnrolResponse
	if err := c.doWithRetry(ctx, http.MethodPost, "/api/v1/agent/enrol", req, &resp, false); err != nil {
		return nil, err
	}
	c.AgentToken = resp.AgentToken
	return &resp, nil
}

// Enrolment asks whether the server still knows this endpoint. It changes nothing there.
func (c *Client) Enrolment(ctx context.Context) (*protocol.EnrolmentStatus, error) {
	var resp protocol.EnrolmentStatus
	if err := c.doWithRetry(ctx, http.MethodGet, "/api/v1/agent/enrolment", nil, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Heartbeat reports liveness and checks pending Auto-Heal task counts.
func (c *Client) Heartbeat(ctx context.Context, req protocol.HeartbeatRequest) (*protocol.HeartbeatResponse, error) {
	var resp protocol.HeartbeatResponse
	if err := c.doWithRetry(ctx, http.MethodPost, "/api/v1/agent/heartbeat", req, &resp, true); err != nil {
		return nil, err
	}
	return &resp, nil
}

// SubmitTelemetry posts a full read-only TelemetrySnapshot to the customer's server.
func (c *Client) SubmitTelemetry(ctx context.Context, snap *protocol.TelemetrySnapshot) error {
	return c.doWithRetry(ctx, http.MethodPost, "/api/v1/agent/telemetry", snap, nil, true)
}

// PollTasks fetches queued Ed25519-signed Auto-Heal task manifests for this device.
func (c *Client) PollTasks(ctx context.Context) ([]protocol.SignedTaskManifest, error) {
	var payload struct {
		Tasks []protocol.SignedTaskManifest `json:"tasks"`
	}
	if err := c.doWithRetry(ctx, http.MethodGet, "/api/v1/agent/tasks", nil, &payload, true); err != nil {
		return nil, err
	}
	return payload.Tasks, nil
}

// ReportTaskResult sends the execution outcome of a signed Auto-Heal task back to the server.
func (c *Client) ReportTaskResult(ctx context.Context, res protocol.TaskResultRequest) error {
	return c.doWithRetry(ctx, http.MethodPost, fmt.Sprintf("/api/v1/agent/tasks/%s/result", res.TaskID), res, nil, true)
}

func (c *Client) doWithRetry(ctx context.Context, method, path string, in any, out any, withAuth bool) error {
	var raw []byte
	var err error
	if in != nil {
		raw, err = json.Marshal(in)
		if err != nil {
			return err
		}
	}
	attempts := c.MaxRetries
	if attempts <= 0 {
		attempts = 1
	}
	baseWait := c.RetryBaseWait
	if baseWait <= 0 {
		baseWait = 100 * time.Millisecond
	}

	var lastErr error
	for attempt := 1; attempt <= attempts; attempt++ {
		var bodyReader io.Reader
		if raw != nil {
			bodyReader = bytes.NewReader(raw)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.ServerURL+path, bodyReader)
		if err != nil {
			return err
		}
		if raw != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("User-Agent", "numbat-agent/"+AgentVersion)
		if withAuth && c.AgentToken != "" {
			req.Header.Set("Authorization", "Bearer "+c.AgentToken)
		}

		resp, err := c.HTTPClient.Do(req)
		if err != nil {
			lastErr = err
		} else {
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				if out != nil {
					err = json.NewDecoder(resp.Body).Decode(out)
				}
				_ = resp.Body.Close()
				return err
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			lastErr = &StatusError{Code: resp.StatusCode, Message: fmt.Sprintf("%s %s HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(body)))}
			// Retry only on transient throttling or 5xx gateway errors.
			if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
				return lastErr
			}
		}

		if attempt < attempts {
			wait := baseWait * time.Duration(1<<(attempt-1))
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
		}
	}
	return lastErr
}
