package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/pkg/protocol"
)

// DiagnosticsOptions configures generation of a zero-secret sovereign endpoint diagnostic bundle.
type DiagnosticsOptions struct {
	ServerURL     string
	StateFile     string
	CACertFile    string
	LocalAuditLog string
	AllowAutoHeal bool
}

// DiagnosticBundle captures strictly redacted endpoint agent readiness telemetry for Intune,
// WDAC/AppLocker hash verification, and sovereign network troubleshooting.
// It NEVER embeds AgentToken or private key material.
type DiagnosticBundle struct {
	GeneratedAt          time.Time      `json:"generated_at"`
	AgentVersion         string         `json:"agent_version"`
	ProtocolVersion      string         `json:"protocol_version"`
	OS                   string         `json:"os"`
	Arch                 string         `json:"arch"`
	Hostname             string         `json:"hostname"`
	BinaryPath           string         `json:"binary_path,omitempty"`
	BinarySHA256         string         `json:"binary_sha256,omitempty"`
	Mode                 string         `json:"mode"`
	StateFilePath        string         `json:"state_file_path"`
	Enrolled             bool           `json:"enrolled"`
	DeviceID             string         `json:"device_id,omitempty"`
	AssignedRing         string         `json:"assigned_ring,omitempty"`
	ServerURL            string         `json:"server_url,omitempty"`
	SigningKeyPinned     bool           `json:"signing_key_pinned"`
	PinnedKeyFingerprint string         `json:"pinned_key_fingerprint,omitempty"`
	ReplayGuardPath      string         `json:"replay_guard_path,omitempty"`
	ReplayGuardEntries   int            `json:"replay_guard_entries"`
	LocalAuditLogPath    string         `json:"local_audit_log_path,omitempty"`
	LocalAuditEntries    int            `json:"local_audit_entries"`
	ServerReachable      bool           `json:"server_reachable"`
	ServerHealth         map[string]any `json:"server_health,omitempty"`
	ServerError          string         `json:"server_error,omitempty"`
	TokensRedacted       bool           `json:"tokens_redacted"`
}

// BuildDiagnostics constructs a zero-secret DiagnosticBundle suitable for Intune or IRAP review.
func BuildDiagnostics(ctx context.Context, opts DiagnosticsOptions) DiagnosticBundle {
	hostname, _ := os.Hostname()
	mode := "read_only_telemetry"
	if opts.AllowAutoHeal {
		mode = "auto_heal_opt_in_signed"
	}

	b := DiagnosticBundle{
		GeneratedAt:       time.Now().UTC(),
		AgentVersion:      AgentVersion,
		ProtocolVersion:   protocol.ProtocolVersion,
		OS:                runtime.GOOS,
		Arch:              runtime.GOARCH,
		Hostname:          hostname,
		Mode:              mode,
		StateFilePath:     opts.StateFile,
		LocalAuditLogPath: opts.LocalAuditLog,
		TokensRedacted:    true,
	}

	if exePath, err := os.Executable(); err == nil {
		b.BinaryPath = exePath
		if sum, err := fileSHA256(exePath); err == nil {
			b.BinarySHA256 = sum
		}
	}

	targetServer := strings.TrimSpace(opts.ServerURL)
	if st, err := LoadState(opts.StateFile); err == nil {
		b.Enrolled = true
		b.DeviceID = st.DeviceID
		b.AssignedRing = string(st.AssignedRing)
		if targetServer == "" {
			targetServer = st.ServerURL
		}
		if pub, err := protocol.DecodePublicKeyBase64(st.SigningPublicKeyB64); err == nil {
			b.SigningKeyPinned = true
			fp := sha256.Sum256(pub)
			b.PinnedKeyFingerprint = hex.EncodeToString(fp[:8])
		}
	}
	b.ServerURL = targetServer

	if opts.StateFile != "" {
		replayPath := filepath.Join(filepath.Dir(opts.StateFile), "executed-tasks.json")
		b.ReplayGuardPath = replayPath
		rg := NewReplayGuard(replayPath)
		rg.mu.Lock()
		b.ReplayGuardEntries = len(rg.records)
		rg.mu.Unlock()
	}

	if opts.LocalAuditLog != "" {
		if raw, err := os.ReadFile(opts.LocalAuditLog); err == nil {
			trimmed := strings.TrimSpace(string(raw))
			if trimmed != "" {
				b.LocalAuditEntries = len(strings.Split(trimmed, "\n"))
			}
		}
	}

	if targetServer != "" {
		if client, err := NewClientWithCA(targetServer, "", opts.CACertFile); err == nil {
			if health, err := client.CheckHealth(ctx); err == nil {
				b.ServerReachable = true
				b.ServerHealth = health
			} else {
				b.ServerError = err.Error()
			}
		} else {
			b.ServerError = err.Error()
		}
	}

	return b
}

func fileSHA256(path string) (string, error) {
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
