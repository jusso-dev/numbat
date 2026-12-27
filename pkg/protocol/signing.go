package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// SigningKeyPair wraps an Ed25519 key pair used to sign and verify Auto-Heal task manifests.
type SigningKeyPair struct {
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

// GenerateSigningKeyPair creates a fresh Ed25519 key pair using crypto/rand.
func GenerateSigningKeyPair() (*SigningKeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key pair: %w", err)
	}
	return &SigningKeyPair{PublicKey: pub, PrivateKey: priv}, nil
}

// KeyPairFromSeedBase64 deterministically derives a key pair from a 32-byte base64 seed.
func KeyPairFromSeedBase64(seedB64 string) (*SigningKeyPair, error) {
	seed, err := base64.StdEncoding.DecodeString(seedB64)
	if err != nil {
		return nil, fmt.Errorf("decode signing seed: %w", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("invalid signing seed length: got %d, want %d", len(seed), ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	return &SigningKeyPair{PublicKey: pub, PrivateKey: priv}, nil
}

// SeedBase64 returns the 32-byte private seed encoded in standard base64.
func (k *SigningKeyPair) SeedBase64() string {
	return base64.StdEncoding.EncodeToString(k.PrivateKey.Seed())
}

// PublicKeyBase64 returns the 32-byte public key encoded in standard base64.
func (k *SigningKeyPair) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(k.PublicKey)
}

// DecodePublicKeyBase64 parses a base64-encoded Ed25519 public key.
func DecodePublicKeyBase64(pubB64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length: got %d, want %d", len(raw), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(raw), nil
}

// canonicalTaskPayload is the deterministic struct signed by Ed25519 (excluding SignatureB64).
type canonicalTaskPayload struct {
	ProtocolVersion string         `json:"protocol_version"`
	TaskID          string         `json:"task_id"`
	JobID           string         `json:"job_id"`
	DeviceID        string         `json:"device_id"`
	ActionType      HealActionType `json:"action_type"`
	PackageID       string         `json:"package_id"`
	PackageName     string         `json:"package_name"`
	TargetVersion   string         `json:"target_version"`
	PinVersion      bool           `json:"pin_version,omitempty"`
	DownloadURL     string         `json:"download_url"`
	ExpectedSHA256  string         `json:"expected_sha256"`
	BenchmarkFixID  string         `json:"benchmark_fix_id"`
	CommandPreview  string         `json:"command_preview"`
	DryRun          bool           `json:"dry_run"`
	IssuedAt        string         `json:"issued_at"`
	ExpiresAt       string         `json:"expires_at"`
	ApprovedBy      string         `json:"approved_by"`
}

// CanonicalBytes serialises all security-relevant fields of a SignedTaskManifest deterministically.
func (m *SignedTaskManifest) CanonicalBytes() ([]byte, error) {
	p := canonicalTaskPayload{
		ProtocolVersion: m.ProtocolVersion,
		TaskID:          m.TaskID,
		JobID:           m.JobID,
		DeviceID:        m.DeviceID,
		ActionType:      m.ActionType,
		PackageID:       m.PackageID,
		PackageName:     m.PackageName,
		TargetVersion:   m.TargetVersion,
		PinVersion:      m.PinVersion,
		DownloadURL:     m.DownloadURL,
		ExpectedSHA256:  m.ExpectedSHA256,
		BenchmarkFixID:  m.BenchmarkFixID,
		CommandPreview:  m.CommandPreview,
		DryRun:          m.DryRun,
		IssuedAt:        m.IssuedAt.UTC().Format(time.RFC3339Nano),
		ExpiresAt:       m.ExpiresAt.UTC().Format(time.RFC3339Nano),
		ApprovedBy:      m.ApprovedBy,
	}
	return json.Marshal(p)
}

// SignTask signs a SignedTaskManifest in place using the provided Ed25519 private key.
func SignTask(m *SignedTaskManifest, priv ed25519.PrivateKey) error {
	if m == nil {
		return errors.New("task manifest is nil")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid ed25519 private key")
	}
	if m.ProtocolVersion == "" {
		m.ProtocolVersion = ProtocolVersion
	}
	payload, err := m.CanonicalBytes()
	if err != nil {
		return fmt.Errorf("serialise canonical task payload: %w", err)
	}
	sig := ed25519.Sign(priv, payload)
	m.SignatureB64 = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// VerifyTask validates the action allowlist, timestamp window, and Ed25519 signature of a task manifest.
func VerifyTask(m *SignedTaskManifest, pub ed25519.PublicKey, now time.Time) error {
	if m == nil {
		return errors.New("task manifest is nil")
	}
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid ed25519 public key")
	}
	switch m.ActionType {
	case ActionWingetUpgrade, ActionMSIInstall, ActionAppUninstall, ActionBenchmarkFix:
	default:
		return fmt.Errorf("disallowed auto-heal action type: %q", m.ActionType)
	}
	if m.SignatureB64 == "" {
		return errors.New("missing task signature")
	}
	if !m.ExpiresAt.After(now) {
		return fmt.Errorf("task manifest expired at %s", m.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if m.IssuedAt.After(now.Add(5 * time.Minute)) {
		return errors.New("task manifest issued_at is too far in the future")
	}
	sig, err := base64.StdEncoding.DecodeString(m.SignatureB64)
	if err != nil {
		return fmt.Errorf("decode task signature: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New("invalid task signature length")
	}
	payload, err := m.CanonicalBytes()
	if err != nil {
		return fmt.Errorf("serialise canonical task payload: %w", err)
	}
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("task signature verification failed")
	}
	return nil
}
