package store

import (
	"context"

	"github.com/jusso-dev/numbat/internal/secrets"
)

// SigningSeedKey is the setting that holds the Auto-Heal signing key.
const SigningSeedKey = "ed25519_signing_seed_b64"

// SetSecretBox turns on encryption for the secrets in the database. Call it before anything reads them.
func (s *Store) SetSecretBox(b *secrets.Box) { s.box = b }

// Seal encrypts a secret for storage under a label.
func (s *Store) Seal(label, value string) string { return s.box.Seal(label, value) }

// getSecret reads a secret setting. If it was saved without encryption, or with the previous key, it is
// saved again properly.
func (s *Store) getSecret(ctx context.Context, name string) (string, error) {
	stored, _, err := s.GetSetting(ctx, name)
	if err != nil {
		return "", err
	}
	value, reseal, err := s.box.Open(name, stored)
	if err != nil || !reseal {
		return value, err
	}
	if err := s.SetSetting(ctx, name, s.box.Seal(name, value)); err != nil {
		return "", err
	}
	// The old copy is still in the write-ahead log until this clears it.
	_, err = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	return value, err
}

// Attest returns a seal that only this server can make for some content.
func (s *Store) Attest(content string) string { return s.box.Attest(content) }

// Attests reports whether this server made the seal for exactly this content.
func (s *Store) Attests(content, seal string) bool { return s.box.Attests(content, seal) }

// MadeWith reports whether a seal was made with the secret in use now, and whether it was made with one that this server has.
func (s *Store) MadeWith(seal string) (current, known bool) { return s.box.MadeWith(seal) }
