package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/secrets"
)

func TestSigningKeyIsNeverReadableInTheDatabaseFile(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "numbat.db")
	open := func(secret, previous string) (*Store, error) {
		t.Helper()
		st, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if secret != "" {
			box, err := secrets.New(secret, previous)
			if err != nil {
				t.Fatal(err)
			}
			st.SetSecretBox(box)
		}
		_, err = st.EnsureSigningKeyPair(ctx)
		return st, err
	}
	const one, two = "first-secret-that-is-long-enough-0001", "second-secret-that-is-long-enough-002"

	// A database from before encryption.
	st, err := open("", "")
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := st.EnsureSigningKeyPair(ctx)
	seed := []byte(kp.SeedBase64())
	_ = st.Close()

	for _, step := range []struct{ secret, previous string }{{one, ""}, {two, one}, {two, ""}} {
		st, err := open(step.secret, step.previous)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := st.EnsureSigningKeyPair(ctx); err != nil || got.PublicKeyBase64() != kp.PublicKeyBase64() {
			t.Fatalf("the signing key changed, so every agent would refuse its work: %v", err)
		}
		// Checked while it is open, because that is when a copy would be taken.
		files, _ := filepath.Glob(path + "*")
		for _, f := range files {
			if raw, _ := os.ReadFile(f); bytes.Contains(raw, seed) {
				t.Errorf("the signing key is readable in %s", filepath.Base(f))
			}
		}
		_ = st.Close()
	}
	if _, err := open(one, ""); err == nil || !strings.Contains(err.Error(), "NUMBAT_SESSION_SECRET_PREVIOUS") {
		t.Fatalf("a wrong secret should say what to do, got %v", err)
	}
}
