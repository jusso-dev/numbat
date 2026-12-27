package protocol

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
)

// keyEndorsementContext separates endorsement signatures from task signatures, so neither can ever be
// replayed as the other. Task payloads are JSON objects and always start with "{".
const keyEndorsementContext = "numbat-signing-key-endorsement-v1"

// MaxKeyEndorsements bounds how many rotations a server advertises and an agent will walk.
const MaxKeyEndorsements = 64

// SigningKeyEndorsement proves that the holder of the previous tenant signing key approved the next one.
// An agent only moves its pinned key along an unbroken chain of these signatures.
type SigningKeyEndorsement struct {
	PreviousPublicKeyB64 string `json:"previous_public_key_b64"`
	NewPublicKeyB64      string `json:"new_public_key_b64"`
	RotatedAt            string `json:"rotated_at"`
	SignatureB64         string `json:"signature_b64"`
}

func (e SigningKeyEndorsement) signingBytes() []byte {
	return []byte(strings.Join([]string{keyEndorsementContext, e.PreviousPublicKeyB64, e.NewPublicKeyB64, e.RotatedAt}, "\n"))
}

// EndorseNextKey signs the next public key with the current private key.
func EndorseNextKey(current *SigningKeyPair, next ed25519.PublicKey, rotatedAt time.Time) (SigningKeyEndorsement, error) {
	if current == nil || len(current.PrivateKey) != ed25519.PrivateKeySize {
		return SigningKeyEndorsement{}, errors.New("current signing key is required to endorse a rotation")
	}
	if len(next) != ed25519.PublicKeySize {
		return SigningKeyEndorsement{}, errors.New("invalid next ed25519 public key")
	}
	e := SigningKeyEndorsement{
		PreviousPublicKeyB64: current.PublicKeyBase64(),
		NewPublicKeyB64:      base64.StdEncoding.EncodeToString(next),
		RotatedAt:            rotatedAt.UTC().Format(time.RFC3339),
	}
	e.SignatureB64 = base64.StdEncoding.EncodeToString(ed25519.Sign(current.PrivateKey, e.signingBytes()))
	return e, nil
}

// Verify checks the endorsement signature against the previous key it names.
func (e SigningKeyEndorsement) Verify() error {
	prev, err := DecodePublicKeyBase64(e.PreviousPublicKeyB64)
	if err != nil {
		return fmt.Errorf("previous key: %w", err)
	}
	if _, err := DecodePublicKeyBase64(e.NewPublicKeyB64); err != nil {
		return fmt.Errorf("new key: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(e.SignatureB64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid endorsement signature encoding")
	}
	if !ed25519.Verify(prev, e.signingBytes(), sig) {
		return errors.New("endorsement signature verification failed")
	}
	return nil
}

// VerifyKeyContinuity confirms that an unbroken chain of endorsements leads from the pinned key to the
// advertised key. An agent that was offline for several rotations can still catch up safely.
func VerifyKeyContinuity(pinnedB64, advertisedB64 string, chain []SigningKeyEndorsement) error {
	if _, err := DecodePublicKeyBase64(advertisedB64); err != nil {
		return fmt.Errorf("advertised key: %w", err)
	}
	if len(chain) > MaxKeyEndorsements {
		chain = chain[len(chain)-MaxKeyEndorsements:]
	}
	current := pinnedB64
	for range len(chain) + 1 {
		if current == advertisedB64 {
			return nil
		}
		advanced := false
		for _, e := range chain {
			if e.PreviousPublicKeyB64 != current {
				continue
			}
			if err := e.Verify(); err != nil {
				return fmt.Errorf("rotation at %s: %w", e.RotatedAt, err)
			}
			current = e.NewPublicKeyB64
			advanced = true
			break
		}
		if !advanced {
			break
		}
	}
	return errors.New("no endorsement chain from the pinned signing key to the advertised key")
}
