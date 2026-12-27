// Package secrets encrypts the few secrets Numbat has to keep, such as the Auto-Heal signing key and webhook
// addresses, before they go into its database. The key comes from a secret kept outside the database, so a
// stolen database or backup does not give them away.
package secrets

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// MinLength is the shortest secret a Box accepts.
const MinLength = 32

const prefix = "enc1:"

// ErrWrongKey means a value was encrypted with a secret this Box does not have.
var ErrWrongKey = errors.New("this was encrypted with a different NUMBAT_SESSION_SECRET. Set NUMBAT_SESSION_SECRET_PREVIOUS to the old one")

type key struct {
	id   string
	aead cipher.AEAD
}

// Box encrypts and decrypts secrets. A nil Box leaves them as they are, which only the sample estate uses.
type Box struct {
	keys []key // the first encrypts, and any can decrypt
}

// New makes a Box. previous is the secret in use before it was changed, or empty.
func New(secret, previous string) (*Box, error) {
	b := &Box{}
	for i, s := range []string{secret, previous} {
		if i > 0 && s == "" {
			continue
		}
		if len(s) < MinLength {
			return nil, fmt.Errorf("the secret must be at least %d characters", MinLength)
		}
		raw, err := hkdf.Key(sha256.New, []byte(s), nil, "numbat secrets at rest", 32)
		if err != nil {
			return nil, err
		}
		block, err := aes.NewCipher(raw)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(append([]byte("numbat key id"), raw...))
		b.keys = append(b.keys, key{hex.EncodeToString(sum[:4]), aead})
	}
	return b, nil
}

// Seal encrypts a value. label says what it is, and has to match when it is opened, so one stored secret
// cannot be swapped for another.
func (b *Box) Seal(label, value string) string {
	if b == nil || value == "" {
		return value
	}
	k := b.keys[0]
	return prefix + k.id + ":" + base64.RawStdEncoding.EncodeToString(k.aead.Seal(nil, nil, []byte(value), []byte(label)))
}

// Open decrypts a stored value. reseal is true if it should be saved again, because it was stored before
// encryption was turned on or with the previous secret.
func (b *Box) Open(label, stored string) (value string, reseal bool, err error) {
	rest, sealed := strings.CutPrefix(stored, prefix)
	if !sealed {
		return stored, b != nil && stored != "", nil
	}
	if b == nil {
		return "", false, ErrWrongKey
	}
	id, data, _ := strings.Cut(rest, ":")
	raw, err := base64.RawStdEncoding.DecodeString(data)
	if err != nil {
		return "", false, fmt.Errorf("stored secret is damaged: %w", err)
	}
	for i, k := range b.keys {
		if k.id == id {
			plain, err := k.aead.Open(nil, nil, raw, []byte(label))
			if err != nil {
				return "", false, errors.New("stored secret is damaged, or was moved from somewhere else")
			}
			return string(plain), i > 0, nil
		}
	}
	return "", false, ErrWrongKey
}

const attested = "att1:"

// Attest returns a seal that only somebody with the secret can make for some content. The content itself stays readable.
func (b *Box) Attest(content string) string {
	if b == nil {
		return ""
	}
	k := b.keys[0]
	return attested + k.id + ":" + base64.RawStdEncoding.EncodeToString(k.aead.Seal(nil, nil, nil, []byte(attested+content)))
}

// Attests reports whether a seal was made for exactly this content. A nil Box takes everything, which only the sample estate
// uses.
func (b *Box) Attests(content, seal string) bool {
	if b == nil {
		return true
	}
	rest, ok := strings.CutPrefix(seal, attested)
	if !ok {
		return false
	}
	id, data, _ := strings.Cut(rest, ":")
	raw, err := base64.RawStdEncoding.DecodeString(data)
	if err != nil {
		return false
	}
	for _, k := range b.keys {
		if k.id == id {
			_, err := k.aead.Open(nil, nil, raw, []byte(attested+content))
			return err == nil
		}
	}
	return false
}

// MadeWith reports whether a seal was made with the secret in use now, and whether it was made with one that this Box has.
func (b *Box) MadeWith(seal string) (current, known bool) {
	if b == nil {
		return true, true
	}
	rest, _ := strings.CutPrefix(seal, attested)
	id, _, _ := strings.Cut(rest, ":")
	for i, k := range b.keys {
		if k.id == id {
			return i == 0, true
		}
	}
	return false, false
}

// Suggest returns a new random secret.
func Suggest() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
