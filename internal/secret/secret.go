// Package secret encrypts credentials (notification webhooks, SMTP passwords,
// MFA seeds) before they reach the database, using AES-256-GCM.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"

	"golang.org/x/crypto/hkdf"
)

// Box seals and opens values with one key.
type Box struct{ aead cipher.AEAD }

// MinKeyLen is the minimum length of NOCTOWER_SECRET_KEY.
const MinKeyLen = 32

// New derives an AES-256 key from master with HKDF-SHA256.
// The HKDF salt ("nexusnoc-secret-box-v1") is intentionally preserved from
// before the rename to NocTower so existing databases decrypt without loss.
func New(master string) (*Box, error) {
	if len(master) < MinKeyLen {
		return nil, errors.New("secret key must be at least 32 characters")
	}
	key := make([]byte, 32)
	r := hkdf.New(sha256.New, []byte(master), []byte("nexusnoc-secret-box-v1"), nil)
	if _, err := r.Read(key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

const prefix = "v1:"

// Seal encrypts plaintext with a random nonce. aad binds the ciphertext to a
// context (e.g. "channel:12") so it cannot be swapped into another row.
func (b *Box) Seal(plaintext, aad string) (string, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := b.aead.Seal(nonce, nonce, []byte(plaintext), []byte(aad))
	return prefix + base64.RawStdEncoding.EncodeToString(ct), nil
}

// Open decrypts a value produced by Seal with the same aad.
func (b *Box) Open(sealed, aad string) (string, error) {
	if sealed == "" {
		return "", nil
	}
	if !strings.HasPrefix(sealed, prefix) {
		return "", errors.New("unknown ciphertext format")
	}
	raw, err := base64.RawStdEncoding.DecodeString(sealed[len(prefix):])
	if err != nil || len(raw) < b.aead.NonceSize() {
		return "", errors.New("malformed ciphertext")
	}
	pt, err := b.aead.Open(nil, raw[:b.aead.NonceSize()], raw[b.aead.NonceSize():], []byte(aad))
	if err != nil {
		return "", errors.New("decryption failed (wrong key or tampered value)")
	}
	return string(pt), nil
}
