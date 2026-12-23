// Package auth holds credential primitives: Argon2id password hashing, TOTP
// (RFC 6238), random tokens and role permissions.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters (OWASP: m=19 MiB, t=2, p=1 minimum). We use 64 MiB, t=3.
type Params struct {
	Memory  uint32
	Time    uint32
	Threads uint8
	KeyLen  uint32
	SaltLen int
}

// DefaultParams is used for new hashes.
var DefaultParams = Params{Memory: 64 * 1024, Time: 3, Threads: 2, KeyLen: 32, SaltLen: 16}

// argonSlots bounds concurrent Argon2id computations. Each one takes DefaultParams.Memory (64 MiB), so a burst of
// sign-in or password requests would otherwise exhaust memory.
var argonSlots = make(chan struct{}, 4)

func idKey(pw, salt []byte, t, m uint32, p uint8, keyLen uint32) []byte {
	argonSlots <- struct{}{}
	defer func() { <-argonSlots }()
	return argon2.IDKey(pw, salt, t, m, p, keyLen)
}

// HashPassword returns a PHC-format Argon2id hash.
func HashPassword(pw string) (string, error) {
	p := DefaultParams
	salt := make([]byte, p.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := idKey([]byte(pw), salt, p.Time, p.Memory, p.Threads, p.KeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks pw against a PHC Argon2id hash in constant time.
func VerifyPassword(pw, encoded string) (bool, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, errors.New("unsupported hash format")
	}
	var v int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &v); err != nil || v != argon2.Version {
		return false, errors.New("unsupported argon2 version")
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false, errors.New("bad argon2 parameters")
	}
	if m > 1<<20 || t > 20 || p == 0 || p > 16 { // refuse absurd params from a tampered row
		return false, errors.New("argon2 parameters out of range")
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, err
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) == 0 || len(want) > 128 {
		return false, errors.New("bad hash")
	}
	got := idKey([]byte(pw), salt, t, m, p, uint32(len(want))) // #nosec G115 -- bounded above
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

// dummyHash is verified against when the user does not exist, so login
// timing does not reveal which emails are registered.
var dummyHash, _ = HashPassword("noctower-timing-equaliser")

// VerifyDummy burns the same time as a real verification.
func VerifyDummy(pw string) { _, _ = VerifyPassword(pw, dummyHash) }

// common is a short list of passwords refused outright.
var common = map[string]bool{
	"password": true, "password1": true, "123456789012": true, "qwertyuiop": true, "letmein": true,
	"administrator": true, "changeme": true, "noctower": true, "nexusnoc": true, "admin12345": true, "passw0rd": true,
}

// PasswordPolicy enforces length (12-128 characters) and refuses common or
// single-character passwords. Length beats composition rules (NIST 800-63B).
func PasswordPolicy(pw, email string) error {
	n := utf8.RuneCountInString(pw)
	if n < 12 {
		return errors.New("password must be at least 12 characters")
	}
	if n > 128 {
		return errors.New("password must be at most 128 characters")
	}
	low := strings.ToLower(pw)
	if common[low] {
		return errors.New("password is too common")
	}
	if local := strings.ToLower(strings.SplitN(email, "@", 2)[0]); len(local) >= 3 && strings.Contains(low, local) {
		return errors.New("password must not contain your email name")
	}
	first, _ := utf8.DecodeRuneInString(pw)
	if strings.Count(pw, string(first)) == n {
		return errors.New("password must not be one repeated character")
	}
	return nil
}

// RandomToken returns n random bytes as URL-safe base64.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken returns the SHA-256 hex digest used to store session IDs, API
// tokens and recovery codes (high-entropy values; no salt needed).
func HashToken(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(h[:])
}

// EqualHash compares two hex digests in constant time.
func EqualHash(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
