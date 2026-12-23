package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"golang.org/x/crypto/hkdf"
)

// Existing NexusNOC databases sealed secrets with HKDF salt "nexusnoc-secret-box-v1".
// NocTower must continue decrypting those ciphertexts unchanged.
func TestLegacyHKDFSaltDecrypts(t *testing.T) {
	master := "0123456789abcdef0123456789abcdef"
	aad := "channel:7"
	want := "legacy-webhook-secret-value"

	key := make([]byte, 32)
	r := hkdf.New(sha256.New, []byte(master), []byte("nexusnoc-secret-box-v1"), nil)
	if _, err := r.Read(key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	sealed := "v1:" + base64.RawStdEncoding.EncodeToString(aead.Seal(nonce, nonce, []byte(want), []byte(aad)))

	box, err := New(master)
	if err != nil {
		t.Fatal(err)
	}
	got, err := box.Open(sealed, aad)
	if err != nil {
		t.Fatalf("Open legacy ciphertext: %v", err)
	}
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestSealOpenBytesRoundTrip(t *testing.T) {
	box, err := New("0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	pt := []byte("binary-payload-\x00\xff-archive")
	ct, err := box.SealBytes(pt, "noctower-backup-v1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := box.OpenBytes(ct, "noctower-backup-v1")
	if err != nil {
		t.Fatalf("OpenBytes: %v", err)
	}
	if string(got) != string(pt) {
		t.Fatalf("round-trip mismatch")
	}
	if _, err := box.OpenBytes(ct, "wrong-aad"); err == nil {
		t.Fatal("expected AAD mismatch failure")
	}
	ct[len(ct)-1] ^= 0x01
	if _, err := box.OpenBytes(ct, "noctower-backup-v1"); err == nil {
		t.Fatal("expected tamper failure")
	}
}
