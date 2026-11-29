package secret

import (
	"strings"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	b, err := New(strings.Repeat("k", 32))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := b.Seal("https://hooks.example/abc", "channel:1")
	if strings.Contains(s, "hooks") {
		t.Fatal("plaintext visible")
	}
	got, err := b.Open(s, "channel:1")
	if err != nil || got != "https://hooks.example/abc" {
		t.Fatal(got, err)
	}
	if _, err := b.Open(s, "channel:2"); err == nil {
		t.Fatal("aad not enforced")
	}
	other, _ := New(strings.Repeat("x", 32))
	if _, err := other.Open(s, "channel:1"); err == nil {
		t.Fatal("wrong key opened value")
	}
	if _, err := b.Open("v1:!!!", ""); err == nil {
		t.Fatal("garbage opened")
	}
	if _, err := New("short"); err == nil {
		t.Fatal("short key accepted")
	}
	s2, _ := b.Seal("same", "a")
	s3, _ := b.Seal("same", "a")
	if s2 == s3 {
		t.Fatal("nonce reuse")
	}
}
