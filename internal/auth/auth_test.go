package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery staple")
	if err != nil || !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatal(h, err)
	}
	if ok, _ := VerifyPassword("correct horse battery staple", h); !ok {
		t.Fatal("right password refused")
	}
	if ok, _ := VerifyPassword("wrong horse battery staple", h); ok {
		t.Fatal("wrong password accepted")
	}
	h2, _ := HashPassword("correct horse battery staple")
	if h == h2 {
		t.Fatal("salt not random")
	}
	if _, err := VerifyPassword("x", "$argon2id$v=19$m=99999999,t=1,p=1$c2FsdA$aGFzaA"); err == nil {
		t.Fatal("absurd params accepted")
	}
	if _, err := VerifyPassword("x", "$2a$10$bcrypt"); err == nil {
		t.Fatal("non-argon hash accepted")
	}
}

func TestPasswordPolicy(t *testing.T) {
	bad := map[string]string{"short": "short", "common": "administrator", "repeat": "aaaaaaaaaaaaaa", "email": "operator-jane-2026", "long": strings.Repeat("ab", 70)}
	for name, pw := range bad {
		if PasswordPolicy(pw, "operator-jane@x.test") == nil {
			t.Errorf("%s password accepted: %q", name, pw)
		}
	}
	if err := PasswordPolicy("blue-river-lantern-42", "ops@x.test"); err != nil {
		t.Fatal(err)
	}
}

func TestTOTPRFC6238(t *testing.T) {
	// RFC 6238 Appendix B, SHA1, secret "12345678901234567890".
	secret := b32.EncodeToString([]byte("12345678901234567890"))
	cases := map[int64]string{59: "287082", 1111111109: "081804", 1234567890: "005924", 2000000000: "279037"}
	for ts, want := range cases {
		got, _ := TOTPCode(secret, ts/30)
		if got != want {
			t.Errorf("t=%d got %s want %s", ts, got, want)
		}
	}
	now := time.Unix(1234567890, 0)
	if _, ok := VerifyTOTP(secret, "005924", now); !ok {
		t.Fatal("current code refused")
	}
	prev, _ := TOTPCode(secret, now.Unix()/30-1)
	if _, ok := VerifyTOTP(secret, prev, now); !ok {
		t.Fatal("drift window refused")
	}
	old, _ := TOTPCode(secret, now.Unix()/30-3)
	if _, ok := VerifyTOTP(secret, old, now); ok {
		t.Fatal("stale code accepted")
	}
	if _, ok := VerifyTOTP(secret, "12345", now); ok {
		t.Fatal("short code accepted")
	}
	if !strings.HasPrefix(TOTPURI(NewTOTPSecret(), "a@b.c", "NexusNOC"), "otpauth://totp/NexusNOC:a@b.c?") {
		t.Fatal("bad uri")
	}
}

func TestRecoveryCodesAndTokens(t *testing.T) {
	codes := NewRecoveryCodes(10)
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 14 || seen[c] {
			t.Fatalf("bad code %q", c)
		}
		seen[c] = true
	}
	if NormalizeRecoveryCode(" K3F9-X2PQ ") != "k3f9-x2pq" {
		t.Fatal("normalize")
	}
	a, b := RandomToken(32), RandomToken(32)
	if a == b || len(a) < 40 {
		t.Fatal("tokens")
	}
	if !EqualHash(HashToken(a), HashToken(a)) || EqualHash(HashToken(a), HashToken(b)) {
		t.Fatal("hash compare")
	}
}

func TestRBAC(t *testing.T) {
	if !RoleHas("operator", PermMonitorsWrite) || RoleHas("operator", PermUsersManage) {
		t.Fatal("operator perms")
	}
	if RoleHas("viewer", PermIncidentsWrite) || !RoleHas("auditor", PermAuditRead) {
		t.Fatal("viewer/auditor perms")
	}
	if RoleHas("tenant_admin", PermTenantsManage) || !RoleHas("super_admin", PermTenantsManage) {
		t.Fatal("tenant management")
	}
	if RoleHas("bogus", PermRead) || RoleRank("bogus") != 0 {
		t.Fatal("unknown role")
	}
	if ValidScope("users:manage") || !ValidScope("read") {
		t.Fatal("token scopes")
	}
}

// A password of one repeated character is refused whatever the character, including ones that take several bytes.
func TestPasswordPolicyRepeatedMultibyteCharacter(t *testing.T) {
	for _, pw := range []string{strings.Repeat("é", 14), strings.Repeat("密", 12), strings.Repeat("🔒", 12)} {
		if PasswordPolicy(pw, "ops@x.test") == nil {
			t.Errorf("repeated-character password accepted: %q", pw)
		}
	}
	if err := PasswordPolicy("ééééééééééééx", "ops@x.test"); err != nil {
		t.Fatalf("mixed password refused: %v", err)
	}
}
