package api

import (
	"context"
	"testing"
	"time"

	"github.com/mansgaming712-hue/nexusnoc/internal/auth"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// Wrong codes sent to turn two-factor off count toward the account lockout like wrong codes at sign-in, so a stolen
// session can't guess the second factor (or, for an account without a password, take it off) without limit.
func TestMFADisableGuessesCountTowardLockout(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	code, b, _ := owner.do("POST", "/api/v1/auth/mfa/setup", nil)
	must(t, code, 200, b)
	sec := b["secret"].(string)
	step := time.Now().Unix() / 30
	prev, _ := auth.TOTPCode(sec, step-1)
	code, b, _ = owner.do("POST", "/api/v1/auth/mfa/enable", map[string]string{"code": prev})
	must(t, code, 200, b)

	cur, _ := auth.TOTPCode(sec, step)
	next, _ := auth.TOTPCode(sec, step+1)
	wrong := "000000"
	for wrong == cur || wrong == next {
		wrong = wrong[:5] + string(rune(wrong[5]+1))
	}
	for i := 0; i < LockAfter; i++ {
		if code, b, _ := owner.do("POST", "/api/v1/auth/mfa/disable", map[string]string{"password": testPassword, "code": wrong}); code == 200 || code == 204 {
			t.Fatalf("wrong code accepted: %d %v", code, b)
		}
	}
	u, err := e.st.UserByEmail(context.Background(), "owner@example.com")
	if err != nil || u.LockedUntil <= store.Now() {
		t.Fatalf("account not locked after %d wrong codes: %v %+v", LockAfter, err, u)
	}
	// While locked, even the right code doesn't turn two-factor off.
	if code, b, _ := owner.do("POST", "/api/v1/auth/mfa/disable", map[string]string{"password": testPassword, "code": next}); code == 204 {
		t.Fatalf("MFA turned off while locked: %v", b)
	}
	if u, _ := e.st.UserByEmail(context.Background(), "owner@example.com"); !u.MFAEnabled {
		t.Fatal("MFA was turned off")
	}
}

// Wrong current passwords sent to the password change count toward the lockout, so a stolen session can't be used
// to guess the account's password without limit.
func TestPasswordChangeGuessesCountTowardLockout(t *testing.T) {
	e := newEnv(t)
	owner := e.setup()
	for i := 0; i < LockAfter; i++ {
		code, b, _ := owner.do("POST", "/api/v1/auth/password", map[string]string{"current": "not-the-password-" + idStr(int64(i)), "new": "another-long-passphrase-77"})
		must(t, code, 403, b)
	}
	u, err := e.st.UserByEmail(context.Background(), "owner@example.com")
	if err != nil || u.LockedUntil <= store.Now() {
		t.Fatalf("account not locked after %d wrong passwords: %v %+v", LockAfter, err, u)
	}
	if code, b, _ := owner.do("POST", "/api/v1/auth/password", map[string]string{"current": testPassword, "new": "another-long-passphrase-77"}); code == 204 {
		t.Fatalf("password changed while locked: %v", b)
	}
	// The open session itself keeps working; only further guesses wait for the lock to end.
	code, b, _ := owner.do("GET", "/api/v1/auth/me", nil)
	must(t, code, 200, b)
}
