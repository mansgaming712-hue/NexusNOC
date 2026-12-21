package snmp

import (
	"errors"
	"strings"
	"testing"
)

// The enrollment form allows 128 characters, so a name in a non-Latin script must not be refused for its byte length,
// and a device name, like every other name, carries no line breaks or NUL into incident titles and notifications.
func TestDeviceNameCountsCharactersAndRefusesLineBreaks(t *testing.T) {
	ok := []string{strings.Repeat("密", 128), strings.Repeat("é", 128), "core-sw-01"}
	for _, n := range ok {
		c := Config{Name: n, Address: "192.0.2.1"}
		if err := c.Validate(); err != nil {
			t.Errorf("%d-character name refused: %v", len([]rune(n)), err)
		}
	}
	bad := []string{strings.Repeat("密", 129), "core\nsw", "core\rsw", "core\x00sw", "   "}
	for _, n := range bad {
		c := Config{Name: n, Address: "192.0.2.1"}
		if err := c.Validate(); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
}

// Poll checks a stored device's settings again before every poll. A device enrolled before names refused line
// breaks keeps its name, so the name rule must not stop it from being polled after an upgrade.
func TestPollKeepsPollingADeviceWithAnOldStyleName(t *testing.T) {
	c := Config{Name: "core\nsw\x00old", Address: "192.0.2.1", Port: 161, Interval: 60, Timeout: 2, WalkMode: "bulk"}
	_, err := Poll(t.Context(), c, Credential{Version: "2c", Community: "public"}, func() bool { return false })
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("a device enrolled with an old-style name is refused before polling: %v", err)
	}
	c.Interval = 5
	if _, err := Poll(t.Context(), c, Credential{Version: "2c", Community: "public"}, func() bool { return false }); err == nil || errors.Is(err, ErrDenied) {
		t.Fatalf("bad settings must still be refused: %v", err)
	}
}
