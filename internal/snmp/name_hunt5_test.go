package snmp

import (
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
