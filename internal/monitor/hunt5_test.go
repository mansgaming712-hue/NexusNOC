package monitor

import (
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
)

// A DNS check contacts its resolver, not its query name. A resolver the destination policy refuses, or one with a
// port that is not a number from 1 to 65535, must be refused when the check is saved, like the literal address of
// every other kind, instead of failing on every attempt afterwards.
func TestValidateChecksDNSServer(t *testing.T) {
	pol, err := policy.New(policy.Config{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, server := range []string{"169.254.169.254", "169.254.169.254:53", "127.0.0.1:abc", "127.0.0.1:0", "127.0.0.1:99999", "[::1]:-1"} {
		m := store.Monitor{Name: "dns", Kind: "dns", Target: "example.com", IntervalS: 10, TimeoutMS: 1000, Options: map[string]string{"server": server}}
		if err := Validate(&m, pol); err == nil {
			t.Errorf("server %q was accepted", server)
		}
	}
	for _, server := range []string{"127.0.0.1", "127.0.0.1:5353", "[::1]:53", "::1"} {
		m := store.Monitor{Name: "dns", Kind: "dns", Target: "example.com", IntervalS: 10, TimeoutMS: 1000, Options: map[string]string{"server": server}}
		if err := Validate(&m, pol); err != nil {
			t.Errorf("server %q: %v", server, err)
		}
	}
}
