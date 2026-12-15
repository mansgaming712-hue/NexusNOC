package api

import "testing"

// An address literal decides the MTR address family, whatever the IPv6 box
// says; otherwise the session traces with the wrong socket and never runs.
func TestMTRLiteralSetsFamily(t *testing.T) {
	e := newEnv(t)
	admin := e.setup()
	for _, c := range []struct {
		target string
		ipv6   bool
		want   bool
	}{
		{"fd00::1", false, true},
		{"10.0.0.1", true, false},
		{"fd00::2", true, true},
	} {
		code, b, _ := admin.do("POST", "/api/v1/mtr", map[string]any{"name": c.target, "target": c.target, "ipv6": c.ipv6})
		must(t, code, 201, b)
		if b["ipv6"] != c.want {
			t.Fatalf("%s with ipv6=%v stored ipv6=%v", c.target, c.ipv6, b["ipv6"])
		}
	}
}
