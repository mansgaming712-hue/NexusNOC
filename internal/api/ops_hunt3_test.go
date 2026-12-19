package api

import (
	"net/http/httptest"
	"testing"

	"github.com/mansgaming712-hue/nexusnoc/internal/config"
)

// A proxy that adds its own X-Forwarded-For line (HAProxy's option forwardfor,
// for one) leaves any line the client sent in front of it. Reading only the
// first line took the client's own claim as its address, so a client could
// pick the address its sign-in attempts are rate limited and audited under.
func TestClientIPReadsEveryForwardedForLine(t *testing.T) {
	s := New(&Server{Cfg: &config.Config{TrustedProxies: []string{"10.0.0.0/8"}}})
	for _, c := range []struct {
		name   string
		remote string
		lines  []string
		want   string
	}{
		{"client line, then the proxy's", "10.0.0.2:4000", []string{"6.6.6.6", "203.0.113.9"}, "203.0.113.9"},
		{"one line appended to", "10.0.0.2:4000", []string{"6.6.6.6, 203.0.113.9"}, "203.0.113.9"},
		{"two trusted hops", "10.0.0.2:4000", []string{"6.6.6.6", "203.0.113.9, 10.0.0.7"}, "203.0.113.9"},
		{"untrusted peer", "198.51.100.4:4000", []string{"6.6.6.6"}, "198.51.100.4"},
		{"no header", "10.0.0.2:4000", nil, "10.0.0.2"},
	} {
		r := httptest.NewRequest("GET", "/api/v1/setup", nil)
		r.RemoteAddr = c.remote
		for _, l := range c.lines {
			r.Header.Add("X-Forwarded-For", l)
		}
		if got := s.clientIP(r); got != c.want {
			t.Errorf("%s: client address %s, want %s", c.name, got, c.want)
		}
	}
}
