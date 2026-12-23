package api

import (
	"net/http/httptest"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/config"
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

// Some proxies (Azure Application Gateway, IIS ARR) write the client's port
// next to its address. Such an entry stopped the walk, so every client of the
// proxy shared the proxy's own address and its sign-in rate limit.
func TestClientIPForwardedForWithPort(t *testing.T) {
	s := New(&Server{Cfg: &config.Config{TrustedProxies: []string{"10.0.0.0/8"}}})
	for line, want := range map[string]string{
		"203.0.113.9:51234":            "203.0.113.9",
		"[2001:db8::9]:443":            "2001:db8::9",
		"6.6.6.6, 203.0.113.9:51234":   "203.0.113.9",
		"203.0.113.9:51234, 10.0.0.7":  "203.0.113.9",
		"not-an-address, 203.0.113.10": "203.0.113.10",
	} {
		r := httptest.NewRequest("GET", "/api/v1/setup", nil)
		r.RemoteAddr = "10.0.0.2:4000"
		r.Header.Set("X-Forwarded-For", line)
		if got := s.clientIP(r); got != want {
			t.Errorf("%q: client address %s, want %s", line, got, want)
		}
	}
}
