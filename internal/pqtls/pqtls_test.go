package pqtls

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// server starts an HTTPS server that accepts only the given key exchanges.
func server(t *testing.T, curves ...tls.CurveID) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{CurvePreferences: curves}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func handshake(t *testing.T, srv *httptest.Server) tls.ConnectionState {
	t.Helper()
	cfg := Client(tls.VersionTLS12)
	cfg.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), withName(cfg))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return c.ConnectionState()
}

func withName(c *tls.Config) *tls.Config { c.ServerName = "example.com"; return c }

func TestClientNegotiatesHybridWithEachPQGroup(t *testing.T) {
	for _, id := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
		st := handshake(t, server(t, id))
		name, pq := Describe(st)
		if st.CurveID != id || !pq || name != id.String() {
			t.Fatalf("%v: negotiated %v (%q, pq=%v)", id, st.CurveID, name, pq)
		}
	}
}

func TestClientFallsBackForClassicalServers(t *testing.T) {
	st := handshake(t, server(t, tls.CurveP256))
	if name, pq := Describe(st); st.CurveID != tls.CurveP256 || pq || name != "CurveP256" {
		t.Fatalf("classical fallback: %v %q %v", st.CurveID, name, pq)
	}
}

func TestPreferredListsHybridFirstAndIsCopied(t *testing.T) {
	c := Client(tls.VersionTLS13)
	if !IsHybrid(c.CurvePreferences[0]) || c.MinVersion != tls.VersionTLS13 {
		t.Fatal(c.CurvePreferences)
	}
	c.CurvePreferences[0] = tls.X25519
	if Preferred[0] != tls.X25519MLKEM768 {
		t.Fatal("Client must not share the package slice")
	}
	if _, pq := Describe(tls.ConnectionState{}); pq {
		t.Fatal("empty state reported as post-quantum")
	}
}

func TestHybridOnlyServerRefusesClassicalClients(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	srv.StartTLS()
	defer srv.Close()
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs

	for _, classical := range []tls.CurveID{tls.X25519, tls.CurveP256} {
		cfg := &tls.Config{
			RootCAs:          roots,
			ServerName:       "example.com",
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{classical},
		}
		if c, err := tls.Dial("tcp", srv.Listener.Addr().String(), cfg); err == nil {
			_ = c.Close()
			t.Fatalf("hybrid-only server accepted classical-only client %v", classical)
		}
	}
}
