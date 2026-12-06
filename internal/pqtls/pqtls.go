// Package pqtls holds the TLS key exchange settings shared by every NexusNOC TLS connection.
//
// Outbound connections (webhooks, chat and email notifications, routing providers, HTTP and TLS checks) offer
// hybrid post-quantum key exchange first and fall back to classical groups only when the peer doesn't support a
// hybrid group, so monitored and notified services that haven't upgraded keep working. The inbound listener uses
// a stricter, hybrid-only configuration (see internal/config).
package pqtls

import "crypto/tls"

// Preferred lists the key exchanges offered by outbound connections, hybrid post-quantum groups first.
// It is set explicitly instead of relying on the Go default so that a GODEBUG setting can't silently drop the
// hybrid groups.
var Preferred = []tls.CurveID{
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
	tls.X25519, tls.CurveP256, tls.CurveP384,
}

// hybrid are the post-quantum hybrid key exchanges NexusNOC recognises.
var hybrid = map[tls.CurveID]bool{tls.X25519MLKEM768: true, tls.SecP256r1MLKEM768: true, tls.SecP384r1MLKEM1024: true}

// Client returns an outbound TLS configuration that prefers hybrid post-quantum key exchange.
func Client(minVersion uint16) *tls.Config {
	return &tls.Config{MinVersion: minVersion, CurvePreferences: append([]tls.CurveID(nil), Preferred...)}
}

// IsHybrid reports whether id is a hybrid post-quantum key exchange.
func IsHybrid(id tls.CurveID) bool { return hybrid[id] }

// Describe returns the negotiated key exchange name and whether it is post-quantum. The name is empty when the
// connection didn't report one (for example TLS 1.2 RSA key transport).
func Describe(st tls.ConnectionState) (string, bool) {
	if st.CurveID == 0 {
		return "", false
	}
	return st.CurveID.String(), IsHybrid(st.CurveID)
}
