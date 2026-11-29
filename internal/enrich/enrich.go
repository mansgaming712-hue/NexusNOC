// Package enrich adds reverse DNS and ASN ownership to IP addresses.
//
// ASN data comes from Team Cymru's public IP-to-ASN DNS service
// (origin.asn.cymru.com), a free service needing no account. Lookups are
// cached and skipped for private, loopback and documentation addresses.
// Results describe BGP origin data as observed by that service; they are not
// proof of who operates a given router.
package enrich

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Info is what is known about one address.
type Info struct {
	Hostname string    `json:"hostname,omitempty"`
	ASN      string    `json:"asn,omitempty"`
	Prefix   string    `json:"prefix,omitempty"`
	Country  string    `json:"country,omitempty"`
	Owner    string    `json:"owner,omitempty"`
	Source   string    `json:"source,omitempty"`
	At       time.Time `json:"observed_at"`
}

// TXTLookup resolves TXT records; tests replace it.
type TXTLookup func(ctx context.Context, name string) ([]string, error)

// Enricher caches lookups.
type Enricher struct {
	ASN        bool // query Team Cymru (sends the address to a third party)
	LookupTXT  TXTLookup
	LookupAddr func(ctx context.Context, addr string) ([]string, error)
	mu         sync.Mutex
	cache      map[string]Info
}

// New creates an enricher. asn=false keeps all lookups local except reverse DNS.
func New(asn bool) *Enricher {
	return &Enricher{ASN: asn, LookupTXT: net.DefaultResolver.LookupTXT, LookupAddr: net.DefaultResolver.LookupAddr, cache: map[string]Info{}}
}

// Public reports whether an address is globally routable (worth an ASN lookup).
func Public(a netip.Addr) bool {
	if !a.IsValid() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range []string{"100.64.0.0/10", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return false
		}
	}
	return true
}

// Lookup returns cached or fresh information. Errors are swallowed: missing
// enrichment is shown as empty, never guessed.
func (e *Enricher) Lookup(ctx context.Context, addr string) Info {
	e.mu.Lock()
	if v, ok := e.cache[addr]; ok && time.Since(v.At) < 6*time.Hour {
		e.mu.Unlock()
		return v
	}
	e.mu.Unlock()
	info := Info{At: time.Now().UTC()}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if names, err := e.LookupAddr(ctx, addr); err == nil && len(names) > 0 {
		info.Hostname = strings.TrimSuffix(names[0], ".")
	}
	a, err := netip.ParseAddr(addr)
	if e.ASN && err == nil && Public(a.Unmap()) {
		if txt, err := e.LookupTXT(ctx, OriginQuery(a.Unmap())); err == nil && len(txt) > 0 {
			if asn, prefix, cc, ok := ParseOrigin(txt[0]); ok {
				info.ASN, info.Prefix, info.Country, info.Source = "AS"+asn, prefix, cc, "Team Cymru IP-to-ASN (DNS)"
				if t2, err := e.LookupTXT(ctx, "AS"+asn+".asn.cymru.com"); err == nil && len(t2) > 0 {
					info.Owner = ParseOwner(t2[0])
				}
			}
		}
	}
	e.mu.Lock()
	e.cache[addr] = info
	e.mu.Unlock()
	return info
}

// OriginQuery builds the Team Cymru origin query name for an address.
func OriginQuery(a netip.Addr) string {
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", b[3], b[2], b[1], b[0])
	}
	b := a.As16()
	var sb strings.Builder
	for i := 15; i >= 0; i-- {
		fmt.Fprintf(&sb, "%x.%x.", b[i]&0x0f, b[i]>>4)
	}
	return sb.String() + "origin6.asn.cymru.com"
}

// ParseOrigin parses "13335 | 1.1.1.0/24 | US | arin | 2010-07-14".
// When several origin ASNs are listed ("13335 64500 | ..."), the first is used.
func ParseOrigin(s string) (asn, prefix, cc string, ok bool) {
	parts := strings.Split(s, "|")
	if len(parts) < 3 {
		return "", "", "", false
	}
	asns := strings.Fields(parts[0])
	if len(asns) == 0 {
		return "", "", "", false
	}
	for _, c := range asns[0] {
		if c < '0' || c > '9' {
			return "", "", "", false
		}
	}
	return asns[0], strings.TrimSpace(parts[1]), strings.TrimSpace(parts[2]), true
}

// ParseOwner parses "13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US".
func ParseOwner(s string) string {
	parts := strings.Split(s, "|")
	if len(parts) < 5 {
		return ""
	}
	o := strings.TrimSpace(parts[4])
	if len(o) > 120 {
		o = o[:120]
	}
	return o
}
