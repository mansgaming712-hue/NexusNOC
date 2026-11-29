package enrich

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestOriginQuery(t *testing.T) {
	if got := OriginQuery(netip.MustParseAddr("1.2.3.4")); got != "4.3.2.1.origin.asn.cymru.com" {
		t.Fatal(got)
	}
	q := OriginQuery(netip.MustParseAddr("2606:4700::1"))
	if q[:4] != "1.0." || q[len(q)-21:] != "origin6.asn.cymru.com" {
		t.Fatal(q)
	}
}

func TestParse(t *testing.T) {
	asn, pfx, cc, ok := ParseOrigin("13335 | 1.1.1.0/24 | US | arin | 2010-07-14")
	if !ok || asn != "13335" || pfx != "1.1.1.0/24" || cc != "US" {
		t.Fatal(asn, pfx, cc, ok)
	}
	if a, _, _, ok := ParseOrigin("64500 64501 | 192.0.2.0/24 | ZZ | x"); !ok || a != "64500" {
		t.Fatal("multi-origin")
	}
	for _, bad := range []string{"", "abc | x | y", "| |"} {
		if _, _, _, ok := ParseOrigin(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
	if ParseOwner("13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US") != "CLOUDFLARENET - Cloudflare, Inc., US" {
		t.Fatal("owner")
	}
	if ParseOwner("x|y") != "" {
		t.Fatal("short owner")
	}
}

func TestLookupSkipsPrivateAndCaches(t *testing.T) {
	calls := 0
	e := New(true)
	e.LookupAddr = func(context.Context, string) ([]string, error) { return []string{"r1.example."}, nil }
	e.LookupTXT = func(_ context.Context, name string) ([]string, error) {
		calls++
		switch name {
		case "8.8.8.8.origin.asn.cymru.com":
			return []string{"15169 | 8.8.8.0/24 | US | arin | 2023-12-28"}, nil
		case "AS15169.asn.cymru.com":
			return []string{"15169 | US | arin | 2000-03-30 | GOOGLE - Google LLC, US"}, nil
		}
		return nil, errors.New("nx")
	}
	if i := e.Lookup(context.Background(), "192.168.1.1"); i.ASN != "" || i.Hostname != "r1.example" || calls != 0 {
		t.Fatalf("private lookup: %+v calls=%d", i, calls)
	}
	i := e.Lookup(context.Background(), "8.8.8.8")
	if i.ASN != "AS15169" || i.Owner != "GOOGLE - Google LLC, US" || i.Source == "" {
		t.Fatalf("public lookup: %+v", i)
	}
	e.Lookup(context.Background(), "8.8.8.8")
	if calls != 2 {
		t.Fatalf("cache not used: %d calls", calls)
	}
	off := New(false)
	off.LookupAddr = e.LookupAddr
	off.LookupTXT = func(context.Context, string) ([]string, error) { t.Fatal("ASN lookup while disabled"); return nil, nil }
	off.Lookup(context.Background(), "8.8.4.4")
}
