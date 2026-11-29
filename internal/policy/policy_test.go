package policy

import (
	"errors"
	"net"
	"testing"
)

func TestDefaults(t *testing.T) {
	p, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"1.1.1.1", "192.168.1.1", "10.0.0.5", "2606:4700::1111", "fd12::1"}
	denied := []string{"169.254.169.254", "127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "169.254.1.1", "fe80::1", "::ffff:169.254.169.254"}
	for _, s := range allowed {
		if err := p.Check(net.ParseIP(s)); err != nil {
			t.Errorf("%s should be allowed: %v", s, err)
		}
	}
	for _, s := range denied {
		if err := p.Check(net.ParseIP(s)); !errors.Is(err, ErrDenied) {
			t.Errorf("%s should be denied, got %v", s, err)
		}
	}
}

func TestMetadataNeverAllowed(t *testing.T) {
	p, _ := New(Config{Allow: []string{"169.254.0.0/16"}, AllowLinkLocal: true, AllowLoopback: true})
	if err := p.Check(net.ParseIP("169.254.169.254")); err == nil {
		t.Fatal("metadata address must stay denied")
	}
	if err := p.Check(net.ParseIP("169.254.10.10")); err != nil {
		t.Fatalf("explicitly allowed link-local refused: %v", err)
	}
}

func TestAllowList(t *testing.T) {
	p, _ := New(Config{Allow: []string{"10.0.0.0/8", "127.0.0.1"}})
	if p.Check(net.ParseIP("10.2.3.4")) != nil || p.Check(net.ParseIP("127.0.0.1")) != nil {
		t.Fatal("allow list not honored")
	}
	if p.Check(net.ParseIP("8.8.8.8")) == nil || p.Check(net.ParseIP("127.0.0.2")) == nil {
		t.Fatal("address outside allow list accepted")
	}
}

func TestDenyList(t *testing.T) {
	p, _ := New(Config{Deny: []string{"192.168.50.0/24"}})
	if p.Check(net.ParseIP("192.168.50.9")) == nil {
		t.Fatal("deny list not honored")
	}
}

func TestControl(t *testing.T) {
	p, _ := New(Config{})
	if err := p.Control("tcp4", "127.0.0.1:80", nil); err == nil {
		t.Fatal("control accepted loopback")
	}
	if err := p.Control("tcp4", "8.8.8.8:53", nil); err != nil {
		t.Fatal(err)
	}
	if err := p.Control("tcp", "example.com:80", nil); err == nil {
		t.Fatal("unresolved name accepted")
	}
}

func TestBadConfig(t *testing.T) {
	if _, err := New(Config{Allow: []string{"nope"}}); err == nil {
		t.Fatal("bad CIDR accepted")
	}
}
