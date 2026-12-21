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

func TestEmbeddedIPv4(t *testing.T) {
	p, err := New(Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"64:ff9b::a9fe:a9fe", // NAT64 of 169.254.169.254
		"64:ff9b::7f00:1",    // NAT64 of 127.0.0.1
		"2002:a9fe:a9fe::1",  // 6to4 of 169.254.169.254
		"2002:7f00:1::",      // 6to4 of 127.0.0.1
		"::a9fe:a9fe",        // IPv4-compatible 169.254.169.254
		"::127.0.0.1",
	} {
		if err := p.Check(net.ParseIP(s)); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: want denied, got %v", s, err)
		}
	}
	for _, s := range []string{"64:ff9b::808:808", "2002:808:808::1", "2001:db8::1"} {
		if err := p.Check(net.ParseIP(s)); err != nil {
			t.Errorf("%s: want allowed, got %v", s, err)
		}
	}
	// Loopback allowed explicitly: its NAT64 form follows the same rule, metadata never does.
	lp, _ := New(Config{AllowLoopback: true})
	if err := lp.Check(net.ParseIP("64:ff9b::7f00:1")); err != nil {
		t.Errorf("loopback allowed: %v", err)
	}
	if err := lp.Check(net.ParseIP("64:ff9b::a9fe:a9fe")); !errors.Is(err, ErrDenied) {
		t.Errorf("metadata via NAT64 must stay denied")
	}
	dp, _ := New(Config{Deny: []string{"10.0.0.0/8"}})
	if err := dp.Check(net.ParseIP("2002:a00:1::1")); !errors.Is(err, ErrDenied) {
		t.Errorf("deny list must apply to 6to4 form")
	}
}

func TestRestrictScope(t *testing.T) {
	base, _ := New(Config{})
	p, err := base.Restrict([]string{"10.20.0.0/16", "192.0.2.7"})
	if err != nil {
		t.Fatal(err)
	}
	for ip, ok := range map[string]bool{
		"10.20.3.4": true, "192.0.2.7": true,
		"10.21.0.1": false, "192.0.2.8": false, "8.8.8.8": false,
		"169.254.169.254": false, // metadata stays denied even if someone scopes it
	} {
		err := p.Check(net.ParseIP(ip))
		if ok && err != nil || !ok && !errors.Is(err, ErrDenied) {
			t.Errorf("%s: ok=%v err=%v", ip, ok, err)
		}
	}
	// A scope can't loosen the server policy.
	lp, _ := base.Restrict([]string{"127.0.0.0/8"})
	if err := lp.Check(net.ParseIP("127.0.0.1")); !errors.Is(err, ErrDenied) {
		t.Error("scope loosened the server-wide loopback rule")
	}
	if err := base.Check(net.ParseIP("8.8.8.8")); err != nil {
		t.Error("Restrict changed the parent policy")
	}
	if _, err := base.Restrict([]string{"not-a-cidr"}); err == nil {
		t.Error("bad CIDR accepted")
	}
	big := make([]string, MaxScope+1)
	for i := range big {
		big[i] = "10.0.0.1"
	}
	if _, err := base.Restrict(big); err == nil {
		t.Error("oversized scope accepted")
	}
}

func TestRegistry(t *testing.T) {
	base, _ := New(Config{})
	demo, _ := New(Config{AllowLoopback: true})
	r := NewRegistry(func(id int64) *Policy {
		if id == 9 {
			return demo
		}
		return base
	})
	if err := r.Set(1, []string{"10.0.0.0/8"}); err != nil {
		t.Fatal(err)
	}
	if r.For(1).Check(net.ParseIP("8.8.8.8")) == nil {
		t.Error("tenant 1 scope not applied")
	}
	if r.For(2).Check(net.ParseIP("8.8.8.8")) != nil {
		t.Error("tenant 1 scope leaked to tenant 2")
	}
	_ = r.Set(9, []string{"127.0.0.0/8"})
	if r.For(9).Check(net.ParseIP("127.0.0.1")) != nil {
		t.Error("scope must build on the tenant's own base policy")
	}
	_ = r.Set(1, nil)
	if r.For(1).Check(net.ParseIP("8.8.8.8")) != nil {
		t.Error("clearing the scope did not restore the base policy")
	}
	if r.Set(1, []string{"x"}) == nil {
		t.Error("bad scope accepted")
	}
}

func TestForNotifyKeepsScopeOnPrivateRanges(t *testing.T) {
	base, _ := New(Config{AllowLoopback: true})
	if base.ForNotify() != base {
		t.Fatal("without a scope ForNotify must return the policy unchanged")
	}
	scoped, err := base.Restrict([]string{"10.1.0.0/16"})
	if err != nil {
		t.Fatal(err)
	}
	n := scoped.ForNotify()
	for _, s := range []string{"10.1.2.3", "1.1.1.1", "2606:4700::1111"} {
		if err := n.Check(net.ParseIP(s)); err != nil {
			t.Errorf("%s should be allowed for notifications: %v", s, err)
		}
	}
	for _, s := range []string{"10.2.0.1", "192.168.1.1", "172.16.0.1", "100.64.0.1", "127.0.0.1", "fd12::1", "64:ff9b::a00:1", "169.254.169.254"} {
		if err := n.Check(net.ParseIP(s)); !errors.Is(err, ErrDenied) {
			t.Errorf("%s should stay outside the tenant's notification reach, got %v", s, err)
		}
	}
	if err := scoped.Check(net.ParseIP("1.1.1.1")); !errors.Is(err, ErrDenied) {
		t.Error("ForNotify must not loosen the probe policy")
	}
}

func TestForNotifyLetsPublicPastAllowList(t *testing.T) {
	p, err := New(Config{Allow: []string{"10.0.0.0/8"}, Deny: []string{"203.0.113.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	n := p.ForNotify()
	for _, s := range []string{"52.1.2.3", "2606:4700::1111", "10.1.2.3"} {
		if err := n.Check(net.ParseIP(s)); err != nil {
			t.Errorf("%s should be allowed for notifications: %v", s, err)
		}
	}
	for _, s := range []string{"192.168.1.1", "172.16.0.1", "100.64.0.1", "127.0.0.1", "fd12::1", "169.254.169.254", "64:ff9b::a9fe:a9fe", "203.0.113.9"} {
		if err := n.Check(net.ParseIP(s)); !errors.Is(err, ErrDenied) {
			t.Errorf("%s must stay refused for notifications, got %v", s, err)
		}
	}
	if err := p.Check(net.ParseIP("52.1.2.3")); !errors.Is(err, ErrDenied) {
		t.Error("ForNotify must not loosen the probe policy")
	}
	scoped, _ := p.Restrict([]string{"10.1.0.0/16"})
	sn := scoped.ForNotify()
	if err := sn.Check(net.ParseIP("52.1.2.3")); err != nil {
		t.Errorf("scoped tenant behind an allow list should reach public chat services: %v", err)
	}
	if err := sn.Check(net.ParseIP("10.2.0.1")); !errors.Is(err, ErrDenied) {
		t.Error("tenant scope must still bound private addresses")
	}
}

func TestNAT64LocalUsePrefix(t *testing.T) {
	p, _ := New(Config{AllowLoopback: true, AllowLinkLocal: true})
	for _, s := range []string{"64:ff9b:1::a9fe:a9fe", "64:ff9b:1:ffff::a9fe:a9fe", "64:ff9b:1::e000:1"} {
		if err := p.Check(net.ParseIP(s)); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: want denied, got %v", s, err)
		}
	}
	dp, _ := New(Config{Deny: []string{"10.0.0.0/8"}})
	if err := dp.Check(net.ParseIP("64:ff9b:1::a00:1")); !errors.Is(err, ErrDenied) {
		t.Error("deny list must apply to the NAT64 local-use form")
	}
	if err := dp.Check(net.ParseIP("64:ff9b:1::808:808")); err != nil {
		t.Errorf("public NAT64 local-use address refused: %v", err)
	}
}
