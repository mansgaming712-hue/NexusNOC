package snmp

import (
	g "github.com/gosnmp/gosnmp"
	"testing"
)

func TestRemoteLLDPKeys(t *testing.T) {
	for _, idx := range []string{"0.2.1", "4294967295.2.2147483647"} {
		if port, ok := remotePort(idx); !ok || port != 2 {
			t.Fatal(idx)
		}
	}
	for _, idx := range []string{"1.0.1", "1.2.0", "1.2", "1.2.1.5", "-1.2.1", "4294967296.2.1", "0.02.1"} {
		if _, ok := remotePort(idx); ok {
			t.Fatal(idx)
		}
	}
	if id := identifier(g.SnmpPDU{Type: g.OctetString, Value: []byte{0, 0xff, 0x24}}); id != "00ff24" {
		t.Fatal(id)
	}
}

func TestIPMIBIndex(t *testing.T) {
	for idx, want := range map[string]string{"1.4.192.0.2.1": "192.0.2.1", "2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1": "2001:db8::1"} {
		got, ok := indexedIP(idx)
		if !ok || got.String() != want {
			t.Fatal(got, idx)
		}
	}
	for _, idx := range []string{"1.4.10.0.0", "1.4.256.0.0.1", "2.4.10.0.0.1", "1.4.010.0.0.1"} {
		if _, ok := indexedIP(idx); ok {
			t.Fatal(idx)
		}
	}
}
