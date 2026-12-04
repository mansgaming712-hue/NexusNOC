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
