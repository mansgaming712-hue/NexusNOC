package snmp

import "testing"

func TestRegisteredEnterpriseBoundary(t *testing.T) {
	cases := map[string]string{"9.1.1": "Cisco", "11.2": "Hewlett-Packard", "2011.1": "Huawei", "2636.2": "Juniper Networks", "8072.3.2.10": "Net-SNMP", "14823.1": "Aruba", "14988.1": "MikroTik", "41112.1": "Ubiquiti", "47196.1": "Hewlett Packard Enterprise", "90.1": "", "149880.1": "", "": ""}
	for suffix, want := range cases {
		if got := agentEnterprise(".1.3.6.1.4.1." + suffix); got != want {
			t.Fatalf("unexpected enterprise for %s", suffix)
		}
	}
}
