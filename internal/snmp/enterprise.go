package snmp

import "strings"

// Registered enterprise behind the agent's sysObjectID. ENTITY-MIB separately
// identifies chassis hardware. Net-SNMP alone does not identify an OS.
var enterprises = map[string]string{
	"9": "Cisco", "11": "Hewlett-Packard", "2011": "Huawei", "2636": "Juniper Networks",
	"8072": "Net-SNMP", "14823": "Aruba", "14988": "MikroTik", "41112": "Ubiquiti", "47196": "Hewlett Packard Enterprise",
}

func agentEnterprise(oid string) string {
	suffix, ok := strings.CutPrefix(oid, ".1.3.6.1.4.1.")
	if !ok {
		return ""
	}
	pen, _, _ := strings.Cut(suffix, ".")
	return enterprises[pen]
}
