# Tenant inventory and topology

Open **Network topology** for a paged inventory of the tenant's configured monitors, MTR targets and enrolled SNMP devices. Each entry links to its source record. Matching names or addresses can represent separate services and are displayed separately.

Search for a reporting device by name or address and expand it to inspect the latest LLDP-MIB and CISCO-CDP-MIB advertisements. Zoom with the slider. Pan by dragging, using touch or scrolling the keyboard-focusable map. The page shows the reporting device, local LLDP port number, remote system name when supplied, typed chassis and port identifiers in hex, last successful poll time and most recent poll state. The LLDP port number belongs to LLDP-MIB and can differ from IF-MIB ifIndex. A failed poll can leave a previous observation visible with its original timestamp.

Only explicitly enrolled devices are queried, using the existing read-only SNMP credentials and destination guard. A neighbor advertisement never enrolls a new target. An agent without readable neighbor rows shows an unavailable observation. A walk exceeding 64 neighbor rows is discarded to bound per-poll work. Link observations are one-sided advertisements. Validate both endpoints when confirming physical wiring.

The authenticated endpoints are `GET /api/v1/inventory` and `GET /api/v1/topology`. Both accept `limit` and `offset`. Inventory pages allow up to 128 records and topology pages allow 32 reporting devices. [LLDP-MIB column reference](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/216947-snmp-migration-to-telemetry-on-ios-xr.pdf#page=59)

CDP rows identify a local IF-MIB index, remote device ID, remote port and optional platform. When that index exists in the same poll, the map links to the interface and shows its observed local state and independently calculated ingress/egress utilization. The active incident count comes from device-linked incidents in the same tenant. LLDP port numbers retain their native numbering. An unavailable link counter remains unavailable.

Standard IP-MIB address-to-interface rows populate interface IP addresses for IPv4 and IPv6. The collector bounds the address walk to 512 rows, and bounds each neighbor protocol to 64 rows. Advertised addresses are display-only. Controlled protocol tests expose both LLDP and CDP rows with Net-SNMP. [Cisco CDP object reference](https://www.cisco.com/c/en/us/td/docs/security/ise/1-4-1/admin_guide/b_ise_admin_guide_141/b_ise_admin_guide_141_chapter_0100001.pdf#page=3)
