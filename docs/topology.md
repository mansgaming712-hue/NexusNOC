# Tenant inventory and topology

Open **Network topology** for a paged inventory of the tenant's configured monitors, MTR targets and enrolled SNMP devices. Each entry links to its source record. Matching names or addresses can represent separate services and are displayed separately.

Expand an enrolled device to inspect its latest available LLDP-MIB neighbor observations. The page shows the reporting device, local LLDP port number, remote system name when supplied, typed chassis and port identifiers in hex, last successful poll time and most recent poll state. The LLDP port number belongs to LLDP-MIB and can differ from IF-MIB ifIndex. A failed poll can leave a previous observation visible with its original timestamp.

Only explicitly enrolled devices are queried, using the existing read-only SNMP credentials and destination guard. A neighbor advertisement never enrolls a new target. An agent without readable neighbor rows shows an unavailable observation. A walk exceeding 64 neighbor rows is discarded to bound per-poll work. Link observations are one-sided advertisements. Validate both endpoints when confirming physical wiring.

The authenticated endpoints are `GET /api/v1/inventory` and `GET /api/v1/topology`. Both accept `limit` and `offset`. Inventory pages allow up to 128 records and topology pages allow 32 reporting devices. [LLDP-MIB column reference](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/216947-snmp-migration-to-telemetry-on-ios-xr.pdf#page=59)
