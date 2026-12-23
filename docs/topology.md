# Tenant inventory and topology

Open **Network topology** for a paged inventory of the tenant's configured monitors, MTR targets and enrolled SNMP devices. Each entry links to its source record. Matching names or addresses can represent separate services and are displayed separately.

The page opens on a map. Enrolled SNMP devices sit on an inner ring and the neighbors each one reports fan out around it; a neighbor reported by several devices sits between them. A reported LLDP system name or CDP device ID that matches an enrolled device's name exactly (ignoring case) is drawn as that device, so two devices that advertise each other share one link. Any other neighbor is drawn as reported, never enrolled. Links are colored by live interface state and utilization (`<50%`, `50–80%`, `≥80%`, down, or unavailable) when the local interface matches the device's poll snapshot (both CDP and LLDP local ports). Toggle **Group by site** to cluster devices inside labeled site frames (assign sites on device enrollment or via `PUT /api/v1/snmp/devices/{id}/site`). Node positions stay stable across polling refreshes so existing devices do not jump; click **Reset layout** to recompute. Drag the background to pan, use the zoom buttons or Ctrl and the scroll wheel to zoom, and use fit to bring everything back. Click a device or link (or press Enter/Space) to inspect it in the side panel with **Open device** / **Open interface** links; double-click a device or link to jump straight to its page. Export the map as **SVG** or **PNG** directly from the toolbar.

Switch to **List** to search for a reporting device by name or address and expand it to inspect the latest LLDP-MIB and CISCO-CDP-MIB advertisements. Zoom with the slider. Pan by dragging, using touch or scrolling the keyboard-focusable map. The page shows the reporting device, local LLDP port number, remote system name when supplied, typed chassis and port identifiers in hex, last successful poll time and most recent poll state. The LLDP port number belongs to LLDP-MIB and can differ from IF-MIB ifIndex. A failed poll can leave a previous observation visible with its original timestamp.

Only explicitly enrolled devices are queried, using the existing read-only SNMP credentials and destination guard. A neighbor advertisement never enrolls a new target. An agent without readable neighbor rows shows an unavailable observation. A walk exceeding 64 neighbor rows is discarded to bound per-poll work. Link observations are one-sided advertisements. Validate both endpoints when confirming physical wiring.

The authenticated endpoints are `GET /api/v1/inventory` and `GET /api/v1/topology`. Both accept `limit` and `offset`. Inventory pages allow up to 128 records and topology pages allow 32 reporting devices. [LLDP-MIB column reference](https://www.cisco.com/c/en/us/support/docs/ios-nx-os-software/ios-xr-software/216947-snmp-migration-to-telemetry-on-ios-xr.pdf#page=59)

CDP rows identify a local IF-MIB index, remote device ID, remote port and optional platform. When that index exists in the same poll, the map links to the interface and shows its observed local state and independently calculated ingress/egress utilization. The active incident count comes from device-linked incidents in the same tenant. LLDP port numbers retain their native numbering. An unavailable link counter remains unavailable.

Standard IP-MIB address-to-interface rows populate interface IP addresses for IPv4 and IPv6. The collector bounds the address walk to 512 rows, and bounds each neighbor protocol to 64 rows. Advertised addresses are display-only. Controlled protocol tests expose both LLDP and CDP rows with Net-SNMP. [Cisco CDP object reference](https://www.cisco.com/c/en/us/td/docs/security/ise/1-4-1/admin_guide/b_ise_admin_guide_141/b_ise_admin_guide_141_chapter_0100001.pdf#page=3)

## Discover observed addresses

Operators can reconcile an authorized IPv4 or IPv6 CIDR with retained measurements. The discovery view groups the latest successful ICMP observation of a numeric monitor, the last measured SNMP management address, and IP-MIB interface addresses by exact IP. Each source provides the reporting object and timestamp. A failed latest ICMP check removes that source. Identical addresses on different monitored objects are possible, so source records stay distinct.

The current address policy is checked for each result, including the reporting SNMP agent. The query sends no new packets to candidate addresses. New, silent and never-monitored hosts may be absent; use an active scan to find them. The session-authenticated `POST /api/v1/inventory/discovery` accepts `cidr` and `offset`, requires monitor-write permission, and records an audit event. Results are paged in numeric address order with a maximum of 2,048 addresses and 16 sources per address.

## Active scan

**Scan an authorized range** sweeps a CIDR on request. It only touches addresses the destination policy positively
authorizes: the server's `NOCTOWER_ALLOW_CIDRS` or the tenant's target scope. With neither set, nothing can be scanned,
so active discovery is off until an administrator authorizes ranges. Addresses outside them are counted as skipped and
never contacted. Each address is checked against the tenant's scope when its turn comes, so narrowing the scope during
a scan stops it from contacting addresses the new scope leaves out.

Each address gets one ICMP echo and a TCP handshake on up to 8 ports (default 22, 80 and 443); nothing is sent after
the handshake. A port that answers with a reset counts as a closed port on a live host. Scans are paced at 20 addresses
a second with at most 1,024 addresses (an IPv4 /22 or IPv6 /118). One scan runs per tenant and two per server; each
tenant may start six an hour. Starting and stopping a scan needs monitor-write permission and a browser session, and
both are audited. The last 20 scans per tenant are kept. A scan interrupted by a restart is marked as interrupted and is
not resumed.

Results list each responding address with its ping time and open ports, whether a monitor already targets it, and a
button to add a ping check. Scans run from the server only, not from probe agents.

API: `POST /api/v1/inventory/scans` with `cidr` and optional `ports`, `GET /api/v1/inventory/scans`,
`GET /api/v1/inventory/scans/{id}` (scan and hits), `DELETE /api/v1/inventory/scans/{id}` (stop).

## Scheduled discovery rescans

Under **Monitor -> Network topology -> Scheduled rescans** (or `/api/v1/inventory/scan-schedules`), operators with
`monitors:write` can schedule recurring active rescans (1 to 720 hours) of authorized CIDR ranges. Every scheduled run
re-evaluates the tenant's current destination policy immediately before launching a sweep; if a target scope was
narrowed so the range is no longer authorized, the run is refused and recorded without sending probes.
