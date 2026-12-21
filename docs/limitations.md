# Limitations

This page lists what NexusNOC (main, after 0.3.0) doesn't do and what hasn't been tested, so nobody relies on something that doesn't
exist. Planned work is in [ROADMAP.md](../ROADMAP.md).

## Not implemented

| Area | Notes |
|---|---|
| Streaming telemetry (gNMI) | Exploring |
| Server and infrastructure agents | Not planned for 0.x yet |
| Automation and runbooks | Not started |
| OIDC sign-in, SCIM provisioning | SAML 2.0 and LDAP/AD sign-in exist. [SSO](sso.md) |
| Configurable retention in the UI | Environment variables only |

## Partly implemented

- **High availability:** an active/passive pair with snapshot copies and automatic failover. Up to one sync interval
  of data is lost on failover, failback is manual, and only two nodes are supported. [High availability](high-availability.md)
- **Probe agents:** checks can run from remote agents (`nexusnoc agent`) with offline buffering. An agent that goes
  silent shows its checks as stale but doesn't open an incident yet. [Probe agents](agent-deployment.md)
- **SNMP polling:** read-only SNMPv2c and SNMPv3 authPriv for explicitly enrolled devices, using standard MIBs
  (SNMPv2-MIB, IF-MIB, IP-MIB, HOST-RESOURCES-MIB, ENTITY-MIB, ENTITY-SENSOR-MIB). No automatic enrollment, no
  proprietary vendor MIBs, and no hardware model is certified; vendor labels only identify the enterprise number.
  Per-poll bounds (256 interfaces, 128 devices per tenant) apply. [SNMP](snmp.md)
- **Syslog and SNMP traps:** UDP syslog and v1/v2c traps from enrolled SNMP devices only, shown in a log view. No
  SNMPv3 traps or informs, no TCP or TLS syslog, no alert rules or incidents from messages yet, and no relays (the
  packet's source address must be the device). [Syslog and traps](snmp.md#syslog-and-traps)
- **BGP and routing intelligence:** interactive prefix, ASN, update and RPKI lookups and hourly watches with alert
  rules, all through one fixed provider (RIPEstat / RIPE RIS). No continuous stream ingestion (RIS Live, BMP or your
  own BGP sessions), no other providers or failover, and conclusions are limited by public collector coverage.
  [Routing](routing-providers.md)
- **Topology maps:** a neighbor map from LLDP-MIB and CISCO-CDP-MIB rows reported by enrolled SNMP devices. Links are
  one-sided advertisements; a neighbor is never enrolled automatically, and walks over 64 neighbor rows are discarded.
  The map draws up to 32 reporting devices per page and joins a neighbor to an enrolled device only by exact system
  name, so a device that advertises a different name appears twice. [Topology](topology.md)
- **Interface language:** English and Bahasa Indonesia for the shell, command center, wallboard, topology, discovery,
  sign-in and landing page. Monitors, MTR, incidents, alerting, reports, SNMP, routing and admin pages, API errors and
  notifications are English only.
- **Network discovery and asset inventory:** a tenant inventory of configured monitors, MTR targets and SNMP devices,
  a discovery view that reconciles an authorized CIDR with retained ICMP and SNMP observations, and an opt-in active
  scan (ping plus TCP handshakes, at most 1,024 addresses) of ranges an administrator has authorized. Hosts that answer
  neither ping nor the chosen ports stay invisible, and there is no scheduled rescan or device fingerprinting yet.
  [Discovery](topology.md#active-scan)
- **ISP intelligence:** availability, loss periods, incidents, route changes, ASN owners, and an evidence timeline that
  can include SNMP interface samples and RIPEstat routing observations. No speed tests, no per-ISP comparisons across
  customers, no automatic fault attribution. [ISP evidence](isp-evidence.md)
- **Analytics:** an EWMA anomaly score per monitor. No seasonality or forecasting. Alerts are correlated only through
  configured dependencies and topology, not statistically. [Correlation](correlation.md)
- **Flow analytics:** NetFlow v5/v9, IPFIX and sFlow v5 with top talkers and per-interface bandwidth; see the
  limits listed there. [Flows](flows.md)
- **SSO:** SAML 2.0 and LDAP/AD, without encrypted assertions, single logout or IdP-initiated sign-in. [SSO](sso.md)
- **MSP tenancy:** one level of parent and customer tenants. [MSP](msp.md)
- **Ticketing:** Jira and ServiceNow, one-way from NexusNOC; tested against in-process fakes only. [Tickets](tickets.md)
- **Service monitoring:** HTTP, TLS, DNS, NTP, TCP. No multi-step browser transactions, no database or mail protocol
  checks beyond a TCP connect.
- **NOC command centre:** overview, live updates, incident board and a full-screen wallboard. No custom dashboards or
  saved layouts.

## Validation boundaries

- The desktop and mobile Playwright runs use Chromium on macOS arm64. Real assistive technology, other browser engines and physical phones remain unverified.
- The macOS run skips the raw-socket MTR test when the process lacks privilege. Linux container and Kubernetes runtime results must be attributed to the revision on which they ran.
- The Helm chart assumes one writer, a working storage class and a CNI that enforces the configured network policies.
- The measured benchmarks cover the current probe and API workload. SNMP and BGP ingestion, hardware from the named vendors and mixed workload scale require later validation.
- Tenant scopes must be configured on shared deployments. Current controls and the status of each verification gate are documented. [Configuration](configuration.md) · [Phase A](phase-a-verification.md)

## By design

- NexusNOC doesn't fill gaps, estimate missing values or show "100 % uptime" for periods it didn't measure.
- Native HTTPS is strict: with a certificate and key set, the listener accepts only TLS 1.3 with X25519MLKEM768 and
  refuses classical-only clients. There is no mode that offers classical key exchange on the native listener; use a
  reverse proxy if you need to serve such clients. Without a certificate and key, NexusNOC serves plain HTTP.
  [Hybrid post-quantum HTTPS](post-quantum-tls.md)
- It doesn't scan ranges or change devices; it measures only the targets you add.
