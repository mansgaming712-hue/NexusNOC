# Limitations

The 0.2 development branch implements part of its product plan ([DIRECTIVE.md](DIRECTIVE.md)). This page lists what isn't there and
what hasn't been tested, so nobody relies on something that doesn't exist. The status of every requirement is in
[IMPLEMENTATION_MATRIX.md](../IMPLEMENTATION_MATRIX.md).

## Not implemented

| Area | Plan section | Notes |
|---|---|---|
| SNMP polling | §8 | Partial. The development branch collects interfaces and standard host resources. Hardware interoperability and vendor-specific MIBs remain open. [Configuration](snmp.md) |
| Flow analytics (NetFlow, IPFIX, sFlow) | §9 | Planned |
| BGP and routing intelligence | §10 | On-demand RIPEstat queries on the passive-routing branch. Continuous ingestion, anomaly alerting and multi-provider failover remain open. |
| Streaming telemetry (gNMI) | §11 | Exploring |
| Server and infrastructure agents | §13 | Not planned for 0.x yet |
| Network discovery and asset inventory | §14 | Planned |
| Topology maps | §15 | Planned |
| Distributed probe agents | §16 | Design in [agent-deployment.md](agent-deployment.md) |
| High availability | §17 | Single node; see [high-availability.md](high-availability.md) |
| Automation and runbooks | §22 | Not started |
| SSO (OIDC, SAML), SCIM | §23 | Local accounts with TOTP only |
| Configurable retention in the UI | §26 | Environment variables only |

## Partly implemented

- **ISP intelligence (§7):** availability, loss periods, incidents, route changes and ASN owners. No speed tests, no
  per-ISP comparisons across customers, no automatic fault attribution.
- **Analytics (§20):** an EWMA anomaly score per monitor. No seasonality, forecasting or correlation across monitors.
- **Service monitoring (§12):** HTTP, TLS, DNS, NTP, TCP. No multi-step browser transactions, no database or mail
  protocol checks beyond a TCP connect.
- **NOC command centre (§18):** overview, live updates, incident board and a full-screen wallboard. No custom
  dashboards or saved layouts.

## Validation boundaries

- The desktop and mobile Playwright runs use Chromium on macOS arm64. Real assistive technology, other browser engines and physical phones remain unverified.
- The macOS run skips the raw-socket MTR test when the process lacks privilege. Linux container and Kubernetes runtime results must be attributed to the revision on which they ran.
- The Helm chart assumes one writer, a working storage class and a CNI that enforces the configured network policies.
- The measured benchmarks cover the current probe and API workload. SNMP and BGP ingestion, hardware from the named vendors and mixed workload scale require later validation.
- Tenant scopes must be configured on shared deployments. Current controls and the status of each verification gate are documented. [Configuration](configuration.md) · [Phase A](phase-a-verification.md)

## By design

- NexusNOC doesn't fill gaps, estimate missing values or show "100 % uptime" for periods it didn't measure.
- It doesn't terminate TLS; use a reverse proxy.
- It doesn't scan ranges or change devices; it measures only the targets you add.
