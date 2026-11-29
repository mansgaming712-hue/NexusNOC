# Limitations

NexusNOC 0.1 implements part of its product plan ([DIRECTIVE.md](DIRECTIVE.md)). This page lists what isn't there and
what hasn't been tested, so nobody relies on something that doesn't exist. The status of every requirement is in
[IMPLEMENTATION_MATRIX.md](../IMPLEMENTATION_MATRIX.md).

## Not implemented

| Area | Plan section | Notes |
|---|---|---|
| SNMP polling (interfaces, errors, CPU, memory) | §8 | Planned for 0.3 |
| Flow analytics (NetFlow, IPFIX, sFlow) | §9 | Planned |
| BGP and routing intelligence | §10 | MTR route changes and ASN owner lookup exist; no BGP feeds |
| Streaming telemetry (gNMI) | §11 | Exploring |
| Server and infrastructure agents | §13 | Not planned for 0.x yet |
| Network discovery and asset inventory | §14 | Planned |
| Topology maps | §15 | Planned |
| Distributed probe agents | §16 | Design in [agent-deployment.md](agent-deployment.md) |
| High availability | §17 | Single node; see [high-availability.md](high-availability.md) |
| Automation and runbooks | §22 | Not started |
| SSO (OIDC, SAML), SCIM | §23 | Local accounts with TOTP only |
| Public status pages | – | Planned for 0.2 |
| Kubernetes manifests and Helm chart | §32 | Guidance only in [kubernetes.md](kubernetes.md) |
| Configurable retention in the UI | §26 | Environment variables only |

## Partly implemented

- **ISP intelligence (§7):** availability, loss periods, incidents, route changes and ASN owners. No speed tests, no
  per-ISP comparisons across customers, no automatic fault attribution.
- **Analytics (§20):** an EWMA anomaly score per monitor. No seasonality, forecasting or correlation across monitors.
- **Service monitoring (§12):** HTTP, TLS, DNS, NTP, TCP. No multi-step browser transactions, no database or mail
  protocol checks beyond a TCP connect.
- **NOC command centre (§18):** overview, live updates, incident board and a full-screen wallboard. No custom
  dashboards or saved layouts.

## Not yet validated

- **No browser end-to-end tests.** The UI is typechecked and its helpers unit-tested, and the built UI was smoke-tested
  over HTTP (headers, assets, routing), but no automated browser drove it. Layout and behaviour in real browsers and on small
  screens are unchecked.
- **No screenshots of the web UI.** The build environment had no browser. The README GIF and MP4 are a drawing of real
  demo measurements read from the API (`tools/demo-render`), not the UI.
- **Platforms:** tested on Linux amd64 only. Other release binaries are cross-compiled and untested.
- **`govulncheck`** couldn't reach its vulnerability database from the build environment; it runs in CI.
- **Accessibility** hasn't been audited with a screen reader.
- **Scale beyond the benchmark** (more than about 100 checks per second on 4 cores) hasn't been measured.
- **No independent security review or penetration test.**
- **Per-tenant target scopes are off by default.** On a server shared by several tenants, set `NEXUSNOC_ALLOW_CIDRS`
  and a scope for each tenant ([configuration.md](configuration.md#limiting-a-tenants-targets)).
- **Narrow screens:** 22 of the UI's 24 tables don't scroll sideways on their own and may widen the page on a phone.

## By design

- NexusNOC doesn't fill gaps, estimate missing values or show "100 % uptime" for periods it didn't measure.
- It doesn't terminate TLS; use a reverse proxy.
- It doesn't scan ranges or change devices; it measures only the targets you add.
