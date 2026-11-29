# Roadmap

This is a plan, not a promise. Order can change with feedback from people running NexusNOC. Each item links back to
the product plan in [docs/DIRECTIVE.md](docs/DIRECTIVE.md); its status lives in
[IMPLEMENTATION_MATRIX.md](IMPLEMENTATION_MATRIX.md).

## How the order was chosen

Three questions, in this order:

1. **Does it make what's already there trustworthy?** An alpha that reports wrong numbers or can't be tested in a
   browser loses people faster than a missing feature.
2. **How many of the people NexusNOC is for need it?** Small ISPs, MSPs, campus and branch-office network teams, and
   homelab operators all need checks from more than one place and device health over SNMP. Fewer need flows or BGP.
3. **What does it depend on?** Topology needs discovery, discovery needs SNMP, multi-site needs agents, HA needs a
   storage layer other than SQLite.

## Already in 0.1.0

These were on the list and exist today, with tests: alerting and incidents (rules, hysteresis, maintenance,
dependencies, webhooks, chat and email), RBAC with five roles and scoped API tokens, multi-tenancy with per-tenant
target scopes, and a Prometheus `/metrics` endpoint. Multi-site is partial: sites group monitors, but every check runs
from the one server.

## Next: 0.2 (make 0.1 solid)

| Item | Why now |
|---|---|
| Browser end-to-end tests (Playwright) and real UI screenshots | The UI has never been driven in a browser (Gate J). Highest risk in the alpha |
| Grafana dashboard JSON for the `/metrics` endpoint | Small, and many operators already run Prometheus and Grafana |
| Kubernetes manifests and a Helm chart, tested on kind | Asked for by platform teams; the container is already hardened |
| Require a metrics token by default (O-004) | Closes an open-by-default endpoint |
| Public status pages (opt-in per monitor) | Common request for MSPs and ISPs; read-only, low risk |

## 0.3: see more of the network

| Item | Why here |
|---|---|
| SNMP v2c/v3 polling (interfaces, errors, CPU, memory), read-only | Most-needed missing capability for network teams; needed before discovery and topology |
| Remote probe agents: outbound-only, signed enrolment, results queued offline | Checks from branch offices and customer sites; turns sites into real multi-site monitoring. Design in [docs/agent-deployment.md](docs/agent-deployment.md) |
| Network discovery and asset inventory, on ranges the operator owns | Builds on SNMP; respects the destination policy and tenant scopes |

## 0.4: understand it

| Item | Why here |
|---|---|
| Topology from LLDP/CDP and discovery data | Needs discovery first |
| SSO with OpenID Connect, then SAML | Needed by larger teams; local accounts with MFA cover smaller ones today |
| Flow analytics: NetFlow v5/v9, IPFIX, sFlow, top talkers | Large storage and ingest work; fewer target users need it than SNMP |

## Exploring (no version yet)

| Item | Why later |
|---|---|
| BGP route monitoring (public route collectors or BMP) | Valuable for ISPs, a narrow audience; MTR route changes and ASN owners cover part of it now |
| High availability (active/passive) and PostgreSQL storage | Needs a storage layer beyond SQLite; backup and restore exist and are tested |
| Streaming telemetry (gNMI) | Vendor-specific, small audience among current users |
| Automation runbooks with approval steps | Needs a strong audit and approval model first |

## Not planned

Anything that changes or disrupts the networks NexusNOC watches: traffic injection beyond the measurement probes
themselves, device configuration pushes without an explicit, audited runbook, or scanning ranges the operator doesn't
own.
