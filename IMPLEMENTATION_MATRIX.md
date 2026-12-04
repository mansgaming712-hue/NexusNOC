# Implementation matrix

Every section of the product plan ([docs/DIRECTIVE.md](docs/DIRECTIVE.md)) with its development status on 2026-12-03. No
requirement has been removed; unbuilt ones stay listed as Planned or Blocked.

**Status meanings**

- **Planned:** not started.
- **In progress:** partly built; the notes say which part.
- **Implemented:** code exists, without dedicated automated tests.
- **Tested:** covered by automated tests that pass.
- **Validated:** tested, and also checked end to end on a running instance (container smoke test, load test, restore
  drill or manual API run), with the evidence named.
- **Blocked:** can't be done in the current environment; the reason is given.

## Network intelligence verification on 2026-12-04

| Capability | Verified scope | Remaining validation |
|---|---|---|
| Hybrid HTTPS | Authenticated API request with TLS 1.3 and X25519MLKEM768 across restart. The restricted Kubernetes profile also exercises authenticated-certificate probes. | Operator certificate and client compatibility at the production endpoint. |
| Tenant inventory and topology | Paginated configured targets and LLDP rows. An isolated Net-SNMP agent supplied a controlled neighbor over GETNEXT and GETBULK. Chromium exercised the device view on desktop and mobile. | Hardware verification of physical topology and LLDP port mapping across vendor models. CDP rows join local interfaces by ifIndex, with observed utilization and device incident counts. |
| ISP evidence | Time-ordered monitor, incident, MTR, SNMP and public routing evidence with explicit source selection and collection limits. | Production incident review, extended mixed workload and multi-collector correlation. |

## Current development branch

The v0.1 core provides reachability and service checks, MTR, alerts, incidents, SLA and ISP reports, tenant scopes, and SQLite retention. Phase A adds real browser coverage and release-specific deployment assets. Older Linux and release evidence in the table refers to v0.1 unless explicitly dated. The development branch carries a distinct verification record. [Phase A verification](docs/phase-a-verification.md)

Vendor-specific SNMP MIBs, continuous BGP ingestion, authorized discovery, topology, cross-source correlation, distributed probes, SSO and HA remain planned. [Roadmap](ROADMAP.md)

## Every requirement

| § | Requirement | Status | Evidence and notes |
|---|---|---|---|
| 01 | Executive command: real, production-minded product | In progress | This release covers the core; see the rows below |
| 02 | Autonomous execution, state tracking | Implemented | These state files; PROJECT_STATE.md |
| 03 | Product identity: name, purpose, replaces Who's On My WiFi | Implemented | README, BRAND.md |
| 04 | Architecture: modular backend, API-first, documented | Validated | docs/architecture.md, DECISIONS.md; container smoke test |
| 05 | Core monitoring: ICMP v4/v6, TCP, HTTP(S), TLS, DNS, NTP; loss, latency, jitter, percentiles | Validated | `internal/probe` and `internal/stats` tests; demo in container showed 8 monitors running; load test 1,000 checks |
| 05 | No fake data: gaps instead of estimates | Tested | `TestSummarizeAllLost`, `TestSLAHasNoFakeUptime`, `TestValueNoFakeData` |
| 06 | Continuous MTR v4/v6, per-hop stats, ECMP, route change, rate-limit vs forwarding loss | Validated | `internal/mtr` tests incl. `TestSilentHopAndECMPAndRouteChange`, `TestRateLimitedIntermediateHop`, `TestForwardingLossPropagates`, `TestICMPTracerLoopback`; MTR ran 18 rounds in the container demo |
| 06 | ASN / owner enrichment | Tested | `TestLookupSkipsPrivateAndCaches`, `TestEnrichment` (with a fake resolver) |
| 07 | ISP intelligence: evidence report | In progress | ISP report (availability, worst loss, incidents, route changes, limitations) implemented and served; no speed tests, no cross-customer ISP comparison |
| 08 | SNMP enterprise monitoring | Partial | Enrolled v2c/v3 devices, standard interfaces, encrypted credentials and bounded history. [Guide](docs/snmp.md) |
| 09 | Flow analytics | Planned | ROADMAP |
| 10 | BGP and routing intelligence | Partial | Scheduled RIS/RPKI watches and threshold alerts with observation timestamps, on-demand RIB snapshots, events and ASN prefix periods. [Provider guide](docs/routing-providers.md) |
| 11 | Streaming telemetry | Planned | ROADMAP, exploring |
| 12 | Service and application monitoring | In progress | HTTP status/keyword, TLS expiry, DNS answers, NTP offset done; no multi-step transactions or protocol-specific checks |
| 13 | Server and infrastructure monitoring | Planned | – |
| 14 | Network discovery and asset inventory | Partial | Tenant inventory and CIDR reconciliation of successful configured ICMP monitors, SNMP management addresses and IP-MIB interface observations; timestamps and duplicate address evidence retained |
| 15 | Interactive topology | Partial | Searchable, pannable LLDP/CDP map, source timestamps, same-poll CDP interface telemetry and device incident counts; see [topology](docs/topology.md) |
| 16 | Distributed monitoring (agents) | Planned | Design in docs/agent-deployment.md |
| 17 | High availability and disaster recovery | In progress | HA Planned (single node). Backup/restore Validated by drill (`scripts/dr-drill.sh`, TEST_REPORT.md) |
| 18 | NOC command centre | In progress | Overview, live SSE updates, incident board and full-screen wallboard implemented; no custom dashboards. Exercised in Chromium at desktop and mobile widths |
| 19 | Alerting and incident management | Tested | `TestLifecycleHysteresisDedupRecovery`, `TestMaintenanceAndDependencySuppress`, `TestIncidentDedupAndLifecycle`, `TestWebhookSigned`, `TestChatFormatsAndRetry` |
| 20 | Intelligent analytics | In progress | EWMA anomaly score (`anomaly_z`) only |
| 21 | SLA, SLO and reporting | Tested | `TestSLAHasNoFakeUptime`, `TestCSVFormulaSafety`; SLA benchmark 0.54 ms. No SLO error budgets yet |
| 22 | Enterprise automation | Planned | – |
| 23 | Identity and access: local auth, MFA, RBAC, tokens, sessions | Tested | `TestRBAC`, `TestAPITokenScopes`, `TestMFAFlow`, `TestTOTPRFC6238`, `TestPasswordChangeRevokesOtherSessions` |
| 23 | SSO (OIDC/SAML), SCIM | Planned | – |
| 24 | Multi-tenancy and isolation | Tested | `TestTenantIsolation` (store and API), `TestTenantPartitioning`, `TestTenantTargetScope` (per-tenant target scopes, off by default) |
| 25 | Cybersecurity controls | Validated | API security tests (TEST_REPORT.md), embedded-IPv4 SSRF checks, per-tenant target scopes, gosec 0, npm audit 0, CodeQL, secret scan clean, container hardening checked on a running container |
| 26 | Storage, retention, governance | Tested | `TestRollupsAndRetention`, `TestMigrationsIdempotent`; retention via env only |
| 27 | Performance and scalability | Validated | BENCHMARK_REPORT.md: load test, 30-minute soak and micro-benchmarks; write retry and failure isolation tested. Horizontal scaling Planned |
| 28 | Platform self-observability | Validated | `/metrics`, `/healthz`, `/readyz`, System page; `TestMetricsTokenProtects`; values read during the load test |
| 29 | API and extensibility | Tested | OpenAPI generated from the route table, `TestOpenAPICoversRoutes`. No plugin system yet |
| 30 | Premium product design, no template look | Implemented | Custom React UI and brand; desktop and mobile Chromium navigation tested |
| 31 | Required application modules, no fake navigation | Implemented | Every page in the navigation is backed by a working API; unbuilt modules aren't in the navigation. Exercised in Chromium at desktop and mobile widths |
| 32 | Enterprise deployment: Docker Compose | Validated | Container smoke test: both services healthy |
| 32 | Kubernetes / Helm | Validated | Chart lint, deterministic rendering, both Linux privilege profiles, authenticated metrics and PVC persistence across a pod restart passed on kind. See the Phase A record |
| 33 | Isolated, labelled demo | Validated | Demo in container: labelled, local lab on loopback, 7 up / 1 degraded by design; `TestLabAndSeed` |
| 34 | Automated testing | Tested | Local Go race suite, frontend and Playwright tests, contrast, migration and restore. Platform and cluster evidence is tracked per branch |
| 35 | Adversarial engineering review | Implemented | docs/threat-model.md (STRIDE), SECURITY_REPORT.md. No external pen test |
| 36 | Branding assets | Implemented | `.github/assets/brand/` incl. 1280×640 social preview, BRAND.md |
| 37 | Actual animated GIF demonstrations | Validated | Browser-recorded wallboard in .github/assets/screenshots and the separately labelled historical API-data rendering in .github/assets/demo |
| 38 | README | Implemented | Links to the browser recording, desktop/mobile screenshots, branch checks and limitations |
| 39 | Launch kit | Implemented | `marketing/`, 11 files, drafts only, nothing posted |
| 40 | Documentation, licence audit, templates | Implemented | Root docs, 14 docs/ pages, THIRD_PARTY_LICENSES.md, issue and PR templates |
| 41 | DevSecOps and CI/CD | In progress | Release and CodeQL runs on earlier revisions are historical. The new branch adds browser, platform and kind jobs |
| 42 | GitHub publication | In progress | v0.1.0 is published. Development branch and prerelease require new checks and review |
| 43 | Quality gates A–T | In progress | RELEASE_CHECKLIST.md |
| 44 | Persistent state files | Implemented | These ten files |
| 45 | Final deliverables | In progress | See RELEASE_CHECKLIST.md |
| 46 | Absolute execution directive | In progress | Honest status reporting throughout |
