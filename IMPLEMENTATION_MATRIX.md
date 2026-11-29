# Implementation matrix

Every section of the product plan ([docs/DIRECTIVE.md](docs/DIRECTIVE.md)) with its status on 2026-11-29. No
requirement has been removed; unbuilt ones stay listed as Planned or Blocked.

**Status meanings**

- **Planned:** not started.
- **In progress:** partly built; the notes say which part.
- **Implemented:** code exists, without dedicated automated tests.
- **Tested:** covered by automated tests that pass.
- **Validated:** tested, and also checked end to end on a running instance (container smoke test, load test, restore
  drill or manual API run), with the evidence named.
- **Blocked:** can't be done in the current environment; the reason is given.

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
| 08 | SNMP enterprise monitoring | Planned | ROADMAP 0.3 |
| 09 | Flow analytics | Planned | ROADMAP |
| 10 | BGP and routing intelligence | Planned | Only MTR route changes and ASN owners exist |
| 11 | Streaming telemetry | Planned | ROADMAP, exploring |
| 12 | Service and application monitoring | In progress | HTTP status/keyword, TLS expiry, DNS answers, NTP offset done; no multi-step transactions or protocol-specific checks |
| 13 | Server and infrastructure monitoring | Planned | – |
| 14 | Network discovery and asset inventory | Planned | – |
| 15 | Interactive topology | Planned | – |
| 16 | Distributed monitoring (agents) | Planned | Design in docs/agent-deployment.md |
| 17 | High availability and disaster recovery | In progress | HA Planned (single node). Backup/restore Validated by drill (`scripts/dr-drill.sh`, TEST_REPORT.md) |
| 18 | NOC command centre | In progress | Overview, live SSE updates, incident board and full-screen wallboard implemented; no custom dashboards. Not browser-validated |
| 19 | Alerting and incident management | Tested | `TestLifecycleHysteresisDedupRecovery`, `TestMaintenanceAndDependencySuppress`, `TestIncidentDedupAndLifecycle`, `TestWebhookSigned`, `TestChatFormatsAndRetry` |
| 20 | Intelligent analytics | In progress | EWMA anomaly score (`anomaly_z`) only |
| 21 | SLA, SLO and reporting | Tested | `TestSLAHasNoFakeUptime`, `TestCSVFormulaSafety`; SLA benchmark 0.58 ms. No SLO error budgets yet |
| 22 | Enterprise automation | Planned | – |
| 23 | Identity and access: local auth, MFA, RBAC, tokens, sessions | Tested | `TestRBAC`, `TestAPITokenScopes`, `TestMFAFlow`, `TestTOTPRFC6238`, `TestPasswordChangeRevokesOtherSessions` |
| 23 | SSO (OIDC/SAML), SCIM | Planned | – |
| 24 | Multi-tenancy and isolation | Tested | `TestTenantIsolation` (store and API), `TestTenantPartitioning` |
| 25 | Cybersecurity controls | Validated | API security tests (TEST_REPORT.md), gosec 0, npm audit 0, secret scan clean, container hardening checked on a running container |
| 26 | Storage, retention, governance | Tested | `TestRollupsAndRetention`, `TestMigrationsIdempotent`; retention via env only |
| 27 | Performance and scalability | Validated | BENCHMARK_REPORT.md: load test and micro-benchmarks. Horizontal scaling Planned |
| 28 | Platform self-observability | Validated | `/metrics`, `/healthz`, `/readyz`, System page; `TestMetricsTokenProtects`; values read during the load test |
| 29 | API and extensibility | Tested | OpenAPI generated from the route table, `TestOpenAPICoversRoutes`. No plugin system yet |
| 30 | Premium product design, no template look | Implemented | Custom React UI and brand; **not browser-validated** (Gate J blocked) |
| 31 | Required application modules, no fake navigation | Implemented | Every page in the navigation is backed by a working API; unbuilt modules aren't in the navigation. Not browser-validated |
| 32 | Enterprise deployment: Docker Compose | Validated | Container smoke test: both services healthy |
| 32 | Kubernetes / Helm | Planned | Guidance only, docs/kubernetes.md |
| 33 | Isolated, labelled demo | Validated | Demo in container: labelled, local lab on loopback, 7 up / 1 degraded by design; `TestLabAndSeed` |
| 34 | Automated testing | In progress | 79 Go test functions (race detector), 8 frontend unit tests, benchmarks. No browser E2E (blocked) |
| 35 | Adversarial engineering review | Implemented | docs/threat-model.md (STRIDE), SECURITY_REPORT.md. No external pen test |
| 36 | Branding assets | Implemented | `.github/assets/brand/` incl. 1280×640 social preview, BRAND.md |
| 37 | Actual animated GIF demonstrations | Partial | `.github/assets/demo/demo.gif` and `demo.mp4`: a real 170 s recording of the demo (planned outage, incident, recovery, MTR) drawn from API data by `tools/demo-render`, labelled as not a UI screenshot. Recording the web UI itself is blocked: no browser available |
| 38 | README | Implemented | Structure per §38; hero GIF and screenshots marked as not recorded |
| 39 | Launch kit | Implemented | `marketing/`, 11 files, drafts only, nothing posted |
| 40 | Documentation, licence audit, templates | Implemented | Root docs, 14 docs/ pages, THIRD_PARTY_LICENSES.md, issue and PR templates |
| 41 | DevSecOps and CI/CD | Implemented | ci.yml, codeql.yml, release.yml, Dependabot, pinned actions. **CI hasn't run on GitHub yet** (no repository) |
| 42 | Automated GitHub publication | Blocked | Waits for the owner's approval; no repository created |
| 43 | Quality gates A–T | In progress | RELEASE_CHECKLIST.md |
| 44 | Persistent state files | Implemented | These ten files |
| 45 | Final deliverables | In progress | See RELEASE_CHECKLIST.md |
| 46 | Absolute execution directive | In progress | Honest status reporting throughout |
