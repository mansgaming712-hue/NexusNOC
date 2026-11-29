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

## Summary for 0.1.0

**Implemented and tested:** ICMP, TCP, HTTP(S), TLS, DNS and NTP checks; loss, latency, jitter and percentiles from
measured replies only; continuous MTR with ECMP, route changes and ASN owners; alert rules with hysteresis,
maintenance and dependencies; incidents; webhook, Slack, Discord, Teams, Telegram and email notifications; SLA and ISP
evidence reports; local accounts with TOTP, five roles, scoped API tokens, sessions and audit log; multi-tenancy with
optional per-tenant target scopes; destination policy against SSRF; retention and rollups; REST API with OpenAPI, SSE,
Prometheus metrics, health and readiness; backup and restore; hardened container and Compose file; labelled demo.

**Experimental (works, but not checked the way users will meet it):** the web UI (typechecked and unit-tested, never
driven in a browser); release binaries for macOS, Windows and arm64 (cross-compiled, not run); the systemd unit in
docs/installation.md (untested); notifications to real Slack, Teams, Telegram and SMTP services (tested against local
fakes only).

**Planned:** SNMP, remote agents, discovery, topology, SSO, flows, public status pages, Kubernetes manifests, Grafana
dashboard; later BGP, HA with PostgreSQL, streaming telemetry, runbooks. Order and reasons in ROADMAP.md.

**Unsupported in 0.1.0:** more than one server node, built-in TLS (use a reverse proxy), scanning address ranges,
changing device configuration, checks from more than one location.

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
| 30 | Premium product design, no template look | Implemented | Custom React UI and brand; **not browser-validated** (Gate J blocked) |
| 31 | Required application modules, no fake navigation | Implemented | Every page in the navigation is backed by a working API; unbuilt modules aren't in the navigation. Not browser-validated |
| 32 | Enterprise deployment: Docker Compose | Validated | Container smoke test: both services healthy |
| 32 | Kubernetes / Helm | Planned | Guidance only, docs/kubernetes.md |
| 33 | Isolated, labelled demo | Validated | Demo in container: labelled, local lab on loopback, 7 up / 1 degraded by design; `TestLabAndSeed` |
| 34 | Automated testing | In progress | 92 Go test functions (race detector), 8 frontend unit tests, 5 benchmarks, a WCAG contrast check, shutdown, upgrade, soak and restore scripts. No browser E2E (blocked) |
| 35 | Adversarial engineering review | Implemented | docs/threat-model.md (STRIDE), SECURITY_REPORT.md. No external pen test |
| 36 | Branding assets | Implemented | `.github/assets/brand/` incl. 1280×640 social preview, BRAND.md |
| 37 | Actual animated GIF demonstrations | Partial | `.github/assets/demo/demo.gif` and `demo.mp4`: a real 170 s recording of the demo (planned outage, incident, recovery, MTR) drawn from API data by `tools/demo-render`, labelled as not a UI screenshot. Recording the web UI itself is blocked: no browser available |
| 38 | README | Implemented | Structure per §38; demo GIF and MP4 drawn from real demo API data and labelled as such; UI screenshots marked as not recorded |
| 39 | Launch kit | Implemented | `marketing/`, 11 files, drafts only, nothing posted |
| 40 | Documentation, licence audit, templates | Implemented | Root docs, 14 docs/ pages, THIRD_PARTY_LICENSES.md, issue and PR templates |
| 41 | DevSecOps and CI/CD | Validated | ci.yml (Linux, macOS, Windows), codeql.yml, release.yml, Dependabot, pinned actions; CI and CodeQL ran green on GitHub for `main`. The release workflow hasn't run (no release yet) |
| 42 | Automated GitHub publication | In progress | Public repository created by the owner and `main` pushed with their approval. The v0.1.0 release, topics and social preview wait for the owner (RELEASE_READINESS.md) |
| 43 | Quality gates A–T | In progress | RELEASE_CHECKLIST.md |
| 44 | Persistent state files | Implemented | These ten files |
| 45 | Final deliverables | In progress | See RELEASE_CHECKLIST.md |
| 46 | Absolute execution directive | In progress | Honest status reporting throughout |
