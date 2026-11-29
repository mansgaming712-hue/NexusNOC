# Tasks

## Done (0.1.0)

- [x] Probes: ICMP v4/v6, TCP, HTTP(S), TLS, DNS, NTP, with destination policy
- [x] Statistics from measured samples only
- [x] Continuous MTR with ECMP, route changes, loss attribution, ASN lookup
- [x] Scheduler with bounded workers and missed-tick accounting
- [x] Store: SQLite WAL, migrations, batched writes, rollups, retention
- [x] Alert engine, incidents, maintenance, dependencies, notifications with retries
- [x] SLA and ISP reports, CSV export
- [x] Auth: Argon2id, TOTP, recovery codes, sessions, lockout, CSRF, RBAC, scoped tokens, audit log
- [x] Multi-tenancy with isolation tests
- [x] REST API, OpenAPI from the route table, SSE, Prometheus metrics, health checks
- [x] React UI with wallboard, embedded with strict CSP
- [x] Labelled demo mode with a local lab
- [x] Hardened container, Compose, CI, CodeQL, Dependabot, release script, SBOM
- [x] gosec, npm audit and secret scan clean
- [x] Load test and micro-benchmarks
- [x] Backup and restore drill
- [x] Docs, licence audit, templates, brand assets, launch kit drafts, state files
- [x] Production-readiness audit (AUDIT_REPORT.md): write retry, readiness, NAT64 SSRF fix, tenant target scopes,
      timeout and isolation tests, contrast fix, `.env` in Compose
- [x] Shutdown, upgrade, 30-minute soak and clean-install tests
- [x] Local release candidate build (RELEASE_READINESS.md)

## Waiting for the owner

- [x] Approve creating the public repository and pushing
- [ ] Approve and create the v0.1.0 release on the GitHub Releases page (RELEASE_READINESS.md)
- [ ] Decide on Dependabot pull request #2 (actions/upload-artifact 6.0.0 to 7.0.2; its CI passed)
- [ ] Set repository topics and the social preview image in GitHub settings (no API access from the build environment)

## Blocked in this environment

- [ ] Browser end-to-end tests (Gate J)
- [ ] Screenshots of the web UI (Gate Q; the demo GIF and MP4 are drawn from API data)
- [x] govulncheck: runs in CI, passes after requiring Go 1.26.11

## Next (0.2)

- [ ] Playwright E2E suite
- [ ] Record web UI screenshots
- [ ] Kubernetes manifests and Helm chart, tested on kind
- [ ] Public status pages
- [ ] Require a metrics token by default (O-004)

## Later

- [ ] SNMP (§8), distributed agents (§16), discovery and topology (§14, §15), flows (§9), SSO (§23), BGP (§10),
      telemetry (§11), HA (§17), automation (§22), server monitoring (§13)
