# Release checklist: 0.1.0

Quality gates from §43 of the plan, with evidence from 2026-11-29. **Pass** means the evidence was produced and checked.
**Partial** means part of the gate passed and the rest is named. **Blocked** means it couldn't be done here.
**Waiting** means it needs the owner's decision.

| Gate | Name | Result | Evidence |
|---|---|---|---|
| A | Architecture validation | Pass | docs/architecture.md, DECISIONS.md (13 records), ARCHITECTURE.md; design exercised by the load test and container runs |
| B | Core backend functionality | Pass | 92 Go tests pass with the race detector (TEST_REPORT.md); demo instance in the container ran 8 monitors and MTR |
| C | Real monitoring accuracy | Pass, with limits | Probes tested against real loopback servers (TCP, HTTP, TLS valid/expired/mismatch, DNS, NTP, ICMP); statistics tested with known values; no-fake-data tests. Not tested against real Internet paths |
| D | Protocol compatibility | Partial | ICMP v4/v6, TCP, HTTP/1.1 and HTTPS, TLS 1.2+, DNS over UDP and TCP, NTP v4, TOTP RFC 6238 vectors. SNMP, flows, BGP: not implemented |
| E | Distributed agent functionality | Blocked | Not implemented (§16 Planned) |
| F | Database integrity | Pass | `TestMigrationsIdempotent`, foreign keys on, `TestRollupsAndRetention`, `TestIncidentDedupAndLifecycle`; backup/restore drill passed |
| G | Authentication and authorisation | Pass | API security tests (TEST_REPORT.md): lockout, rate limits, CSRF, cookies, RBAC, token scopes, MFA, session revocation |
| H | Tenant isolation | Pass | `TestTenantIsolation` in store and API, `TestTenantPartitioning` for live events, `TestTenantTargetScope` for per-tenant target scopes (off by default) |
| I | Frontend integration | Pass, with limits | Typecheck clean, 8 unit tests, production build, UI served by the binary with CSP; every page uses the real API. Not driven in a browser |
| J | Premium UI and browser validation | **Blocked** | No browser in the build environment; installing Playwright's browser wasn't permitted |
| K | Automated testing | Pass, with limits | Go race tests, frontend unit tests, benchmarks, CI workflow. Missing: browser E2E |
| L | Adversarial security audit | Pass, with limits | SECURITY_REPORT.md: gosec 0 issues, npm audit 0, secret scan clean, OWASP API Top 10 review, threat model. govulncheck passes in CI (first run flagged Go 1.26.0 standard library advisories; fixed by requiring 1.26.11); no external pen test |
| M | Reliability and recovery | Pass, with limits | Backup/restore drill passed twice; failed writes retried and reported by `/readyz`; graceful shutdown, upgrade and 30-minute soak tests passed; hung targets don't delay other checks. No HA, no soak longer than 30 minutes |
| N | Performance benchmarking | Pass | BENCHMARK_REPORT.md: 1,000 checks @ 10 s, 0 missed ticks, 89 MB; 30-minute soak with flat memory and 0 dropped writes; micro-benchmarks |
| O | Deployment validation | Pass | Clean install from a fresh clone (image 55.5 MB, user 10001), with `.env` settings reaching the container; `docker compose --profile demo up`: both services healthy; read-only root, `/data` 700 owned by 10001, 0 setuid files; setup needed on the real instance; demo login, capabilities and MTR checked. Built locally with the proxy CA added in a local-only copy of the Dockerfile; the shipped Dockerfile is unchanged and the CA isn't in the image |
| P | Documentation accuracy | Pass | Every claim in README and docs checked against code, tests or measurements; corrections recorded as D-008 |
| Q | Actual GIF demonstrations | Partial | GIF, MP4 and still drawn from real demo measurements (`tools/demo-render`), labelled on every frame as not a UI screenshot. Screenshots of the web UI itself: blocked, same cause as Gate J |
| R | Marketing accuracy | Pass | `marketing/` uses only measured numbers and implemented features, lists what's missing, and comparisons are labelled as from documentation. Nothing posted |
| S | License and secret audit | Pass | THIRD_PARTY_LICENSES.md (all MIT/BSD/ISC/Apache-compatible), Apache-2.0 LICENSE, secret scan clean over all commits and the working tree |
| T | GitHub publication | Waiting | Owner approved 2026-11-29. Pushed to `mansgaming712-hue/NexusNOC`; CI (Go, web, secrets, Docker) and CodeQL green. Pushing a tag from the build environment was refused (403), so the owner creates v0.1.0 from the GitHub Releases page; the release workflow then attaches the archives, SHA256SUMS and SBOM |

## Before tagging v0.1.0

- [x] Owner approves publication
- [x] Create the repository and push; first CI run green (Go, web, secrets, Docker), CodeQL clean, govulncheck clean
- [ ] Record screenshots of the web UI in an environment with a browser (Gates J and Q); the README GIF is drawn from API data
- [x] Re-run `scripts/secret-scan.sh` on the final history
- [x] Build a local release candidate and verify its checksums (RELEASE_READINESS.md)
- [ ] Owner's approval of RELEASE_READINESS.md
- [ ] Owner creates release v0.1.0 in the GitHub UI (marked as pre-release); check the release workflow attached the archives, SHA256SUMS and SBOM
