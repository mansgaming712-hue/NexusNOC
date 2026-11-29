# Security report

Audit of NexusNOC 0.1.0 by the maintainers on 2026-11-29. This is a self-review with automated tools; **no independent
penetration test has been done.** The threat model is in [docs/threat-model.md](docs/threat-model.md).

## Automated scans

| Tool | Scope | Result |
|---|---|---|
| gosec v2.30.0 | All Go code (40 files, 9,158 lines) | **0 issues.** 16 findings from the first run were fixed or reviewed; 18 suppressions remain, each with a reason (below) |
| `npm audit` | Web UI, including development dependencies | **0 vulnerabilities.** The first run found critical and moderate advisories in the dev-only test runner (Vitest and its pool); fixed by upgrading to Vitest 5.1.2 |
| `scripts/secret-scan.sh` | File names in all history, secret patterns in every commit and the untracked working tree | **Clean.** Verified to catch a planted fake key before use |
| govulncheck v1.10.0 | Go dependencies and call graph | Blocked in the build environment, so it ran in CI. First run: 29 reachable Go 1.26.0 standard library advisories (crypto/x509, net/url, net/http). Fixed by requiring Go 1.26.11 (D-010); second run passes. Advisories in imported modules are not reachable from NexusNOC code |
| CodeQL | Go and TypeScript | Configured in `.github/workflows/codeql.yml`; **hasn't run yet** (no repository) |

## gosec suppressions

| Rule | Where | Reason |
|---|---|---|
| G101 | `store/identity.go` | A SQL column list that contains the word "token", not a credential |
| G115 ×4 | `probe/ntp.go` ×2, `auth/totp.go`, `auth/password.go` | Integer conversions on values bounded by construction (NTP era times, nanoseconds, TOTP step, Argon2 parameters) |
| G117 | `api/resources.go` | A channel config containing a secret is marshalled only to be sealed with AES-GCM immediately |
| G124 ×2 | `api/auth_handlers.go` | Cookie `Secure` comes from configuration (https public URL or `NEXUSNOC_COOKIE_SECURE`), which gosec can't see |
| G202 | `store/monitoring.go` | SQL built from a fixed set of table names, never from input |
| G304 ×2 | `config/config.go`, `tools/sbom` | Reading a file path supplied by the operator (`*_FILE`) or fixed in the repository |
| G402 ×2 | `probe/tlscheck.go`, `probe/http.go` | TLS check verifies the chain manually to report details; HTTP `insecure` is an explicit per-check option shown in results |
| G404 ×2 | `demo/demo.go` | Non-cryptographic randomness for simulated demo latency and failures |
| G505 | `auth/totp.go` | HMAC-SHA1 is required by RFC 6238 and authenticator apps |
| G703 | `api/server.go` | Files served from the embedded filesystem, which rejects `..` and absolute paths |
| G704 | `cmd/nexusnoc/main.go` | The health check requests a fixed loopback URL |

## Manual review

Reviewed against the OWASP API Security Top 10 (2023):

| Risk | Status |
|---|---|
| API1 Broken object-level authorisation | Tenant from principal in every query; 404 across tenants (`TestTenantIsolation`) |
| API2 Broken authentication | Argon2id, lockout, rate limits, TOTP, hashed tokens, session revocation |
| API3 Broken object property-level authorisation | Strict JSON with known fields only; secrets never serialised to responses |
| API4 Unrestricted resource consumption | 1 MiB bodies, per-client rate limits, bounded worker pool and queues, interval and timeout limits |
| API5 Broken function-level authorisation | Permission on every route in one table (`TestRBAC`, `TestOpenAPICoversRoutes`) |
| API6 Unrestricted access to sensitive business flows | Setup only once; login and MFA rate-limited |
| API7 Server-side request forgery | Destination policy at resolve and connect time; metadata hard-denied; no redirects to refused addresses |
| API8 Security misconfiguration | Strict headers and CSP, localhost binding, non-root read-only container, config validated at start |
| API9 Improper inventory management | OpenAPI generated from the live route table |
| API10 Unsafe consumption of APIs | Outbound responses size- and time-limited; webhook bodies signed |

## Issues found and fixed during the audit

See [DEFECT_REGISTER.md](DEFECT_REGISTER.md): the cookie-flag regression caught in review (D-003), the dev-dependency
advisories (D-004), and configuration values that were accepted silently (D-007).

## Known residual risks

Listed in [docs/threat-model.md](docs/threat-model.md#residual-risks): no built-in TLS, `/metrics` open unless a token is
set, ASN lookups disclose public hop addresses by default, the generated key sits next to the database, no SSO, no
external review.
