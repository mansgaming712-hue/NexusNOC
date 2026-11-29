# Defect register

Every defect found while building and verifying 0.1.0, with what was done. Open items stay open until fixed and
re-tested.

| ID | Found by | Severity | Description | Status |
|---|---|---|---|---|
| D-001 | Typecheck | Low | `App.tsx`: an effect returned the unsubscribe call's boolean instead of a cleanup function | Fixed; typecheck clean |
| D-002 | Typecheck | Low | `lib/live.ts`: a possibly undefined timestamp was used without a check | Fixed; typecheck clean |
| D-003 | Diff review | **High** | While adding gosec annotations, the login cookie's `Path`, `HttpOnly` and `Secure` fields were accidentally commented out | Fixed before commit; `TestSessionCookieFlags`, session, login and MFA tests pass |
| D-004 | `npm audit` | Medium (dev only) | Critical and moderate advisories in Vitest and its worker pool | Fixed by upgrading to Vitest 5.1.2; `npm audit` 0 |
| D-005 | Benchmark | Low (test only) | Store benchmark hit a foreign-key failure because it inserted samples for monitors that didn't exist | Fixed in the benchmark |
| D-006 | Benchmark | Low (test only) | API benchmarks were rate-limited (429) by the per-client limit | Benchmark raises its own limit |
| D-007 | Documentation review | Medium | An invalid `NEXUSNOC_TRUSTED_PROXIES` entry was skipped silently and an invalid `NEXUSNOC_LOG_LEVEL` fell back to info, so a typo could leave client addresses wrong without warning | Fixed: both now stop the server at start; `TestLoadRejects` extended |
| D-008 | Documentation review | Low (docs) | First drafts of the docs overstated a few things (CI platforms, scheduler offset being random, webhook signature format, absence of a wallboard) | Fixed in the docs before commit |
| D-009 | Container build | Environment | The Alpine package CDN was unreachable from the build environment | Final image redesigned without a package step (DECISIONS.md D-007); image builds and runs |
| D-010 | govulncheck (CI) | **High** | Builds with Go 1.26.0 included standard library flaws reachable from the probes (certificate verification, URL parsing) | Fixed: `go.mod` requires Go 1.26.11; CI govulncheck passes. The Docker builder image was already 1.26.11 |
| D-011 | Production-readiness audit | **High** | The sample writer counted a failed batch and threw it away, so a locked or full database for a few seconds left a permanent gap in every graph and SLA | Fixed: failed samples are kept (up to 10,000) and retried with backoff from 1 s to 30 s; `TestWriterRetriesAfterOutage`, `TestWriterBackoff`, `TestWriterBufferBounded`, `TestWriterShutdown` |
| D-012 | Production-readiness audit | Medium | `/readyz` only pinged SQLite, which succeeds while writes fail, so a load balancer or orchestrator kept sending traffic to an instance that was losing data | Fixed: 503 after 30 s of failing writes; `TestReadyzReportsFailingWrites` |
| D-013 | Production-readiness audit | **High** (security) | The destination policy checked IPv6 addresses only as IPv6, so on a network with a NAT64 gateway `64:ff9b::a9fe:a9fe` (or the 6to4 form) could reach the cloud metadata service | Fixed: embedded IPv4 addresses must pass the deny rules too; `TestEmbeddedIPv4` |
| D-014 | Production-readiness audit | Medium (security) | On a shared server every tenant could probe every address the server-wide policy allowed, including the operator's own private ranges | Fixed as an option: super admins can set per-tenant target scopes (`PUT /api/v1/tenants/{id}/targets`); `TestTenantTargetScope`, `TestRestrictScope`, `TestTenantScopeAtProbeTime`. Off by default, see O-006 |
| D-015 | Contrast check | Medium (accessibility) | Light-theme tertiary text (3.7 to 4.4:1), the up and warning pills (4.4:1), the idle colour (3.3:1) and dark-theme tertiary text on raised surfaces (4.1:1) were below WCAG AA | Fixed by adjusting five tokens; `tools/contrast/check.py` passes and runs in CI |
| D-016 | Documentation review | Medium (docs) | `docs/configuration.md` showed policy settings such as `NEXUSNOC_ALLOW_CIDRS` in a `.env` file, but Compose only used `.env` for substitution and never passed those settings to the container | Fixed: the `nexusnoc` service reads an optional `.env` (`env_file`), and `.env.example` lists every setting |
| D-017 | Clean-install test | Low (docs) | The new tenant-scope example in `docs/configuration.md` used an API token, but tokens can't carry `tenants:manage` (by design), so it returned 401 | Fixed: the example signs in and uses the session's CSRF token; run as written in the clean install, scope stored and enforced |

## Open

| ID | Severity | Description | Plan |
|---|---|---|---|
| O-001 | Medium | No browser end-to-end tests; UI behaviour in real browsers unverified | Playwright suite in 0.2 (needs an environment with a browser) |
| O-002 | Low | No screenshots of the web UI (the README GIF is drawn from real demo API data, not the UI) | Record the UI from the labelled demo once a browser is available |
| O-004 | Low | `/metrics` is open when no metrics token is set | Documented; consider requiring a token by default in 0.2 |
| O-005 | Info | Cross-compiled macOS, Windows and arm64 binaries untested | Add CI runners or community testing |
| O-006 | Low | Per-tenant target scopes are off by default: until a super admin sets one, a tenant can probe anything the server-wide policy allows | Documented in docs/configuration.md; set `NEXUSNOC_ALLOW_CIDRS` and tenant scopes on shared servers |
| O-007 | Low | 22 of 24 tables in the UI aren't in the horizontally scrolling wrapper; on narrow screens they may widen the page. Not checked in a browser | Good first issue 2 (docs/good-first-issues.md) |
