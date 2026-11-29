# Production-readiness audit

Audit of NexusNOC before the v0.1.0 alpha, done on 2026-11-29 by reading the whole repository, re-running every test
and measurement, and adding tests where a claim had none. It is a self-review by the maintainers, not an independent
assessment. Security findings are detailed in [SECURITY_REPORT.md](SECURITY_REPORT.md), test results in
[TEST_REPORT.md](TEST_REPORT.md), measurements in [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md), and every defect in
[DEFECT_REGISTER.md](DEFECT_REGISTER.md).

## Scope

| Part | Size |
|---|---|
| Go backend (`cmd`, `internal`, `tools`), without tests | 9,450 lines, 18 internal packages |
| Go tests | 3,016 lines, 92 test functions, 5 benchmarks |
| Web UI (`web/src`, TypeScript and React) | 5,050 lines, 8 unit tests |
| Direct Go dependencies | 4: `miekg/dns`, `x/crypto`, `x/net`, `modernc.org/sqlite` (pure Go, no cgo) |

## Findings by area

| Area | What was checked | Result |
|---|---|---|
| Goroutines and leaks | Every `go` statement has an owner that stops it on shutdown; goroutine count over a 30-minute soak | Flat at about 1,029 for 1,008 monitor loops (one loop per check plus a fixed set of service goroutines); no growth |
| Timeouts | HTTP server, every probe kind, outbound notifications, the database | Server: header 10 s, read 30 s, idle 120 s, 64 KB headers (no write timeout because of the live event stream). Probes bounded by the check's timeout, now tested against services that accept and never answer (`TestProbesTimeOutOnHungServices`) |
| Retries and backoff | Notifications, sample writes | Notifications already retried with exponential backoff. **Sample writes didn't retry (D-011)**: a failed batch was dropped. Now kept and retried from 1 s to 30 s, oldest dropped first past 10,000 |
| Rate limiting | Login, MFA, API, alert notifications | Per-IP login limit, lockout, per-client API limit, per-tenant notification limit, all tested |
| Input validation | JSON bodies, monitor fields, configuration | Strict JSON (unknown fields refused, 1 MiB limit), interval, timeout and target checks; invalid configuration stops the server at start |
| Health and readiness | `/healthz`, `/readyz` | **`/readyz` stayed ready while writes failed (D-012).** Now 503 after 30 s of failing writes |
| Migrations | Idempotency, upgrade from the last pushed commit | `TestMigrationsIdempotent`; `scripts/upgrade-test.sh` upgraded a real data directory from f27ca75: data kept, integrity ok |
| Failure isolation | Hung targets, slow subscribers, worker pool | Bounded pool; checks against hung services don't delay others (`TestHungMonitorsDoNotStarveOthers`); slow live-event subscribers are dropped, not waited on |
| Graceful shutdown | SIGTERM under load | `scripts/shutdown-test.sh`: exits 0 in 0.05 s, final write flushed, database integrity ok |
| Configuration safety | Secrets, defaults, `.env` | Secrets only from environment or `*_FILE`; key generated with mode 0600 if absent. **The Compose file didn't pass `.env` to the container (D-016)**, so documented policy settings had no effect; fixed and checked in a clean install |
| SSRF and target authorisation | Destination policy at save, resolve and connect time | **IPv4 embedded in IPv6 bypassed the deny rules (D-013, high).** Fixed. **Tenants could probe each other's ranges on a shared server (D-014).** Per-tenant scopes added, off by default |
| Accessibility | Colour contrast of every token pair | **Five tokens below WCAG AA (D-015).** Fixed; checked in CI. Not checked with a screen reader |

## What couldn't be audited here

- The UI in a real browser (no browser in the environment): layout, keyboard use, narrow screens.
- Real networks with real loss, real notification services, other operating systems and architectures.
- govulncheck locally (its database is blocked here); it runs in CI.

## Conclusion

The audit found two high-severity problems (lost samples during database trouble, and an SSRF bypass through NAT64)
and four medium ones. All six are fixed with tests. Nothing found is left open except what is listed under "Open" in
the defect register, all low or informational. The recommendation for the release is in
[RELEASE_READINESS.md](RELEASE_READINESS.md).
