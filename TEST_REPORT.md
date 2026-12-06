# Test report

## Development branch verification on 2026-12-02

The macOS arm64 run passed 103 Go test functions under the race detector. The raw ICMP loopback test skipped for missing socket permission. Eight Vitest tests passed. Chromium passed all six navigation, keyboard and publishing scenarios across two viewports and the desktop recording test. The duplicate mobile recording is intentionally skipped. Cold recovery from both a fresh database and v0.1 passed with schema 5. The remainder of this document records the earlier v0.1 Linux run. [Commands and outstanding gates](docs/phase-a-verification.md)

Run on 2026-11-29 in a Linux amd64 sandbox (Intel Xeon 2.1 GHz, 4 cores, 16 GB RAM), Go 1.26.11, Node.js 22. Tests
ran as root, so the raw-socket ICMP and MTR tests ran fully instead of skipping. CI runs the same suite on Linux, macOS
and Windows.

## Summary

| Suite | Command | Result |
|---|---|---|
| Go formatting | `gofmt -l cmd internal tools web` | Clean |
| Go static checks | `go vet ./...` | Clean |
| Go unit and integration tests | `go test -race -count=1 ./...` | **92 tests, 92 passed, 0 failed, 0 skipped**, 15 packages, race detector on |
| Frontend types | `npm run typecheck` | Clean |
| Frontend unit tests | `npm test` (Vitest) | **8 passed** in 2 files |
| Frontend build | `npm run build` | OK: JS 304 KB (90 KB gzip), CSS 21 KB |
| UI contrast | `python3 tools/contrast/check.py web/src/styles.css` | 0 failures against WCAG AA, both themes |
| Browser end-to-end | – | **Not run: blocked** (no browser available; installing one was not permitted) |

No test reaches the internet. Network tests use loopback servers, fake resolvers and an in-process ICMP lab.

## Coverage by area

| Area | Tests |
|---|---|
| Probes | `TestTCPOpenAndRefused`, `TestHTTP`, `TestTLSValidExpiredMismatch`, `TestDNS`, `TestNTP`, `TestICMPLoopback`, `TestValidHost`, `TestNewRequiresPolicy`, `TestPolicyBlocksLoopbackByDefault`, `TestCleanError`, `TestRoundTrip` |
| Statistics | `TestSummarizeEmpty`, `TestSummarizeAllLost`, `TestSummarizeValues`, `TestPercentileNearestRank`, `TestRing` |
| MTR | `TestSilentHopAndECMPAndRouteChange`, `TestRateLimitedIntermediateHop`, `TestForwardingLossPropagates`, `TestEnrichment`, `TestInnerEcho`, `TestICMPTracerLoopback`, `TestMTRRunner`, `TestMTRDeniedTarget` |
| Scheduler | `TestSchedulerEndToEnd`, `TestStatus`, `TestTenantScopeAtProbeTime` |
| Failure handling | `TestWriterRetriesAfterOutage`, `TestWriterBackoff`, `TestWriterBufferBounded`, `TestWriterShutdown`, `TestHungMonitorsDoNotStarveOthers`, `TestProbesTimeOutOnHungServices`, `TestProbeStopsOnCancel`, `TestReadyzReportsFailingWrites` |
| Destination policy | `TestDefaults`, `TestMetadataNeverAllowed`, `TestAllowList`, `TestDenyList`, `TestControl`, `TestBadConfig`, `TestEmbeddedIPv4`, `TestRestrictScope`, `TestRegistry` |
| Alerting | `TestValueNoFakeData`, `TestLifecycleHysteresisDedupRecovery`, `TestMaintenanceAndDependencySuppress`, `TestTenantRateLimit` |
| Notifications | `TestWebhookSigned`, `TestChatFormatsAndRetry`, `TestPolicyBlocksMetadataWebhook`, `TestNoRedirects` |
| Store | `TestMigrationsIdempotent`, `TestTenantIsolation`, `TestIncidentDedupAndLifecycle`, `TestRollupsAndRetention`, `TestMaintenanceAndRecovery` |
| Auth primitives | `TestPasswordHash`, `TestPasswordPolicy`, `TestTOTPRFC6238`, `TestRecoveryCodesAndTokens`, `TestRBAC` |
| API security | `TestSetupOnlyOnce`, `TestLoginLockoutAndGenericErrors`, `TestLoginRateLimitPerIP`, `TestAPIRateLimitPerClient`, `TestCSRFAndOrigin`, `TestUnauthenticatedRefused`, `TestSecurityHeaders`, `TestSessionCookieFlags`, `TestStrictJSON`, `TestTenantIsolation`, `TestRBAC`, `TestAPITokenScopes`, `TestMFAFlow`, `TestPasswordChangeRevokesOtherSessions`, `TestMonitorValidationAndSSRF`, `TestMetricsTokenProtects`, `TestAuditTrail`, `TestTenantTargetScope` |
| API data | `TestSLAHasNoFakeUptime`, `TestCSVFormulaSafety`, `TestOpenAPICoversRoutes` |
| Config, secrets, hub, demo, enrichment | `TestLoadAndSecret`, `TestLoadRejects`, `TestRoundTrip` (secret box), `TestTenantPartitioning`, `TestSlowSubscriberDrops`, `TestLabAndSeed`, `TestOriginQuery`, `TestParse`, `TestLookupSkipsPrivateAndCaches` |
| Frontend | `format.test.ts`, `router.test.ts` |

## End-to-end checks on a running instance

| Check | How | Result |
|---|---|---|
| Container deployment | `docker compose up` (normal and demo profiles) from the built image | Both services healthy; first-run setup reported as needed on the real instance |
| Demo | Demo service in the container | 8 demo monitors (7 up, 1 degraded by design), MTR running with 18 rounds, capabilities `raw_icmp`, `mtr`, `asn_lookup` all true |
| Container hardening | `touch /x` inside the container; `find / -perm -4000 -o -perm -2000` | Read-only root refused the write; `/data` mode 700 owned by 10001; 0 setuid/setgid files |
| HTTP surface | `curl` against the built UI | CSP and `X-Frame-Options: DENY` present, assets immutable-cached, SPA fallback `no-cache`, unknown `/api` paths return JSON 404 |
| Backup and restore | `scripts/dr-drill.sh` | Setup, site creation, stop, archive, restore into a fresh volume, restart: login worked, site present, `secret.key` identical (SHA-256) |
| Load | `scripts/load-test.sh 1000 10 90` | See BENCHMARK_REPORT.md: 0 missed ticks, 0 dropped writes |
| Soak | `scripts/soak-test.sh 1000 10 30` | 30 minutes, 185,952 probes: 0 missed ticks, 0 dropped writes, flat memory and goroutines, exit 0, `integrity_check` ok |
| Graceful shutdown | `scripts/shutdown-test.sh` | SIGTERM under load: exit 0 in 0.05 s, `integrity_check` ok, no loss logged |
| Upgrade | `scripts/upgrade-test.sh f27ca75` | Data directory from the previously pushed commit: migrations 1 to 3 applied, monitor and site kept, `/readyz` 200, `integrity_check` ok |
| Clean install | Fresh clone, `docker compose up` (image 55.5 MB, built in 53 s) | `/readyz` 200; setup needed, then refused a second time (409); a `.env` with `NEXUSNOC_ALLOW_CIDRS=10.0.0.0/8` reached the container and refused 192.168.1.1 (400) while allowing 10.20.0.1 (201); the tenant-scope commands from docs/configuration.md, run as written, stored the scope and refused an out-of-scope check (400); audit log has `tenant.targets`; 0 warning or error log lines; demo profile: password in the logs, login, 8 demo monitors, `demo` flag set |
| Backup and restore, again | `scripts/dr-drill.sh` on the new image | Login, site and `secret.key` intact after restore into a fresh volume |
| Release candidate | `make release VERSION=0.1.0` | 5 archives, SBOM and SHA256SUMS; checksums verify; the Linux amd64 binary reports `0.1.0 (0c4bddc)`, starts and serves the UI; no key or token patterns in any archive |

## Not covered

- Browser end-to-end flows and visual checks (Gate J): blocked.
- macOS, Windows and arm64 binaries: cross-compiled only.
- Real external services for notifications (Slack, Teams, Telegram, SMTP providers): tested against local fakes only.
- Real ISP paths for MTR: tested against simulated paths and loopback only.
- The release workflow on GitHub: it runs only when a release is published.
- Database interruption was tested with a fake writer that fails on purpose, not by corrupting or filling a real disk.
