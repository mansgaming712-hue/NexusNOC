# Test report

Run on 2026-11-29 in a Linux amd64 sandbox (4 cores), Go 1.26.0 toolchain (go.mod now requires 1.26.11; tests re-run on 1.26.11 pass), Node.js 22. Tests ran as root, so the
raw-socket ICMP and MTR tests ran fully instead of skipping.

## Summary

| Suite | Command | Result |
|---|---|---|
| Go formatting | `gofmt -l cmd internal tools web` | Clean |
| Go static checks | `go vet ./...` | Clean |
| Go unit and integration tests | `go test -race -count=1 ./...` | **79 tests, 79 passed, 0 failed, 0 skipped**, 15 packages, race detector on |
| Frontend types | `npm run typecheck` | Clean |
| Frontend unit tests | `npm test` (Vitest) | **8 passed** in 2 files |
| Frontend build | `npm run build` | OK: JS 304 KB (90 KB gzip), CSS 21 KB |
| Browser end-to-end | – | **Not run: blocked** (no browser available; installing one was not permitted) |

No test reaches the internet. Network tests use loopback servers, fake resolvers and an in-process ICMP lab.

## Coverage by area

| Area | Tests |
|---|---|
| Probes | `TestTCPOpenAndRefused`, `TestHTTP`, `TestTLSValidExpiredMismatch`, `TestDNS`, `TestNTP`, `TestICMPLoopback`, `TestValidHost`, `TestNewRequiresPolicy`, `TestPolicyBlocksLoopbackByDefault`, `TestCleanError`, `TestRoundTrip` |
| Statistics | `TestSummarizeEmpty`, `TestSummarizeAllLost`, `TestSummarizeValues`, `TestPercentileNearestRank`, `TestRing` |
| MTR | `TestSilentHopAndECMPAndRouteChange`, `TestRateLimitedIntermediateHop`, `TestForwardingLossPropagates`, `TestEnrichment`, `TestInnerEcho`, `TestICMPTracerLoopback`, `TestMTRRunner`, `TestMTRDeniedTarget` |
| Scheduler | `TestSchedulerEndToEnd`, `TestStatus` |
| Destination policy | `TestDefaults`, `TestMetadataNeverAllowed`, `TestAllowList`, `TestDenyList`, `TestControl`, `TestBadConfig` |
| Alerting | `TestValueNoFakeData`, `TestLifecycleHysteresisDedupRecovery`, `TestMaintenanceAndDependencySuppress`, `TestTenantRateLimit` |
| Notifications | `TestWebhookSigned`, `TestChatFormatsAndRetry`, `TestPolicyBlocksMetadataWebhook`, `TestNoRedirects` |
| Store | `TestMigrationsIdempotent`, `TestTenantIsolation`, `TestIncidentDedupAndLifecycle`, `TestRollupsAndRetention`, `TestMaintenanceAndRecovery` |
| Auth primitives | `TestPasswordHash`, `TestPasswordPolicy`, `TestTOTPRFC6238`, `TestRecoveryCodesAndTokens`, `TestRBAC` |
| API security | `TestSetupOnlyOnce`, `TestLoginLockoutAndGenericErrors`, `TestLoginRateLimitPerIP`, `TestAPIRateLimitPerClient`, `TestCSRFAndOrigin`, `TestUnauthenticatedRefused`, `TestSecurityHeaders`, `TestSessionCookieFlags`, `TestStrictJSON`, `TestTenantIsolation`, `TestRBAC`, `TestAPITokenScopes`, `TestMFAFlow`, `TestPasswordChangeRevokesOtherSessions`, `TestMonitorValidationAndSSRF`, `TestMetricsTokenProtects`, `TestAuditTrail` |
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

## Not covered

- Browser end-to-end flows and visual checks (Gate J): blocked.
- macOS, Windows and arm64 binaries: cross-compiled only.
- Real external services for notifications (Slack, Teams, Telegram, SMTP providers): tested against local fakes only.
- Real ISP paths for MTR: tested against simulated paths and loopback only.
- CI on GitHub: the workflows exist but haven't run, because no repository exists yet.
