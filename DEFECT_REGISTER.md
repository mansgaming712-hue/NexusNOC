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

## Open

| ID | Severity | Description | Plan |
|---|---|---|---|
| O-001 | Medium | No browser end-to-end tests; UI behaviour in real browsers unverified | Playwright suite in 0.2 (needs an environment with a browser) |
| O-002 | Low | No screenshots of the web UI (the README GIF is drawn from real demo API data, not the UI) | Record the UI from the labelled demo once a browser is available |
| O-004 | Low | `/metrics` is open when no metrics token is set | Documented; consider requiring a token by default in 0.2 |
| O-005 | Info | Cross-compiled macOS, Windows and arm64 binaries untested | Add CI runners or community testing |
