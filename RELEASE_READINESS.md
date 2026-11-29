# Release readiness: v0.1.0 "Initial Public Alpha"

Prepared on 2026-11-29 for the owner's decision. Nothing has been tagged or released. Every result below was produced
on the date shown; where something couldn't be run, it says so.

## Recommendation: GO, as a pre-release alpha

NexusNOC is ready to publish as v0.1.0 marked **pre-release**, with the limits below stated in the release notes. Every
test passes, the audit's two high and four medium defects are fixed with tests, the load and 30-minute soak tests lost
no data, and a clean install from a fresh clone works as the README says.

It is **not** ready to be called production-ready: the web UI has never been driven in a browser, and nothing has run
on real networks, real notification services, or operating systems other than Linux amd64. Those are the reasons for
"alpha", not hidden problems.

## Verified functionality

| Area | Evidence |
|---|---|
| Checks: ICMP v4/v6, TCP, HTTP(S), TLS, DNS (UDP and TCP), NTP | Probe tests against local servers, including services that accept and never answer |
| Statistics from measured replies only | `TestSummarizeAllLost`, `TestSLAHasNoFakeUptime`, `TestValueNoFakeData` |
| Continuous MTR, ECMP, route changes, ASN owners | `internal/mtr` tests with simulated paths and a loopback ICMP lab |
| Alerting, incidents, maintenance, dependencies, notifications | Alert, store and notify tests (local fakes for Slack, Teams, Telegram, SMTP) |
| Auth, RBAC, MFA, tokens, sessions, audit, CSRF | 18 API security tests |
| Multi-tenancy, per-tenant target scopes | Store and API isolation tests; scopes checked in the clean install |
| Destination policy (SSRF) | Policy tests incl. NAT64 and 6to4; enforced at save, resolve and connect |
| Data safety | Write retry tests; shutdown, upgrade, soak and restore tests on real data directories |
| Deployment | Clean install with Docker Compose from a fresh clone; demo profile; backup and restore drill |
| Release build | Local release candidate: 5 archives, SBOM, SHA256SUMS |

## Commands run and results

| Command | Result |
|---|---|
| `gofmt -l cmd internal tools web`, `go vet ./...` | Clean |
| `go test -race -count=1 ./...` | **92 passed, 0 failed, 0 skipped** (15 packages with tests) |
| `npm run typecheck`, `npm test` | Clean; **8 passed** |
| `python3 tools/contrast/check.py web/src/styles.css` | 0 failures (WCAG AA) |
| `npm audit` | 0 vulnerabilities |
| gosec v2.30.0 | **0 issues** in 41 files, 9,472 lines; 18 reviewed suppressions |
| `scripts/secret-scan.sh` | Clean, 15 commits and the working tree |
| govulncheck v1.10.0 | **Not run here:** vuln.go.dev is blocked by this environment's proxy. It runs in CI on every push and passed on the last pushed commit |
| `scripts/load-test.sh 1000 10 90` | 9,583 probes, 0 missed ticks, 0 dropped writes, 89.2 MB RSS, 12.6 % of one core |
| `scripts/soak-test.sh 1000 10 30` | 185,952 probes in 30 minutes, 0 missed ticks, 0 dropped writes, memory 83 to 100 MB with no trend, goroutines flat, exit 0, integrity ok |
| `scripts/shutdown-test.sh` | Exit 0 in 0.05 s, integrity ok |
| `scripts/upgrade-test.sh f27ca75` | Migrations 1 to 3, data kept, integrity ok |
| Clean install (fresh clone, `docker compose up`) | Setup, `.env` reaching the container, policy and tenant scope enforced, demo login; 0 warnings in the log |
| `scripts/dr-drill.sh` | Restore into a fresh volume: login, site and key intact |
| `make release VERSION=0.1.0` | Archives built; `sha256sum -c` OK; Linux binary reports `0.1.0 (0c4bddc)`, starts, serves the UI |

CI on GitHub (Linux, macOS, Windows; govulncheck; Docker build) and CodeQL passed for the last pushed commit, f27ca75.
The commits from this audit are pushed with this report; their CI result is checked before release (see "Before you
publish").

## Release candidate

Built from commit 0c4bddc. The release workflow rebuilds the files from the tagged commit, so their checksums will
differ; these show that the build works.

| File | SHA-256 |
|---|---|
| `nexusnoc_0.1.0_linux_amd64.tar.gz` | `b45cafcfb82fa771b735978cfcd0154b5246e23c4568edf4898ae3dd3f138430` |
| `nexusnoc_0.1.0_linux_arm64.tar.gz` | `3b1219893880bea7a81d85afbb709681501bd2fc7b82c94f4181c296fa45ab3c` |
| `nexusnoc_0.1.0_darwin_amd64.tar.gz` | `d578b76445bf685de8cc4b7244aa52a20f3b523c7bfbc68fc1040842217b868a` |
| `nexusnoc_0.1.0_darwin_arm64.tar.gz` | `faae5ce359c50cfba9ea36a97d60ca83701bee370640c501f1a1a7313ca92c36` |
| `nexusnoc_0.1.0_windows_amd64.tar.gz` | `02b849ec08738792518a7726271d883b5eeb97d38c093a25a9216c11ecbc7f5f` |
| `nexusnoc_0.1.0_sbom.cdx.json` (CycloneDX 1.5, 14 components) | `be35c1c2ee282e590b09447d4066a3161b3b479d6ae930ca6be6ce876f3229ee` |

Each archive holds the binary, `LICENSE` and `README.md`. No key or token patterns were found in any archive.

## Security findings

From this audit (details in SECURITY_REPORT.md and DEFECT_REGISTER.md):

| ID | Severity | Finding | Status |
|---|---|---|---|
| D-013 | High | NAT64 and 6to4 addresses bypassed the IPv4 deny rules (cloud metadata reachable through a NAT64 gateway) | Fixed, tested |
| D-014 | Medium | Tenants on a shared server could probe each other's ranges | Per-tenant scopes added; **off by default** (O-006) |

Residual risks: no built-in TLS (use a reverse proxy), `/metrics` open unless a token is set, no SSO, no independent
security review or penetration test.

## Benchmark method

Loopback targets from the demo's local lab, so the numbers measure NexusNOC's own overhead, not networks. One machine:
Intel Xeon 2.1 GHz, 4 cores, 16 GB RAM, Linux, Go 1.26.11. Method and full tables in BENCHMARK_REPORT.md; the scripts
repeat them.

## Limitations to state in the release notes

- Alpha: interfaces and the database schema may change before 1.0 (upgrades are migrated and tested, but back up
  first).
- The web UI hasn't been tested in a browser; there are no UI screenshots. The README GIF is drawn from real demo API
  data and says so.
- Tested on Linux amd64 only. macOS, Windows and arm64 builds are cross-compiled and unrun.
- Single server, checks from one location; no SNMP, agents, discovery, topology, flows, BGP, SSO or HA yet.
- Notifications tested against local fakes, not the real services.
- Per-tenant target scopes are off until a super admin sets them.

Full list: docs/limitations.md and IMPLEMENTATION_MATRIX.md.

## Known issues

| ID | Severity | Issue |
|---|---|---|
| O-001 | Medium | No browser end-to-end tests |
| O-002 | Low | No UI screenshots |
| O-004 | Low | `/metrics` open without a token |
| O-005 | Info | Non-Linux builds untested |
| O-006 | Low | Tenant scopes off by default |
| O-007 | Low | 22 of 24 UI tables may widen the page on narrow screens |
| – | Low | An image built with `docker compose up --build` reports version `0.1.0-dev`, because Compose doesn't pass a version; release archives report `0.1.0` |

## Blockers

None for an alpha pre-release. Blocked in this environment, and not required for an alpha: browser tests and UI
screenshots (no browser), local govulncheck (database blocked; runs in CI), creating the tag or release (tag pushes are
refused here, and the release is the owner's decision).

## Before you publish (owner)

1. Check that CI and CodeQL passed for the latest commit on `main`.
2. On the GitHub Releases page, create release `v0.1.0` from `main`, title "v0.1.0 Initial Public Alpha", tick
   **Set as a pre-release**, and paste the notes from `marketing/release-announcement.md` with the limitations above.
3. Check that the release workflow attached the five archives, `SHA256SUMS` and the SBOM.
4. In the repository settings: add the 20 topics from `marketing/github-topics.txt` and upload `.github/assets/brand/social-preview.png` as the social
   preview.
5. Decide on Dependabot pull request #2 (actions/upload-artifact 6.0.0 to 7.0.2; its CI passed).
