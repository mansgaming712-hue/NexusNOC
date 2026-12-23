# Repository Baseline State (Phase 0)

Recorded at start of the NexusNOC -> NocTower v0.4.0 release session (2026-12-23).

## Git & Release State

- Starting `origin/main` commit: `5a5c83d` (`README tour: re-record from current main with flows and alert correlation`)
- Repo local `main` was 169 commits behind `origin/main` (`dc87011`) and was fast-forwarded to `5a5c83d`.
- Local git identity configured to `mansgaming712-hue <235726200+mansgaming712-hue@users.noreply.github.com>`.
- `AGENTS.md` added verbatim as `c78053d` and rebased onto `origin/main` (`a923b21`) after merging green GitHub PRs.
- Merged green PRs on GitHub (`991f12f` tip before rebase): `#37`, `#21`, `#2`.
- Batched local commits on `main`:
  - `3ec5aa7` `ci: bump github/codeql-action to 4.39.6` (replaces `#31`, `#35`, `#36`)
  - `e5ff3fb` `deps: update Go modules (sqlite, dns, crypto, net, sys)` (replaces `#22`, `#23`, `#32`, `#33`, `#34`)
- Existing tags: `v0.1.0` (pre-release), `v0.2.0` (pre-release), `v0.2.1` (draft release). `0.3.0` is listed in README/CHANGELOG/Makefile but has no git tag yet.

## Unmerged Remote Branch Audit

All non-dependabot remote branches ahead of `origin/main` (`5a5c83d`) were inspected:

| Branch | Commits | Status |
|---|---|---|
| `origin/claude/hunt-1` | `4ac9f7f` | Already on `main` (`3c6d691`) |
| `origin/claude/hunt-2` | `80dcf96` | Already on `main` (`2eec5f4`) |
| `origin/claude/hunt-4` | `4455dee`, `8abd2d5`, `4e53d26`, `4f28fdf` | Already on `main` (`0d15c8c`, `589722d`, `adf92d8`, `5e2f121`) |
| `origin/claude/hunt-5` | `83b409f`, `211ddc8`, `47f5872` | Already on `main` (`aec438f`, `a249940`, `2f9e94b`) |
| `origin/dev/snmp-readonly` | `61a69db` | Already on `main` (`8ba1080`) |
| `origin/hardening/docker-context-dc870117` | `92b836b` | `.dockerignore` has zero diff vs `main` |
| `origin/docs/docker-run` | `d3d3993` (PR #27) | Stale v0.2.1 GHCR doc; closed and carried over to NocTower v0.4.0 docs |

## Host Environment Notes

- OS: Windows (PowerShell 5.1; Git Bash available at `C:\Program Files\Git\bin\bash.exe`).
- Go: `go1.26.11 windows/386` installed with `GOTOOLCHAIN=auto` (module specifies `go 1.26.12`). Builds and tests run with `GOARCH=amd64 CGO_ENABLED=0` (pure-Go `modernc.org/sqlite`).
- Node/npm: `v24.19.0` / `11.17.0`. Playwright `1.65.2` is installed in `web/`; Chromium browser binary cache is not yet installed locally.
- Tools not installed locally: `make`, `docker`, `gcc` (so `-race`, `snmpd`, `docker compose`, `helm`, and `kind` are executed on GitHub Actions Linux CI).
- Line endings: initial checkout had CRLF (`core.autocrlf=true`), which broke `gofmt` and `internal/version`'s regex. Switched repo-local `core.autocrlf` to `false` and re-normalized the working tree to LF.

## Baseline Checks (before Phase 1)

| Check | Result | Details |
|---|---|---|
| `gofmt -l cmd internal tools web` | **PASS** (after LF normalization) | Clean output, exit 0 (was exit 1 on CRLF checkout) |
| `go vet ./...` | **PASS** | Exit 0 (both before and after Go module bumps) |
| `go build -trimpath -tags timetzdata -o bin/nexusnoc.exe ./cmd/nexusnoc` | **PASS** | Exit 0 |
| `go test -count=1 ./...` | **PARTIAL (5 pkg failures on Windows)** | 24/29 packages pass; failures listed below |
| `internal/version` (after LF normalization) | **PASS** | `0.568s` (was failing due to CRLF) |
| `npm ci --no-audit --no-fund --ignore-scripts` | **PASS** | Added 88 packages, exit 0 |
| `npm run typecheck` | **PASS** | Exit 0 |
| `npm test` | **PASS** | 8 test files, 31 tests passed |
| `npm run build` | **PASS** | Built in `1.42s`, exit 0 |
| `govulncheck ./...` | **PASS** | No vulnerabilities found (exit 0) |
| `npm audit --omit=dev` | **PASS** | 0 vulnerabilities (exit 0) |
| `scripts/secret-scan.sh` | **PASS** | Clean across 262 commits (exit 0) |
| `gitleaks detect --no-banner --source .` | **1 historical false positive** | `generic-api-key` on `testPassword` in `internal/api/api_test.go:30` (commit `3f3e5bb`) |

### Pre-existing Windows Go Test Failures on `main`

1. `internal/discovery`: `TestDefaultProbeUsesPolicyAndFindsPorts` (`discovery_test.go:245`) — `Refused:false` with 1s timeout on Windows loopback closed port.
2. `internal/ha`: `TestStandbyPullsAndTakesOver` (`ha_test.go:104`) — `fi.Mode().Perm()` is `-rw-rw-rw-` (`0666`) because Windows does not enforce POSIX `0600` mode bits.
3. `internal/mtr`: `TestUnrelatedICMPBetweenRoundsCausesNoLoss` (`tracer_test.go:54`) and `TestErrorMessagesReachTheRightTracer` (`tracer_test.go:106`) — `wsasendto: An attempt was made to access a socket in a way forbidden by its access permissions` (non-admin raw ICMP send).
4. `internal/ticket`: `TestShutdownRecordsQueuedJobs` (`review_test.go:83`) — `h.link(g, inc)` returned `<nil>` after `cancel()`/`h.w.Wait()`. Needs investigation during Phase 4 (could be a real race or timing issue).
5. `internal/version`: `TestVersionStatedEverywhere` — caused by CRLF checkout; **fixed** after normalizing working tree to LF.

## GitHub Issues & PR Triage

- Open issues at start: **0**
- Open PRs at start: **18** (all triaged to **0 open**)

| PR | Title | Action | Reason |
|---|---|---|---|
| `#37` | Bump `alpine` from 3.22 to 3.25 | Merged (squash) | All CI checks green |
| `#21` | Bump `actions/setup-node` from 7.1.0 to 7.2.0 | Merged (squash) | All CI checks green |
| `#2` | Bump `actions/upload-artifact` from 6.0.0 to 7.0.2 | Merged (squash) | All CI checks green |
| `#31` | Bump `github/codeql-action/init` 4.39.5 -> 4.39.6 | Applied in `3ec5aa7` & closed | Bumped together with `#35`/`#36` so CodeQL action versions match |
| `#35` | Bump `github/codeql-action/analyze` 4.39.5 -> 4.39.6 | Applied in `3ec5aa7` & closed | Bumped together with `#31`/`#36` |
| `#36` | Bump `github/codeql-action/autobuild` 4.39.5 -> 4.39.6 | Applied in `3ec5aa7` & closed | Bumped together with `#31`/`#35` |
| `#22` | Bump `modernc.org/sqlite` 1.63.0 -> 1.64.0 | Applied in `e5ff3fb` & closed | Batched safe Go update; verified with `go vet` & tests |
| `#23` | Bump `github.com/miekg/dns` 1.1.73 -> 1.1.74 | Applied in `e5ff3fb` & closed | Batched safe Go update; verified with `go vet` & tests |
| `#32` | Bump `golang.org/x/crypto` 0.60.0 -> 0.62.0 | Applied in `e5ff3fb` & closed | Batched safe Go update; verified with `go vet` & tests |
| `#33` | Bump `golang.org/x/net` 0.64.0 -> 0.65.0 | Applied in `e5ff3fb` & closed | Batched safe Go update; verified with `go vet` & tests |
| `#34` | Bump `golang.org/x/sys` 0.50.0 -> 0.51.0 | Applied in `e5ff3fb` & closed | Batched safe Go update; verified with `go vet` & tests |
| `#27` | `docs: run the published GHCR image` | Closed | Targets v0.2.1 `nexusnoc`; superseded by NocTower v0.4.0 docs (carry GHCR quickstart forward) |
| `#20` | Bump `node` 22-alpine -> 25-alpine | Closed | Staying on Node 22 LTS (matching CI `node-version: 22`) for v0.4.0 stability |
| `#5` | Bump `react-dom` and `@types/react-dom` | Closed | Failing `web` CI; deferred past v0.4.0 |
| `#6` | Bump `typescript` 5.9.3 -> 7.0.2 | Closed | Major upgrade failing `go` CI; deferred past v0.4.0 |
| `#7` | Bump `vite` 7.3.8 -> 8.4.2 | Closed | Major upgrade; deferred past v0.4.0 |
| `#8` | Bump `@vitejs/plugin-react` 5.2.0 -> 6.3.1 | Closed | Major upgrade failing `web` CI; deferred past v0.4.0 |
| `#9` | Bump `react` and `@types/react` | Closed | Failing `web` CI; deferred past v0.4.0 |
