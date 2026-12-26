# Decisions

Architecture decision records, newest last. Each says what was decided, why, and what it costs.

## D-001 Go backend, single binary

Go gives static binaries, cheap concurrency for thousands of probe loops, and good raw-socket support in
`golang.org/x/net`. One binary embeds the UI and migrations. Cost: one process, no horizontal scale yet.

## D-002 SQLite (pure Go, modernc.org/sqlite) in WAL mode

No external database to install, no cgo, works in a read-only container with one volume. Writes are batched through a
queue, which reached about 144,500 samples/s in batches of 1,000. Cost: single writer, no HA, backups need care
(docs/disaster-recovery.md). A storage interface for PostgreSQL is on the roadmap.

## D-003 React + TypeScript with Vite, embedded, no runtime CDN

Typed UI, small runtime dependency set (react, react-dom, scheduler), served from the binary under a strict CSP with no
inline scripts or third-party origins. Cost: no server-side rendering; the UI needs JavaScript.

## D-004 Never fake a measurement

Statistics use received replies only; missing periods are gaps; SLA shows coverage. Demo data exists only in demo
mode and is labelled. This is the product's main promise and is enforced by tests (`TestSLAHasNoFakeUptime`,
`TestSummarizeAllLost`, `TestValueNoFakeData`).

## D-005 Destination policy enforced at connect time

Checking an address once before connecting leaves a DNS-rebinding window, so the policy is also applied in the
dialer's control function. Cloud metadata addresses are hard-denied. Private ranges are allowed by default because
monitoring your own network is the use case; operators can restrict with an allow list.

## D-006 Raw ICMP through a file capability, not root

The image runs as uid 10001. The binary gets `cap_net_raw` as a file capability set at build time by a small Go helper
(`tools/setcap`), so the final image needs no `libcap` package. Compose adds only `NET_RAW`. Cost: `no-new-privileges`
can't be set, because it would ignore the file capability; documented.

## D-007 Final image without a package-manager step

The Alpine package CDN was unreachable from the build environment, and fewer build steps mean fewer moving parts
anyway. Time zone data is compiled in (`-tags timetzdata`), CA certificates come from the base image, and the
capability is set by the Go helper. The final image is about 55 MB and has no setuid or setgid files.

## D-008 Sessions with CSRF tokens, tokens for scripts

Browsers use an HttpOnly, SameSite=Strict cookie plus a CSRF header and an Origin check. Scripts use bearer tokens whose
rights are their scopes intersected with the owner's role, so a token can't outlive a demotion.

## D-009 OpenAPI generated from the route table

One table declares method, path, permission and handler. The OpenAPI document and the UI's API page come from it, and a
test fails if they diverge.

## D-010 Secrets sealed with AES-256-GCM, key from env or generated

Notification credentials and MFA seeds are encrypted with a key derived by HKDF from `NEXUSNOC_SECRET_KEY` or a
generated key file, with the owning row as additional data. Cost: losing the key loses those secrets; documented.

## D-011 ASN lookup on by default, can be turned off

Owner names on public MTR hops make ISP reports far more useful, so the lookup is on by default. It sends only public
hop addresses to Team Cymru, never private ones, and `NEXUSNOC_ASN_LOOKUP=false` disables it. Documented in
configuration, security and threat-model pages.

## D-012 Apache-2.0

Permissive, with an explicit patent grant, compatible with every dependency (MIT, BSD-3-Clause, ISC). See
THIRD_PARTY_LICENSES.md.

## D-013 No screenshots or GIFs rather than mock-ups

No browser was available to capture the real UI. The plan forbids fabricated interfaces, so the README says the media
aren't recorded yet instead of showing drawings of the product.

## D-014 GitHub noreply email enforced per-repo

Repo-local git config sets `user.name = mansgaming712-hue` and
`user.email = 235726200+mansgaming712-hue@users.noreply.github.com` (from `gh api user` ID `235726200`) so commits
never record a personal email address.

## D-015 LF line endings on Windows (`core.autocrlf=false`)

Initial Windows checkout used CRLF, causing `gofmt -l` to flag all Go files and `internal/version`'s regex test to fail.
Switching repo-local `core.autocrlf` to `false` and normalizing the working tree to LF matches Linux CI cleanly.

## D-016 Windows local verification + GitHub Actions Linux CI

The local Windows host has Go `1.26.11 windows/386` (`GOTOOLCHAIN=auto`), Node `v24.19.0`, npm `11.17.0`, `gitleaks`,
`ffmpeg`, `python3`, and Git Bash, but no `make`, `docker`, or `gcc`. Local Go builds/tests use `GOARCH=amd64
CGO_ENABLED=0` (pure-Go `modernc.org/sqlite`); Linux-only checks (`-race`, `snmpd`, `docker compose`, `helm lint`,
`kind`) run on GitHub Actions CI before tagging and releasing.

## D-017 PR triage for v0.4.0 stabilization

Merged safe green non-breaking PRs (`#37`, `#21`, `#2`). Batched the three CodeQL action updates (`#31`, `#35`, `#36`)
into `3ec5aa7` so `init`, `autobuild`, and `analyze` stay on matching versions. Batched the five safe Go module updates
(`#22`, `#23`, `#32`, `#33`, `#34`) into `e5ff3fb`. Closed breaking major frontend toolchain bumps (`#6`, `#7`, `#8`),
failing React multi-PRs (`#5`, `#9`), and non-LTS Node 25 (`#20`). Closed `#27` (`docs/docker-run`) as superseded by
the NocTower rename; its published GHCR `docker run` quickstart and Helm image notes will be carried forward under
`ghcr.io/mansgaming712-hue/noctower:0.4.0`.

## D-018 Historical gitleaks false positive

`gitleaks` flagged commit `3f3e5bb` (`internal/api/api_test.go:30`, `testPassword`) as `generic-api-key`. This is a
synthetic test fixture password, not a real credential; `scripts/secret-scan.sh` is clean across 262 commits. Tracked
for review/allowlisting in Phase 3 without rewriting public git history.

## D-019 Phase 2 v0.4.0 scope (including addendum)

Phase 2 implements gaps `a–e` from the release brief plus addendum items `f–g`:
- `a)` Escalation policies + on-call schedules (rotations and overrides)
- `b)` Alert rules on syslog messages and SNMP traps + SNMPv3 trap support
- `c)` Scheduled real server-side PDF SLA / ISP evidence reports via email
- `d)` Network device config backup (SSH read-only, AES-256-GCM encrypted backups and credentials, versions, diffs, change alerts)
- `e)` Scheduled discovery rescans of authorized ranges
- `f)` Capacity forecasting (linear regression + weekly seasonality on interface/bandwidth, CPU, memory, and disk; honest "not enough data" handling; device page + Capacity report + threshold alerts)
- `g)` Topology map upgrade (inspect existing first; add only missing: live link status and utilization colors, stable auto layout, site grouping, click device/link to open page, PNG/SVG export)

No Google, Microsoft, OIDC, or cloud sign-in will be added.

## D-020 Rename to NocTower with full backward compatibility

Renamed the GitHub repository (`mansgaming712-hue/NocTower`), Go module (`github.com/mansgaming712-hue/noctower`),
binary (`noctower`), container/Helm/Kubernetes manifests, UI branding, docs, and default prefixes to NocTower while
preserving compatibility for existing NexusNOC installations:
- Kept the AES-256-GCM HKDF salt (`nexusnoc-secret-box-v1`) so existing encrypted secrets decrypt unchanged.
- Kept the Jira/ServiceNow correlation key prefix (`nexusnoc-ticket-correlation-v1` / `nexusnoc-<hex>`) and Jira
  `nexusnoc` label so upgrading never files duplicate tickets or breaks existing filters.
- `NOCTOWER_*` env vars take precedence; `NEXUSNOC_*` fall back with a deprecation warning.
- `config.ResolveDBPath` reuses existing `nexusnoc.db` in place (avoiding WAL/SHM split); fresh installs use `noctower.db`.
- Legacy `nexusnoc-agent` state dirs, `nexusnoc_session` cookies, `X-NexusNOC-Tenant` headers,
  `X-NexusNOC-Agent-Version` headers, `nxn_` API tokens, `demo@nexusnoc.local`, and `nexusnoc.theme` localStorage
  continue to work alongside their NocTower equivalents.

## D-021 Encrypted backup archive format (`NTBK1\x00`)

`noctower backup` uses `VACUUM INTO` to capture a consistent SQLite snapshot, packs `noctower.db` + `manifest.json`
into a `tar.gz` (**never** including `secret.key`), and seals the entire archive with `internal/secret.Box.SealBytes`
(AES-256-GCM, magic `NTBK1\x00`, random 12-byte nonce, AAD `noctower-backup-v1`). The live SQLite file remains
unencrypted while secret columns and stored device configs are sealed per row, matching `AGENTS.md`.

## D-022 Capacity forecasting thresholds and iterative backfitting

Plain statistics only (no AI/ML). Minimum requirements are 12 samples, 24 h span, and 15% hourly bucket coverage;
series below those thresholds return `"not enough data"` without gap-filling. When span ≥ 7 days and ≥ 4 distinct UTC
weekdays are observed, iterative additive backfitting (coordinate descent) jointly fits the linear trend and weekday
offsets so weekend positions near window boundaries do not bias the slope.

## D-023 Existing demo GIF retained for v0.4.0

Playwright Chromium is not installed in the local Windows cache (`%LOCALAPPDATA%\ms-playwright`), so the existing
recorded tour GIF/MP4 in `.github/assets/demo/` is retained for v0.4.0 rather than failing or fabricating assets.
Chromium Playwright E2E verification runs on GitHub Actions Linux CI.

## D-024 macOS CI job moved out of the push-blocking workflow

GitHub-hosted macOS runners repeatedly never picked up the `platform (macos-latest)` job ("The job was not acquired by
Runner of type hosted even after multiple attempts"), which cancelled it after 15 minutes and turned `ci` red on
every push although all other jobs passed. The macOS build and tests now live in `.github/workflows/macos.yml`, run
weekly and on demand (`workflow_dispatch`). The Windows platform job stays in `ci` with a 30-minute timeout.
