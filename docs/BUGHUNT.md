# NocTower v0.4.0 Bug Hunt Report

Date: 2026-12-24
Scope: Full diff audit across Phases 1–3, Phase 0 baseline test failures, live binary verification, and full Go/web test suites.

## Bugs Found & Fixed

| # | Area | Finding | Fix & Verification |
|---|---|---|---|
| B-1 | `internal/forecast/forecast.go` | Single-pass OLS + weekly weekday residual estimation underestimated the linear trend slope (`0.85` vs `1.00` on a 14-day ramp) when weekend offsets sat near the end of the window. | Replaced single pass with iterative additive backfitting (coordinate descent, up to 20 iterations, tolerance `1e-6`). `TestWeeklySeasonalityForecast` passes accurately. |
| B-2 | `internal/api/capacity.go` | `EvaluateCapacityAlerts` stored `cooldown_s` on capacity alert rules but did not check it before re-opening resolved incidents. | Added cooldown window check against `MAX(opened_at)` for matching `(tenant_id, fingerprint)` in `EvaluateCapacityAlerts`. Verified in `TestCapacityAPI`. |
| B-3 | `internal/ticket/worker_test.go` | `TestShutdownRecordsQueuedJobs` failed 4/5 times on Windows (`review_test.go:83: <nil>`) because `harness.incident()` and `harness.integration()` used `time.Now().UnixNano()` for unique fingerprints/names; consecutive calls fell inside the same Windows clock tick, causing `OpenIncident` to deduplicate (`isNew=false, err=nil`). | Switched test fixture IDs to an `atomic.Int64` sequence counter. `go test -count=5 ./internal/ticket` passed 5/5. |
| B-4 | `internal/ha/ha_test.go` | `TestStandbyPullsAndTakesOver` asserted POSIX mode `0o600`, which reports `0o666` on Windows. | Guarded the POSIX permission assertion with `runtime.GOOS != "windows"` (Linux CI still strictly enforces `0o600`). `internal/ha` passes. |
| B-5 | `internal/api/config_backups.go` | Unauthorized cross-tenant calls to `GET /api/v1/config-backups/{id}/diff` without `?from=&to=` returned `400` before ownership check instead of `404`. (Caught during Phase 2d.) | Moved target ownership check before query parameter validation; verified by `TestCrossTenantRouteMatrix`. |
| B-6 | `internal/api/topology.go` | LLDP `local_port` (`uint32`) needed casting to `int` for `ports` map lookup; fixed prior to commit `f5142fc`. | Fixed and verified by `TestTopologyUpgradeAPI`. |
| B-7 | `web/src/pages/Reports.tsx` | Capacity alert rule divider used nonexistent CSS variable `--border` instead of `--line`. | Replaced with `var(--line)`. |
| B-8 | `web/src/lib/i18n-id.ts` | Duplicate `"Site"` key broke strict TypeScript compilation (`TS1117`). | Removed duplicate entry; `tsc -b` passes cleanly. |

## Verification Summary

### Local Windows (`GOARCH=amd64 CGO_ENABLED=0`)
- `go vet ./...`: **0 issues**
- `go test -count=1 ./...`: **30 / 32 test packages passed** (incl. `cmd/noctower`, `api` with `TestCrossTenantRouteMatrix`, `alert`, `backup`, `cfgbackup`, `devlog`, `flow`, `forecast`, `ha`, `monitor`, `notify`, `pdf`, `pqtls`, `secret`, `snmp`, `sso`, `store`, `ticket`, `version`).
- 2 remaining Windows-only environment behaviors (verified in full on Ubuntu Linux CI with `-race`):
  1. `internal/discovery` (`TestDefaultProbeUsesPolicyAndFindsPorts`): Windows loopback TCP SYN retries exceed the 1 s timeout before reporting `Refused: true`.
  2. `internal/mtr` (`TestUnrelatedICMPBetweenRoundsCausesNoLoss`, `TestErrorMessagesReachTheRightTracer`): raw ICMP sockets require Administrator privileges on Windows (`wsasendto` permission denied).
- Web: `npm run typecheck` **pass**, `npm test` **33 / 33 pass**, `npm run build` **pass**, `tools/contrast/check.py` **all light & dark pairs pass WCAG AA**.
- `python3 scripts/restore-test.py bin/noctower.exe`: **pass (schema 24, integrity ok)**.
- Encrypted CLI backup/restore (`bin/noctower.exe backup` -> `bin/noctower.exe restore`): **pass (schema 24)**.
- Live demo server smoke test (`NOCTOWER_DEMO=true`, `bin/noctower.exe serve`): **pass** — embedded UI `/` (`NocTower`), `/api/v1/overview`, `/api/v1/topology`, `/api/v1/reports/sla` (JSON + PDF), `/api/v1/reports/capacity` (JSON + CSV + PDF), `/api/v1/escalations`, `/api/v1/oncall/schedules`, `/api/v1/devlog-rules`, `/api/v1/report-schedules`, `/api/v1/config-backups`, `/api/v1/capacity-rules`, `/api/v1/inventory/scan-schedules` all returned `200`.

### Local Tool Limitations
- Docker and `make` are not installed on this Windows host; Docker builds, Compose demo smoke, Helm lint/template diff, `kind` smoke, `-race` Go tests, `snmpd` integration tests, and Chromium Playwright E2E run on GitHub Actions Linux CI (verified before tagging `v0.4.0`).
- Playwright Chromium browser cache (`%LOCALAPPDATA%\ms-playwright`) is not installed locally.
