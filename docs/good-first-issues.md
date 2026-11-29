# Good first issues

Small, well-scoped tasks for a first contribution. Each one names the files to start from and how to know it's done.
None of them is filed on GitHub yet; a maintainer will open them as issues. Comment on the issue before you start so
two people don't do the same one. [CONTRIBUTING.md](../CONTRIBUTING.md) explains the setup and the checks.

## 1. CSV export for incidents

Samples, the audit log and the SLA report can be downloaded as CSV with `?format=csv`; incidents can't.

- Start from `listAudit` in `internal/api/resources.go`, which already does this with the formula-safe `newCSV`
  writer, and the incidents list handler.
- Done when `GET /api/v1/incidents?format=csv` returns a CSV, a test like `TestCSVFormulaSafety` covers it, and
  `docs/api.md` mentions it.

## 2. Tables that scroll on narrow screens

The UI has 24 tables; two are wrapped in `<div className="table-wrap">`, which scrolls sideways when a table is wider
than the screen. The others may push the whole page sideways on a phone.

- Files: `web/src/pages/*.tsx`, `.table-wrap` in `web/src/styles.css`.
- Done when every table sits in a `table-wrap`, `npm run typecheck` and `npm test` pass, and you've checked a page at
  375 px wide in a browser (say which browser in the pull request).

## 3. Grafana dashboard for `/metrics`

NexusNOC exposes Prometheus metrics (listed in `internal/api/ops.go` and `docs/performance.md`) but ships no dashboard.

- Add `deploy/grafana/nexusnoc.json` with panels for probes, failures, missed ticks, schedule delay, write queue,
  write failures and drops, notifications, goroutines and heap.
- Done when it imports into a current Grafana against a Prometheus scraping a running NexusNOC (the demo is fine), with
  a screenshot in the pull request, and `docs/monitoring.md` links it.

## 4. Test the systemd unit

`docs/installation.md` has a systemd unit marked as untested.

- Run it on a current Debian, Ubuntu or Fedora with a release binary, including ICMP checks.
- Done when the unit works as written or is corrected, and the note in the docs says which distribution and version
  it was tested on.

## 5. HTTP checks with custom request headers

HTTP checks support `method`, `expect_status`, `keyword` and `insecure` options (`internal/probe/http.go`). Some
health endpoints need a header such as `Host` or an API key.

- Add an option for a small number of request headers, refusing `Authorization` values in logs and API responses the
  way channel secrets are handled.
- Done when tests in `internal/probe/probe_test.go` cover it against a local `httptest` server and
  `docs/monitoring.md` documents it.

## 6. A config check command

`nexusnoc` has `serve`, `version`, `healthcheck`, `migrate` and `reset-password` (`cmd/nexusnoc/main.go`).

- Add `nexusnoc config` that loads the configuration as `serve` would and prints the effective values, with every
  secret replaced by `set` or `not set`.
- Done when a test checks that no secret value appears in the output, and `docs/configuration.md` mentions it.
