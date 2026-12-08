# Performance

All figures come from the archived 0.1.0 Linux measurements in [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md): one Linux
sandbox, Intel Xeon 2.1 GHz, 4 cores.
They show the order of magnitude on modest hardware, not a guarantee.

## Sizing guide

| Checks | Interval | Result |
|---|---|---|
| 1,000 | 10 s (100 checks/s) | Measured: 0 missed ticks, 0.59 ms average schedule delay, 89 MB RSS, 12.6 % of one core; over 30 minutes, memory flat and 9.3 % of one core |
| More than 100 checks/s | – | Not measured yet. Watch `nexusnoc_scheduler_missed_ticks_total` and the write queue |

What drives cost is checks per second and how long each check waits. A check against a slow or dead target holds a
worker for up to its timeout, so many timeouts at once need more workers (`NEXUSNOC_WORKERS`, default 128).

Disk: the 90-second, 1,000-monitor run stored 9,652 samples, and the data directory (including the demo data, MTR
history and the write-ahead log) was 5.3 MB afterwards. That is too short a run to extrapolate from reliably, so size the
disk from your own growth over the first day; raw samples are kept 7 days by default and rollups (one row per monitor per
minute) 90 days.

## Metrics to watch

| Metric | Healthy |
|---|---|
| `nexusnoc_scheduler_missed_ticks_total` | Flat. Rising means checks are skipped: more workers or fewer checks |
| `nexusnoc_scheduler_delay_seconds_max` | Well under the shortest interval |
| `nexusnoc_write_queue_depth` | Near 0 between batches |
| `nexusnoc_write_failures_total` | Flat. Each failed batch is kept and retried with backoff (1 s doubling to 30 s) |
| `nexusnoc_write_pending` | 0. Samples held for retry; at most 10,000, oldest dropped first |
| `nexusnoc_write_failing_seconds` | 0. Over 30 s and `/readyz` returns 503 |
| `nexusnoc_write_dropped_total` | 0. Non-zero means samples were lost: the queue or retry buffer was full, the original monitor was deleted before persistence, or the database still refused writes at shutdown. They show as gaps |
| `nexusnoc_notification_queue_depth` | Near 0 |
| `nexusnoc_sse_dropped_total` | Low; a slow browser tab gets disconnected and reconnects |

The **Admin → System** page shows the same values live.

## Micro-benchmarks

Run them with `go test -run x -bench . -benchmem ./internal/...`.

| Benchmark | Result |
|---|---|
| Statistics over 600 samples | 33.5 µs |
| Insert 1 / 100 / 1,000 samples per batch | 16,200 / 62,400 / 144,500 samples/s |
| `GET /api/v1/overview`, 50 monitors | 0.99 ms |
| `GET /monitors/{id}/samples`, 24 h of 1-minute data | 5.4 ms |
| `GET /monitors/{id}/sla`, 30 days | 0.54 ms |
