# Benchmark report

Measured on 2026-11-29. Machine: Linux sandbox, Intel Xeon 2.1 GHz, 4 cores, 16 GB RAM; Go 1.26.11, SQLite through
`modernc.org/sqlite` (pure Go). One run each; numbers vary between runs and machines. No figure here is extrapolated.

## Load test: 1,000 checks every 10 seconds

**Method.** `scripts/load-test.sh 1000 10 90`: start the binary in demo mode with an empty data directory, create 1,000
TCP checks against the demo's local lab on loopback (interval 10 s, timeout 2 s) through the API, let it run 90 seconds,
then read the scheduler counters from `/api/v1/system` and the process's memory and CPU from `ps`. Because the targets
are on loopback, the numbers show NexusNOC's own overhead, not network latency.

| Measure | Result |
|---|---|
| Running monitor loops | 1,008 (1,000 + 8 demo monitors) |
| Probes completed | 9,583 |
| Probe failures | 5 (0.05 %) |
| Missed ticks | **0** |
| Average schedule delay | **0.59 ms** |
| Maximum schedule delay | 10.1 ms |
| Write queue at the end | 0 |
| Dropped writes | **0** |
| Resident memory (RSS) | **89.2 MB** |
| CPU | 12.6 % of one core, averaged over the process lifetime (1 min 37 s, including creating the monitors) |
| Data directory after the run | 5.2 MB |

An earlier run of the same test, before the write-retry change, gave 84.2 MB, 16.5 % CPU and 0.62 ms average delay.

## Soak test: 1,000 checks every 10 seconds for 30 minutes

**Method.** `scripts/soak-test.sh 1000 10 30`: the same setup as the load test, run for 30 minutes. Every minute the
script records RSS, CPU time, goroutines and heap, the scheduler counters, and the median and maximum of 20
`GET /api/v1/overview` requests (all 1,008 monitors). At the end it sends SIGTERM and runs SQLite's `integrity_check`.

| Measure | Minute 1 | Minute 30 | Range over the run |
|---|---|---|---|
| Resident memory (RSS) | 84.7 MB | 85.5 MB | 83.0 to 99.8 MB, no upward trend |
| Go heap | 40.9 MB | 39.0 MB | 31.0 to 45.1 MB |
| Goroutines | 1,029 | 1,029 | 1,028 to 1,032 |
| `GET /api/v1/overview`, median | 7.6 ms | 10.1 ms | 7.2 to 11.9 ms |
| `GET /api/v1/overview`, maximum | 11.2 ms | 13.2 ms | 9.9 to 17.2 ms |

| Total over 30 minutes | Result |
|---|---|
| Probes completed | 185,952 (103 per second) |
| Probe failures | 311 (0.17 %); not broken down by monitor. The demo includes a deliberately degraded monitor |
| Missed ticks | **0** |
| Dropped writes, write failures | **0, 0** |
| Samples in the database after shutdown | 185,953 (the last probe finished between the final reading and shutdown) |
| CPU | 167 s of CPU time in 30 minutes: 9.3 % of one core |
| Data directory | 17 MB |
| Shutdown | Exit code 0; `integrity_check` ok |

## Micro-benchmarks

`go test -run x -bench . -benchmem ./internal/stats ./internal/store ./internal/api`

| Benchmark | Time per op | Throughput or notes |
|---|---|---|
| `BenchmarkSummarize600` (stats over 600 samples) | 33.5 µs | 14.5 KB, 598 allocations |
| `BenchmarkInsertSamples/batch1` | 62 µs | 16,200 samples/s |
| `BenchmarkInsertSamples/batch100` | 1.61 ms | 62,400 samples/s |
| `BenchmarkInsertSamples/batch1000` | 6.99 ms | **144,500 samples/s** |
| `BenchmarkOverview50Monitors` (`GET /api/v1/overview`) | 0.99 ms | 50 monitors with 24 h of data |
| `BenchmarkSamples24h` (`GET /monitors/{id}/samples`) | 5.4 ms | 1,440 rows |
| `BenchmarkSLA30d` (`GET /monitors/{id}/sla`) | 0.54 ms | 30-day range |

The API benchmarks go through the full HTTP handler stack, including authentication, with the per-client rate limit
raised for the benchmark.

## Not measured

- More than about 100 checks per second, or more than 1,000 monitors.
- Runs longer than 30 minutes, database growth over the full retention period, and the effect of retention cleanup.
- Many concurrent browser sessions on the live event stream.
- Real network targets with real loss and latency.
