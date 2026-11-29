# Benchmark report

Measured on 2026-11-29. Machine: Linux sandbox, Intel Xeon 2.1 GHz, 4 cores. Go 1.26.0. One run each; numbers vary
between runs and machines. No figure here is extrapolated.

## Load test: 1,000 checks every 10 seconds

**Method.** `scripts/load-test.sh 1000 10 90`: start the binary in demo mode with an empty data directory, create 1,000
TCP checks against the demo's local lab on loopback (interval 10 s, timeout 2 s) through the API, let it run 90 seconds,
then read the scheduler counters from `/api/v1/system` and the process's memory and CPU from `ps`. Because the targets
are on loopback, the numbers show NexusNOC's own overhead, not network latency.

| Measure | Result |
|---|---|
| Running monitor loops | 1,008 (1,000 + 8 demo monitors) |
| Probes completed | 9,652 |
| Probe failures | 5 (from the demo's deliberately flaky monitor) |
| Missed ticks | **0** |
| Average schedule delay | **0.62 ms** |
| Maximum schedule delay | 9.5 ms |
| Write queue at the end | 0 |
| Dropped writes | **0** |
| Resident memory (RSS) | **84.2 MB** |
| CPU | 16.5 % of one core, averaged over the process lifetime (1 min 38 s, including creating the monitors) |
| Data directory after the run | 5.3 MB |

## Micro-benchmarks

`go test -run x -bench . -benchmem ./internal/stats ./internal/store ./internal/api`

| Benchmark | Time per op | Throughput or notes |
|---|---|---|
| `BenchmarkSummarize600` (stats over 600 samples) | 31.6 µs | 14.5 KB, 598 allocations |
| `BenchmarkInsertSamples/batch1` | 64 µs | 15,600 samples/s |
| `BenchmarkInsertSamples/batch100` | 1.72 ms | 58,000 samples/s |
| `BenchmarkInsertSamples/batch1000` | 7.09 ms | **141,700 samples/s** |
| `BenchmarkOverview50Monitors` (`GET /api/v1/overview`) | 1.01 ms | 50 monitors with 24 h of data |
| `BenchmarkSamples24h` (`GET /monitors/{id}/samples`) | 4.8 ms | 1,440 rows |
| `BenchmarkSLA30d` (`GET /monitors/{id}/sla`) | 0.58 ms | 30-day range |

The API benchmarks go through the full HTTP handler stack, including authentication, with the per-client rate limit
raised for the benchmark.

## Not measured

- More than 100 checks per second, or more than 1,000 monitors.
- Long runs (hours or days), database growth over the retention period, and the effect of retention cleanup.
- Many concurrent browser sessions on the live event stream.
- Real network targets with real loss and latency.
