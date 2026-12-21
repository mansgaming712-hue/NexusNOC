# Benchmark report

## Hybrid HTTPS mixed workload

On 2026-12-04, an eight-logical-CPU arm64 Mac ran the native strict hybrid TLS profile for 300 seconds at revision `59a4d16`. OpenSSL negotiated X25519MLKEM768 and a classical-only control handshake failed. Five API readers completed 3,860 requests with zero read errors. API latency was 9.116 ms at p50 and 22.202 ms at p95. Sampled server CPU averaged 6.1% and peak RSS was 220,992 KiB. One local agent returned 400 interface samples over 20 polls. Of 768 probes, 45 failed. Maximum scheduler delay was 108.891 ms, with zero missed ticks and zero dropped or failed database writes.

The workload used a loopback demo, one SNMPv2c agent, a cached archived RIB with 46 observations, and local HTTPS API readers. The MTR target reported an error on this Mac. It therefore provides no successful MTR throughput figure. Builds also ran on the host. These figures characterize this run, not an installation size limit. The Linux CI workload in `scripts/mixed-observability.py` exercises a live hourly watch and requires observed MTR replies from loopback using CAP_NET_RAW.



## Core development measurements on 2026-12-02

Apple M2, 8 CPU cores, 16 GiB RAM, macOS 27.2.1 arm64, Go 1.27.4. The process served the built-in loopback lab and 160 additional TCP checks scheduled every two seconds for three minutes. Probe counts include the lab and measurement startup. Each minute includes 20 authenticated HTTP overview requests. Reported CPU values are cumulative process CPU seconds.

| Minute | RSS MiB | CPU s | Goroutines | Heap MiB | Probes | Failed probes | Missed ticks | Dropped writes | Write errors | Overview median / max ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 220.6 | 6.2 | 188 | 13.9 | 5,033 | 7 | 0 | 0 | 0 | 1.4 / 2.7 |
| 2 | 149.3 | 12.0 | 188 | 16.5 | 10,005 | 8 | 0 | 0 | 0 | 1.5 / 4.7 |
| 3 | 152.3 | 16.2 | 188 | 14.1 | 14,977 | 10 | 0 | 0 | 0 | 1.6 / 2.4 |

The final database contained 14,981 samples after graceful shutdown and passed its integrity check. Between the first and third observations the process completed about 83 probes per second. Timing includes the periodic API samples. This scope excludes raw MTR, SNMP and BGP ingestion. Resource measurements are snapshots. Reproduce with `bash scripts/soak-test.sh 160 2 3`.

| Single-run microbenchmark | Result |
| --- | ---: |
| Summarize a window of 600 | 18.48 µs/op |
| Insert batches of 1 / 100 / 1,000 | 24,902 / 111,925 / 219,707 samples/s |
| Overview, 50 monitors | 0.357 ms/op |
| Samples endpoint, 24-hour request | 2.868 ms/op |
| SLA endpoint, 30-day request | 0.162 ms/op |

The fixtures and sample counts for the API microbenchmarks live in `internal/api/bench_test.go`. Run `go test -run '^$' -bench . -benchmem -p=1 -count=1 ./internal/stats ./internal/store ./internal/api`. The 30-minute Linux result below is historical and was not repeated in this run.

## Archived v0.1 Linux measurements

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
