# Architecture

NocTower is a single process. This page describes its parts, how data moves, and the decisions behind them.
Decisions with their alternatives are recorded in [DECISIONS.md](DECISIONS.md).

![Architecture](../.github/assets/diagrams/architecture.png)

## Components

| Package | Job |
|---|---|
| `cmd/noctower` | Entry point: `serve`, `healthcheck`, `migrate`, `reset-password`, `version` |
| `internal/config` | Reads `NOCTOWER_*` environment variables, validates them, creates the secret key if none is given |
| `internal/api` | HTTP server, route table, auth middleware, tenant resolution and MSP switching ([msp.md](msp.md)), REST handlers, OpenAPI, SSE, Prometheus metrics, static UI |
| `internal/auth` | Argon2id hashing, password policy, TOTP (RFC 6238), recovery codes, roles and permissions |
| `internal/monitor` | Scheduler: one loop per monitor with jitter, a bounded worker pool, missed-tick accounting, MTR runner |
| `internal/probe` | ICMP, TCP, HTTP, TLS, DNS, NTP probes. Each resolves, checks the policy, then connects to that address |
| `internal/mtr` | Traceroute engine: TTL rounds, per-hop statistics, ECMP and route-change detection |
| `internal/enrich` | Optional ASN and owner lookup for public hop addresses, cached, never for private ranges |
| `internal/policy` | Destination allow/deny decisions, also enforced at socket connect time |
| `internal/stats` | Loss, min/avg/max, standard deviation, jitter, nearest-rank percentiles |
| `internal/alert` | Rule evaluation, hysteresis, EWMA baseline, incidents, maintenance, and dependency and topology alert correlation ([correlation.md](correlation.md)) |
| `internal/notify` | Delivery queue with retries for webhook, Slack, Discord, Teams, Telegram, email |
| `internal/hub` | In-memory publish/subscribe for live events, partitioned by tenant, drops slow subscribers |
| `internal/secret` | AES-256-GCM sealing of stored credentials, key derived with HKDF-SHA256 |
| `internal/flow` | NetFlow v5/v9, IPFIX and sFlow v5 collector: decoders, template caches, per-minute top-N aggregation, flow queries |
| `internal/sso` | SAML 2.0 service provider and LDAP sign-in, group-to-role mapping, just-in-time accounts ([sso.md](sso.md)) |
| `internal/ticket` | Jira and ServiceNow ticket integrations: delivery worker, rate limits, reconciler ([tickets.md](tickets.md)) |
| `internal/store` | SQLite (pure Go, WAL mode), migrations, batched writes, rollups, retention |
| `internal/demo` | Labelled demo: a local lab of simulated hosts on loopback and a seeded tenant |
| `web/` | React + TypeScript UI built with Vite and embedded in the binary |

## Data flow

1. The scheduler wakes each monitor on its interval, offset by a fixed fraction of the interval derived from the
   monitor's id so checks don't all fire together, and hands the check to a worker. If no worker frees up before the next
   tick, or a check overruns its interval, the tick is counted as missed instead of queuing up.
2. The probe resolves the target, asks the policy about every address, and connects to the allowed address. The result
   is a sample: sent time, success, RTT if a reply came, and an error class if not.
3. Samples go to a batched write queue. Every minute they are rolled up per monitor. Raw samples are kept 7 days,
   rollups 90 days by default.
4. The alert engine evaluates rules over a recent window of samples, keeps per-rule state for hysteresis, and opens or
   resolves incidents. Notifications for a rule go into the delivery queue.
5. Every state change is published on the hub. Browsers subscribe over Server-Sent Events, filtered to their tenant.

MTR sessions run alongside: each session sends rounds of probes with increasing TTL, keeps per-hop statistics, and
persists snapshots at a bounded interval. A changed hop sequence becomes a route-change event.

## Tenancy

Every row that belongs to a customer carries a `tenant_id`, and every query in the store takes the tenant from the
authenticated principal, not from the request. An object in another tenant returns 404, not 403, so its existence isn't
revealed. `TestTenantIsolation` covers this in both the store and the API.

## Why one process

A single binary with SQLite starts with one command, needs no external database, and handled 1,000 checks every
10 seconds on four cores with no missed ticks ([BENCHMARK_REPORT.md](BENCHMARK_REPORT.md)). The cost is no high
availability; see [high-availability.md](high-availability.md). Distributed agents and an external database are on the
[roadmap](../ROADMAP.md).

## Publication and metrics

```mermaid
flowchart LR
    Policy[Tenant target policy] --> Probe[Scheduled checks and MTR]
    Probe --> Queue[Bounded write queue]
    Queue --> DB[(SQLite)]
    Admin[Administrator session] --> Publication[Publish or revoke a monitor label]
    Publication --> DB
    Guest[Guest with opaque link] --> Status[Read last published observation]
    Status --> DB
    Scheduler[Runtime counters] --> Metrics[Authenticated metrics endpoint]
    Metrics --> Prometheus
    Prometheus --> Grafana
```

The status projection computes freshness when a guest reads the link. The metrics endpoint exposes process metrics to the scrape identity. Monitor labels and targets remain outside that endpoint.
