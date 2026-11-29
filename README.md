<p align="center">
  <img src=".github/assets/brand/logo.svg" alt="NexusNOC" width="244" height="64">
</p>

<p align="center"><strong>Self-hosted network observability that only shows what it measured.</strong></p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-127a66"></a>
  <a href="https://github.com/mansgaming712-hue/nexusnoc/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mansgaming712-hue/nexusnoc/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/mansgaming712-hue/nexusnoc/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/mansgaming712-hue/nexusnoc/actions/workflows/codeql.yml/badge.svg"></a>
</p>

NexusNOC watches the hosts, links and services you care about with ICMP, TCP, HTTP, TLS, DNS and NTP checks and continuous
MTR, turns what it sees into incidents and alerts, and writes SLA and ISP reports you can hand to a provider. It is one Go
binary with a React UI and an embedded SQLite database, and it starts with one command. When a value wasn't measured,
NexusNOC shows a gap, never an estimate.

It replaces [Who's On My WiFi](https://github.com/mansgaming712-hue/-who-on-my-wifi), which only listed devices on a home
network. NexusNOC is a different, broader tool: it is built for people who run networks and need evidence.

> **Status: 0.1.0, early.** The core described below is implemented and tested. Large parts of the original product plan
> (SNMP, flow analytics, BGP, distributed agents, high availability) are **not built yet**; see
> [Current limitations](#current-limitations) and the [roadmap](ROADMAP.md).

## Demo

<p align="center"><img src=".github/assets/demo/demo.gif" alt="NexusNOC demo: eight checks, a planned outage of the cache node opening a critical incident and recovering, and continuous MTR" width="900"></p>

What you see: the labelled demo running its built-in lab on loopback. The cache node is taken down on purpose for 90
seconds, its check fails, a critical incident opens, and both recover when the service comes back. Every number is a real
measurement read from NexusNOC's API during the recording, played back 8× faster
([MP4](.github/assets/demo/demo.mp4), [still](.github/assets/demo/preview.png)).

It is a drawing of that API data made with [`tools/demo-render`](tools/demo-render), **not a screenshot of the web UI**:
the environment this release was built in had no browser. Screenshots of the UI itself will follow; until then, run the
demo yourself, it takes about a minute.

## What it does today

<table>
<tr><td valign="top" width="50%">

**Monitoring**
- ICMP echo (IPv4 and IPv6), TCP connect, HTTP(S) with status and body checks, TLS certificate expiry and hostname
  match, DNS queries, NTP offset.
- Per-check intervals from 1 second to 24 hours, with loss, min/avg/max, standard deviation, jitter and p50/p95/p99
  computed only from received replies.
- Continuous MTR (IPv4 and IPv6) with per-hop loss and latency, ECMP path detection, route-change events, and optional
  ASN/owner lookup for public hops.

</td><td valign="top">

**Alerting and incidents**
- Rules on down, loss, average and p95 latency, jitter, certificate days left, and an anomaly score against a learned
  baseline (EWMA).
- Hysteresis, deduplication, recovery, maintenance windows and dependency suppression.
- Incidents with acknowledge, assign, notes and resolve.
- Webhook (HMAC-signed), Slack, Discord, Microsoft Teams, Telegram and email, with retries and a delivery log.

</td></tr>
<tr><td valign="top">

**Reports**
- SLA per monitor and per tenant over any range, with CSV export. Gaps count as unavailable, and coverage is reported
  next to availability, so a quiet probe can't look like 100 % uptime.
- ISP evidence report: availability, worst loss periods, incidents, MTR route changes and stated limitations, printable
  to PDF from the browser.

</td><td valign="top">

**Platform**
- Multi-tenant, with role-based access (super admin, tenant admin, operator, auditor, viewer) and scoped API tokens.
- Argon2id passwords, TOTP two-factor with recovery codes, session management, lockout, CSRF protection, audit log.
- Live command centre and a full-screen NOC wallboard, updated over Server-Sent Events.
- REST API with a generated OpenAPI 3.1 document, Prometheus metrics, health and readiness checks.

</td></tr>
</table>

## Architecture

<p align="center"><img src=".github/assets/diagrams/architecture.png" alt="NexusNOC architecture" width="900"></p>

One process runs the HTTP server, scheduler, probes, MTR sessions, alert engine and notification queue. Every probe
destination passes a destination policy first (cloud metadata and other reserved ranges are always refused), and
measurements go to SQLite through a batched write queue. Details: [docs/architecture.md](docs/architecture.md).

## Quick start

You need Docker with Compose v2.

```bash
git clone https://github.com/mansgaming712-hue/nexusnoc.git
cd nexusnoc
docker compose up -d --build
```

Open <http://localhost:8080>. The first visit asks you to create the super admin account. The service listens on
127.0.0.1 only; put it behind a TLS reverse proxy before exposing it (see [docs/installation.md](docs/installation.md)).

**Try the demo** with a local lab of simulated hosts, clearly labelled as a demo throughout the UI:

```bash
docker compose --profile demo up -d --build
docker compose logs demo | grep -i password   # sign in as demo@nexusnoc.local
```

Then open <http://localhost:8081>. Set `NEXUSNOC_DEMO_PASSWORD` to choose the password instead.

<details>
<summary><strong>Run without Docker</strong></summary>

Needs Go 1.26.11 or later and Node.js 22.

```bash
make build                 # builds the web UI and bin/nexusnoc with it embedded
./bin/nexusnoc serve       # data goes to ./data
```

MTR needs a raw socket: give the binary the capability once with `sudo setcap cap_net_raw+ep bin/nexusnoc`. ICMP checks
fall back to unprivileged ping sockets where the kernel allows them (`net.ipv4.ping_group_range` on Linux). Without the
capability, TCP, HTTP, TLS, DNS and NTP checks still work and the System page shows MTR as unavailable.

</details>

## Supported environments

| | Status |
|---|---|
| Linux amd64 (container or binary) | Tested in CI on Ubuntu; the container is the main target |
| Linux arm64 (binary) | Cross-compiled by the release script; not tested on arm64 hardware yet |
| macOS amd64, arm64 (binary) | Cross-compiled only; not tested on macOS yet |
| Windows amd64 (binary) | Cross-compiled only; raw-socket ICMP and MTR are untested there |
| Browsers | Modern evergreen browsers. Not yet validated in a browser test suite (see limitations) |

## Security model

- Listens on 127.0.0.1 in the shipped Compose file; TLS is expected from a reverse proxy.
- Container runs as uid 10001 with a read-only root filesystem, all capabilities dropped except `NET_RAW`.
- Probe targets pass a destination policy: cloud metadata addresses, multicast and reserved ranges are always refused;
  loopback and link-local are refused unless you allow them. Redirects and DNS answers are re-checked at connect time.
- Notification secrets and MFA seeds are encrypted at rest with AES-256-GCM.
- Strict Content-Security-Policy, `X-Frame-Options: DENY`, SameSite=Strict cookies, CSRF tokens on writes, rate limits.

Full model: [docs/security.md](docs/security.md) and [docs/threat-model.md](docs/threat-model.md). Report a
vulnerability privately as described in [SECURITY.md](SECURITY.md).

## Benchmark results

Measured on one Linux sandbox (Intel Xeon 2.1 GHz, 4 cores, 16 GB RAM), against the demo's local lab on loopback, so network
latency isn't part of the numbers. Your results will differ; the method is in [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md)
and `scripts/load-test.sh` and `scripts/soak-test.sh` repeat it.

| Test | Result |
|---|---|
| 1,000 TCP checks every 10 s for 90 s | 0 missed ticks, average schedule delay 0.59 ms (max 10.1 ms), 0 dropped writes, 89 MB RSS, 12.6 % of one CPU core on average |
| The same for 30 minutes | 185,952 probes, 0 missed ticks, 0 dropped writes, memory flat (83 to 100 MB), 9.3 % of one core, overview API median under 12 ms |
| Write path, batches of 1,000 samples | about 144,500 samples/s |
| `GET /api/v1/overview` with 50 monitors | 0.99 ms |
| 24 h of 1-minute samples for one monitor | 5.4 ms |
| 30-day SLA for one monitor | 0.54 ms |

## How it compares

NexusNOC is narrower than a full network management system today. A rough guide from each project's public
documentation, not a side-by-side test; check theirs for current details.

| | NexusNOC 0.1 | Uptime Kuma | SmokePing | Zabbix / LibreNMS |
|---|---|---|---|---|
| Main focus | Reachability, latency, path and incident evidence | Service uptime and status pages | Latency and loss graphs | Full infrastructure and SNMP monitoring |
| Continuous MTR with route-change events | Yes | No | No (latency per target) | Not built in |
| SNMP, interfaces | **No (planned)** | No | No | Yes |
| Distributed probes | **No (planned)** | No | Yes (slaves) | Yes (proxies, pollers) |

## Current limitations

The full list is in [docs/limitations.md](docs/limitations.md). The most important ones:

- Not built yet: SNMP, flow analytics (NetFlow/sFlow/IPFIX), BGP, streaming telemetry, server agents, network discovery,
  topology maps, distributed agents, high availability, automation runbooks, SSO (OIDC/SAML).
- One node with SQLite. There is no clustering; back up the data volume (see
  [docs/disaster-recovery.md](docs/disaster-recovery.md)).
- No browser-based end-to-end tests yet, and no screenshots of the web UI (the demo GIF is drawn from API data).
- Kubernetes manifests are not provided yet; [docs/kubernetes.md](docs/kubernetes.md) explains what a deployment needs.

## Roadmap

Next up (0.2): browser end-to-end tests and real UI screenshots, a Grafana dashboard, Kubernetes manifests, and public
status pages. Then SNMP polling, remote probe agents and discovery (0.3). [ROADMAP.md](ROADMAP.md) explains the order.

## Contributing

Issues and pull requests are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md); `make check` runs what CI runs.
[docs/good-first-issues.md](docs/good-first-issues.md) lists small tasks to start with.
Please follow the [Code of Conduct](CODE_OF_CONDUCT.md). Questions go to [SUPPORT.md](SUPPORT.md).

## Security reporting

Don't open a public issue for a vulnerability. Use GitHub's private vulnerability reporting for this repository, as
described in [SECURITY.md](SECURITY.md).

## License

Apache License 2.0, see [LICENSE](LICENSE). Third-party licences are listed in
[THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
