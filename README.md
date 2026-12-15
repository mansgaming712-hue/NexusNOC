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

> **0.3.0 (alpha).** Adds probe agents for checks from other networks, opt-in active discovery, active/passive high availability, and syslog and SNMP trap intake, plus an interactive topology map and an Indonesian interface. 0.2.x added a multi-platform container image, read-only SNMP, passive BGP/RPKI evidence, LLDP/CDP topology, an ISP evidence timeline, post-quantum TLS by default, authenticated metrics, status links and single-node Kubernetes. The verification record distinguishes local runs from cluster and release gates. [Changelog](CHANGELOG.md) · [Verification](docs/phase-a-verification.md)

Set `NEXUSNOC_TLS_CERT_FILE` and `NEXUSNOC_TLS_KEY_FILE` and the binary serves the dashboard and API over HTTPS that
requires hybrid post-quantum key exchange (TLS 1.3, X25519MLKEM768). Without a certificate it serves plain HTTP.
[Set up hybrid TLS](docs/post-quantum-tls.md)

Explore configured targets and the LLDP neighbors reported by enrolled devices. [Network topology](docs/topology.md)

Compare local measurements with public collector observations in a printable [ISP evidence timeline](docs/isp-evidence.md).

[Network intelligence notes and upgrade procedure](docs/network-intelligence-candidate.md)

## The running application

![NexusNOC tour: command center, wallboard, SNMP interface analytics, LLDP/CDP topology, RPKI routing watch, incidents and SLA reports](.github/assets/demo/tour.gif)

The tour is recorded in a real Chromium window against the labelled demo, a local Net-SNMP agent and a live RIPEstat RPKI watch for 193.0.0.0/21. It shows the command center, wallboard, SNMP interface analytics, LLDP/CDP topology, routing watches, incidents and SLA reports. Rebuild it with `tools/demo-render/tour.sh`. [MP4](.github/assets/demo/tour.mp4) · [Wallboard recording](.github/assets/screenshots/wallboard.gif)

The wallboard recording shows the built-in loopback lab in a real Chromium window. The demo label stays visible while the clock and measurements update. A paused check, lost reply or unavailable measurement retains its own state. [Desktop overview](.github/assets/screenshots/overview-desktop.png) · [Mobile overview](.github/assets/screenshots/overview-mobile.png)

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
- Probe agents (`nexusnoc agent`) run checks from other networks over outbound HTTPS, buffering results while
  offline. [Probe agents](docs/agent-deployment.md)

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
- English and Bahasa Indonesia interface for the shell, command centre, wallboard, topology, discovery and sign-in
  (other pages are English for now).
- REST API with OpenAPI 3.1, bearer-authenticated Prometheus scrapes, Grafana dashboard, health and readiness checks.
- Per-monitor public status links with an explicit display label, a last-observation timestamp and immediate revocation.
- Optional active/passive high availability with automatic failover. [High availability](docs/high-availability.md)

</td></tr>
<tr><td valign="top">

**SNMP, inventory and topology (partial)**
- Read-only SNMPv2c and SNMPv3 authPriv polling of explicitly enrolled devices: interfaces, traffic and utilization,
  standard host resources and entity sensors, with SNMP alert rules. Standard MIBs only; no vendor-specific MIBs and
  no hardware model certification. [SNMP](docs/snmp.md)
- Tenant inventory and an interactive neighbor map built from LLDP-MIB and CISCO-CDP-MIB rows reported by enrolled
  devices, with a list view for searching.
- Address discovery that reconciles an authorized CIDR with retained ICMP and SNMP observations, plus an opt-in active
  scan (ping and TCP handshakes, up to 1,024 addresses) of ranges an administrator has authorized.
  [Topology and discovery](docs/topology.md)
- Syslog and SNMPv1/v2c traps from enrolled devices, in a filterable log view. [Syslog and traps](docs/snmp.md#syslog-and-traps)

</td><td valign="top">

**Passive routing (partial)**
- Interactive BGP lookups (prefix snapshots, ASN prefixes, one hour of updates) and RPKI validation through one
  provider, RIPEstat / RIPE RIS.
- Hourly routing watches with alert rules for origin, visibility, withdrawal, path and RPKI changes.
- No BGP session or BMP feed of your own, and no other providers. [Routing](docs/routing-providers.md)

</td></tr>
</table>

## Architecture

<p align="center"><img src=".github/assets/diagrams/architecture.png" alt="NexusNOC architecture" width="900"></p>

One process runs the HTTP server, scheduler, probes, MTR sessions, alert engine and notification queue. Every probe
destination passes a destination policy first (cloud metadata and other reserved ranges are always refused), and
measurements go to SQLite through a batched write queue. Details: [docs/architecture.md](docs/architecture.md).

## Quick start

Run the published image without cloning the repository. You need Docker.

```bash
docker run -d --name nexusnoc --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v nexusnoc-data:/data \
  -e NEXUSNOC_PUBLIC_URL=http://localhost:8080 \
  --read-only --tmpfs /tmp:size=16m,mode=1777 \
  --cap-drop ALL --cap-add NET_RAW \
  ghcr.io/mansgaming712-hue/nexusnoc:0.2.1
```

### Build from source with Compose

This method needs Docker with Compose v2.

```bash
git clone https://github.com/mansgaming712-hue/nexusnoc.git
cd nexusnoc
docker compose up -d --build
```

With either method, open <http://localhost:8080>. The first visit asks you to create the super admin account. The
service listens on 127.0.0.1 only. Before exposing it, either give it a certificate for native hybrid post-quantum HTTPS
([docs/post-quantum-tls.md](docs/post-quantum-tls.md)) or put it behind a TLS reverse proxy
([docs/installation.md](docs/installation.md)).

**Try the demo** from the cloned repository with Compose. It runs a local lab of simulated hosts, clearly labelled as
a demo throughout the UI:

```bash
docker compose --profile demo up -d --build
docker compose logs demo | grep -i password   # sign in as demo@nexusnoc.local
```

Then open <http://localhost:8081>. Set `NEXUSNOC_DEMO_PASSWORD` to choose the password instead.

<details>
<summary><strong>Run without Docker</strong></summary>

Needs Go 1.26.12 or later and Node.js 22.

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
| Linux arm64 (binary and container image) | The binary is cross-compiled by the release script and the container image is published for arm64; neither has been run on arm64 hardware yet |
| macOS | arm64 development binary, SQLite migration, restore and browser suite exercised on Apple M2. amd64 runtime verification remains open |
| Windows amd64 (binary) | Cross-compiled only; raw-socket ICMP and MTR are untested there |
| Browsers | Playwright on desktop and mobile-size Chromium. Firefox, Safari and physical mobile devices remain unverified |

## Security model

- Listens on 127.0.0.1 in the shipped Compose file. With a certificate and key set, it serves HTTPS itself and requires
  TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768); classical-only clients are refused. Without them it
  serves plain HTTP, so use a reverse proxy for TLS (and configure the proxy for X25519MLKEM768).
- Container runs as uid 10001 with a read-only root filesystem, all capabilities dropped except `NET_RAW`.
- Probe targets pass a destination policy: cloud metadata addresses, multicast and reserved ranges are always refused;
  loopback and link-local are refused unless you allow them. Redirects and DNS answers are re-checked at connect time.
- Notification secrets and MFA seeds are encrypted at rest with AES-256-GCM.
- Strict Content-Security-Policy, `X-Frame-Options: DENY`, SameSite=Strict cookies, CSRF tokens on writes, rate limits.

Full model: [docs/security.md](docs/security.md) and [docs/threat-model.md](docs/threat-model.md). Report a
vulnerability privately as described in [SECURITY.md](SECURITY.md).

## Benchmark results

These are the archived 0.1.0 measurements from 2026-11-29, taken on one Linux sandbox (Intel Xeon 2.1 GHz, 4 cores,
16 GB RAM) against the demo's local lab on loopback, so network latency isn't part of the numbers. They don't cover
SNMP, routing or native HTTPS. Later 0.2 development runs on an Apple M2 are in the
[benchmark report](docs/BENCHMARK_REPORT.md). Your results will differ; `scripts/load-test.sh` and
`scripts/soak-test.sh` repeat the method.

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

| | NexusNOC 0.3 | Uptime Kuma | SmokePing | Zabbix / LibreNMS |
|---|---|---|---|---|
| Main focus | Reachability, latency, path and incident evidence | Service uptime and status pages | Latency and loss graphs | Full infrastructure and SNMP monitoring |
| Continuous MTR with route-change events | Yes | No | No (latency per target) | Not built in |
| SNMP, interfaces | **Partial** (read-only, standard MIBs, enrolled devices only) | No | No | Yes |
| Distributed probes | Yes (probe agents) | No | Yes (slaves) | Yes (proxies, pollers) |
| Syslog and SNMP traps | **Partial** (UDP, v1/v2c, enrolled devices only) | No | No | Yes |
| High availability | **Partial** (active/passive pair, snapshot copies) | No | No | Yes |

## Current limitations

The full list is in [docs/limitations.md](docs/limitations.md). The most important ones:

- Not built yet: flow analytics (NetFlow/sFlow/IPFIX), streaming telemetry, server agents,
  automation runbooks, SSO (OIDC/SAML).
- Partial: SNMP (standard MIBs only, no vendor MIBs or hardware certification), syslog and traps (UDP, v1/v2c, no
  alert rules on messages yet), passive BGP/RPKI (RIPEstat only, hourly watches), topology (one-sided LLDP/CDP
  advertisements from enrolled devices) and discovery (no scheduled rescans or fingerprinting).
- SQLite on each node. High availability is an active/passive pair that can lose up to one sync interval on failover;
  there is no multi-node clustering. Back up the data volume (see [docs/disaster-recovery.md](docs/disaster-recovery.md)).
- Kubernetes uses one SQLite writer and a persistent volume. The chart, static manifests and cluster verification instructions are in [docs/kubernetes.md](docs/kubernetes.md).

## Roadmap

0.3.0 adds probe agents, active discovery, high availability and syslog/trap intake on top of 0.2's read-only SNMP, passive BGP and RPKI, topology and ISP evidence. Next come alert rules on syslog and traps, SNMPv3 traps, closing open validation gates and incident correlation. Each milestone requires its own evidence. [Roadmap](ROADMAP.md)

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
