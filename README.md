<p align="center">
  <img src=".github/assets/brand/logo.svg" alt="NocTower" width="244" height="64">
</p>

<p align="center"><strong>Self-hosted network observability that only shows what it measured.</strong></p>

<p align="center">
  <a href="https://github.com/mansgaming712-hue/noctower/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mansgaming712-hue/noctower/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/mansgaming712-hue/noctower/actions/workflows/codeql.yml"><img alt="CodeQL" src="https://github.com/mansgaming712-hue/noctower/actions/workflows/codeql.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-127a66"></a>
  <a href="go.mod"><img alt="Go 1.26.12" src="https://img.shields.io/badge/go-1.26.12-00add8?logo=go&logoColor=white"></a>
</p>

NocTower (formerly NexusNOC) watches the hosts, links and services you care about with ICMP, TCP, HTTP, TLS, DNS and NTP checks and
continuous MTR, polls enrolled devices over read-only SNMP, takes in flows, syslog and traps, turns what it sees into
correlated incidents, and writes SLA and ISP reports you can hand to a provider. It is one Go binary with a React UI and
an embedded SQLite database, and it starts with one command. When a value wasn't measured, NocTower shows a gap, never
an estimate.

> **Status: alpha.** The latest release is **0.4.0** (renamed from NexusNOC to NocTower, single sign-on with SAML 2.0 &
> LDAP/AD, MSP multi-tenancy, NetFlow/IPFIX/sFlow, alert correlation, Jira & ServiceNow tickets, escalation policies &
> on-call schedules, SNMPv3 `authPriv` traps & syslog/trap alert rules, server-side PDF & scheduled email reports,
> encrypted SSH device config backups, scheduled discovery rescans, statistical capacity forecasting, upgraded topology
> map with site grouping/live utilization colors/SVG+PNG export, and AES-256-GCM encrypted backup/restore CLI). See the
> [changelog](CHANGELOG.md), [security audit](docs/SECURITY-AUDIT.md), and [bug hunt report](docs/BUGHUNT.md).

## The running application

![NocTower tour: command center, wallboard, SNMP interface analytics, LLDP/CDP topology, NetFlow traffic, alert correlation, incidents and SLA reports](.github/assets/demo/tour.gif)

The tour was recorded in a real Chromium window against the labelled demo, a local Net-SNMP agent and NetFlow v5
sent from loopback, all with demo data. It shows the command center, wallboard, SNMP interface analytics, LLDP/CDP
topology, flow top talkers and applications, the alert correlation settings and dependency graph, incidents and SLA
reports. Rebuild it with `tools/demo-render/tour.sh` (it adds the RIPEstat routing watch scene when it can reach
stat.ripe.net; set `NOCTOWER_TEST_RIPE=` to leave it out).

[MP4](.github/assets/demo/tour.mp4) · [Wallboard recording](.github/assets/screenshots/wallboard.gif) ·
[Desktop overview](.github/assets/screenshots/overview-desktop.png) ·
[Mobile overview](.github/assets/screenshots/overview-mobile.png) ·
[Grafana dashboard](.github/assets/screenshots/grafana.png)

## Features

Items marked **partial** work but have documented gaps (see [Current limitations](#current-limitations)). Items marked
*unreleased* are on `main` but not yet in a tagged release.

### Monitoring

- ICMP echo (IPv4 and IPv6), TCP connect, HTTP(S) with status and body checks, TLS certificate expiry and hostname
  match, DNS queries, NTP offset. [Monitoring](docs/monitoring.md)
- Per-check intervals from 1 second to 24 hours, with loss, min/avg/max, standard deviation, jitter and p50/p95/p99
  computed only from received replies.
- Continuous MTR (IPv4 and IPv6) with per-hop loss and latency, ECMP path detection, route-change events and optional
  ASN/owner lookup for public hops.
- Probe agents (`noctower agent`) run checks from other networks over outbound HTTPS and buffer results while offline.
  [Probe agents](docs/agent-deployment.md)

### Devices, topology and routing

- **Partial:** read-only SNMPv2c and SNMPv3 authPriv polling of enrolled devices: interfaces, traffic and utilization,
  host resources (CPU, memory, disk) and entity sensors, with SNMP alert rules. Standard MIBs only. [SNMP](docs/snmp.md)
- Syslog and SNMPv1/v2c/v3 (`authPriv`, SHA-256 + AES) traps from enrolled devices over UDP, with pattern and severity
  alert rules and a filterable log view. [Syslog and traps](docs/snmp.md#syslog-and-traps)
- Encrypted SSH running-config backups for enrolled network devices with versioned history, unified diffs, TOFU/strict
  host-key pinning, and change alerts (both credentials and stored configs sealed with AES-256-GCM).
  [Config backups](docs/config-backup.md)
- Tenant inventory and upgraded interactive topology map from LLDP-MIB and CISCO-CDP-MIB rows: live link status and
  utilization colors (`<50%`, `50–80%`, `≥80%`, down), stable auto layout across refreshes, site grouping, click/double-click
  device or link navigation, and SVG/PNG export; plus address discovery, opt-in active scans (up to 1,024 addresses),
  and scheduled recurring rescans of authorized ranges. [Topology and discovery](docs/topology.md)
- **Partial:** BGP lookups, RPKI validation and hourly routing watches with alert rules, through RIPEstat / RIPE RIS
  only. [Routing](docs/routing-providers.md) · [ISP evidence timeline](docs/isp-evidence.md)

### Flow analytics

- UDP collector for NetFlow v5, NetFlow v9, IPFIX and sFlow v5; one port accepts all four. Off until
  `NOCTOWER_FLOW_LISTEN` is set.
- Only packets from exporters a tenant has enrolled are decoded; everything else is dropped and counted. Counters are
  scaled by the sampling rate.
- Per-minute, per-tenant buckets keep the top `NOCTOWER_FLOW_TOP_N` keys by bytes; the rest is folded into
  per-interface totals, so bandwidth charts stay exact.
- Top sources, destinations, conversations and applications, and bandwidth over time per exporter and interface.
  Decoders are bounds-checked, capped and fuzzed. [NetFlow, IPFIX and sFlow](docs/flows.md)

### Alerting and incidents

- Rules on down, loss, average and p95 latency, jitter, certificate days left, and an anomaly score against a learned
  EWMA baseline; hysteresis, deduplication, recovery and maintenance windows.
- Incidents with acknowledge, assign, notes and resolve.
- Webhook (HMAC-signed), Slack, Discord, Microsoft Teams, Telegram and email, with retries and a delivery log.
- **Alert correlation.** A per-tenant dependency graph built from monitor dependencies (several parents
  allowed), monitors pointed at an enrolled SNMP device, and LLDP/CDP links oriented away from chosen core devices.
  When every path from a node runs into a down node, its alerts attach to the root-cause incident and only the root
  notifies, listing them. Alerts still failing after the root recovers are notified on their own.
  [Alert correlation](docs/correlation.md)
- **Escalation policies and on-call schedules.** Multi-step escalation chains with repeat counts, weekly/daily on-call
  rotations, temporary overrides, and automatic escalation on unacknowledged incidents (stopped on ack/resolve).
  [Escalations](docs/escalations.md)
- **Jira and ServiceNow tickets.** Jira Cloud (email and API token), Jira Server/Data Center (personal
  access token) and ServiceNow (basic auth or OAuth token). Opening an incident files a ticket; acknowledgements,
  assignments and notes become comments; resolving the incident transitions or resolves the ticket. Delivery is
  asynchronous with retries, a reconciler and a correlation key that prevents duplicate tickets.
  [Ticket integrations](docs/tickets.md)

### Reports and capacity forecasting

- SLA per monitor and per tenant over any range, with CSV and pure-Go server-side **PDF** export. Gaps count as
  unavailable and coverage is shown next to availability, so a quiet probe can't look like 100 % uptime.
- ISP evidence report: availability, worst loss periods, incidents, MTR route changes and stated limitations,
  downloadable as **PDF** or printable from the browser.
- **Scheduled email reports:** daily, weekly, or monthly SLA/ISP PDF digests delivered through encrypted SMTP settings
  checked against the destination policy. [Reports](docs/reports.md)
- **Capacity forecasting** (plain statistics, no AI/ML): linear regression with iterative weekly seasonality over stored
  interface/bandwidth, CPU, memory, and disk history showing when a link or device reaches 80% / 100% (or honestly
  reporting `"not enough data"` when history is too short or sparse), with device view, CSV/PDF report, and threshold
  alert rules. [Capacity forecasting](docs/capacity-forecasting.md)

### Identity, access and audit

- Role-based access (super admin, tenant admin, operator, auditor, viewer) and scoped API tokens that never exceed
  their owner's role.
- Argon2id passwords, TOTP two-factor with recovery codes, session management, lockout, CSRF protection and an audit
  log.
- **Single sign-on**, configured per tenant. SAML 2.0, service-provider initiated, with responses
  verified by crewjam/saml and goxmldsig (signature, issuer, audience, destination, validity window, request ID,
  replay). LDAP / Active Directory over ldaps or StartTLS, with an RFC 4515-escaped user filter and empty passwords
  refused. Group-to-role mapping capped at the configuring admin's role, just-in-time provisioning, and optional
  "SSO required" with local super admins kept as the break-glass path. Every sign-in, provisioning and role change is
  audited. [Single sign-on](docs/sso.md)

### Multi-tenancy and MSPs

- Every tenant's data is scoped by tenant; another tenant's object answers 404.
- **MSP hierarchy.** A tenant can be a managed service provider with up to 500 customer tenants, one
  level deep. `msp_admin` and `msp_operator` work in their MSP tenant and can switch into its customers, and no other
  tenant, from a two-factor-verified browser session; switches are audited in both tenants. Includes a customer list
  with roll-up counts, a cross-customer overview and a top-bar tenant switcher. A cross-tenant test generated from the
  route table covers every tenant-scoped route. [Multi-tenant for MSPs](docs/msp.md)

### Operations and high availability

- Live command centre and full-screen NOC wallboard over Server-Sent Events; English and Bahasa Indonesia for the
  shell, command centre, wallboard, topology, discovery and sign-in (other pages are English).
- REST API with OpenAPI 3.1, bearer-authenticated Prometheus metrics, a Grafana dashboard, health and readiness checks.
  [API](docs/api.md)
- Per-monitor public status links with an explicit label, last-observation time and immediate revocation.
- Native HTTPS with hybrid post-quantum key exchange (TLS 1.3, X25519MLKEM768) when a certificate is set.
  [Hybrid TLS](docs/post-quantum-tls.md)
- **Partial:** active/passive high availability with automatic failover. [High availability](docs/high-availability.md)
- Single-node Kubernetes through a Helm chart or static manifests; AES-256-GCM encrypted backup/restore CLI
  (`noctower backup -out noctower.bak` / `noctower restore -in noctower.bak`).
  [Kubernetes](docs/kubernetes.md) · [Disaster recovery](docs/disaster-recovery.md)

## Architecture

```mermaid
flowchart LR
    Browser["Browser UI<br/>React, SSE"]
    Clients["API clients,<br/>Prometheus"]
    Agents["Probe agents"]
    IdP["SAML IdP"]
    Devices["Routers, switches,<br/>firewalls"]

    subgraph NocTower["noctower serve: one Go process"]
        API["HTTP server<br/>REST API, auth, RBAC,<br/>tenant scoping, SSO"]
        Sched["Scheduler<br/>probes and MTR"]
        SNMP["SNMP poller"]
        Logs["Syslog and trap<br/>receiver (UDP)"]
        Flow["Flow collector (UDP)<br/>NetFlow, IPFIX, sFlow"]
        Alert["Alert engine and<br/>correlation engine"]
        Notify["Notification queue"]
        Tickets["Ticket worker<br/>and reconciler"]
        Policy{{"Destination policy"}}
        DB[("SQLite (WAL)")]
        Hub["Event hub"]
    end

    Browser --> API
    Clients --> API
    Agents -->|"outbound HTTPS"| API
    IdP -.->|"signed response<br/>via the browser"| API
    Devices -->|"UDP"| Logs
    Devices -->|"UDP"| Flow
    Sched --> Alert
    SNMP --> Alert
    Alert --> Notify
    Alert --> Tickets
    Alert --> Hub
    Hub --> API
    Sched --> DB
    SNMP --> DB
    Logs --> DB
    Flow --> DB
    Alert --> DB
    API --> DB
    Sched --> Policy
    SNMP --> Policy
    Notify --> Policy
    Tickets --> Policy
    API -->|"LDAP bind"| Policy
    Policy --> Net["Your network and services,<br/>chat, Jira, ServiceNow,<br/>LDAP directories"]
```

One process runs the HTTP server, scheduler, probes, MTR sessions, SNMP poller, the syslog, trap and flow UDP
listeners, the alert and correlation engine, the notification queue and the ticket worker. Outbound connections
(probes, SNMP, webhooks and chat, ticket systems, LDAP directories) pass the same destination policy, checked again at
connect time; cloud metadata addresses are always refused. Measurements reach SQLite through a batched write queue.
Ticket calls run from a bounded in-memory queue with retries, so a slow ticket system never blocks alerting. Optional
high availability adds a standby node that copies database snapshots from the primary.
Details: [docs/architecture.md](docs/architecture.md).

## Quick start

**Run the published container image** (multi-arch `linux/amd64` and `linux/arm64` on GHCR):

```bash
docker run -d --name noctower \
  -p 127.0.0.1:8080:8080 \
  -v noctower-data:/data \
  ghcr.io/mansgaming712-hue/noctower:0.4.0
```

For Helm, point the chart at the published image with `--set image.repository=ghcr.io/mansgaming712-hue/noctower --set image.tag=0.4.0`.

**Or build with Docker Compose v2:**

```bash
git clone https://github.com/mansgaming712-hue/NocTower.git
cd NocTower
docker compose up -d --build
```

Open <http://localhost:8080>. The first visit asks you to create the super admin account. The service listens on
127.0.0.1 only. Before exposing it, either give it a certificate for native hybrid post-quantum HTTPS
([docs/post-quantum-tls.md](docs/post-quantum-tls.md)) or put it behind a TLS reverse proxy
([docs/installation.md](docs/installation.md)).

**Try the demo** with a local lab of simulated hosts, clearly labelled as a demo throughout the UI:

```bash
docker compose --profile demo up -d --build
docker compose logs demo | grep -i password   # sign in as demo@noctower.local
```

Then open <http://localhost:8081>. Set `NOCTOWER_DEMO_PASSWORD` to choose the password instead.

The UDP receivers are off by default. To collect flows, set `NOCTOWER_FLOW_LISTEN=:2055`, publish that port as UDP
(`2055:2055/udp`) and enroll each exporter under **Monitor → Flows** ([docs/flows.md](docs/flows.md)). Syslog and traps
work the same way with `NOCTOWER_SYSLOG_ADDR` and `NOCTOWER_TRAP_ADDR` ([docs/snmp.md](docs/snmp.md#syslog-and-traps)).

<details>
<summary><strong>Run without Docker</strong></summary>

Needs Go 1.26.12 or later and Node.js 22.

```bash
make build                 # builds the web UI and bin/noctower with it embedded
./bin/noctower serve       # data goes to ./data
```

MTR needs a raw socket: give the binary the capability once with `sudo setcap cap_net_raw+ep bin/noctower`. ICMP checks
fall back to unprivileged ping sockets where the kernel allows them (`net.ipv4.ping_group_range` on Linux). Without the
capability, TCP, HTTP, TLS, DNS and NTP checks still work and the System page shows MTR as unavailable.

</details>

## Configuration

NocTower reads `NOCTOWER_*` environment variables. With Compose, copy [`.env.example`](.env.example) to `.env`. Secrets
can also be read from a file named by `<NAME>_FILE`. The most important variables:

| Variable | Default | Purpose |
|---|---|---|
| `NOCTOWER_ADDR` | `:8080` | Listen address |
| `NOCTOWER_DATA_DIR` | `./data` (`/data` in the image) | Database and generated secret key |
| `NOCTOWER_PUBLIC_URL` | empty | The URL users open. Used for the Origin check and `Secure` cookies; **required for SAML** (entity ID and ACS URL) |
| `NOCTOWER_SECRET_KEY` | generated | **Secret**, 32+ characters. Seals notification credentials, MFA seeds, SSO secrets and ticket credentials. Back it up with the database |
| `NOCTOWER_TLS_CERT_FILE`, `NOCTOWER_TLS_KEY_FILE` | empty | Native HTTPS with hybrid post-quantum key exchange |
| `NOCTOWER_TRUSTED_PROXIES` | empty | Reverse proxies whose `X-Forwarded-For` is trusted |
| `NOCTOWER_METRICS_TOKEN` | empty | **Secret.** Enables `/metrics` with a bearer token |
| `NOCTOWER_ALLOW_CIDRS`, `NOCTOWER_DENY_CIDRS` | empty | Destination policy: ranges probes may or may not reach |
| `NOCTOWER_RETENTION_RAW_DAYS`, `NOCTOWER_RETENTION_AGG_DAYS` | `7`, `90` | Days of raw samples (flow buckets follow this) and of one-minute rollups (ticket activity follows this) |
| `NOCTOWER_SYSLOG_ADDR`, `NOCTOWER_TRAP_ADDR` | off | UDP addresses for syslog and SNMP traps |
| `NOCTOWER_HA_ROLE` | empty | `primary` or `standby` for the active/passive pair |
| `NOCTOWER_FLOW_LISTEN` | off | UDP addresses for the flow collector, e.g. `:2055` or `:2055,:4739,:6343` (at most 8) |
| `NOCTOWER_FLOW_TOP_N` | `200` | Flow keys kept per tenant and minute, by bytes (10 to 5000) |
| `NOCTOWER_CORRELATION_WINDOW_S` | `120` | Default alert correlation window for tenants without their own: 10 to 3600, or `0` to turn correlation off by default |
| `NOCTOWER_LDAP_ALLOW_PLAINTEXT` | `false` | Allow plain `ldap://` without StartTLS; each tenant must opt in too. Lab networks only |
| `NOCTOWER_TICKETS_ALLOW_HTTP` | `false` | Allow `http://` ticket system URLs. Lab or trusted networks only |
| `NOCTOWER_JIRA_URL`, `NOCTOWER_JIRA_USER`, `NOCTOWER_JIRA_TOKEN` | empty | Optional server-wide Jira credentials (the token is **secret**), only ever sent to that URL |
| `NOCTOWER_SERVICENOW_URL`, `NOCTOWER_SERVICENOW_USER`, `NOCTOWER_SERVICENOW_PASSWORD`, `NOCTOWER_SERVICENOW_TOKEN` | empty | Optional server-wide ServiceNow credentials (password and token are **secret**), only ever sent to that URL |

SSO, MSP customers, correlation settings and ticket integrations are otherwise configured per tenant in the UI. Every
variable, including the probe agent and high-availability settings, is described in
[docs/configuration.md](docs/configuration.md).

## Supported environments

| | Status |
|---|---|
| Linux amd64 (container or binary) | Tested in CI on Ubuntu; the container is the main target |
| Linux arm64 (binary) | Cross-compiled by the release script; not tested on arm64 hardware yet |
| macOS | arm64 development binary, SQLite migration, restore and browser suite exercised on Apple M2. amd64 runtime verification remains open |
| Windows amd64 (binary) | Cross-compiled only; raw-socket ICMP and MTR are untested there |
| Browsers | Playwright on desktop and mobile-size Chromium. Firefox, Safari and physical mobile devices remain unverified |

## Security model

- Listens on 127.0.0.1 in the shipped Compose file. With a certificate and key set, it serves HTTPS itself and requires
  TLS 1.3 with hybrid post-quantum key exchange (X25519MLKEM768); classical-only clients are refused. Without them it
  serves plain HTTP, so use a reverse proxy for TLS (and configure the proxy for X25519MLKEM768).
- Container runs as uid 10001 with a read-only root filesystem, all capabilities dropped except `NET_RAW`.
- One destination policy for probes, webhooks, ticket systems and LDAP directories: cloud metadata addresses,
  multicast and reserved ranges are always refused; loopback and link-local are refused unless you allow them.
  Addresses are re-checked at connect time, so redirects and DNS rebinding can't get around it.
- Notification secrets, MFA seeds, SSO secrets (LDAP service password, SAML signing key) and ticket credentials are
  encrypted at rest with AES-256-GCM. SSO and ticket credentials are write-only in the API.
- SAML responses must carry a valid signature from a configured IdP certificate (SHA-1 signatures are refused) and
  are checked for issuer, audience, destination, validity, request ID and replay; only the signed element is read. An
  identity provider can never sign in to another tenant's account, a local super admin, or an account that outranks
  the admin who configured it.
- MSP staff can enter only their own customers, re-checked in the database on every request, and only with two-factor
  authentication. A tenant header naming a tenant the caller may not use answers 404.
- The flow, syslog and trap receivers keep packets only from enrolled source addresses. UDP is unauthenticated, so
  keep these ports on a management network or filter them at the firewall.
- Strict Content-Security-Policy, `X-Frame-Options: DENY`, SameSite=Strict cookies, CSRF tokens on writes, rate limits.

Full model: [docs/security.md](docs/security.md) and [docs/threat-model.md](docs/threat-model.md).

## Benchmark results

These are the archived 0.1.0 measurements from 2026-11-29, taken on one Linux sandbox (Intel Xeon 2.1 GHz, 4 cores,
16 GB RAM) against the demo's local lab on loopback, so network latency isn't part of the numbers. They don't cover
SNMP, routing, native HTTPS, or any of the unreleased features (flow collection, correlation, tickets, SSO). Later 0.2
development runs on an Apple M2 are in the [benchmark report](docs/BENCHMARK_REPORT.md). Your results will differ;
`scripts/load-test.sh` and `scripts/soak-test.sh` repeat the method.

| Test | Result |
|---|---|
| 1,000 TCP checks every 10 s for 90 s | 0 missed ticks, average schedule delay 0.59 ms (max 10.1 ms), 0 dropped writes, 89 MB RSS, 12.6 % of one CPU core on average |
| The same for 30 minutes | 185,952 probes, 0 missed ticks, 0 dropped writes, memory flat (83 to 100 MB), 9.3 % of one core, overview API median under 12 ms |
| Write path, batches of 1,000 samples | about 144,500 samples/s |
| `GET /api/v1/overview` with 50 monitors | 0.99 ms |
| 24 h of 1-minute samples for one monitor | 5.4 ms |
| 30-day SLA for one monitor | 0.54 ms |

## How it compares

NocTower is narrower than a full network management system today. A rough guide from each project's public
documentation, not a side-by-side test; check theirs for current details.

| | NocTower 0.3 | Uptime Kuma | SmokePing | Zabbix / LibreNMS |
|---|---|---|---|---|
| Main focus | Reachability, latency, path and incident evidence | Service uptime and status pages | Latency and loss graphs | Full infrastructure and SNMP monitoring |
| Continuous MTR with route-change events | Yes | No | No (latency per target) | Not built in |
| SNMP, interfaces | **Partial** (read-only, standard MIBs, enrolled devices only) | No | No | Yes |
| Distributed probes | Yes (probe agents) | No | Yes (slaves) | Yes (proxies, pollers) |
| Syslog and SNMP traps | **Partial** (UDP, v1/v2c, enrolled devices only) | No | No | Yes |
| High availability | **Partial** (active/passive pair, snapshot copies) | No | No | Yes |

The unreleased features on `main` (SSO, MSP tenancy, flows, correlation, tickets) have not been compared with these
projects.

## Current limitations

The full list is in [docs/limitations.md](docs/limitations.md), and each feature page lists its own limits. The most
important ones:

- **Not built:** OIDC single sign-on and SCIM, streaming telemetry, server agents, automation runbooks.
- **Partial:** SNMP (standard MIBs only, no vendor MIBs or hardware certification), syslog and traps (UDP, v1/v2c, no
  alert rules on messages yet), passive BGP/RPKI (RIPEstat only, hourly watches), topology (one-sided LLDP/CDP
  advertisements from enrolled devices) and discovery (no scheduled rescans or fingerprinting).
- **SSO:** SAML encrypted assertions, single logout and IdP-initiated sign-in are not supported. The service-provider
  key can only be rotated by removing and recreating the configuration. LDAP nested groups count only if the directory
  reports them in the group attribute. The automated tests use an in-process SAML identity provider and LDAP server.
  [Details](docs/sso.md#limits)
- **MSP tenancy:** one level only (customers can't have customers), tenants can't be deleted, and there is no single
  list of every customer's monitors. [Details](docs/msp.md#limitations)
- **Flows:** no flow alert rules, AS or geolocation enrichment, MPLS/VXLAN inner headers, NetFlow v1/v7/v8, sFlow
  counter storage, relays or per-flow (unaggregated) storage. Traffic is stored by arrival minute, not flow start time.
  [Details](docs/flows.md#not-built-yet)
- **Correlation:** an alert behind a failing upstream that has no open incident yet is held, without a notification,
  for up to one correlation window (120 s by default), and up to two windows across a restart because monitor state is
  kept in memory. Host-name targets are not matched to SNMP devices. [Details](docs/correlation.md#limits)
- **Tickets:** the automated tests run against in-process fakes of the Jira and ServiceNow REST APIs; no live instance
  is part of the test suite. Comments still queued at shutdown are lost (creates and resolves are recovered), changes
  made in the ticket system aren't copied back, ServiceNow OAuth tokens aren't refreshed, and Jira Cloud's search lag
  can in rare cases let a retry file a second issue. [Details](docs/tickets.md#limits)
- **Storage and scale:** SQLite on each node. High availability is an active/passive pair that can lose up to one sync
  interval on failover; there is no multi-node clustering. Kubernetes runs one SQLite writer on a persistent volume.
  Back up the data volume ([docs/disaster-recovery.md](docs/disaster-recovery.md)).

## Documentation

| Topic | Pages |
|---|---|
| Getting started | [Installation](docs/installation.md) · [Configuration](docs/configuration.md) · [Upgrading](docs/upgrading.md) · [Troubleshooting](docs/troubleshooting.md) |
| Deployment | [Hybrid post-quantum TLS](docs/post-quantum-tls.md) · [Kubernetes](docs/kubernetes.md) · [High availability](docs/high-availability.md) · [Disaster recovery](docs/disaster-recovery.md) · [Probe agents](docs/agent-deployment.md) |
| Monitoring and devices | [Monitoring](docs/monitoring.md) · [SNMP, syslog and traps](docs/snmp.md) · [Topology and discovery](docs/topology.md) · [Passive routing](docs/routing-providers.md) · [ISP evidence timeline](docs/isp-evidence.md) · [Network intelligence notes](docs/network-intelligence-candidate.md) |
| Enterprise | [Single sign-on](docs/sso.md) · [Multi-tenant for MSPs](docs/msp.md) · [NetFlow, IPFIX and sFlow](docs/flows.md) · [Alert correlation](docs/correlation.md) · [Ticket integrations](docs/tickets.md) |
| Reference | [API](docs/api.md) · [Architecture](docs/architecture.md) · [Decisions](docs/DECISIONS.md) · [Security](docs/security.md) · [Threat model](docs/threat-model.md) · [Limitations](docs/limitations.md) |
| Evidence | [Performance](docs/performance.md) · [Benchmark report](docs/BENCHMARK_REPORT.md) · [Phase A verification](docs/phase-a-verification.md) |
| Project | [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) · [Good first issues](docs/good-first-issues.md) · [Support](SUPPORT.md) |

## Roadmap

0.3.0 added probe agents, active discovery, high availability and syslog/trap intake on top of 0.2's read-only SNMP,
passive BGP and RPKI, topology and ISP evidence. SSO, MSP tenancy, flow collection, alert correlation and ticketing are
on `main` for the next release. Still to come: alert rules on syslog and traps, SNMPv3 traps and closing open
validation gates. Each milestone requires its own evidence. [Roadmap](ROADMAP.md)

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
