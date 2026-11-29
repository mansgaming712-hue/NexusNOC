# NexusNOC, one page

**Self-hosted network observability that only shows what it measured.** Open source, Apache-2.0.

## The problem

Network teams need evidence: when did loss start, where on the path, how long did it last, and what was availability
really. Many tools fill missing data with zeros or the last value, or count unmeasured time as up, so the numbers can't
be trusted in a dispute with a provider.

## What NexusNOC does

| | |
|---|---|
| **Checks** | ICMP (v4/v6), TCP, HTTP(S), TLS, DNS, NTP; 1 s to 24 h |
| **Path** | Continuous MTR, per-hop loss and latency, ECMP, route-change history, ASN owners |
| **Alerting** | Loss, latency, p95, jitter, certificate expiry, anomaly score; hysteresis, maintenance, dependencies |
| **Incidents** | Acknowledge, assign, notes, resolve, timeline |
| **Notifications** | Signed webhooks, Slack, Discord, Teams, Telegram, email |
| **Reports** | SLA with coverage, CSV; ISP evidence report |
| **Access** | Multi-tenant, five roles, scoped tokens, TOTP, audit log |
| **Integration** | REST + OpenAPI 3.1, Server-Sent Events, Prometheus metrics |

## How it runs

One Go binary with an embedded database and web UI. Ships as a non-root, read-only container that needs only
`CAP_NET_RAW`. Starts with `docker compose up -d --build`.

## Measured

4 cores: 1,000 checks every 10 s, 0 missed ticks, 0.62 ms average scheduling delay, 84 MB RAM.

## Today's limits

Single node (no HA). No SNMP, flows, BGP, distributed agents or SSO yet. No browser end-to-end tests yet.

## Who it's for

Network and platform engineers, MSPs and ISPs' customers who need trustworthy reachability and path data they host
themselves.
