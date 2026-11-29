# NexusNOC 0.1.0

NexusNOC is a self-hosted, open-source network observability tool. It checks the hosts, links and services you care
about, traces the path to them continuously, opens incidents when something breaks, and writes reports you can hand to
a provider. It replaces Who's On My WiFi, which only listed devices on a home network.

## What's in 0.1.0

- **Checks:** ICMP (IPv4 and IPv6), TCP, HTTP(S) with status and keyword, TLS certificate expiry and hostname, DNS, NTP.
  Intervals from 1 second to 24 hours.
- **Continuous MTR** with per-hop loss and latency, ECMP detection, route-change events and optional ASN owner lookup.
- **Honest statistics:** loss, latency percentiles and jitter come only from replies that arrived. Missing data is a
  gap, and SLA reports show coverage next to availability.
- **Alerting and incidents:** thresholds and an anomaly score, hysteresis, maintenance windows, dependencies, and
  notifications to webhooks, Slack, Discord, Teams, Telegram and email.
- **Reports:** SLA with CSV export, and an ISP evidence report you can print to PDF.
- **Multi-tenant access control:** five roles, scoped API tokens, TOTP two-factor, audit log.
- **Operations:** OpenAPI 3.1, live updates, Prometheus metrics, a hardened container that starts with
  `docker compose up -d --build`.

## Measured, not promised

On a 4-core sandbox, 1,000 TCP checks every 10 seconds ran for 90 seconds with no missed ticks, 0.62 ms average
scheduling delay and 84 MB of memory. Details and the script to repeat it are in BENCHMARK_REPORT.md.

## Not there yet

SNMP, flow analytics, BGP, distributed agents, high availability and SSO are on the roadmap, not in this release. There
are no browser end-to-end tests or recorded demos yet. See docs/limitations.md.

## Get it

```bash
git clone https://github.com/mansgaming712-hue/nexusnoc.git
cd nexusnoc && docker compose up -d --build
```

Verify release archives with `SHA256SUMS`; a CycloneDX SBOM is attached. Licensed under Apache-2.0.
