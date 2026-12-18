# Monitoring

## Checks

Each monitor has a kind, a target, an interval (1 second to 24 hours) and a timeout. Every attempt becomes one sample:
success or failure, the round-trip time if a reply came, and an error class if not.

| Kind | Target | Options | Measures |
|---|---|---|---|
| `icmp` | IP or hostname | `ipv6=true` to force IPv6 | Echo round-trip time; a missing reply is loss |
| `tcp` | IP or hostname, plus port | `ipv6=true` | Time to complete the TCP handshake |
| `http` | `http://` or `https://` URL | `method=HEAD`, `expect_status` (e.g. `200` or `200-299`), `keyword` the body must contain (not with `method=HEAD`, which has no body), `insecure=true` to skip certificate checks | Time to the response; fails on wrong status, missing keyword or bad certificate |
| `tls` | Hostname, port (default 443) | `server_name`, `allow_untrusted=true` | Handshake time, certificate validity, hostname match, days until expiry |
| `dns` | Name to resolve | `type` (A, AAAA, MX, TXT, …), `server`, `expect` value, `tcp=true` | Query time; fails on error, empty answer or unexpected value |
| `ntp` | NTP server | – | Request time and clock offset |

HTTP checks don't follow redirects to addresses the policy refuses, and every target is checked against the
destination policy before any packet leaves (see [configuration.md](configuration.md#destination-policy)).

`POST /api/v1/monitors/test` (the **Test** button in the UI) runs one attempt without saving the monitor.

## Statistics

Computed from samples only, in `internal/stats`:

- **Loss** is failed attempts divided by all attempts.
- **Latency** (min, average, max, standard deviation, p50, p95, p99) uses successful attempts only. With no successful
  attempt in a window, latency is empty, never zero.
- **Jitter** is the mean absolute difference between consecutive successful RTTs, the same idea as RFC 3550 without its
  smoothing.
- **Percentiles** use the nearest-rank method.

Raw samples are rolled up every minute (count sent, count received, min, average, max, p95). Each run rebuilds the
last 30 minutes, plus older buckets that received samples since the previous run (an agent's buffered results, writes
retried after a database outage) and the buckets a restart left unbuilt. The UI reads rollups for long ranges and raw
samples for short ones.

## MTR

An MTR session traces the path to a target continuously: every round sends probes with TTL 1 to `max_hops` (1 to 64),
every `interval_s` (1 to 300) seconds. For each hop it keeps loss and latency statistics.

- **Silent hops** (no reply at all) are shown as `*`, not as 100 % loss of the destination.
- **Rate-limited intermediate hops:** loss on a middle hop that doesn't carry on to later hops is shown as that hop's
  own ICMP rate limiting, not as path loss. Loss that persists to the destination is forwarding loss.
- **ECMP:** when one TTL answers from several addresses, all are listed.
- **Route changes:** a changed hop sequence becomes an event with the before and after path.
- **ASN lookup** (optional, on by default): public hop addresses get their autonomous system and owner from Team Cymru's
  DNS service. Private addresses are never sent. Turn it off with `NEXUSNOC_ASN_LOOKUP=false`.

MTR needs a raw socket (`CAP_NET_RAW`); the System page says when it is unavailable.

## Alert rules

A rule watches one metric over the last `window` samples (1 to 1000) of one monitor or all monitors in a tenant.

| Metric | Meaning |
|---|---|
| `down` | 1 when every sample in the window failed |
| `loss_pct` | Percent of failed attempts |
| `latency_avg_ms` | Mean RTT of successful attempts |
| `latency_p95_ms` | 95th percentile RTT |
| `jitter_ms` | Mean absolute difference of consecutive RTTs |
| `cert_days_left` | TLS checks: days until the leaf certificate expires |
| `anomaly_z` | How many standard deviations the latest RTT is from the monitor's baseline |

- **Hysteresis:** a rule fires after `for_count` consecutive breaching evaluations and recovers after the same number
  of clear ones (1 to 100).
- **Cooldown:** repeat notifications for the same open incident wait `cooldown_s` seconds.
- **Deduplication:** one open incident per rule and monitor.
- **Maintenance windows** suppress notifications for the monitors they cover.
- **Dependencies and correlation:** set **Depends on** (the `depends_on` option, comma-separated monitor ids, up to 16)
  on a monitor. While every parent is down, the child's alerts join the parent's incident as correlated alerts instead
  of notifying on their own. Monitors pointed at an SNMP device's address and LLDP/CDP links between devices add
  dependencies too. See [Alert correlation](correlation.md).
- **Anomaly baseline:** an exponentially weighted mean and variance (weight 0.05 for the newest sample). It scores
  nothing until it has 30 samples, and starts again when the monitor's kind, target, port, agent or probe options
  change. A metric with no data doesn't fire.

## Incidents

An incident opens when a rule fires and resolves when it recovers or someone resolves it, or when its monitor or rule
is deleted or disabled, or when the rule is edited so that it no longer covers that monitor. Operators can acknowledge, assign and add notes. Every change is in the incident timeline and the audit log.

## Notifications

| Channel | Config |
|---|---|
| Webhook | `url`, optional `secret`: the body is signed with HMAC-SHA256 in `X-NexusNOC-Signature` |
| Slack, Discord, Microsoft Teams | Incoming webhook `url` |
| Telegram | `bot_token`, `chat_id` |
| Email | `smtp_host`, `smtp_port` (465 for TLS, otherwise STARTTLS is required), `username`, `password`, `from`, `to` |

Credentials are encrypted at rest and never returned by the API. Deliveries are retried with backoff; every attempt is
in the delivery log (**Alerting → Channels**). **Send test** sends a real test message.

## SLA and ISP reports

- **Availability** = successful attempts / expected attempts. A period with no measurement counts as unavailable. Expected attempts end at the time of the report: a range that ends in the future counts only the part that has passed.
- **Measured uptime** = successful attempts / attempts actually made.
- **Coverage** = attempts made / expected attempts.

Showing all three keeps a stopped or overloaded probe from looking like perfect uptime. The SLA report exports to CSV,
with cells that could be read as spreadsheet formulas escaped.

The ISP report collects availability, the worst loss periods, incidents and MTR route changes for one monitor and range,
plus a limitations section that says what the data can't prove. Print it to PDF from the browser.

## Share a monitor status

In the monitor detail view use **Public status page**, enter a label suitable for recipients and publish. Anyone with the link can see the measured state and timestamp, plus the demo label when applicable. Changes to the target, check kind, port or probe options revoke the link. Measurements older than twice the interval plus its timeout are unavailable. Revocation takes effect on the next request.

## Grafana

Configure the authenticated Prometheus scrape from the API guide. In Grafana select **Dashboards → Import**, upload the supplied JSON, and choose that Prometheus data source. The eight panels cover attempts, missed ticks, pending and dropped writes, outage duration, worker concurrency and process heap. [Dashboard JSON](../deploy/grafana/nexusnoc.json) · [Running dashboard](../.github/assets/screenshots/grafana.png) · [Scrape configuration](api.md)
