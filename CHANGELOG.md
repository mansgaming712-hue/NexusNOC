# Changelog

All notable changes are recorded here. The format follows Keep a Changelog, and versions follow Semantic Versioning.

## [Unreleased]

### Security

- First-run setup is refused unless it is opened through the `NEXUSNOC_PUBLIC_URL` host, localhost or an IP address, so a DNS rebinding page can't create the first super admin. With `NEXUSNOC_PUBLIC_URL` set, cookie-authenticated writes from any other DNS name are refused as cross-origin too.
- A tenant admin can no longer list or revoke API tokens owned by a higher role, such as a super admin's in the same tenant.
- Below super admin, an admin can no longer disable or change the role of a user with the same role, so one tenant admin can't lock out another.
- Creating a user with an email that already has an account (in any tenant) now returns the same validation error as other invalid input, instead of "already exists", so other tenants' addresses can't be enumerated.
- `/api/v1/system` shows the instance-wide scheduler, notification and live-stream counters only to users with `settings:manage`.
- Changing a password now also revokes all of the user's API tokens, not just their other sessions.
- Password re-checks while signed in (changing the password, turning MFA off) are rate limited per user and wrong ones count toward the account lockout. At most four Argon2id hashes run at once, which bounds memory under a burst of sign-ins.
- An unused internal handler wrapper was removed.
- IPv6 addresses in the NAT64 local-use prefix `64:ff9b:1::/48` are now checked against their embedded IPv4 address, so cloud metadata can't be reached through them.
- Notification delivery errors no longer echo service banners or raw server replies; tenants see only the HTTP status, SMTP reply code, TLS failure or a generic message.
- Traps with a wrong community, junk packets or a syslog flood from a device's address no longer use up that device's trap rate limit.
- Enrolling an address that already belongs to another tenant no longer silences that tenant's syslog and traps. Traps go by community, syslog goes to the oldest enrolment, and the overlap is counted in `nexusnoc_device_events_tenant_conflicts_total`.
- A probe agent can no longer upload results far faster than its check's interval. Results less than half an interval apart are rejected, and each tenant's agents may upload at most 60,000 results a minute (HTTP 429 with Retry-After).

### Fixed

- `NEXUSNOC_ALLOW_CIDRS` no longer blocks Slack, Discord, Teams, Telegram and public webhook or email notifications; private targets are still bounded by the allow list and tenant scope.
- Notifications still queued at shutdown are delivered for up to 5 seconds; any left are recorded as dropped ("shutdown") instead of disappearing.
- Syslog and traps could be refused right after startup when the device list loaded before the receiver started.
- When a tenant is over the 100,000-event cap, the oldest events are removed from the noisiest devices first, so one flooding device no longer wipes the others' history.
- Agent results dropped because the server's write queue was full were reported as accepted, so the agent deleted them. The server now answers 503 with Retry-After and the agent keeps and resends them.
- Agent results uploaded more than 30 minutes late are now rolled up into the 5-minute aggregates, and replayed backlogs no longer open or close incidents or send notifications as if they were happening now.
- Shutting down no longer waits the full 15-second timeout when a dashboard is open, and agent results accepted during shutdown are no longer lost.
- Incidents are now resolved, with a timeline event and a resolution notification, when their monitor, rule, SNMP device or routing watch is deleted, when the rule is disabled, or when an SNMP metric stops being reported. Before, they stayed active forever.
- A standby no longer waits up to 30 minutes on a hung snapshot download before taking over from a failed primary.
- Probe agents append an acknowledgement to their buffer file instead of rewriting the whole file after every send.
- When the discovery scan slots are full, a tenant that was refused gets the next free slot ahead of a tenant that just finished a scan.

## [0.3.0] - 2026-12-14

### Added

- Syslog and SNMP traps. Set `NEXUSNOC_SYSLOG_ADDR` and `NEXUSNOC_TRAP_ADDR` to receive UDP syslog and SNMPv1/v2c traps from enrolled SNMP devices, shown under **Monitor → Logs and traps** with type and severity filters. Packets are kept only from an address that one tenant has enrolled and still has in scope, and traps must carry the device's v2c community. Each source is limited to 100 packets a second, messages are size-capped and cleaned, and each tenant keeps at most 100,000 events within the raw retention period. SNMPv3 traps and alert rules on messages are not built yet. [Syslog and traps](docs/snmp.md#syslog-and-traps)
- High availability. Two nodes can run as an active/passive pair (`NEXUSNOC_HA_ROLE=primary` or `standby`). The standby copies a consistent snapshot of the primary's database every 30 seconds over an HTTPS endpoint protected by a shared token, and takes over after three failed readiness checks in a row. A primary that finds its peer active stops, so the pair doesn't stay split after a partition. Up to one sync interval of data is lost on failover; failback is manual. [High availability](docs/high-availability.md)
- Active discovery. **Scan an authorized range** on the Topology page sweeps up to 1,024 addresses with one ping and a TCP handshake on up to 8 ports each, at 20 addresses a second. Only addresses in `NEXUSNOC_ALLOW_CIDRS` or the tenant's target scope are contacted, so it is off until ranges are authorized. Results show ping time, open ports and whether a monitor already covers the address, with a button to add a ping check. [Topology and discovery](docs/topology.md#active-scan)
- Probe agents. `nexusnoc agent` runs a tenant's checks from another network and reports over outbound HTTPS. Admins create an agent under **Administer → Probe agents** and get a one-time enrolment token (24 hours) that the agent exchanges for a revocable credential; only hashes are stored. Pick the agent under **Run from** when creating a monitor. The agent applies its own destination policy narrowed by the tenant scope, buffers results on disk while the server is unreachable and sends them in order with their original timestamps. Resent results are not stored twice, and a check with no recent result shows as **Stale** instead of having its gap filled. [Probe agents](docs/agent-deployment.md)
- Interactive topology map. Network topology now opens on a map of enrolled SNMP devices and the LLDP/CDP neighbors they report, with pan, zoom, fit, keyboard focus and a side panel for each device's links, ports and CDP utilization. Links on a down interface are marked. A neighbor joins an enrolled device only when the reported system name matches exactly; nothing is inferred. The previous neighbor list stays under **List**.
- English and Bahasa Indonesia interface. A language switch in the top bar, the sign-in page and the landing page (and a command in the palette) changes the shell, command center, wallboard, topology, discovery, sign-in and landing page. The choice is kept in the browser and the browser language picks the default. Other pages are still English.

### Fixed

- Requires Go 1.26.12 and golang.org/x/net 0.64.0, so builds include the `net/http` fixes for GO-2026-7049, GO-2026-7051 and GO-2026-7052 that govulncheck flagged. The container build image moves to Go 1.26.12.
- The landing page no longer lists read-only SNMP, passive BGP/RPKI and LLDP/CDP topology as not built.
- A continuous MTR target whose first DNS lookup or tracer start fails now retries with backoff (30 seconds up to 5 minutes) instead of stopping until restart.
- A data race between recording a sample and reading a monitor's live state is fixed.

### Security

- Wrong two-factor codes now count toward the account lockout, and with two-factor on, a sign-in gives its per-address attempt back only after a correct code. Before, a stolen password allowed unlimited code guesses across new sign-ins.
- When a lockout ends, the failure count starts again, so one wrong password no longer locks the account for another 15 minutes.
- Login and API rate limits count an IPv6 client by its /64, so rotating addresses inside one network no longer gets around them.
- Open live-event streams are capped at 2,000 per server and 250 per tenant.
- A super admin who has switched into another tenant can no longer create an API token there.
- A tenant's target scope now also bounds its notifications on private, loopback and link-local addresses. Public chat and webhook services stay reachable.
- Delivery errors no longer show a channel's URL or the exact network error, so the channel test can't reveal a webhook secret or map ports.

## [0.2.1] - 2026-12-08

### Added

- Multi-platform container image (`linux/amd64` and `linux/arm64`), published automatically to `ghcr.io/mansgaming712-hue/nexusnoc` on version tags (`:<version>`, plus `:latest` for releases without a prerelease suffix).

## [0.2.0] - 2026-12-06

Upgrading from 0.1.0: back up the database and its key together, then start 0.2.0; migrations 4–9 apply at startup. The Prometheus endpoint now needs a token (see Platform below).

### Network evidence

- Browse tenant inventory and observed LLDP neighbors. Build an ISP timeline from monitor, incident, MTR, SNMP and optional BGP evidence. Schedule hourly collector and RPKI watches, review their timestamps and apply notification rules.

### Post-quantum by default

- Setting `NEXUSNOC_TLS_CERT_FILE` and `NEXUSNOC_TLS_KEY_FILE` now turns on hybrid post-quantum HTTPS without `NEXUSNOC_TLS_MODE`. A plain HTTP listener on a non-loopback address, or behind an HTTPS proxy, logs a warning at startup.
- Webhooks, chat and email notifications, RIPEstat, and HTTP and TLS checks offer X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 first, with a classical fallback.
- HTTP and TLS checks report the negotiated key exchange and whether it is post-quantum. The System page shows the cryptography in use.
- Fix: successful sign-ins no longer count toward the per-address login limit, so operators sharing an office or VPN address can't lock each other out. Failed attempts are still limited.

### HTTPS

- Require hybrid X25519/ML-KEM-768 key exchange for dashboard, API and health clients with the native TLS listener. Compose and Helm support operator-provided certificates.

### Passive routing (BGP and RPKI)

- Inspect IPv4 and IPv6 RIB snapshots by collector, ASN prefix periods and route updates, with reporting peer, AS path and timestamp.
- Compare successive announcements and inspect observed multi-origin prefixes. Query current RIPEstat RPKI validation with stale or unavailable data shown explicitly.

### SNMP

- Enroll a single authorized SNMPv2c or SNMPv3 authPriv device and rotate its encrypted credential from the device inventory.
- Inspect timestamped interface counters, bandwidth and utilization. Discontinuities and ambiguous wraps leave rates unavailable.
- Inspect standard host resources and physical entity sensors exposed by enrolled devices.

### Platform

- Publish and revoke a per-monitor status link from an administrator session. The guest view shows an explicit label, current observation state and observation time.
- Enable the Prometheus endpoint with a dedicated bearer token or token file. Existing unauthenticated scrapes require configuration before upgrading. Import the scheduler and storage dashboard into Grafana.
- Use single-node Helm and static Kubernetes manifests with persistent storage, mounted secrets and network policies. See the validation boundaries for each deployment mode.
- Navigate the tenant UI at desktop and mobile widths. Browser checks cover keyboard navigation, publishing, anonymous access and revocation.
- Apply migrations 4 and 5 at startup. They add publications, durable identities for monitored objects, tenant-scoped incident deduplication and persisted MFA attempt accounting. Back up the database and key together before upgrading.
- Correct queued observation ownership, session lifecycle and interactive work limits. [Verification and release gates](docs/phase-a-verification.md)

## [0.1.0] - 2026-11-29

First public version. It replaces Who's On My WiFi with a broader, self-hosted network observability tool.

### Added

- Checks: ICMP echo (IPv4/IPv6), TCP connect, HTTP(S) with expected status and keyword, TLS certificate expiry and
  hostname, DNS query, NTP offset. Intervals from 1 s to 24 h.
- Statistics from measured replies only: loss, min/avg/max, standard deviation, jitter, p50/p95/p99.
- Continuous MTR (IPv4/IPv6) with per-hop statistics, ECMP detection, route-change events and optional ASN lookup.
- Alert rules on down, loss, latency (average and p95), jitter, certificate days left and an EWMA anomaly score, with
  hysteresis, deduplication, recovery, maintenance windows and dependency suppression.
- Incidents with acknowledge, assign, notes and resolve.
- Notifications: signed webhook, Slack, Discord, Microsoft Teams, Telegram, email (STARTTLS or TLS), with retries and a
  delivery log.
- SLA reports with coverage and CSV export; ISP evidence report.
- Multi-tenancy, five roles, scoped API tokens, Argon2id passwords, TOTP with recovery codes, session list and
  revocation, login lockout, CSRF protection, audit log with CSV export.
- REST API with a generated OpenAPI 3.1 document, Server-Sent Events, Prometheus metrics, health and readiness checks.
- Destination policy that always refuses cloud metadata, multicast and reserved ranges.
- Retention: raw samples 7 days, one-minute rollups 90 days (both configurable).
- React web UI, labelled demo mode with a local lab.
- Hardened container image (non-root, read-only root filesystem, only `NET_RAW`), Compose file, CI, CodeQL, Dependabot,
  release script with SHA256SUMS and a CycloneDX SBOM.
- README demo GIF and MP4 drawn from a real recording of the demo's API data (`tools/demo-render`).
- Per-tenant target scopes: a super admin can limit which address ranges a tenant may check
  (`PUT /api/v1/tenants/{id}/targets`). Off by default.
- Failed sample writes are kept (up to 10,000 samples) and retried with backoff instead of being dropped; `/readyz`
  reports not ready after 30 s of failing writes, and `/metrics` shows the queue and how long writes have failed.
- `.env.example` listing every setting; the Compose service reads an optional `.env`.
- Upgrade guide (docs/upgrading.md) and scripts for shutdown, upgrade and soak tests.

### Security

- Requires Go 1.26.11, so builds include the standard library fixes that govulncheck flagged in Go 1.26.0.
- The destination policy also checks IPv4 addresses embedded in IPv6 (NAT64 `64:ff9b::/96`, 6to4 `2002::/16`,
  IPv4-compatible), so a NAT64 gateway can't be used to reach cloud metadata or other refused addresses.
- Secondary text and status colours meet WCAG AA contrast in both themes, checked in CI.

### Known gaps

See [docs/limitations.md](docs/limitations.md).
