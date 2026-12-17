# Changelog

All notable changes are recorded here. The format follows Keep a Changelog, and versions follow Semantic Versioning.

## [Unreleased]

### Added

- Single sign-on. Tenant and super admins can set up SAML 2.0 (service-provider initiated, signed responses or assertions checked for issuer, audience, destination, validity window, request ID and replay) and LDAP / Active Directory sign-in (ldaps or StartTLS, escaped user filter, empty passwords refused) under **Administer → Single sign-on**, with the new `sso:manage` permission. Directory groups map to roles no higher than the configuring administrator's, accounts can be created on first sign-in, and a tenant can require single sign-on while local super admins keep password sign-in as a break-glass path. The sign-in page gains **Sign in with SSO** and a directory username and password form. Every sign-in, provisioning, role change and configuration change is audited. Plain `ldap://` needs `NEXUSNOC_LDAP_ALLOW_PLAINTEXT=true`. [Single sign-on](docs/sso.md)
- Multi-tenant for MSPs. A tenant can be a managed service provider with customer tenants (one level deep). New roles `msp_admin` and `msp_operator` work in their MSP tenant and switch into its customers, and no other tenant, from a browser session with two-factor authentication. **Administer → Customers** lists customers with monitor, device, incident and agent roll-ups, shows a cross-customer overview and creates customers; a top-bar switcher offers only the tenants the session may enter, and a banner shows while working in a customer. Switches are audited in both tenants. Migration 0014 adds the hierarchy. [Multi-tenant for MSPs](docs/msp.md)
- NetFlow, IPFIX and sFlow. Set `NEXUSNOC_FLOW_LISTEN` (for example `:2055`) to collect NetFlow v5, NetFlow v9, IPFIX and sFlow v5 over UDP from exporters a tenant administrator enrolls under **Monitor → Flows**. Only packets from an address that one tenant has enrolled and still has in scope are decoded; others are dropped and counted. Flows are stored per tenant and minute (the top `NEXUSNOC_FLOW_TOP_N` keys by bytes, with the rest kept as per-interface totals), scaled by the sampling rate, and kept for the raw retention period. The page shows top sources, destinations, conversations and applications and bandwidth over time per exporter and interface. The decoders are bounds-checked, capped and fuzzed. [NetFlow, IPFIX and sFlow](docs/flows.md)
- Alert correlation. Each tenant gets a dependency graph from monitor dependencies (a monitor may now depend on several others), monitors pointed at an enrolled SNMP device's address, and LLDP/CDP links oriented away from chosen core devices. When an upstream node is down on every path, the alerts behind it join its incident as correlated alerts and only the root notifies, listing them. Alerts whose upstream is failing without an incident are held for a configurable window (default two minutes, `NEXUSNOC_CORRELATION_WINDOW_S`) and then join a root, open an inferred root incident, or notify on their own. When a root recovers, alerts that are still failing are re-checked and notified on their own. Incident pages show the root cause and correlated alerts; **Alerting → Alert correlation** sets the window and core devices and shows the graph. New endpoints `GET /api/v1/incidents/{id}/correlation`, `GET/PUT /api/v1/correlation/settings` and `GET /api/v1/correlation/graph`. Migration 0016. [Alert correlation](docs/correlation.md)
- Jira and ServiceNow tickets for incidents. Under **Alerting → Ticket integrations** a tenant connects Jira Cloud (email and API token), Jira Server/Data Center (personal access token) or ServiceNow (basic auth or OAuth token). An incident at or above the chosen severity opens a ticket with a priority from its severity; acknowledgements, assignments and notes become comments or work notes; resolving the incident resolves the ticket (Jira transition by id or name, ServiceNow state and close code). The ticket's key and link show on the incident page, which also has **Create ticket**. Delivery runs in the background with retries and backoff, a reconciler, a per-tenant creation limit and an activity log, and a correlation key stored in the ticket stops retries from filing duplicates. **Test connection** checks the settings. Credentials are encrypted and write-only; optional server-wide credentials come from `NEXUSNOC_JIRA_*` and `NEXUSNOC_SERVICENOW_*`. Migration 0017. [Ticket integrations](docs/tickets.md)
- Loopback end-to-end scripts beside `scripts/feature-smoke.py`: `feature-smoke-extended.py` (incident recovery and webhooks, maintenance and dependency suppression, tenant isolation by id, probe agents, syslog and traps, discovery scans and stopping one, routing watch CRUD, HA failover and fencing), `feature-smoke-auth.py` (setup, roles, SNMPv3 authPriv, SNMP poll rules, MFA recovery codes and disable, password change, session revocation, login throttling, optional hybrid TLS) and `agent-buffer-test.py` (agent offline buffering). Each takes `bin/nexusnoc` and a work directory, starts its own servers, and prints PASS or FAIL per check. They are not run in CI.

### Changed

- A tenant header (`X-NexusNOC-Tenant`) naming a tenant the caller may not enter now answers 404 instead of silently acting in the caller's own tenant.
- A monitor whose dependencies are all down now opens a correlated incident attached to the upstream incident, without a notification, instead of opening no incident. Turning correlation off for a tenant restores the previous behaviour. `depends_on` must now name existing monitors of the same tenant.

### Fixed

- Tenant isolation audit: incident events, agent heartbeats and background discovery and routing updates are now bound to the tenant, and reading rollups or MTR history for another tenant's id answers 404 instead of an empty list. A route-table-driven cross-tenant test now covers every tenant-scoped route.
- The syslog and trap receiver no longer forgets its enrolled devices when the device list is reloaded before the receiver starts, which dropped their packets as unknown until the next 30-second refresh.
- An MTR target entered as an IPv6 address without ticking **IPv6** (or an IPv4 address with it ticked) was saved and then failed on every round with a socket error. An address literal now sets the address family itself, as ICMP checks already did; the box still chooses how a hostname is resolved. Delete and re-add an affected MTR target.

- Alert correlation followed maintenance windows only for rule incidents: an upstream node in a maintenance window got an inferred root incident, with a notification and a ticket, once the alerts behind it were held, and a held alert whose own monitor went into maintenance was released and notified. Both now wait for the window to end. A root incident whose rule was deleted no longer keeps its correlated alerts hidden after its node answers again.
- After a restart, an inferred root incident on a monitor with a check interval longer than the correlation window was resolved, with a recovery notification, before that monitor had been checked again, and opened again at its first check. It now stays open until then.
- A ticket filed for an alert that correlation held and later released lacked the rule and monitor details that other tickets carry.
- A correlated alert stayed hidden, with no notification or ticket, for as long as its root incident stayed open after the root's monitor was disabled, although the dependency graph no longer counted it as explained. It is now re-checked after one correlation window, like the alerts of a root whose node answers again.
- A server stopping while an incident's ticket was being filed in one ticket integration dropped the same incident's ticket in the integrations not reached yet, without a trace, so it was never filed after the restart. They are now recorded as dropped and filed by the reconciler.

### Security

- Ticket system requests go through the destination policy at connect time (cloud metadata always refused), don't use an environment proxy or follow redirects, and need `https` unless `NEXUSNOC_TICKETS_ALLOW_HTTP` is set. Changing an integration's URL or authentication requires its credentials again, and server credentials are only sent to their configured URL and can only be assigned by a super admin.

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
