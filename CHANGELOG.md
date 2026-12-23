# Changelog

All notable changes are recorded here. The format follows Keep a Changelog, and versions follow Semantic Versioning.

## [Unreleased]

## [0.4.0] - 2026-12-24

### Added

- Escalation policies and on-call schedules with weekly/daily rotations, temporary overrides, automatic escalation of unacknowledged incidents (halted on ack/resolve), and AES-256-GCM sealed contact targets. Migration 0018. [Escalations](docs/escalations.md)
- SNMPv3 `authPriv` (SHA-256 + AES) trap verification with constant-time username matching, plus configurable syslog and SNMP trap alert rules. Migration 0019. [SNMP](docs/snmp.md)
- Server-side pure-Go PDF export (`?format=pdf`) for SLA and ISP reports, and scheduled daily/weekly/monthly email report delivery with encrypted SMTP settings and SSRF destination-policy enforcement. Migration 0020. [Reports](docs/reports.md)
- Encrypted SSH running-config backups for enrolled network devices with read-only command validation, TOFU/strict host-key pinning, versioned history (50 versions retained), bounded unified diffs, change alerts, and AES-256-GCM sealing of both credentials and stored configurations. Migration 0021. [Config backups](docs/config-backup.md)
- Scheduled recurring discovery rescans of authorized CIDR ranges that re-evaluate the tenant's current destination policy immediately before every sweep. Migration 0022. [Topology](docs/topology.md)
- Statistical capacity forecasting (no AI/ML): iterative linear regression plus weekly seasonality over stored interface/bandwidth, CPU, memory, and disk history showing days until 80% / 100% (or honestly reporting `"not enough data"` when history is too short or sparse), with device forecast view, CSV/PDF Capacity report, and threshold alert rules with cooldowns. Migration 0023. [Capacity forecasting](docs/capacity-forecasting.md)
- Topology map upgrade: live link status and utilization colors (`<50%`, `50–80%`, `≥80%`, down, unavailable), LLDP local interface enrichment, stable auto layout across refreshes with Reset layout, site grouping (`PUT /api/v1/snmp/devices/{id}/site`, migration 0024), click/double-click device and link navigation, and standalone SVG/PNG export. [Topology](docs/topology.md)
- AES-256-GCM encrypted backup/restore CLI (`noctower backup -out <path>` and `noctower restore -in <path> [-force]`) packaging `VACUUM INTO` SQLite snapshots and metadata without `secret.key`, verifying archive paths and SQLite integrity on restore. [Security](docs/security.md)
- Explicit post-quantum TLS unit test (`TestHybridOnlyServerRefusesClassicalClients`) verifying classical-only `X25519` and `CurveP256` clients are refused under hybrid-required TLS 1.3 mode, plus [SECURITY-AUDIT.md](docs/SECURITY-AUDIT.md) and [BUGHUNT.md](docs/BUGHUNT.md).

- Single sign-on. Tenant and super admins can set up SAML 2.0 (service-provider initiated, signed responses or assertions checked for issuer, audience, destination, validity window, request ID and replay) and LDAP / Active Directory sign-in (ldaps or StartTLS, escaped user filter, empty passwords refused) under **Administer → Single sign-on**, with the new `sso:manage` permission. Directory groups map to roles no higher than the configuring administrator's, accounts can be created on first sign-in, and a tenant can require single sign-on while local super admins keep password sign-in as a break-glass path. The sign-in page gains **Sign in with SSO** and a directory username and password form. Every sign-in, provisioning, role change and configuration change is audited. Plain `ldap://` needs `NEXUSNOC_LDAP_ALLOW_PLAINTEXT=true`. [Single sign-on](docs/sso.md)
- Multi-tenant for MSPs. A tenant can be a managed service provider with customer tenants (one level deep). New roles `msp_admin` and `msp_operator` work in their MSP tenant and switch into its customers, and no other tenant, from a browser session with two-factor authentication. **Administer → Customers** lists customers with monitor, device, incident and agent roll-ups, shows a cross-customer overview and creates customers; a top-bar switcher offers only the tenants the session may enter, and a banner shows while working in a customer. Switches are audited in both tenants. Migration 0014 adds the hierarchy. [Multi-tenant for MSPs](docs/msp.md)
- NetFlow, IPFIX and sFlow. Set `NEXUSNOC_FLOW_LISTEN` (for example `:2055`) to collect NetFlow v5, NetFlow v9, IPFIX and sFlow v5 over UDP from exporters a tenant administrator enrolls under **Monitor → Flows**. Only packets from an address that one tenant has enrolled and still has in scope are decoded; others are dropped and counted. Flows are stored per tenant and minute (the top `NEXUSNOC_FLOW_TOP_N` keys by bytes, with the rest kept as per-interface totals), scaled by the sampling rate, and kept for the raw retention period. The page shows top sources, destinations, conversations and applications and bandwidth over time per exporter and interface. The decoders are bounds-checked, capped and fuzzed. [NetFlow, IPFIX and sFlow](docs/flows.md)
- Alert correlation. Each tenant gets a dependency graph from monitor dependencies (a monitor may now depend on several others), monitors pointed at an enrolled SNMP device's address, and LLDP/CDP links oriented away from chosen core devices. When an upstream node is down on every path, the alerts behind it join its incident as correlated alerts and only the root notifies, listing them. Alerts whose upstream is failing without an incident are held for a configurable window (default two minutes, `NEXUSNOC_CORRELATION_WINDOW_S`) and then join a root, open an inferred root incident, or notify on their own. When a root recovers, alerts that are still failing are re-checked and notified on their own. Incident pages show the root cause and correlated alerts; **Alerting → Alert correlation** sets the window and core devices and shows the graph. New endpoints `GET /api/v1/incidents/{id}/correlation`, `GET/PUT /api/v1/correlation/settings` and `GET /api/v1/correlation/graph`. Migration 0016. [Alert correlation](docs/correlation.md)
- Jira and ServiceNow tickets for incidents. Under **Alerting → Ticket integrations** a tenant connects Jira Cloud (email and API token), Jira Server/Data Center (personal access token) or ServiceNow (basic auth or OAuth token). An incident at or above the chosen severity opens a ticket with a priority from its severity; acknowledgements, assignments and notes become comments or work notes; resolving the incident resolves the ticket (Jira transition by id or name, ServiceNow state and close code). The ticket's key and link show on the incident page, which also has **Create ticket**. Delivery runs in the background with retries and backoff, a reconciler, a per-tenant creation limit and an activity log, and a correlation key stored in the ticket stops retries from filing duplicates. **Test connection** checks the settings. Credentials are encrypted and write-only; optional server-wide credentials come from `NEXUSNOC_JIRA_*` and `NEXUSNOC_SERVICENOW_*`. Migration 0017. [Ticket integrations](docs/tickets.md)
- Loopback end-to-end scripts beside `scripts/feature-smoke.py`: `feature-smoke-extended.py` (incident recovery and webhooks, maintenance and dependency suppression, tenant isolation by id, probe agents, syslog and traps, discovery scans and stopping one, routing watch CRUD, HA failover and fencing), `feature-smoke-auth.py` (setup, roles, SNMPv3 authPriv, SNMP poll rules, MFA recovery codes and disable, password change, session revocation, login throttling, optional hybrid TLS) and `agent-buffer-test.py` (agent offline buffering). Each takes `bin/nexusnoc` and a work directory, starts its own servers, and prints PASS or FAIL per check. They are not run in CI.

### Changed

- **Renamed from NexusNOC to NocTower** (repository: `github.com/mansgaming712-hue/NocTower`; GitHub redirects the old URL automatically). Existing installations continue to work: `NEXUSNOC_*` environment variables fall back cleanly with deprecation warnings alongside `NOCTOWER_*`, existing `nexusnoc.db` databases and `nexusnoc-agent` state directories are reused in place, the HKDF salt for AES-256-GCM secret sealing and ticket correlation key prefix are preserved so no encrypted secrets break and no duplicate tickets are filed, and legacy `nexusnoc_session` cookies, `X-NexusNOC-Tenant` headers, `X-NexusNOC-Agent-Version` headers, `nxn_` API tokens, and `demo@nexusnoc.local` accounts remain accepted. New installs use `noctower.db`, `noctower_session`, `X-NocTower-Tenant`, `nct_` API tokens, `noctower_*` Prometheus metrics, and `demo@noctower.local`.
- A malformed `NEXUSNOC_ADDR` (no port, or a port above 65535) now stops the server at start with a message naming the variable, before the database is opened and the workers start.
- `NEXUSNOC_JIRA_USER` or `NEXUSNOC_SERVICENOW_USER` set without its token or password, or `NEXUSNOC_SERVICENOW_PASSWORD` without a user, is now refused at start instead of being ignored.
- `NEXUSNOC_PUBLIC_URL` with user info, a query or a fragment is now refused at start: links built from it (SAML endpoints, ticket links) came out broken.
- A tenant header (`X-NexusNOC-Tenant`) naming a tenant the caller may not enter now answers 404 instead of silently acting in the caller's own tenant.
- A monitor whose dependencies are all down now opens a correlated incident attached to the upstream incident, without a notification, instead of opening no incident. Turning correlation off for a tenant restores the previous behaviour. `depends_on` must now name existing monitors of the same tenant.

### Fixed

- MTR reported loss that did not exist. The kernel hands its socket a copy of every ICMP packet the server receives, and nobody read them between rounds: about 250 unrelated pings filled the buffer and a healthy path showed 100% loss at every hop. With 12 targets running at once, half of all probes to loopback were reported lost. The socket is now read all the time and, on Linux with IPv4, the kernel queues only answers to the target's own probes.
- MTR round-trip times of the first hops included the time spent sending the probes for the later ones: about 65 ms too much at hop 1 with 30 hops, 140 ms with 64.
- Single sign-on into an existing account was refused with `account_not_allowed`, and saving a new ticket integration failed, when another write to the database was running at that moment. Both now wait for it like every other write.
- SAML service-provider metadata expired 48 hours after it was fetched, so an identity provider that keeps a copy could stop trusting NexusNOC, and it offered an encryption key although encrypted assertions are not supported. It now has no expiry and lists only the signing key.
- LDAP attribute names in the sign-on settings are matched without regard to case, as directories do: `memberof` or `MAIL` found nothing before.
- Alert correlation could hide a critical alert: one behind a warning-level root incident, or behind a root whose rule notifies other channels, was attached silently and never reached its own channels. An alert is now folded only into a root at least as severe that notifies all of its channels; otherwise it notifies on its own. [Alert correlation](docs/correlation.md)
- Alert correlation could hide an outage behind a rule's cooldown: when an upstream flapped, its new incident skipped its notification and the alerts correlated to it were never notified anywhere. The first correlated alert now makes that incident notify, listing them, and an incident that collects correlated alerts when it opens ignores the cooldown.
- Resolving a Jira ticket posted the resolution comment again on every retry when the transition failed for a moment (a 503, a timeout), so one incident could leave several identical comments. The transition now runs first and the comment is added once the issue is done. [Ticket integrations](docs/tickets.md)
- Tenant isolation audit: incident events, agent heartbeats and background discovery and routing updates are now bound to the tenant, and reading rollups or MTR history for another tenant's id answers 404 instead of an empty list. A route-table-driven cross-tenant test now covers every tenant-scoped route.
- An MTR target entered as an IPv6 address without ticking **IPv6** (or an IPv4 address with it ticked) was saved and then failed on every round with a socket error. An address literal now sets the address family itself, as ICMP checks already did; the box still chooses how a hostname is resolved. Delete and re-add an affected MTR target.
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
- A password sign-in attempt to a disabled account was written to no tenant's audit log; it is now recorded as a failed `auth.login` in the account's own tenant.
- The password rule that refuses one character repeated did not catch characters that take several bytes in UTF-8 (for example `é` or `密` repeated), so such passwords were accepted.
- Changes to a switched MSP user's own account (password, two-factor authentication, sessions, sign-out) were written to the customer's audit log instead of the MSP's. They now go to the user's own tenant.
- A tenant admin of an MSP tenant could lock the MSP admins and operators out by requiring single sign-on through an identity provider that may not sign them in. The requirement now leaves accounts that outrank the configuring administrator their password.
- After a tenant switch in one browser tab, the other open tabs (a customer's wallboard, a half-filled form) kept showing the previous customer under its banner while reading and writing the new one, so a change could land in the wrong customer. Each tab now acts in the tenant it shows and reloads when the session switches elsewhere or the server ends the switch.
- OpenAPI operation ids of routes with a path parameter other than `{id}` (SAML endpoints, public status, SNMP interfaces) kept the parameter's braces, which code generators reject.
- In Bahasa Indonesia, the sidebar showed the role of MSP admins and MSP operators in English.
- Moving an existing tenant under an MSP (`PUT /tenants/{id}/hierarchy`) ignored the 500-customer cap. It now answers 409 `quota`.
- A password change attempted from the session of an account created by single sign-on, which has no password, counted toward the account lockout, so five attempts also blocked its directory sign-in for 15 minutes. It is now refused without counting.
- CSV exports (SLA report, monitor samples, audit log) and the live event stream still followed the browser session's tenant, not the tenant the tab shows, so after a switch in another tab a customer's tab could download another customer's SLA report or audit log, and its live feed showed the other customer's incidents. Exports now go through the tab's tenant, and the event stream names its tenant first (`event: tenant`) so a tab whose stream reconnected elsewhere reloads.

- Alert correlation followed maintenance windows only for rule incidents: an upstream node in a maintenance window got an inferred root incident, with a notification and a ticket, once the alerts behind it were held, and a held alert whose own monitor went into maintenance was released and notified. Both now wait for the window to end. A root incident whose rule was deleted no longer keeps its correlated alerts hidden after its node answers again.
- After a restart, an inferred root incident on a monitor with a check interval longer than the correlation window was resolved, with a recovery notification, before that monitor had been checked again, and opened again at its first check. It now stays open until then.
- A ticket filed for an alert that correlation held and later released lacked the rule and monitor details that other tickets carry.
- A correlated alert stayed hidden, with no notification or ticket, for as long as its root incident stayed open after the root's monitor was disabled, although the dependency graph no longer counted it as explained. It is now re-checked after one correlation window, like the alerts of a root whose node answers again.
- A server stopping while an incident's ticket was being filed in one ticket integration dropped the same incident's ticket in the integrations not reached yet, without a trace, so it was never filed after the restart. They are now recorded as dropped and filed by the reconciler.
- A refused flow exporter update or removal (for example of another tenant's exporter id) was not written to the audit log; it is now recorded with the outcome `failure`, like a refused enrolment.
- A NetFlow v9 or IPFIX template with both IPv4 and IPv6 address fields (as nProbe and others send, zeroing the family a record doesn't use) made every IPv6 flow count as traffic from 0.0.0.0 to 0.0.0.0. Such records now use their IPv6 addresses.
- A flow bandwidth range that did not start on a step boundary (for example 720 minutes and a millisecond, or 60 hours starting a minute into a five-minute step) returned 721 points, one more than the documented maximum of 720. The step now counts the buckets the range actually touches.
- Disabling a monitor left its incidents, and their tickets, open forever, since a disabled monitor is never checked again. They are now resolved, like a deleted monitor's. With correlation off, a parent that was down when it was disabled no longer keeps its dependents' alerts suppressed.
- An alert rule moved to another monitor, narrowed from every monitor to one, or switched between monitor, device and routing metrics left the incidents it no longer evaluates open forever. They are now resolved; incidents the rule still covers stay open.
- Alert rule names and incident notes were measured in bytes, so 41 CJK characters in a rule name, or a 2,000-character note in a non-Latin script, were refused as too long. They now count characters, and rule names follow the shared name rule (no line breaks or NUL).
- After a notification channel was deleted, every alert rule that used it was refused on save ("channel not found"), and the rule editor offered no way to remove the missing channel. A deleted channel is now dropped from the rule when it is saved; naming an unknown channel is still refused.
- After an SNMP device chosen as a core device for alert correlation was deleted, the correlation settings page could not save any change ("anchor device not found") until the core device list was edited. A deleted core device is now dropped on save.
- The SLA of a monitor older than the raw retention period (every such monitor on the default 30-day report) left out the checks of the last few minutes, which are not rolled up yet, so a monitor that never failed read about 99.986% available.
- A DNS check whose resolver (`server` option) the destination policy refuses, or whose resolver port is not a number from 1 to 65535, was saved and then failed on every attempt. It is now refused when saved, like the address of every other kind of check.
- Deleting the newest notification channel let the next channel created take its id, and rules (and open incidents) that still named the deleted channel then sent their alerts to the new, unrelated channel. Channel ids are now never reused, like monitor and rule ids.
- The CSV export links (audit log, monitor samples, SLA report) only sent the tab's tenant when clicked. Opened with a middle click, in a new tab or with "Save link as", they fetched the export without it, so an MSP user got the tenant the session was switched to last in another tab, not the customer the page showed. They are now buttons, so the export always comes from the tab's tenant.
- An API token created with a scope repeated (for example `read` thousands of times) stored and listed every copy. Scopes are now stored once each.
- Discord refuses messages over 2,000 characters and Telegram over 4,096, so a notification with a long check URL, long device or monitor names, or many correlated alerts was not delivered at all (HTTP 400). Such messages are now cut to fit, ending with `…`.
- Email notifications put a monitor or device name in a non-Latin script into the Subject as raw UTF-8 and sent the body as unencoded 8-bit text with lines of any length, so relays without 8BITMIME or SMTPUTF8 could refuse the mail and clients showed the subject garbled; a long check URL also broke the 998-octet line limit. The subject is now RFC 2047-encoded and folded, and the body quoted-printable.
- SNMP device names were measured in bytes, so a name of 43 or more characters in a non-Latin script, which the enrollment form accepts, was refused; line breaks and NUL were accepted and carried into incident titles and notifications. Names now count up to 128 characters and refuse line breaks, like other names. A device enrolled earlier with a line break in its name goes on being polled; the name must be fixed only when the device is next edited.
- The monitor page's **CSV (24h)** export held only the newest 5,000 checks, the default page of the samples list, so a monitor checked more often than every 17 seconds lost the older part of the day without a sign. A CSV export of samples now holds up to 86,400 rows (a day of one-second checks) unless `limit` asks for fewer.
- A discovery scan already running when a super admin narrowed the tenant's target scope went on contacting the addresses the new scope left out until it finished (up to about 50 seconds), although checks and MTR targets restart under the new scope at once. Each address is now checked against the tenant's current scope when its turn comes.
- An image built with `docker compose up --build` or a plain `docker build .` reported itself as version 0.2.1, because the Dockerfile's default `VERSION` was never updated. It now matches the release, and a test keeps the Dockerfile, the Helm chart and the web package in step with it.
- A primary stopped while it served a high-availability snapshot, or a standby stopped while it downloaded one (a crash, or a shutdown that did not wait for a slow transfer), left a whole copy of the database in the data directory for good, one more for every interrupted transfer. They are now deleted when the node starts.
- `NEXUSNOC_SNMP_WORKERS` was missing from the configuration reference (docs/configuration.md); a test now checks that every variable the server reads is listed there.
- Behind a proxy that writes the client's port into `X-Forwarded-For` (`203.0.113.9:51234`, as Azure Application Gateway does), every client was taken to be the proxy itself and shared one sign-in rate limit. An address with a port is now read as that address.

### Security

- An LDAP directory's answer is limited to 1 MiB per connection. A directory chosen by a tenant administrator could send up to 2 GB in one message and exhaust the server's memory.
- A tenant admin could lift the sign-in domains a super admin set on the tenant's single sign-on, and with them the limit on which emails its identity provider may assert, by deleting the configuration and saving it again. Deleting a configuration that has domains now needs a super admin.
- Another tenant's administrator could create an account with an address in a domain that a tenant owns for single sign-on, taking that address from it. Only a super admin can now do that, as for identity provider provisioning.
- A refused SAML sign-in (a local super admin, or an account that outranks the administrator who configured the identity provider) no longer lifts that account's lockout. Before, whoever controlled a tenant's identity provider could keep resetting the lockout of such an account and go on guessing its password.
- Ticket system requests go through the destination policy at connect time (cloud metadata always refused), don't use an environment proxy or follow redirects, and need `https` unless `NEXUSNOC_TICKETS_ALLOW_HTTP` is set. Changing an integration's URL or authentication requires its credentials again, and server credentials are only sent to their configured URL and can only be assigned by a super admin.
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
- Slack notifications are now sent with `&`, `<` and `>` escaped, as Discord's already ignore mentions. A monitor name, or an interface or sensor name reported by an SNMP device, containing `<!channel>` or `<https://…|text>` pinged the whole channel or showed a disguised link.
- Discord notifications are now sent with `[`, `]` and `\` escaped. A monitor name, or an interface or sensor name reported by an SNMP device, written as `[text](https://…)` showed in the channel as a disguised link, as it did in Slack. Other characters are left as they are, so check URLs and host names in the message still work as links.
- Traps with a wrong community, junk packets or a syslog flood from a device's address no longer use up that device's trap rate limit.
- Enrolling an address that already belongs to another tenant no longer silences that tenant's syslog and traps. Traps go by community, syslog goes to the oldest enrolment, and the overlap is counted in `nexusnoc_device_events_tenant_conflicts_total`.
- A super admin's tenant changes (creating a tenant, setting a tenant's target scope or its place in the MSP hierarchy) made while switched into a tenant were written to that tenant's audit log, where its admins and its MSP's staff could read other tenants' ids, scopes and hierarchy. They now go to the super admin's own tenant.
- A probe agent can no longer upload results far faster than its check's interval. Results less than half an interval apart are rejected, and each tenant's agents may upload at most 60,000 results a minute (HTTP 429 with Retry-After).
- Behind a trusted proxy that adds its own `X-Forwarded-For` header line instead of extending the client's (HAProxy's `option forwardfor`, for one), the client's own line was read as its address, so a client could choose the address its sign-in attempts were rate limited and audited under. Every line is now read, and the rightmost untrusted address counts.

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
