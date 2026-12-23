# Threat model

Scope: NocTower 0.2.0, one node, deployed as documented (container, with native hybrid HTTPS or behind a TLS reverse proxy). Method: STRIDE over the
trust boundaries below. Each threat names its mitigation and the test or evidence for it. Residual risks are listed at
the end and are honest about what isn't covered.

## Assets

- Credentials: user passwords, session tokens, API tokens, MFA seeds, recovery codes, notification credentials, the
  secret key.
- Monitoring data: targets, internal addresses, latency history, incidents. Internal addresses tell an attacker about
  the network.
- The probe engine itself: a server that sends packets on request is a tool an attacker would like to borrow.

## Trust boundaries

1. Browser or script ↔ HTTP API (over native hybrid HTTPS, or through the reverse proxy).
2. Tenant ↔ tenant inside one instance.
3. NocTower ↔ monitored networks (probes and MTR).
4. NocTower ↔ outside services (webhooks, chat, SMTP, Team Cymru ASN lookups).
5. Container ↔ host.
6. Primary ↔ standby (high availability; the snapshot is the whole database).
7. Probe agent ↔ server (agents run on networks the server doesn't control).
8. Network devices ↔ syslog and trap listeners (unauthenticated UDP).
9. Flow exporters ↔ NetFlow, IPFIX and sFlow listeners (unauthenticated UDP).

## Threats and mitigations

| # | Threat (STRIDE) | Mitigation | Evidence |
|---|---|---|---|
| T1 | Spoofing: password guessing | Argon2id, lockout after 5 failed passwords or two-factor codes, 10 logins per 5 min per address (IPv6 per /64), generic errors | `TestLoginLockoutAndGenericErrors`, `TestLoginRateLimitPerIP`, `TestMFAGuessesCountTowardLockout`, `TestRateKeyGroupsIPv6By64` |
| T2 | Spoofing: stolen password | Optional TOTP with single-use steps and recovery codes; session list and revocation | `TestMFAFlow`, `TestTOTPRFC6238` |
| T3 | Spoofing: takeover of a fresh install | Setup works only while no user exists | `TestSetupOnlyOnce` |
| T4 | Tampering: cross-site request forgery | SameSite=Strict cookie, CSRF token header, Origin check | `TestCSRFAndOrigin` |
| T5 | Tampering: malformed or oversized input | 1 MiB body limit, strict JSON, field validation | `TestStrictJSON`, `TestValidate` |
| T6 | Repudiation: denied admin actions | Audit log with actor, address, action, target; CSV export for auditors | `TestAuditTrail` |
| T7 | Information disclosure: other tenant's data | Tenant from the principal in every query; 404 for foreign objects; tenant-partitioned live events | `TestTenantIsolation` (store and API), `TestTenantPartitioning`, `TestCrossTenantRouteMatrix` |
| T8 | Information disclosure: credentials in the database | AES-256-GCM sealing bound to the row; token and session hashes only | `internal/secret` tests, `TestRecoveryCodesAndTokens` |
| T9 | Information disclosure: XSS through device names or HTTP bodies | Text-only rendering in React, strict CSP, no inline scripts | `TestSecurityHeaders`, CSP in the UI smoke test |
| T10 | Information disclosure: CSV injection | Formula-leading cells escaped | `TestCSVFormulaSafety` |
| T11 | Elevation: SSRF to cloud metadata or the host | Destination policy on every resolved address and at connect time; metadata hard-denied; loopback and link-local off by default; no redirects to refused addresses | `TestMonitorValidationAndSSRF`, `TestMetadataNeverAllowed`, `TestControl`, `TestNoRedirects`, `TestPolicyBlocksMetadataWebhook` |
| T12 | Elevation: token used beyond its owner | Scopes intersected with the owner's current role | `TestAPITokenScopes` |
| T13 | Elevation: viewer changes config | Permission per route in one table | `TestRBAC`, `TestOpenAPICoversRoutes` |
| T14 | Elevation: container escape surface | Non-root uid, read-only root, only `NET_RAW`, no setuid files | Compose smoke test, image inspection |
| T15 | Denial of service: API flood or alert storm | 1,200 API requests per minute per address (IPv6 per /64); notifications rate-limited per tenant; live streams capped per server and per tenant; slow live-event subscribers dropped | `TestAPIRateLimitPerClient`, `TestTenantRateLimit`, `TestSubscribeLimitedCaps`, `TestSlowSubscriberDrops` |
| T16 | Denial of service: too many checks | Bounded worker pool; missed ticks counted instead of queued; bounded write queue with a drop counter | Load test in [BENCHMARK_REPORT.md](BENCHMARK_REPORT.md) |
| T18 | Spoofing: fake or replayed agent results | Per-agent bearer credential (hash stored, revocable); single-use 24-hour enrolment token; results only for the agent's own assigned checks in its tenant; timestamp bounds and strictly newer than the last stored result | `TestAgentAuthAndCredentialIssuance`, `TestAgentTenantIsolation`, `TestAgentEnrolAssignAndReport` |
| T19 | Elevation: agent pointed at forbidden targets | Server validates agent checks against default rules and tenant scope; agent re-applies its own policy and the tenant scope at probe time | `TestAgentScopeValidation`, `TestAgentClientEndToEnd` |
| T20 | Abuse: discovery used to sweep networks | Only positively authorized addresses, size, port and rate caps, per-tenant and server concurrency limits, hourly budget, session-only, audited | `TestScanOnlyProbesAuthorizedAddresses`, `TestActiveDiscoveryScan` |
| T21 | Information disclosure: database copied through the HA snapshot | Endpoint exists only with a role set; shared 32+ character token, constant-time compare, per-address rate limit; HTTPS peer; private snapshot files | `TestHAEndpoints`, `TestPeerURLAndToken` |
| T22 | Tampering: split brain after a partition | Standby needs a fresh snapshot to take over; the primary stops when its peer is active and refuses to start beside one | `TestStandbyHandlerAndFence`, `TestStandbyNeverTakesOverWithoutData` |
| T23 | Spoofing: forged syslog or traps written into another tenant | Kept only from an address enrolled by exactly one tenant and inside its scope; traps need the device's v2c community (constant time); v3 and informs dropped | `TestHandleAttribution`, `TestDeviceEvents` |
| T24 | Denial of service: syslog or trap flood, malformed packets | Off by default; unknown sources dropped before parsing; 100 packets/s per source; bounded queue; size, variable and per-tenant row caps; decoder panic guard and fuzzing | `TestRateLimit`, `TestRunStoresAndIsolates`, `FuzzParseTrap`, `FuzzParseSyslog` |
| T25 | Spoofing: forged, tampered, wrapped or replayed SAML response | crewjam/saml + goxmldsig verification against configured IdP certificates; issuer, audience, destination, validity and `InResponseTo` (sealed SameSite=Strict state cookie) checked; per-tenant replay store; SHA-1 and IdP-initiated refused | `TestSAMLRejections`, `TestSAMLTamperedAndWrapping`, `TestSAMLReplayRejected`, `TestSAMLSignInRefusals` |
| T26 | Spoofing: LDAP filter injection or empty-password bind | RFC 4515 escaping of the username; exactly one match required; empty passwords never sent; ldaps or StartTLS with verified certificates | `TestLDAPFilterInjection`, `TestUserFilterEscapes`, `TestLDAPEmptyPasswordNeverSent`, `TestLDAPTLSVerification` |
| T27 | Elevation: identity provider grants or reaches more than its tenant allows | Mappings capped at the configuring admin's role; sign-ins can't reach other tenants' accounts, higher accounts or local super admins; domains set only by super admins | `TestSSORoleMappingEscalation`, `TestSAMLTenantAdminConfigCeiling`, `TestSSODomainsOnlyBySuperAdmin`, `TestSSOConfigCrossTenant` |
| T28 | Elevation: MSP staff reach a tenant that is not their customer | Switch only into children of their own MSP, re-checked in the database on every request; two-factor required; refused header answers 404; one-level hierarchy and role placement enforced by the API and by triggers; switches audited on both sides | `TestMSPSwitchOnlyIntoOwnCustomers`, `TestMSPRoleAndHierarchyRules`, `TestMSPHierarchyRules`, `TestCrossTenantRouteMatrix` |
| T29 | Spoofing: forged flow records attributed to another tenant | Decoded only from an address enrolled by exactly one tenant and inside its scope; template caches keyed by exporter and observation domain; rows written only while the exporter exists in the row's tenant | `TestCollectorAttributesAndIsolates`, `TestCollectorDeletedExporterNotWritten`, `TestFlowsAPI` |
| T30 | Denial of service: flow floods, template exhaustion, malformed packets | Off by default; unknown sources dropped before parsing; per-exporter rate limit; caps on records, templates, domains, samplers, keys and open windows; template expiry; decoder panic guard and fuzzing | `TestTemplateCaps`, `TestCollectorRateLimitAndErrors`, `TestAggregateKeyCapsAndTenants`, `FuzzDecode` |
| T31 | Information disclosure: ticket credentials redirected to an attacker's server, or ticket requests used for SSRF | Credentials sealed and write-only; a new base URL or auth mode needs the credentials again; server credentials only to their configured URL and only by a super admin; connect-time destination policy with metadata hard-denied, no proxy, no redirects, https by default; errors reported by kind | `TestTicketCredentialsCannotBeRedirected`, `TestTicketServerCredentials`, `TestMetadataAddressRefused`, `TestTicketMetadataTargetRefused` |
| T32 | Denial of service: alert storm floods a ticket system or blocks alerting | Bounded asynchronous queue that never blocks the engine; 30 creates a minute per tenant; correlation key prevents duplicates on retry; retries capped | `TestRetryAndIdempotency`, `TestDroppedJobsAreReconciled`, `TestCreateRateLimit` |
| T33 | Information disclosure: backup archive or device running config exposed at rest | `noctower backup`/`restore` seals SQLite `VACUUM INTO` archives with AES-256-GCM (`NTBK1\x00` + random nonce, excluding `secret.key`), rejects path traversal/tampering/wrong key; SSH device config targets & snapshots seal both `cred_enc` and `config_enc` with row-bound AAD | `TestBackupRestoreEncryptedRoundTrip`, `TestRestoreRejectsPathTraversal`, `TestConfigBackupsAPI`, `TestSealOpenBytesRoundTrip` |
| T34 | Elevation / SSRF: scheduled reports, config backups, or discovery rescans target forbidden networks | SMTP delivery, SSH config pulls, and scheduled CIDR rescans all re-evaluate `policy.Policy` immediately before connecting or sweeping; SNMPv3 traps enforce `authPriv` (SHA-256 + AES) and constant-time username matching | `TestPDFReportsAndSchedules`, `cfgbackup_test.go`, `TestScheduledDiscoveryRescans`, `v3_test.go` |
| T35 | Spoofing / downgrade: classical-only client connects to `hybrid-required` listener | Native HTTPS listener enforces TLS 1.3 and `X25519MLKEM768` only; classical-only `X25519` and `CurveP256` clients are rejected | `TestHybridLoginSurvivesRestart`, `TestHybridOnlyServerRefusesClassicalClients` |
| T17 | Abuse: NocTower used as a flooding tool | Minimum interval 1 s per check, timeouts capped, MTR rounds at least 1 s apart, only admins and operators create checks | Validation in `internal/monitor` and `internal/api` |

## Residual risks

- **An admin of a tenant can make NocTower probe any address the policy allows**, including private ranges by default.
  That is the product's purpose. Restrict it with `NOCTOWER_ALLOW_CIDRS` on shared instances.
- **TLS depends on configuration.** With `NOCTOWER_TLS_CERT_FILE` and `NOCTOWER_TLS_KEY_FILE` set, the binary serves
  HTTPS itself with TLS 1.3 and X25519MLKEM768 only. Without them it serves plain HTTP; without a reverse proxy in
  front, cookies and tokens then cross the network in clear text. Behind a proxy, the browser's key exchange is with
  the proxy, so post-quantum protection depends on the proxy's configuration. NocTower warns at startup about a plain
  HTTP listener on a non-loopback address or behind an `https` public URL. Certificates still use classical
  signatures. [Hybrid post-quantum HTTPS](post-quantum-tls.md)
- Metrics are disabled until a dedicated scrape token is configured. Limit token access to the monitoring system.
- **ASN lookups disclose public hop addresses** to Team Cymru when enabled (the default).
- **The secret key in the data volume:** anyone with the volume can decrypt stored credentials. Supply the key from a
  secret store with `NOCTOWER_SECRET_KEY_FILE` to separate them.
- **SQLite backups** taken by copying files while the server runs can be inconsistent; see
  [disaster-recovery.md](disaster-recovery.md).
- **No independent penetration test** has been done. This model and the tests are the maintainers' own review.
- **High availability can lose data and split briefly.** Up to one sync interval is lost on failover, and during a
  partition both nodes can be active until they can talk again. [High availability](high-availability.md)
- **A stolen agent credential** lets someone report false results for that agent's checks, and so trigger or hide their
  alerts, until the agent is revoked. It gives no other API access.
- **Syslog has no authentication.** Someone who can send UDP with an enrolled device's source address can add
  messages for that device. Keep the listeners on a management network.
- **Flow export has no authentication.** Someone who can send UDP with an enrolled exporter's source address can add
  traffic to that tenant's flow reports. Keep the collector on a management network. [Flows](flows.md)
- **Ticket systems receive incident data.** Titles, rule details and a link to NocTower are sent to the configured
  Jira or ServiceNow; anyone who can read those tickets sees them. The ticket queue is in memory, so pending comments
  are lost on restart (creates and resolves are reconciled). [Ticket integrations](tickets.md)
- **No SSO**, so password policy and MFA enforcement depend on each user.

## Publication and deferred work

A public link holder may read only the chosen label, status, observation time, source and demo indicator. Revocation stops further reads. A recipient can keep a previously received response. Reverse proxies can receive the key in the API path, so their access log policy matters.

Background sample writes and incident deduplication bind the tenant and monitored identity. Scope changes apply to both the scheduler and continuous MTR. Manual checks share worker capacity with scheduled probes, and manual notification delivery shares its tenant budget and dispatcher. 0.2.0 includes local regression fixtures for these boundaries. [Security controls](security.md)
