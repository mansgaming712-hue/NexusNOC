# Security

## Default encryption key

The generated `secret.key` grants owner access on Unix. On Windows, the file has a protected ACL granting access to the running service account and LocalSystem. Opening an existing generated key restricts its permissions and preserves its bytes. For externally managed encryption keys use `NOCTOWER_SECRET_KEY_FILE`. The first startup publishes the default key atomically on the data volume.

## 0.2 controls

Scrapes require the configured metrics bearer. Anonymous monitor status requires an opt-in, revocable opaque key. Only a tenant administrator or super administrator using a session can manage a publication. Store a shareable label and limit proxy access logs for the status route. The application masks link keys in its access log.

Browser session management and pre-MFA tenant selection are restricted. Session issuance checks the password and MFA state in the database transaction. Credential changes revoke other sessions in the same transaction. Attempts at the MFA challenge are reserved in SQLite, including across restarts. Interactive probes and notification tests use the same bounded workers as scheduled work. The tenant notification budget is shared with alert delivery.

Raw MTR rechecks the tenant's destination policy before each round. Scope changes cancel that tenant's active sessions. Queued writes retain the original tenant and durable monitor identity. The verification record describes the local regression tests. [Verification](phase-a-verification.md)

This page describes the protections in NocTower 0.2.0 and how they are tested. What we defend against, and what we
don't, is in [threat-model.md](threat-model.md). Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).

## Deployment

- The Compose file publishes the port on `127.0.0.1` only. Before exposing NocTower, choose one of two TLS setups and
  set `NOCTOWER_PUBLIC_URL` to the `https` URL users open; cookies then get `Secure` and responses send HSTS:
  - **Native hybrid HTTPS:** set `NOCTOWER_TLS_CERT_FILE` and `NOCTOWER_TLS_KEY_FILE`. The binary then serves HTTPS
    itself, TLS 1.3 with X25519MLKEM768 only ([post-quantum-tls.md](post-quantum-tls.md)).
  - **Reverse proxy:** without a certificate and key NocTower serves plain HTTP; terminate TLS at a proxy and
    configure it to offer X25519MLKEM768.
- The container runs as uid 10001 with a read-only root filesystem and a small `/tmp` tmpfs. All Linux capabilities
  are dropped except `NET_RAW`, which ICMP and MTR need. The binary carries that one capability as a file capability.
  `no-new-privileges` is left off because it would stop that file capability from applying; nothing else in the image
  is setuid.
- Base images are pinned by digest. The final image has no package manager step and no shell scripts at runtime.
- The data directory is created with mode 0700 and files with umask 077.

## Post-quantum cryptography

NocTower protects key exchange against "record now, decrypt later" attacks with hybrid post-quantum TLS, and uses
only symmetric or hash-based primitives with 256-bit security for data it stores.

| Where | What is used |
|---|---|
| Dashboard, API, status pages and metrics with native HTTPS | TLS 1.3 with X25519MLKEM768 only. Turned on by setting `NOCTOWER_TLS_CERT_FILE` and `NOCTOWER_TLS_KEY_FILE`; without them the listener is plain HTTP. Classical-only clients are refused |
| Behind a reverse proxy | The proxy negotiates with browsers. NocTower logs a warning at startup and the System page says so; configure the proxy for X25519MLKEM768 |
| Outbound: webhooks, Slack, Discord, Teams, Telegram, email (TLS and STARTTLS), RIPEstat, HTTP and TLS checks | X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 offered first; classical groups only when the peer has none of them |
| HTTP and TLS checks | Report the negotiated `key_exchange` and `post_quantum` for every monitored endpoint |
| Stored credentials and MFA seeds | AES-256-GCM, key derived with HKDF-SHA256 |
| Passwords; session and API tokens | Argon2id; random 256-bit tokens stored only as SHA-256 hashes |
| Webhook signatures | HMAC-SHA256 |

Certificates are still signed with classical algorithms (RSA or ECDSA), because browsers and public CAs don't issue
post-quantum certificates yet. An attacker would need a quantum computer during the handshake, not later, to exploit
that. SNMPv3 uses the AES-128 and SHA-2 options that the protocol defines; SNMPv2c is unencrypted. The **System** page
shows the cryptography in use on a running instance.

## Accounts and sessions

- **Passwords:** Argon2id (64 MiB, 3 passes, 2 lanes, 16-byte salt). 12 to 128 characters, not on a common-password
  list, not containing the email name.
- **First run:** the setup endpoint creates the first super admin only while no user exists (`TestSetupOnlyOnce`).
- **Lockout:** five wrong passwords or two-factor codes lock the account for 15 minutes, and a new count starts
  when a lock ends. Login attempts are also limited to 10 per 5 minutes per client address, counting an IPv6 client
  by its /64. A password-only sign-in gives its attempt back; with two-factor on, the attempt comes back only after a
  correct code. Wrong current passwords on a password change and wrong passwords or codes when turning two-factor
  off count toward the same lockout, and those checks answer 429 while the account is locked. Errors don't say whether
  the email exists (`TestLoginLockoutAndGenericErrors`, `TestMFAGuessesCountTowardLockout`,
  `TestExpiredLockStartsNewFailureCount`, `TestRateKeyGroupsIPv6By64`, `TestMFADisableGuessesCountTowardLockout`,
  `TestPasswordChangeGuessesCountTowardLockout`).
- **Two-factor:** TOTP (RFC 6238, tested against the RFC vectors). A code is accepted once per time step, so it can't be
  replayed. Ten one-time recovery codes are issued when two-factor is turned on; only their hashes are stored.
- **Sessions:** random tokens stored as SHA-256 hashes. 12 hours idle and 7 days absolute lifetime. Users can see and
  revoke their sessions; a password change signs out every other session
  (`TestPasswordChangeRevokesOtherSessions`).
- **Cookies:** `HttpOnly`, `SameSite=Strict`, `Secure` when served over https (`TestSessionCookieFlags`).
- **CSRF:** cookie-authenticated writes need the `X-CSRF-Token` header and a same-origin `Origin` or `Referer`
  (`TestCSRFAndOrigin`).

## Authorisation and tenancy

- Seven roles with fixed permissions (see [api.md](api.md#permissions-by-role)). Every route declares its permission in
  one table, and `TestOpenAPICoversRoutes` checks the table and the documentation agree.
- API tokens are scoped, can expire, are shown once and stored as hashes. Effective rights are the token's scopes
  intersected with the owner's current role (`TestAPITokenScopes`). A super admin who has switched into another
  tenant can't create a token there.
- Every tenant-owned query takes the tenant from the authenticated principal. Another tenant's objects answer 404
  (`TestTenantIsolation`, in both the store and the API). Live events are partitioned by tenant in the hub, with
  at most 2,000 open live streams per server and 250 per tenant (`TestSubscribeLimitedCaps`).
- Every change is written to the audit log with actor, address, action and target (`TestAuditTrail`).
- MSP staff (`msp_admin`, `msp_operator`) can act only in their own MSP tenant's customer tenants, and only from a
  browser session whose user has two-factor authentication on and verified. The target tenant is re-checked in the
  database on every request; a tenant header naming any other tenant answers 404 and nothing runs in the caller's own
  tenant instead. Database triggers keep the hierarchy one level deep, MSP roles inside MSP tenants and super admins
  out of customer tenants (`TestMSPSwitchOnlyIntoOwnCustomers`, `TestMSPRoleAndHierarchyRules`,
  `TestMSPHierarchyRules`). [Multi-tenant for MSPs](msp.md)
- `TestCrossTenantRouteMatrix` is generated from the route table: every tenant-scoped route is called with another
  tenant's ids as a different tenant's admin and token, a sibling customer and another MSP, and must answer 404 or 403
  with none of the owner's data and its rows unchanged. A new route fails the test until it is covered or allowlisted
  with a reason.

## Probe agents

- Agents authenticate with their own bearer credential (`nna_…`), never a cookie, so the agent endpoints have no CSRF
  exposure. Enrolment tokens are single-use, expire after 24 hours and are exchanged atomically; failed enrolments are
  rate-limited per address. Only SHA-256 hashes of either secret are stored, and revoking an agent takes effect at once
  (`TestAgentAuthAndCredentialIssuance`, `TestAgentEnrolmentIsSingleUseAndExpires`).
- Only a browser session with `tokens:manage` can create or revoke an agent; API tokens can't mint agent credentials.
- A result is accepted only for an enabled check of the agent's own tenant assigned to that agent, with a timestamp no
  more than a minute ahead or 7 days back and newer than the last stored one. Error text and detail are size-capped
  (`TestAgentEnrolAssignAndReport`, `TestAgentTenantIsolation`).
- Checks assigned to an agent are validated against the default destination rules narrowed by the tenant scope; the
  agent enforces its own local policy and the tenant scope again before probing (`TestAgentScopeValidation`).
- The agent refuses plain `http://` servers except on loopback, never follows redirects and stores its credential and
  buffer with owner-only permissions (`TestCheckServerURL`, `TestPrivateFileMode`).

## High availability

- The HA endpoints exist only with a role set, accept only the shared HA token (at least 32 characters, compared in
  constant time) and are rate-limited per address. The peer URL must be HTTPS. Snapshots are verified before use and
  written with owner-only permissions (`TestHAEndpoints`, `TestStandbyPullsAndTakesOver`, `TestVerifyRejectsGarbage`).
- A standby never takes over without a snapshot, and a primary stops when its peer reports itself active
  (`TestStandbyNeverTakesOverWithoutData`, `TestStandbyHandlerAndFence`).

## Active discovery

- A scan contacts only addresses the policy positively authorizes (`NOCTOWER_ALLOW_CIDRS` or the tenant's target
  scope), checked again for every packet at connect time; without either nothing can be scanned
  (`TestScanOnlyProbesAuthorizedAddresses`, `TestDefaultProbeUsesPolicyAndFindsPorts`).
- At most 1,024 addresses and 8 ports per scan, 20 addresses a second, one scan per tenant and two per server, six
  starts an hour per tenant. Starting needs a browser session with `monitors:write`; API tokens can't scan. Scans and
  their results are tenant-scoped (`TestActiveDiscoveryScan`, `TestScanConcurrencyCancelAndRetention`).

## Syslog and SNMP traps

- Both listeners are off by default. A packet is kept only when its source address is one tenant's enrolled SNMP
  device inside that tenant's scope; addresses enrolled in two tenants are dropped (`TestHandleAttribution`,
  `TestDeviceEvents`).
- Traps must carry the device's stored v2c community, compared in constant time; SNMPv3 is never passed to the
  decoder, and the decoder runs behind a panic guard with fuzz tests (`TestParseTrap`, `FuzzParseTrap`,
  `FuzzParseSyslog`).
- Per-source rate limit, bounded queue, size caps, control and bidirectional-text characters stripped, per-tenant
  row cap. Communities never appear in API responses (`TestRateLimit`, `TestRunStoresAndIsolates`, `TestDeviceEvents`).
- UDP source addresses can be forged by anyone on a path to the listener, so syslog content is only as trustworthy as
  that network.

## NetFlow, IPFIX and sFlow

- The collector is off by default. A packet is decoded only when its source address is an exporter enrolled by
  exactly one tenant and still inside that tenant's scope; everything else is dropped before parsing and counted
  (`TestCollectorAttributesAndIsolates`, `TestFlowsAPI`).
- The NetFlow v5, v9, IPFIX and sFlow decoders bounds-check every read, never allocate from a length in the packet, cap
  records per packet, templates per observation domain, domains per exporter and templates per server, and expire
  templates not refreshed within an hour. They are fuzzed (`FuzzDecodeV5`, `FuzzDecodeV9`, `FuzzDecodeIPFIX`,
  `FuzzDecodeSFlow`, `FuzzParseEthernet`, `FuzzDecode`) and run behind a panic guard.
- Per-exporter packet rate limit, bounded keys per tenant and minute (top N plus per-interface totals), bounded open
  windows, saturating counters. Buckets and every query are tenant-scoped, and a bucket can only reference an exporter
  of its own tenant (composite foreign key).
- UDP source addresses can be forged, so flow reports are only as trustworthy as the network between the exporters
  and the collector.
- The server-wide caps (16,384 templates, 200,000 in-memory keys) are shared by all tenants. A few enrolled exporters
  sending floods of templates or keys, or packets forged from their addresses, can fill them; other exporters then
  keep the templates they already refresh, but new templates are refused and new keys of a minute go to the
  per-interface totals until the flood stops (templates expire an hour after their last refresh). Watch
  `noctower_flow_templates_refused_total` and filter the collector port to your exporters.
## Ticket integrations

- Jira and ServiceNow credentials are sealed with the integration's id as additional data, never returned (the API
  shows `credentials_configured`), never logged, and removed from stored and displayed errors, including the encoded
  Basic header (`TestPermanentFailureIsNotRetriedAndHidesSecrets`, `TestTicketIntegrationLifecycle`).
- Requests use the notification dialer: the destination policy is applied to every resolved address at connect time,
  cloud metadata is always refused, no environment proxy, no redirects, `https` required unless
  `NOCTOWER_TICKETS_ALLOW_HTTP` is set (`TestMetadataAddressRefused`, `TestTicketMetadataTargetRefused`, `TestValidate`).
- A changed base URL, authentication mode or credential source requires the credentials again, so a tenant user can't
  send stored secrets to a server of their choosing; server credentials from the environment go only to the URL
  configured with them and only a super admin can assign them (`TestTicketCredentialsCannotBeRedirected`,
  `TestTicketServerCredentials`, `TestEnvCredentials`).
- Managing integrations needs `alerts:write` and a browser session; everything is tenant-scoped with 404 for other
  tenants' objects, including at the database level for ticket links (`TestTicketPermissions`,
  `TestTicketTenantIsolation`, `TestTicketIntegrationsAndLinks`).
- Settings that end up in JQL or ServiceNow queries are validated against strict patterns (project key, numeric
  state, impact 1 to 3), and text sent to the ticket system is stripped of control and bidirectional characters and
  made inert for each system's markup. Ticket creation is limited to 30 a minute per tenant; connection tests to 10 a
  minute per tenant and two at a time per server.

## Input and output

- JSON bodies are limited to 1 MiB; unknown fields are refused (`TestStrictJSON`).
- Probe targets are validated (no schemes, paths or shell characters in host names) and every resolved address passes
  the destination policy, again at connect time. Cloud metadata addresses are always refused, even for webhooks
  (`TestMonitorValidationAndSSRF`, `TestPolicyBlocksMetadataWebhook`, `TestMetadataNeverAllowed`). IPv6 forms that
  embed an IPv4 address (NAT64, 6to4, IPv4-compatible) are checked as that IPv4 address too (`TestEmbeddedIPv4`).
- A super admin can limit each tenant to its own CIDRs on top of the server-wide policy; tenant admins can't change it
  (`TestTenantTargetScope`, `TestRestrictScope`, `TestTenantScopeAtProbeTime`). The scope also bounds that tenant's
  notifications on private, loopback and link-local addresses; public chat and webhook services stay reachable
  (`TestForNotifyKeepsScopeOnPrivateRanges`, `TestQueueUsesTenantNotificationPolicy`).
- Failed notification deliveries record the kind of failure (could not connect, could not resolve host, timed out)
  and not the exact network error, so the channel test can't be used to map ports. A channel's URL never appears in
  delivery errors, because for most chat services the URL is the credential
  (`TestDeliveryErrorsHideDialDetail`, `TestFailedSendDoesNotPrintChannelURL`).
- HTTP checks and webhooks don't follow redirects to refused addresses (`TestNoRedirects`).
- CSV exports escape cells that a spreadsheet would run as formulas (`TestCSVFormulaSafety`).
- The UI renders network data as text. The Content-Security-Policy allows only same-origin scripts, styles, fonts and
  connections, no inline scripts, no framing (`TestSecurityHeaders`).

## Single sign-on

- SAML responses are verified with crewjam/saml and goxmldsig: a valid signature from a configured IdP certificate on
  the Response or Assertion, issuer, audience, destination and recipient, validity window, `InResponseTo` bound to a
  sealed `SameSite=Strict` cookie, and a per-tenant replay store of assertion IDs. SHA-1 signatures, DOCTYPEs and
  IdP-initiated responses are refused (`TestSAMLRejections`, `TestSAMLTamperedAndWrapping`, `TestSAMLReplayRejected`,
  `TestSAMLSignInRefusals`).
- LDAP uses ldaps or StartTLS with certificate and host name checks; plain LDAP needs both a server switch and a
  tenant opt-in. Usernames are escaped per RFC 4515 and empty passwords are never sent (`TestLDAPFilterInjection`,
  `TestLDAPEmptyPasswordNeverSent`). Directory connections go through the destination policy.
- Group mappings can't exceed the configuring administrator's role, and sign-ins through a configuration can't reach
  another tenant's account, an account above that role or a local super admin (`TestSSORoleMappingEscalation`,
  `TestSAMLTenantAdminConfigCeiling`). Local super admins keep password sign-in when a tenant requires SSO. See
  [sso.md](sso.md).

## Secrets

- Notification credentials, MFA seeds, the LDAP service password, the SAML signing key, scheduled report SMTP credentials, on-call contact addresses, and network device SSH backup credentials and stored running configurations are sealed with AES-256-GCM. The key is derived with HKDF-SHA256 from
  `NOCTOWER_SECRET_KEY` (at least 32 characters) or from a random key generated into the data volume. Each value is
  bound to its owner with additional data, so a sealed value can't be moved to another row.
- `noctower backup -out <file>` creates an AES-256-GCM encrypted SQLite snapshot archive (`VACUUM INTO` + `tar.gz`, excluding `secret.key`), and `noctower restore -in <file> [-force]` decrypts, validates archive paths and SQLite integrity, and restores it. The live database file is not whole-file encrypted.
- The API never returns stored credentials; the UI shows that one is set and lets you replace it.
- Secrets can come from files (`*_FILE`) so they stay out of the environment listing.
- Logs don't contain passwords, tokens or credentials.

## Privacy

- With `NOCTOWER_ASN_LOOKUP=true` (the default), public MTR hop addresses are sent to Team Cymru's DNS service to find
  their owner. Private addresses never are. Set it to `false` to keep everything local.
- NocTower sends no telemetry and checks for no updates.

## Supply chain

- CI runs `go vet`, `go test -race`, `govulncheck`, `npm audit`, CodeQL, and a secret scan over every commit in history.
- GitHub Actions are pinned to commit SHAs; Dependabot watches Go modules, npm, Actions and the Docker base images.
- Releases come with `SHA256SUMS` and a CycloneDX SBOM.

## Results of the 0.4.0 audit

See [SECURITY-AUDIT.md](SECURITY-AUDIT.md) for the v0.4.0 audit results: `govulncheck` 0 vulnerabilities,
`npm audit --omit=dev` 0 vulnerabilities, `scripts/secret-scan.sh` clean across 275 commits, `gitleaks` 1 historical
test-fixture false positive (`internal/api/api_test.go:30`), all Phase 2 routes covered by `TestCrossTenantRouteMatrix`,
all secret-at-rest columns AES-256-GCM sealed, encrypted backup/restore CLI verified, and hybrid PQ TLS refusal verified.
