# NocTower v0.4.0 Security Audit

Date: 2026-12-24
Commit audited: `f5142fc` (+ Phase 3 backup encryption & PQ TLS test)
Scope: Full repository including rename compatibility, Phases 2a–2g, encrypted backup/restore CLI, and post-quantum TLS.

## Automated Scans

| Tool | Command | Result |
|---|---|---|
| `govulncheck` v1.10.0 | `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...` | **0 vulnerabilities found** |
| `npm audit` | `cd web && npm audit --omit=dev` | **0 vulnerabilities** |
| `scripts/secret-scan.sh` | `./scripts/secret-scan.sh` | **Clean (275 commits checked)** |
| `gitleaks` | `gitleaks detect --no-banner --source . --redact` | **1 historical false positive** (see below) |

### Gitleaks finding (reviewed, false positive)

- **Fingerprint**: `3f3e5bb6d491e90284cdcfeb1b7f5f476a5bfc73:internal/api/api_test.go:generic-api-key:30`
- **Rule**: `generic-api-key`
- **Detail**: `testPassword` synthetic unit-test fixture constant in `internal/api/api_test.go:30` from commit `3f3e5bb` (2026-11-29). Not a real credential. Git history was intentionally not rewritten.

## Cryptographic Controls

- **Key derivation & sealing**: `internal/secret.Box` derives an AES-256 key via HKDF-SHA256 from `NOCTOWER_SECRET_KEY` (≥32 chars) or auto-generated `secret.key` (mode `0600` on Unix / protected ACL on Windows). The HKDF salt `"nexusnoc-secret-box-v1"` is preserved so upgraded databases decrypt without loss (`TestLegacyHKDFSaltDecrypts`).
- **Secrets at rest** (all AES-256-GCM sealed with row/context-bound AAD):
  - `channels.config_enc` (webhooks, chat tokens, SMTP passwords)
  - `users.mfa_secret_enc` (TOTP seeds)
  - `snmp_devices.sealed` (SNMPv3 auth/priv passphrases, v2c communities)
  - `sso_configs` (LDAP bind password, SAML SP private key)
  - `ticket_integrations` (Jira/ServiceNow credentials)
  - `scheduled_reports.email_config_enc` (SMTP settings & password — Phase 2c)
  - `device_backup_targets.cred_enc` (SSH password/private key — Phase 2d)
  - `device_config_snapshots.config_enc` (captured device running configs — Phase 2d)
  - `oncall_schedules` / `oncall_overrides` / `escalation_steps` contact targets (Phase 2a)
- **Encrypted backup/restore archives** (added in v0.4.0):
  - `noctower backup -out <path>` snapshots SQLite with `VACUUM INTO`, packs `noctower.db` + `manifest.json` as `tar.gz` (**never includes `secret.key`**), and seals with `secret.Box.SealBytes` (AES-256-GCM, magic `NTBK1\x00`, random 12-byte nonce, AAD `noctower-backup-v1`, mode `0600`).
  - `noctower restore -in <path> [-force]` authenticates & decrypts, rejects wrong key or tampered ciphertext, rejects path traversal / symlinks / unknown archive entries, enforces size caps, verifies `PRAGMA integrity_check`, and refuses overwrite without `-force`.
  - Live SQLite database file is intentionally **not** whole-file encrypted.
  - Tests: `TestSealOpenBytesRoundTrip`, `TestBackupRestoreEncryptedRoundTrip`, `TestRestoreRejectsPathTraversal`.
- **Passwords & tokens**: Argon2id (64 MiB, 3 passes, 2 lanes, 16-byte salt); session tokens, API tokens (`nct_`/`nxn_`), and recovery codes stored only as SHA-256 hashes.
- **Post-quantum TLS**:
  - Inbound native HTTPS (`hybrid-required` when cert+key are configured): TLS 1.3 with `X25519MLKEM768` only; classical-only `X25519` and `CurveP256` clients are rejected (`TestHybridLoginSurvivesRestart`, `TestHybridOnlyServerRefusesClassicalClients`).
  - Outbound TLS (`internal/pqtls`): offers `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` first with classical fallback (`TestClientNegotiatesHybridWithEachPQGroup`, `TestClientFallsBackForClassicalServers`).
- **No cloud sign-in**: No Google, Microsoft, OIDC, or third-party cloud OAuth sign-in is included.

## Route & Isolation Audit (Phases 2a–2g)

Every new API route is registered in `Server.table()`, enforces explicit RBAC permissions, CSRF + same-origin on session writes, strict JSON decoding (`DisallowUnknownFields`, 1 MiB cap), audit logging, and 404 cross-tenant isolation. All routes are automatically attacked by `TestCrossTenantRouteMatrix`:

- Escalations & on-call (`/api/v1/escalations`, `/api/v1/oncall/schedules`, `/api/v1/oncall/overrides`)
- Device log rules (`/api/v1/devlog-rules`) + SNMPv3 `authPriv` (SHA-256 + AES) trap verification
- Scheduled PDF reports (`/api/v1/report-schedules`, `/api/v1/reports/sla?format=pdf`) — outbound SMTP through `policy.Policy`
- Config backups (`/api/v1/config-backups`) — outbound SSH through `policy.Policy`, TOFU/strict host-key pinning, read-only command validation
- Scheduled discovery rescans (`/api/v1/inventory/scan-schedules`) — policy re-checked before every run
- Capacity forecasting & rules (`/api/v1/snmp/devices/{id}/forecast`, `/api/v1/reports/capacity`, `/api/v1/capacity-rules`)
- Topology site assignment (`/api/v1/snmp/devices/{id}/site`) — validates device ownership (404) and tenant site ownership (400)

## Notes & Residual Risks

- On Windows, `secret.key` permissions are protected by ACL rather than POSIX `0600`.
- Unauthenticated UDP listeners (syslog, NetFlow/IPFIX/sFlow) remain off by default and rely on source IP enrollment + management network isolation.
- SNMPv2c remains cleartext by protocol definition; SNMPv3 `authPriv` is the recommended default.
- Independent third-party penetration testing has not been performed.
