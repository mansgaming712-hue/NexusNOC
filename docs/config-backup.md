# Device configuration backup

NocTower can pull read-only running configurations from enrolled network devices over SSH, encrypt both credentials and
stored config versions at rest with AES-256-GCM, keep up to 50 versions per device, compute unified diffs, and open
incidents when a configuration changes.

## Security guarantees

- **Destination policy (SSRF protection):** Every outbound SSH connection checks the resolved IP and dials through
  `policy.Policy.Control`, honoring `NOCTOWER_ALLOW_CIDRS`, `NOCTOWER_DENY_CIDRS`, hard-denied cloud metadata ranges,
  and tenant target scopes.
- **Host-key pinning (TOFU + strict pin):** If `host_key_sha256` is supplied it is enforced immediately. Otherwise the
  first successful pull pins the device's SHA-256 host key fingerprint, and any later change is rejected.
- **Safe read-only commands:** Commands must match `^[A-Za-z0-9 _./:-]{1,120}$` (no shell metacharacters or newlines).
- **AES-256-GCM encryption at rest:** Both SSH credentials (`cred_enc`) and stored running configurations
  (`config_enc`) are sealed with the existing `secret.Box` using per-row additional authenticated data. Credentials are
  write-only and never returned by the API.
- **Tenant isolation & RBAC:** Reads require `read`; configuration, credential rotation, deletion, and manual pulls
  require `snmp:manage` from a browser session. Cross-tenant requests return `404`.
