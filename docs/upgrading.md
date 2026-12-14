# Upgrading

NexusNOC keeps everything in its data directory, and the database schema is upgraded by numbered migrations that run
when the server starts. Each migration runs once, in its own transaction, and is recorded in `schema_migrations`.

## Before you upgrade

1. Read the [changelog](../CHANGELOG.md) for the versions between yours and the new one. While NexusNOC is 0.x, a
   release may change behaviour; the changelog says how.
2. Back up the data directory, including `secret.key`, as in [disaster-recovery.md](disaster-recovery.md). Downgrading
   isn't supported: to go back, restore the backup with the older version.

## Docker Compose

```bash
git pull
docker compose up -d --build
docker compose ps          # wait for "healthy"
```

## Binary

Stop the service, replace the binary with the one from the new release archive (check it against `SHA256SUMS`), and
start it again on the same data directory. If you use ICMP or MTR, set the capability on the new file again:
`sudo setcap cap_net_raw+ep /usr/local/bin/nexusnoc`.

## After you upgrade

- `GET /readyz` should return 200, and `nexusnoc version` should print the new version.
- **Admin → System** shows the running version and the scheduler counters.

## What has been tested

`scripts/upgrade-test.sh OLD_REF` builds NexusNOC at an older commit, sets up an instance with a user, a site and a
monitor, stops it, starts the current `bin/nexusnoc` on the same data directory, and checks the result. On
2026-11-29, upgrading from `f27ca75` (the first public commit, schema version 2) to the 0.1.0 release candidate
applied migration 3, kept the user, site and monitor, returned 200 from `/readyz` and passed `PRAGMA integrity_check`.

The Compose upgrade path above uses the same binary and migrations but wasn't run as a separate test.

## Version-specific notes

### To 0.1.0

- Migration 3 adds `tenants.target_allow` (per-tenant target scopes), empty for existing tenants, so nothing changes
  until a super admin sets one.
- `nexusnoc_write_failures_total` now counts failed write attempts rather than samples, because failed samples are
  now retried instead of dropped. Alerts on that metric may need a new threshold.

### To 0.2.0

Migrations 4–9 apply at startup. Prepare Prometheus credentials before deploying. Migration 4 adds unpublished monitor status fields and an index. Migration 5 scopes active incidents to their tenants, preserves historical incident IDs and initializes high-water IDs for monitors, MTR targets and alert rules. Existing sessions start with zero recorded MFA attempts. Existing MTR configurations above the cap are retained, with a bounded subset scheduled. Back up the volume and encryption key before starting the upgrade. A cold v0.1 restore into schema 5 preserved login, site and channel decryption. [Verification](phase-a-verification.md)

### To 0.3.0

Migrations 10–12 apply at startup: probe agents and an `agent_id` column on monitors (empty, so every existing check
keeps running from the server), discovery scans, and device events. Every new feature is off until configured: no
agent exists, no range is scanned, high availability needs `NEXUSNOC_HA_ROLE`, and the syslog and trap listeners need
`NEXUSNOC_SYSLOG_ADDR` and `NEXUSNOC_TRAP_ADDR`. Back up the volume and encryption key first, as always.

