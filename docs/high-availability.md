# High availability

NexusNOC can run as an **active/passive pair**: a primary that does the work and a warm standby that keeps a recent copy
of its database and takes over when the primary stops answering. It is a failover pair, not a cluster: one node is
active at a time, and data written after the last copy is lost on failover.

## How it works

- **Snapshots.** Every `NEXUSNOC_HA_SYNC_S` seconds (default 30) the standby fetches a consistent copy of the
  primary's database (`VACUUM INTO`) from `GET /api/v1/ha/snapshot`, checks its integrity and replaces its own copy.
- **Health checks.** Every `NEXUSNOC_HA_CHECK_S` seconds (default 10) the standby calls the primary's `/readyz`. After
  `NEXUSNOC_HA_FAILOVER_CHECKS` failures in a row (default 3, so about 30 seconds) it starts the full server on its
  latest snapshot. It never takes over before it has received at least one snapshot since it started.
- **While passive** the standby answers `/healthz` and returns 503 for everything else, including `/readyz`, so a load
  balancer or virtual IP sends no users to it.
- **Fencing.** A primary checks its peer as often as the standby checks it. If the peer reports itself active, the
  primary stops (exit code 1) so the pair doesn't stay split after a network partition heals. A primary that finds its
  peer active at startup refuses to start.
- **Failback is manual.** After a takeover, copy the active node's data directory to the old primary (or start the old
  primary as the new standby), then switch roles in a maintenance window.

The data lost on failover is whatever the primary wrote since the last snapshot: up to one sync interval of samples,
incident changes and settings. Probe agents keep their buffered results and resend them to whichever node they reach,
but they connect to one URL, so put both nodes behind one DNS name or virtual IP.

## Configure

Both nodes need the **same** `NEXUSNOC_SECRET_KEY`, or stored channel credentials and MFA seeds can't be read after a
takeover; HA refuses to start without one. They also need the same HA token, at least 32 random characters.

| Variable | Default | Meaning |
|---|---|---|
| `NEXUSNOC_HA_ROLE` | | `primary` or `standby`. Empty turns HA off |
| `NEXUSNOC_HA_PEER` | | URL of the other node. `https://` required; `http://` only for a loopback address |
| `NEXUSNOC_HA_TOKEN` / `_FILE` | | Shared token for the HA endpoints, 32 characters or more |
| `NEXUSNOC_HA_SYNC_S` | `30` | Seconds between snapshots (10 to 3600) |
| `NEXUSNOC_HA_CHECK_S` | `10` | Seconds between health checks (2 to 300) |
| `NEXUSNOC_HA_FAILOVER_CHECKS` | `3` | Failed checks in a row before the standby takes over (2 to 60) |

```bash
# Node A
NEXUSNOC_HA_ROLE=primary NEXUSNOC_HA_PEER=https://noc-b.example.com \
NEXUSNOC_HA_TOKEN_FILE=/run/secrets/ha_token NEXUSNOC_SECRET_KEY_FILE=/run/secrets/key nexusnoc

# Node B
NEXUSNOC_HA_ROLE=standby NEXUSNOC_HA_PEER=https://noc-a.example.com \
NEXUSNOC_HA_TOKEN_FILE=/run/secrets/ha_token NEXUSNOC_SECRET_KEY_FILE=/run/secrets/key nexusnoc
```

## Security

The snapshot is the whole database: password and token hashes, sealed credentials and all monitoring data. The HA
endpoints exist only when a role is set, accept only the HA token (compared in constant time, never a session or API
token), are rate-limited to 12 requests a minute per address, and the peer URL must be HTTPS. The standby writes
snapshots with owner-only permissions and verifies each one before use. Snapshot copies and partial downloads left
in the data directory by a node that stopped in the middle of a transfer are deleted when it starts again. Keep the HA token as secret as the database
itself.

## Limits

- **Not zero data loss.** Up to one sync interval of data is lost on failover.
- **The standby decides alone.** If it loses its link to the primary while the primary is still serving users, it
  takes over too; fencing stops the primary as soon as the two can talk again, and what the primary wrote in between
  is not merged. Run the pair on a reliable link, or use an external fencing or virtual-IP manager for stricter
  guarantees.
- **Two nodes only**, no automatic failback, and snapshots copy the whole database each time, so large databases need
  a longer sync interval.
- Each snapshot uses CPU and disk on the primary roughly in proportion to the database size.

## Without HA

The Compose file restarts a crashed process, and regular backups give a fast restore
([disaster-recovery.md](disaster-recovery.md)). Point an external uptime check at `/readyz` so you hear when NexusNOC
itself is down.
