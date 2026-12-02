# Backup and disaster recovery

Everything NexusNOC keeps is in the data directory (`/data` in the container, the `nexusnoc-data` volume in Compose):

| File | Contents |
|---|---|
| `nexusnoc.db` (+ `-wal`, `-shm` while running) | All configuration, users, history, incidents, audit log |
| `secret.key` | Generated encryption key, only when `NEXUSNOC_SECRET_KEY` isn't set |

**Without the secret key, stored notification credentials and MFA seeds can't be decrypted.** Back the key up
separately from the database, or supply it yourself with `NEXUSNOC_SECRET_KEY_FILE`.

## Consistent backup

The database runs in WAL mode, so copying `nexusnoc.db` alone while the server writes can miss recent changes. Stop the
service for a moment and archive the volume. The NexusNOC image itself has `tar`, so no other image is needed:

```bash
docker compose stop nexusnoc
docker run --rm --entrypoint tar -u 0 -v nexusnoc_nexusnoc-data:/data:ro -v "$PWD":/backup \
  nexusnoc:local czf /backup/nexusnoc-$(date +%F).tar.gz -C /data .
docker compose start nexusnoc
```

If you have the `sqlite3` tool and access to the volume from the host, its online backup works without stopping:
`sqlite3 /path/to/volume/nexusnoc.db ".backup '/backups/nexusnoc.db'"` (copy `secret.key` separately).

The volume name (`nexusnoc_nexusnoc-data`) assumes the Compose project is called `nexusnoc`; check with
`docker volume ls`. Backups contain internal addresses and the audit log: store them encrypted and with restricted
access.

## Restore

Restore into a new, empty volume, then point the service at it (or remove the old volume first):

```bash
docker compose down
docker volume rm nexusnoc_nexusnoc-data        # only once you're sure the backup is good
docker volume create nexusnoc_nexusnoc-data
docker run --rm --entrypoint sh -u 0 -v nexusnoc_nexusnoc-data:/data -v "$PWD":/backup:ro nexusnoc:local -c \
  'tar xzf /backup/nexusnoc-2026-11-29.tar.gz -C /data && chown -R 10001:10001 /data && chmod 700 /data'
docker compose up -d
```

Migrations run on start, so a backup from an older 0.x version is upgraded automatically. Downgrading isn't supported.

## Recovery objectives

With a daily backup, you lose at most a day of history and configuration changes (RPO about 24 hours), and a restore
takes as long as copying the archive plus a few seconds to start (RTO minutes). Monitoring is down while the node is
down; see [high-availability.md](high-availability.md).

## Tested

A drill on 2026-11-29 (container image 0.1.0, plain `docker run`): set up an instance, created a site, stopped it,
archived the volume with the command above, restored into a fresh volume, and started a new container on it. After the
restore, setup reported no first run needed, the admin could sign in with the old password, the site was there, and
`secret.key` had the same SHA-256 as before. The Compose volume names and `docker volume rm` step weren't part of the
drill. Test your own restore before you rely on it.

## Cold restore drill

Stop the writer and preserve the complete data directory and the effective encryption key. For Kubernetes, scale the deployment to zero and retain the PVC until the restore has passed. Start a copy with the intended binary, confirm readiness and log in, verify a known site and the decrypted channel summary, then run `PRAGMA integrity_check` and `PRAGMA foreign_key_check` with the writer stopped. The reproducible drill creates disposable credentials and sends no notification. [Restore script](../scripts/restore-test.py)
