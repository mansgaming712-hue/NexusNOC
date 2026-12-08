# High availability

**Status: not implemented in 0.2.0.**

NexusNOC 0.2.0 is a single process with an embedded SQLite database. It has no clustering, replication, leader election
or failover. If the node or its disk fails, monitoring stops until it is restarted or restored from backup.

## What you can do today

- **Restart on failure:** the Compose file uses `restart: unless-stopped`, and the image has a health check
  (`nexusnoc healthcheck`), so Docker restarts a crashed process.
- **Fast restore:** keep regular backups of the data volume ([disaster-recovery.md](disaster-recovery.md)). A restored
  node starts monitoring again on its first tick; there is no warm-up besides the 30-sample anomaly baseline.
- **Watch the watcher:** scrape `/metrics` from another system, or point an external uptime check at `/readyz`, so you
  hear about it when NexusNOC itself is down.
- **Two independent instances:** you can run a second NexusNOC elsewhere with the same checks. They won't share
  incidents or history, and both will alert, so this suits critical paths only.

## What a real HA design needs (roadmap)

- A shared database (PostgreSQL) behind a storage interface.
- Leader election so only one node runs the scheduler for a given monitor, or partitioned scheduling across nodes.
- Incident deduplication across nodes, and a shared notification queue.
- Distributed probe agents, so the probes survive the loss of the central node.

High availability and distributed probe agents are longer-term work on the [roadmap](../ROADMAP.md).
