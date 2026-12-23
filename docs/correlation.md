# Alert correlation

When a core switch fails, every monitor behind it fails too. Without correlation each of those alerts opens its own
incident and sends its own notification. With correlation, the alerts that the failed switch explains are attached to
the switch's incident as **correlated alerts**, and only that incident notifies. Its notification lists the
correlated alerts.

Correlation is on by default with a two-minute window. It never sends network traffic: it only uses measurements and
inventory NocTower already has.

## The dependency graph

Each tenant has its own graph. Its nodes are the tenant's monitors and enrolled SNMP devices, and an edge points from a
node to an upstream node it depends on. Edges come from three places:

| Source | Edge |
| --- | --- |
| **Explicit** | A monitor's **Depends on** setting (`depends_on` option): one or more of the tenant's other monitors, up to 16 |
| **Association** | A monitor whose target is the IP address of an enrolled SNMP device depends on that device. Host names are not resolved |
| **Topology** | An LLDP or CDP link between two enrolled devices, pointing away from the **core devices** you choose (see below) |

A node's status comes from what was measured:

- a monitor is **down** after two failed checks in a row, **suspect** after one, **up** after a successful one, and
  **unknown** when it is disabled or has not run since the server started;
- an SNMP device is **up** when its last poll worked, **down** after two failed polls, **suspect** after one, and
  **unknown** while it is pending or refused by policy, credentials or limits.

A node is **cut off** when it is down, or when it is not measured up and every one of its parents is cut off; every
other node is **reachable**. Only outages cut nodes off: nodes that are not measured and depend on each other in a
cycle, with nothing down above them, stay reachable. An alert on a node that is not up is **explained** when the node
is cut off: every one of its paths runs into a node that is down. The nearest such down nodes are its **root causes**.

- **Chain** A → B → C: when A is down, alerts on B and C are explained by A.
- **Several parents**: a server that depends on two uplinks is explained only while both are down. With one uplink
  up, its alerts notify as usual.
- **Diamond**: a node reachable through either of two branches is explained only when both branches are cut.
- **Cycles** (A depends on B and B on A) are safe: a cycle with no down node outside it explains nothing, so its alerts
  notify on their own.
- **Bounds**: at most 10,000 nodes per tenant and 32 parents per node. When a bound is reached the graph is marked
  truncated and the extra edges are left out; alerts on nodes left out notify as usual.

### Core devices and LLDP/CDP links

A neighbor reported by LLDP (system name) or CDP (device ID) joins an enrolled device of the same tenant only when the
name matches that device's name exactly, ignoring case and surrounding spaces, and only one device has that name.
LLDP and CDP links have no direction, so NocTower orients them by distance from the **core devices** you choose on the
**Alert correlation** page: a device further from the core depends on its neighbor nearer the core. Links between two
devices at the same distance, and links in a part of the topology with no core device, are shown but not used. With no
core devices, topology adds no edges. Turn off **Use LLDP and CDP links** to ignore topology altogether.

## What happens to an alert

When a rule fires for a monitor or SNMP device and correlation is on:

1. **Its root cause already has an open incident.** The new incident opens as a correlated alert of that incident.
   It is not notified, the root's timeline gets a line for it, and it shows **correlated to #id** in the incident list.
2. **Its upstream is down, or has failed once, but no incident is open for it.** The alert is **held** for the
   correlation window and not notified. If an incident opens for the upstream within the window, the held alert joins
   it. When the window ends:
   - if its upstream is reachable again, the alert is **released** and notified on its own;
   - if an incident now explains it, it joins that incident;
   - otherwise NocTower opens an **inferred root incident** for the upstream node ("core-1 is down: root cause of
     correlated alerts"), attaches the held alert and notifies once, through the channels of the rule that fired. An
     inferred root resolves, with a recovery notification, as soon as its node is no longer down or suspect.
3. **Nothing upstream is failing.** The incident opens and notifies as before. It also **adopts** held alerts and alerts
   opened in the last correlation window that it explains, so an upstream rule that fires a little later than its
   children still ends up as the only notification. The opening notification lists them.

An alert is only folded into a root that reaches the same people: the root incident must be at least as severe (critical,
then warning, then info) and its rule must notify every channel the alert's own rule notifies. Otherwise the alert opens
and notifies on its own, a held alert is released when its window ends, and alerts moved to a new root that does not
cover them are released at once. A critical alert behind a warning-level switch incident therefore still pages.

When a rule's cooldown skips the opening notification of an incident that then becomes a root, the first alert
correlated to it makes it notify after all, listing its correlated alerts, so an outage behind a flapping upstream is not
hidden behind the cooldown. An incident whose opening notification was skipped carries `silent` until then.

A notification lists at most 50 correlated alerts in its payload (`correlated`, with `correlated_total` for the full
count); chat and email messages name the first 10 and count the rest.

### When the root recovers

When a root incident resolves, by its rule or by a person, its recovery notification lists the correlated alerts that
are still open. Each of them is held again for one correlation window and then re-evaluated as in step 2. A correlated
alert that is still failing after its root came back is therefore notified on its own; one that recovers in the
meantime resolves without a notification. Correlated alerts that recover while their root is still down resolve
quietly too, because they were never notified.

Two safety nets keep a correlated alert from staying hidden. The background sweep (every 5 seconds) re-checks, in the
same way, any correlated alert whose root incident is resolved or gone, for instance when the root resolved at the
same moment the alert was attached to it. And when the node of a root rule incident has answered, or no longer
explains anything (its device can't be polled), for a whole correlation window while the incident stays open (another
condition of its rule keeps it firing), its correlated alerts are re-checked too; the root incident itself is left to
its rule. Disabling or deleting a root's monitor resolves the root incident, and its correlated alerts are re-checked
as when it recovers.

Acknowledging or assigning a root incident does not change its correlated alerts.

### Maintenance and the old dependency rule

Maintenance windows still apply first: an alert on a monitor in maintenance opens no incident. Correlation follows
them too: no inferred root incident is opened for an upstream node in a maintenance window, and a held alert whose own
node or upstream is in one is not notified; it stays held until the window ends and is then settled as in step 2.
When correlation is turned off for a tenant, NocTower falls back to the previous behaviour: a monitor's alerts are
suppressed, with no incident, while every monitor in its `depends_on` list is down.

## Settings

Under **Alerting → Alert correlation**, or `PUT /api/v1/correlation/settings`, each tenant sets:

| Setting | Default | Meaning |
| --- | --- | --- |
| `enabled` | on | Correlate alerts. Off restores the old dependency rule |
| `window_s` | `NOCTOWER_CORRELATION_WINDOW_S` (120) | 10 to 3600 seconds. How long an alert is held for its upstream, and how far back a new root adopts alerts |
| `use_topology` | on | Use LLDP and CDP links between enrolled devices |
| `anchor_device_ids` | none | Up to 32 of the tenant's SNMP devices used as the core when orienting links |

A tenant that never saved its settings uses the server default. Changes take effect for new alerts within a few
seconds; incidents already open keep their state.

| Environment variable | Default | Meaning |
| --- | --- | --- |
| `NOCTOWER_CORRELATION_WINDOW_S` | `120` | Default correlation window for tenants that have not saved their own. `0` turns correlation off by default; otherwise 10 to 3600 |

## API

| Method and path | Permission | |
| --- | --- | --- |
| `GET /api/v1/correlation/settings` | `read` | The tenant's settings, whether they are stored or the server default, and the allowed limits |
| `PUT /api/v1/correlation/settings` | `alerts:write` | Change any of `enabled`, `window_s`, `use_topology`, `anchor_device_ids`; fields left out keep their value. Audited as `correlation.settings` |
| `GET /api/v1/correlation/graph` | `read` | Nodes with status, parents, `reachable`, `suppressed` and `root_causes`; edges with their source; unoriented links; `truncated` |
| `GET /api/v1/incidents/{id}/correlation` | `read` | The incident, its root incident and root node if it is correlated, and its correlated alerts (up to 500) |

Incidents carry `correlation` (`""`, `root`, `child`, `pending` for held, or `released`), `root_incident_id`,
`root_node` (`m:<monitor id>` or `d:<SNMP device id>`), `root_cause`, `hold_until` (while held) and `silent` (true while
no notification has been sent for it because it was correlated).

## Security notes

- The graph, the settings and every correlation lookup are scoped to the caller's tenant. A `depends_on` entry or
  anchor that names another tenant's monitor or device is refused with the same error as a missing one, and an
  incident of another tenant answers 404. The database refuses a correlation link between incidents of different
  tenants.
- Correlation reads only stored measurements and SNMP inventory. It resolves no host names and contacts nothing.
- No secret is used, stored or returned. Notifications go through the existing channels and destination policy.
- Correlated alerts are kept, not dropped: they stay in the incident list (the **Group correlated alerts** switch
  folds them under their root when the root is listed), in the root's timeline and in the API. An alert is only held
  for at most one window before it is notified on its own or through a root, except while its node or upstream is in
  a maintenance window.

## Limits

- Monitor status is kept in memory, so after a restart a monitor counts as unknown until its next checks. Unknown
  upstream nodes never explain an alert. For one correlation window after the server starts, held alerts are not
  settled and inferred root incidents are not resolved, so a restart does not release every held alert, or close and
  reopen an inferred root, before the monitors have been measured again. A held alert can therefore wait up to two
  windows across a restart. An inferred root on a monitor that has not been checked since the start stays open
  until that monitor's first check, which can come later than one window for a monitor with a long interval.
- Host-name targets are not matched to SNMP devices; use `depends_on` for them.
- Open and active incident counts include correlated alerts.
