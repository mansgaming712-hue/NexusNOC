# Escalation policies and on-call schedules

Escalation policies and on-call schedules are optional and off by default. Existing alert rules without an escalation
policy keep notifying their configured channels once.

## On-call schedules

Create schedules under **Alerting -> Escalations & On-Call** (or `POST /api/v1/oncall/schedules`).

- **Rotation**: `daily` (24h), `weekly` (168h), or `custom` (`rotation_hours` 1-8760), anchored to `handoff_ms` and a
  valid IANA `timezone`.
- **Members**: Ordered list of rotation slots. Each slot can link a local user, a notification channel, a display label,
  and an optional write-only contact string sealed at rest with AES-256-GCM (never returned by the API).
- **Overrides**: Add temporary overrides (`POST /api/v1/oncall/schedules/{id}/overrides`) for vacations or shift swaps.
  When an override covers the current time (`start_ms <= now < end_ms`), it takes precedence over the base rotation. If
  multiple overrides overlap, the most recently created one wins.

## Escalation policies

An escalation policy defines 1 to 10 ordered steps (`delay_min` 1-1440) and an optional `repeat_count` (0-5):

- `channel`: notifies a notification channel through the existing queue and destination policy.
- `schedule`: resolves whoever is currently on call (respecting overrides) and notifies their linked channel while
  recording an incident event.
- `user`: records an escalation event addressed to that user on the incident timeline.

Attach a policy to an alert rule via `escalation_policy_id`. When a standalone or root-cause incident opens, the
background escalation worker checks every 15 seconds. Acknowledging or resolving the incident stops escalation
immediately. Suppressed or correlated child alerts never escalate independently.

## Security and tenant isolation

- All routes require authentication; writes require `alerts:write`.
- Cross-tenant references return `404` on read/write and are verified by `TestCrossTenantRouteMatrix`.
- Optional contact strings are write-only and encrypted at rest using the existing AES-256-GCM `secret.Box` with
  per-row additional authenticated data.
