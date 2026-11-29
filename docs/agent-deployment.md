# Agent deployment

**Status: planned, not implemented.** NexusNOC 0.1 has no remote probe agents. All checks run from the server itself.

To measure from several places today, run a separate NexusNOC instance at each place. They don't share data.

## Planned design

The design below is a plan for review, not a description of working software.

- **Outbound only.** An agent connects to the server over HTTPS; nothing needs to reach the agent.
- **Enrolment:** an admin creates a one-time enrolment token for a site. The agent exchanges it for its own credential,
  which is stored hashed on the server and can be revoked.
- **Assignment:** the server sends each agent the checks for its site. The agent applies its own destination policy too,
  so a compromised server can't make an agent probe outside the ranges set on the agent.
- **Offline buffering:** results are queued on disk while the server is unreachable and sent in order later, with
  their original timestamps. Gaps that a buffer can't cover stay gaps.
- **Same binary:** `nexusnoc agent` instead of `nexusnoc serve`, with the same probe engine.

Progress is tracked under §16 in [IMPLEMENTATION_MATRIX.md](../IMPLEMENTATION_MATRIX.md).
