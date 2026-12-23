# Probe agents

A probe agent runs a tenant's checks from another network, such as a branch office or a second data center, and reports
the results to the server. It is the same binary: `noctower agent`.

## How it works

- **Outbound only.** The agent connects to the server over HTTPS. Nothing has to reach the agent, so it works behind
  NAT and firewalls. Plain `http://` is refused except for a loopback server address (testing).
- **Enrolment.** In **Administer → Probe agents** an admin with `tokens:manage` creates an agent and gets a one-time
  enrolment token (`nne_…`). It works once and expires after 24 hours. The agent exchanges it for its own credential
  (`nna_…`), saved in its state directory with owner-only permissions. The server stores only SHA-256 hashes of both.
  Creating or revoking an agent needs a browser session; API tokens can't mint agent credentials.
- **Assignment.** When you create or edit a monitor, choose the agent under **Run from**. The server then never contacts
  that target itself. The agent polls for its checks every 30 seconds and starts, restarts or stops them to match.
- **Two policies.** The server validates an agent check against the default destination rules (cloud metadata,
  multicast and reserved ranges always refused; loopback and link-local refused) narrowed by the tenant's target
  scope. The agent applies its own policy from its own environment as well, narrowed by the tenant scope the server
  sends. A compromised server can't make an agent probe outside the ranges set on the agent, and an agent can't be
  pointed outside its tenant's scope.
- **Offline buffering.** Results are kept in `buffer.jsonl` in the state directory while the server can't be reached
  and sent in order later with their original timestamps. The buffer holds 100,000 results; beyond that the oldest
  are dropped. The server refuses results older than 7 days. Gaps a buffer can't cover stay gaps: nothing is filled in.
- **Exactly once.** The server refuses a result that is not newer than the newest one stored for that check, so a batch
  that is resent after a lost response is not stored twice.
- **Stale checks.** If an agent-run check has no result for three intervals plus 30 seconds, its live status reads
  **Stale**. No sample is invented for the gap.
- **Revocation.** Revoking an agent disables its credential and any unused enrolment token at once. Its checks stay
  assigned and show as stale until you move them to another agent or back to the server.

## Run an agent

```bash
# First start: enrol with the one-time token shown in the UI.
NOCTOWER_AGENT_SERVER=https://noc.example.com \
NOCTOWER_AGENT_TOKEN=nne_... \
NOCTOWER_AGENT_STATE=/var/lib/noctower-agent \
noctower agent

# Later starts need no token; the credential is read from the state directory.
```

| Variable | Meaning |
|---|---|
| `NOCTOWER_AGENT_SERVER` | Server URL. `https://` required (plain `http://` only for a loopback address). |
| `NOCTOWER_AGENT_TOKEN` | One-time enrolment token. Needed only while the state directory has no credential. |
| `NOCTOWER_AGENT_STATE` | State directory for the credential and result buffer (default `./noctower-agent`, mode 0700). |
| `NOCTOWER_ALLOW_CIDRS`, `NOCTOWER_DENY_CIDRS`, `NOCTOWER_ALLOW_LOOPBACK`, `NOCTOWER_ALLOW_LINK_LOCAL` | The agent's own destination policy, as for the server ([configuration](configuration.md)). |

ICMP checks need the same privileges as on the server (unprivileged ping sockets or `CAP_NET_RAW`).

## API

| Endpoint | Auth | Purpose |
|---|---|---|
| `GET /api/v1/agents` | `read` | List agents (no hashes or tokens). |
| `POST /api/v1/agents` | `tokens:manage`, browser session | Create an agent; returns the enrolment token once. |
| `DELETE /api/v1/agents/{id}` | `tokens:manage`, browser session | Revoke an agent. |
| `POST /api/v1/agent/enroll` | enrolment token in the body | Exchange the token for a credential. 10 failed attempts per address per 5 minutes. |
| `GET /api/v1/agent/assignments` | `Authorization: Bearer nna_…` | The agent's checks and its tenant scope. |
| `POST /api/v1/agent/results` | `Authorization: Bearer nna_…` | Up to 500 results per request, in time order. |

Each agent may make 120 requests a minute. A result is accepted only for an enabled check of the agent's own tenant
that is assigned to that agent. Error text is capped at 512 bytes and detail at 16 scalar values.

## Limits

- An agent going silent shows as **Stale** but doesn't raise an incident yet.
- The result buffer is per agent and in plain JSON on the agent's disk; protect the state directory like the credential.
- A stolen agent credential lets someone report false results for that agent's checks (and so trigger or hide their
  alerts) until you revoke it. It gives no access to the rest of the API.
