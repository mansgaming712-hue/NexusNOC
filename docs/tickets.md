# Ticket integrations: Jira and ServiceNow

NexusNOC can open a ticket in Jira or ServiceNow when an incident opens, add comments as the incident is acknowledged,
assigned or annotated, and resolve the ticket when the incident resolves. The ticket's key and link show on the
incident page.

Set it up under **Alerting → Ticket integrations**. A tenant can have up to 10 integrations; each incident gets at most
one ticket per integration.

## What happens to a ticket

| Incident event | Jira | ServiceNow |
|---|---|---|
| Opened (at or above the integration's minimum severity) | Issue in the project with the configured issue type, priority from the severity map, summary `[NexusNOC] <incident title>`, description with severity, times, last value, rule details and a link back to NexusNOC, labels `nexusnoc` and a correlation key | Incident record with `short_description`, `description`, impact and urgency from the severity map, optional assignment group, `correlation_id` set to the correlation key |
| Acknowledged, assigned, note added | Comment `NexusNOC: <message> (<user>)` | Work note with the same text |
| Resolved (automatically or by hand) | The configured transition (by id, name or target status name), then the resolution note as a comment. If no transition matches but the issue is already in a *done* status, it counts as resolved; if it is not done either, nothing is posted and the error shows in the activity log. A retried resolve does not post the note twice | `state` set to the resolved state (6 by default), `close_code` and `close_notes` |

**Create ticket** on an incident page files a ticket now, whatever the minimum severity, in every enabled integration.
Comments are only copied for incidents that have a ticket. Turn **Copy acknowledgements, assignments and notes as
comments** off to keep only open and resolve.

Text sent to the ticket system is cleaned of control and bidirectional-override characters and cut to each system's
field limits (Jira summary 250 characters, ServiceNow short description 160). Jira Cloud gets Atlassian Document Format,
so nothing is interpreted as markup; Jira Server/Data Center text is wrapped in `{noformat}`; ServiceNow `[code]` tags
are removed so a journal entry can't carry HTML.

With `NEXUSNOC_DEMO=true`, ticket summaries start with `[DEMO DATA]` and the description says the ticket came from
demo data.

## Setting up Jira

| Setting | Meaning |
|---|---|
| Base URL | `https://<site>.atlassian.net` for Jira Cloud, or your Jira Server/Data Center URL including any context path (`https://jira.example.com/jira`) |
| Authentication | **Cloud**: account email plus an [API token](https://id.atlassian.com/manage-profile/security/api-tokens), sent as HTTP Basic. **Data Center**: a personal access token, sent as `Authorization: Bearer` |
| Project key | Upper-case key such as `OPS` |
| Issue type | Name of an issue type in the project (default `Task`) |
| Resolve transition | Transition id or name, or the name of the status it leads to (the form suggests `Done`). Empty: resolving only adds a comment |
| Priorities | Jira priority name per severity (default Highest, High, Medium). Clear a value if the project's create screen has no priority field |

The account needs *Browse projects*, *Create issues*, *Add comments* and *Transition issues* in the project. Cloud uses
REST API v3, Server/Data Center v2.

## Setting up ServiceNow

| Setting | Meaning |
|---|---|
| Base URL | `https://<instance>.service-now.com` |
| Authentication | **Basic**: user name and password. **OAuth**: an access token sent as `Authorization: Bearer`. NexusNOC does not refresh OAuth tokens; replace the token before it expires or use basic auth with an integration user |
| Assignment group | Optional; the group's sys_id or exact name |
| Close code, resolved state | Used when resolving (defaults `Solved (Permanently)` and `6`) |
| Impact and urgency | 1 to 3 per severity (default 1, 2, 3) |

The user needs the `itil` role or a role that can create and update records in the `incident` table through the Table
API (`/api/now/table/incident`).

## Test connection

**Test connection** checks the credentials and settings without creating anything: Jira reads `/myself` and the
project, ServiceNow reads one incident. The result is shown and written to the activity log. A tenant can run 10 tests
a minute, two at a time per server.

## Reliability

- The alert engine never waits for a ticket system. Changes go into a bounded in-memory queue (1,000 jobs, split over
  4 workers by incident so a ticket is always created before it is commented on or resolved). When the queue is full
  the change is logged as **dropped**; an opening that would have filed a ticket is picked up by the reconciler.
  Changes still queued when the server stops are recorded the same way, so a ticket owed at shutdown is filed after
  the restart.
- Each call is tried up to 4 times with exponential backoff (waits of 2 s, 6 s and 18 s; never more than 30 s) on network errors,
  timeouts, HTTP 408, 429 and 5xx. Other 4xx answers are not retried; fix the settings and the reconciler tries again.
- Every 2 minutes a reconciler retries tickets that were never created for incidents still open, and resolves tickets
  whose incident resolved without the ticket being resolved (for example after a restart). It gives up after 10
  operations on one ticket.
- **No duplicates.** Each incident has a correlation key (an HMAC of tenant, incident and fingerprint under a key
  derived from `NEXUSNOC_SECRET_KEY`). It is stored as a Jira label or the ServiceNow `correlation_id`. Before
  retrying a create, NexusNOC searches for that key, so a create whose answer was lost is adopted instead of filed
  again. Jira Cloud's search index can lag a few seconds behind a create, so a retry within that window may still file
  a second issue in rare cases.
- At most 30 tickets a minute are created per tenant, so an alert storm can't flood the ticket system; the rest are
  logged as **rate limited** and created by the reconciler.
- Every call is recorded under **Recent ticket activity** (create, comment, resolve, test, with attempts and the error)
  and kept as long as one-minute rollups (`NEXUSNOC_RETENTION_AGG_DAYS`). Ticket creation and resolution also appear
  on the incident timeline.

## Server credentials

An operator can keep ticket credentials out of the database and the UI by setting them in the environment. A
**super admin** can then tick **Use the server's credentials** on an integration in any tenant; tenant admins can see
such an integration but can't edit or delete it, and can't switch an integration to server credentials. The server
credentials are only ever sent to the base URL configured next to them: an integration that uses them must have the
same scheme, host, port and path.

| Variable | Meaning |
|---|---|
| `NEXUSNOC_JIRA_URL` | Jira base URL the server credentials belong to |
| `NEXUSNOC_JIRA_USER` | Account email (Jira Cloud) |
| `NEXUSNOC_JIRA_TOKEN` | **secret.** API token (Cloud) or personal access token (Data Center) |
| `NEXUSNOC_SERVICENOW_URL` | ServiceNow base URL the server credentials belong to |
| `NEXUSNOC_SERVICENOW_USER` | User name for basic auth |
| `NEXUSNOC_SERVICENOW_PASSWORD` | **secret.** Password for basic auth |
| `NEXUSNOC_SERVICENOW_TOKEN` | **secret.** OAuth access token |
| `NEXUSNOC_TICKETS_ALLOW_HTTP` | `false`. Allow `http://` base URLs. Only for a ticket system on a trusted network or a lab; credentials then cross the network in clear text |

Secrets also accept `<NAME>_FILE`. A URL must be `https` (unless `NEXUSNOC_TICKETS_ALLOW_HTTP=true`) without user
info, query or fragment, and a token or password needs its URL; otherwise the server refuses to start.

## Security

- Credentials are sealed with AES-256-GCM (`internal/secret`) bound to the integration's id, never returned by the API
  (it shows `credentials_configured: true`), never logged, and removed from error messages before they are stored or
  shown, including the encoded Basic header.
- Changing an integration's base URL, authentication mode or credential source requires the credentials to be entered
  again, so stored secrets can't be redirected to another server.
- Base URLs must be `https` by default and may not carry credentials, a query or a fragment. Outbound requests use the
  same destination policy as webhooks: every resolved address is checked at connect time (so DNS rebinding can't get
  around it), cloud metadata addresses are always refused, loopback and link-local follow `NEXUSNOC_ALLOW_LOOPBACK` and
  `NEXUSNOC_ALLOW_LINK_LOCAL`, a tenant's target scope applies to private addresses, no proxy from the environment is
  used and redirects are not followed. Failures are reported by kind (could not connect, timed out, destination not
  allowed by policy) so the test button can't map a network.
- Responses are capped at 1 MiB, and keys, ids and links returned by the ticket system are validated before they are
  stored. The UI opens ticket links in a new tab with `noopener noreferrer` and shows only `http(s)` links.
- Creating, changing, deleting and testing integrations needs `alerts:write` and a browser session (tenant admins and
  operators; API tokens can't). Reading them needs `read`. **Create ticket** needs `incidents:write`. Every change is
  audited (`ticket_integration.create`, `.update`, `.delete`, `.test`, `incident.ticket_request`).
- All rows carry the tenant id and every query filters on it; another tenant's integration, ticket or incident answers
  404.

## API

| Method and path | Permission | Notes |
|---|---|---|
| `GET /api/v1/ticket-integrations` | `read` | Settings and `credentials_configured`, never secrets |
| `POST /api/v1/ticket-integrations` | `alerts:write`, session | `{"name","kind":"jira"\|"servicenow","enabled","settings":{...},"credentials":{"token"\|"password"},"use_env"}` |
| `GET /api/v1/ticket-integrations/{id}` | `read` | |
| `PUT /api/v1/ticket-integrations/{id}` | `alerts:write`, session | Omitted credentials are kept unless the endpoint or auth changes |
| `DELETE /api/v1/ticket-integrations/{id}` | `alerts:write`, session | Removes its ticket links and activity; the tickets stay in the ticket system |
| `POST /api/v1/ticket-integrations/{id}/test` | `alerts:write`, session | Returns the activity row (`status` `sent` or `failed`, `error`) |
| `GET /api/v1/ticket-deliveries` | `read` | `integration_id`, `limit` (up to 1,000) |
| `GET /api/v1/incidents/{id}/tickets` | `read` | Ticket key, link, state and last error per integration |
| `POST /api/v1/incidents/{id}/tickets` | `incidents:write` | `{"integration_id": 0}` (0 or omitted: every enabled integration). 202 when queued; 429 after 30 requests a minute per tenant |

Example Jira Cloud integration:

```json
{
  "name": "Jira OPS",
  "kind": "jira",
  "settings": {
    "base_url": "https://acme.atlassian.net",
    "auth": "cloud",
    "username": "noc-bot@acme.example",
    "project_key": "OPS",
    "issue_type": "Incident",
    "resolve_transition": "Done",
    "min_severity": "warning"
  },
  "credentials": { "token": "<API token>" }
}
```

## Limits

- The queue is in memory. Changes waiting in it when the server stops are recovered by the reconciler for creates and
  resolves, but pending comments are lost.
- Changes made in the ticket system (a ticket closed or reassigned there) are not copied back to NexusNOC.
- ServiceNow OAuth tokens are not refreshed automatically.
