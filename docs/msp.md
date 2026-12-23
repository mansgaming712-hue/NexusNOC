# Multi-tenant for MSPs

A managed service provider (MSP) runs NocTower for several customers from one instance. Each customer keeps its own
isolated tenant (monitors, incidents, users, tokens, audit log), and the MSP's own staff can work inside their
customers' tenants, and in no other tenant.

## Concepts

- **MSP tenant.** A tenant marked as a managed service provider. It has no parent.
- **Customer tenant.** A tenant whose parent is an MSP tenant. A customer is never an MSP itself, so the hierarchy is
  exactly one level deep. An MSP can have up to 500 customers.
- **Standalone tenant.** Any other tenant. Existing tenants stay standalone after an upgrade.

| Role | Lives in | Can do |
|---|---|---|
| `msp_admin` | an MSP tenant | everything a `tenant_admin` can, in the MSP tenant and in each of its customers; list customers, see the cross-customer overview, create customers (`msp:read`, `msp:manage`) |
| `msp_operator` | an MSP tenant | everything an `operator` can, in the MSP tenant and in each of its customers; list customers and see the overview (`msp:read`) |

Neither MSP role has `tenants:manage` or `settings:manage`. In the role ranking (which decides who may create or
change whose account) `msp_admin` sits above `tenant_admin` and below `super_admin`, and `msp_operator` sits just
below `msp_admin`, so an MSP admin can't make a super admin and a tenant admin can't make an MSP admin.

The MSP roles can only be given to users of an MSP tenant, and a customer tenant can't have super admins (an MSP
could otherwise act as one). The server refuses both, and database triggers refuse them as well.

## Setup

1. **Create the MSP tenant** (super admin). In the UI: **Administer → Tenants**, type **MSP (managed service
   provider)**. Or with the API: `POST /api/v1/tenants` with `{"name": "Acme Managed Services", "msp": true}`. An
   existing standalone tenant can be turned into an MSP with
   `PUT /api/v1/tenants/{id}/hierarchy` and `{"msp": true, "parent_tenant_id": null}`.
2. **Add the MSP's staff.** Switch into the MSP tenant (tenant switcher in the top bar) and add users under
   **Users & roles** with the role **MSP admin** or **MSP operator**.
3. **Each MSP staff member turns on two-factor authentication** under **Account**. Without it they stay in their own
   tenant: the switcher offers nothing and the customer pages explain what to do.
4. **Create customers.** MSP admins use **Administer → Customers → Add a customer**
   (`POST /api/v1/msp/customers` with `{"name": "…"}`). A super admin can also create one under **Tenants** with the
   type **Customer of …** (`POST /api/v1/tenants` with `parent_tenant_id`), or move a standalone tenant under an MSP
   with `PUT /api/v1/tenants/{id}/hierarchy`.
5. **Work in a customer.** Pick it in the top-bar switcher or press **Open tenant** on the customer list. Every page
   then shows a banner naming the customer, with **Back to your tenant**. The switch applies to the whole browser
   session: other open tabs reload into the same tenant, and until they do, each keeps acting only in the tenant its
   banner names. Customers can still have their own users (for example their own `tenant_admin` or `viewer`), who see
   only their tenant.

A new customer starts with its MSP's monitoring target scope (the CIDRs set with `PUT /tenants/{id}/targets`), so an
MSP can't escape its own scope by creating customers. A super admin can change a customer's scope afterwards; later
changes to the MSP's scope are not copied to existing customers.

## Configuration

The feature adds no environment variables or settings. Migration `0014_msp_tenancy.sql` adds `tenants.parent_tenant_id`,
`tenants.is_msp` and `sessions.active_tenant_id`, plus triggers that keep the hierarchy valid.

## API

Paths are relative to `/api/v1`. All of these need a browser session; API tokens are refused.

| Endpoint | Permission | What it does |
|---|---|---|
| `GET /auth/tenants` | signed in | Tenants this session may work in: its own first, then every tenant for a super admin or the MSP's customers for MSP staff. Also `current`, `home` and `mfa_required`. |
| `POST /auth/tenant` | signed in | `{"tenant_id": n}` moves the session into that tenant; `0` or the user's own tenant moves it back. 404 for a tenant the caller may not enter, 403 `mfa_enrollment_required` for MSP staff without two-factor authentication. |
| `GET /msp/customers` | `msp:read` | The MSP's customers with roll-up counts: monitors (total, paused, up, down, degraded, pending), SNMP devices (total, available, failed, pending), unresolved incidents (open, acknowledged, critical) and agents. |
| `POST /msp/customers` | `msp:manage` | `{"name": "…"}` (1 to 120 characters, one line) creates a customer under the caller's MSP. 409 `quota` at 500 customers. |
| `GET /msp/overview` | `msp:read` | Totals across the customers, the customers that need attention (something down, failing or open), and the newest unresolved incidents across them with the customer's name (`limit` 1 to 100, default 50). |
| `PUT /tenants/{id}/hierarchy` | `tenants:manage` | Super admin: `{"msp": bool, "parent_tenant_id": n or null}` replaces both fields. Refused with 400 or 409 when it would break the one-level hierarchy, leave MSP users in a non-MSP tenant, or put super admins in a customer; 409 `quota` when the new parent already has 500 customers. |

`POST /tenants` also accepts `"msp": true` or `"parent_tenant_id": n` (not both). The MSP endpoints answer 404
`not_msp` when the session works in a tenant that is not an MSP (for example while switched into a customer), and 403
`mfa_enrollment_required` for MSP staff without two-factor authentication.

### Acting in a customer per request

Scripts that use a browser session can send `X-NocTower-Tenant: <customer id>` with any request instead of switching
the session. The header wins over the session's saved tenant.

```bash
curl -b cookies.txt -H 'X-NocTower-Tenant: 42' https://noc.example.com/api/v1/monitors
```

API tokens never switch tenant: a token always acts in the tenant it was created in, and the header is ignored.

## Security notes

- **Only the MSP's own customers.** Every request re-checks, in the database, that the target tenant's parent is the
  user's own MSP tenant. An MSP user can never enter a sibling MSP, another MSP's customer, a standalone tenant or the
  platform tenant, and a customer's users can't enter their MSP. A customer that is moved away from the MSP is out of
  reach on the next request; a session that had switched into it falls back to its own tenant.
- **Two-factor authentication is required** to switch: the user must have it turned on and the session must have
  passed it. Turning it off ends any switch on the next request.
- **A header that names a tenant the caller may not use answers 404** (`not_found`), the same answer as for any other
  tenant's object, and nothing runs in the caller's own tenant instead. This also applies to super admins, whose
  header used to fall back silently to their own tenant. Roles that can never switch keep ignoring the header.
- **Audit.** Switching writes `tenant.switch` (with outcome `ok` or `denied`) to the MSP's audit log and
  `tenant.enter` to the customer's. Every change made while switched is recorded in the customer's audit log with the
  actor marked `(MSP)`. Creating a customer writes `msp.customer.create` to the MSP's log and `tenant.create` to the
  customer's; hierarchy changes write `tenant.hierarchy` to the super admin's own tenant, even while the super admin is
  switched into another one.
- **Roll-ups read only the caller's customers.** The customer list and overview query by the MSP's own tenant id taken
  from the session, never from the request.
- **Live events** follow the tenant the session works in: the event stream re-checks its tenant and closes when the
  session's tenant changes. Its first frame is `event: tenant` with the tenant's id as data, so a browser tab (which can't
  send the tenant header on a live stream) can tell that its stream reconnected into another tenant and reload.

### Isolation testing

`TestCrossTenantRouteMatrix` (`internal/api/isolation_test.go`) is generated from the server's route table. For every
route that addresses an object by id it seeds tenant A's objects and calls the route as tenant B's admin, as tenant B's
API token with every scope, as a sibling customer's admin and as another MSP's admin (at home and switched into its own
customer). Each must answer 404 (or 403 when it lacks the permission) without any of A's data, and tenant A's rows must
be byte-for-byte unchanged afterwards. List routes, query parameters that name ids (`monitor_id`, `mtr_id`,
`device_id`), request bodies that reference ids (`site_id`, `agent_id`, `monitor_id`, `channel_ids`, `monitor_ids`,
`user_id`, `parent_tenant_id`, `tenant_id`) and the live event stream are checked the same way. A positive control
then runs every route again as A's own MSP, switched into A, to prove the requests were valid. A new route fails the
test until it is covered or added to the allowlist of global routes with a reason.

## Limitations

- One level only: an MSP can't have a parent and a customer can't have customers.
- Tenants can't be deleted, and customers can't be moved between MSPs by the MSP itself (a super admin uses
  `PUT /tenants/{id}/hierarchy`).
- MSP staff see a customer's data by switching into it; there is no single list of every customer's monitors.
- A customer's target scope is copied from its MSP once, at creation.
