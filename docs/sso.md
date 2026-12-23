# Single sign-on (SAML 2.0 and LDAP / Active Directory)

Each tenant can let its people sign in through its own identity provider instead of a NocTower password:

- **SAML 2.0**, service-provider initiated: NocTower sends the browser to the IdP with an HTTP-Redirect
  `AuthnRequest`, and the IdP posts a signed response back (HTTP-POST binding). IdP-initiated sign-in is refused.
- **LDAP or Active Directory**: NocTower finds the user with a service account and checks the password by binding as
  that user.

Single sign-on sits on top of the existing roles and audit log. A verified identity is matched to an account of the
configuring tenant by email, gets a role from its groups, and receives the same session cookie as a password sign-in.

## Who can configure it

The new permission `sso:manage` belongs to **super admin** and **tenant admin**. Open **Administer → Single sign-on**.
Each tenant has one configuration, which can enable SAML, LDAP or both.

- Group-to-role mappings and the default role can't be above the role of the administrator who saves them. Only a super
  admin can map a group to super admin.
- The role of whoever saved the configuration is stored with it. No sign-in through that configuration can grant a role
  above it, or sign in to an existing account that outranks it, even if a higher administrator's account is in the same
  tenant.
- Roles must fit the tenant, as for local accounts: the MSP roles (`msp_admin`, `msp_operator`) can only be mapped in
  a managed service provider tenant, only to a named group and never as the default role, and a customer tenant can't
  map a group to super admin. An MSP administrator switched into a customer configures that customer's sign-in with the
  customer's roles. A stored mapping that no longer fits the tenant refuses the sign-in (`no_role`) rather than grant it.
- **Email domains** (below) can only be set by a super admin, because they route other people's sign-ins.

## Before you start

- Set `NOCTOWER_PUBLIC_URL` to the address users open (for example `https://noc.example.com`). SAML needs it to build
  the entity ID and the assertion consumer service URL; without it the metadata endpoint returns 404 and SAML can't
  be enabled.
- Serve NocTower over HTTPS. The SAML state cookie and the session cookie follow `NOCTOWER_COOKIE_SECURE`.
- The directory host of an LDAP configuration must be allowed by the destination policy, like notification webhooks
  ([configuration.md](configuration.md#destination-policy)). Cloud metadata addresses are always refused.

## SAML

1. Save the page once (SAML can stay off). NocTower creates a 3072-bit RSA signing key for this tenant's service
   provider and shows:
   - **Entity ID and metadata URL**: `https://<public-url>/api/v1/sso/saml/<tenant-id>/metadata`
   - **Assertion consumer service**: `https://<public-url>/api/v1/sso/saml/<tenant-id>/acs` (HTTP-POST)
2. Register NocTower at the IdP with the metadata URL, or with those two values. The metadata has no expiry date and
   lists a signing key only. Ask the IdP to sign the response, the
   assertion or both with RSA-SHA256 (SHA-1 signatures are refused), and to send:
   - an email address (attribute `email`, `mail`, the Microsoft `emailaddress` claim, or an email-format NameID),
   - a display name (optional),
   - group names (optional, for the role mapping).
3. Paste the IdP's metadata XML, or enter its entity ID, its HTTP-Redirect sign-on URL (https only) and its signing
   certificate(s) in PEM. Up to 8 certificates are accepted, so the next one can be added before the IdP rotates.
4. Set attribute names only if your IdP uses names other than the common ones listed above.

### What a response must pass

The response is verified with [crewjam/saml](https://github.com/crewjam/saml) and
[goxmldsig](https://github.com/russellhaering/goxmldsig), not hand-written XML handling. A response is refused when:

- neither the Response nor the Assertion carries a valid signature from a configured IdP certificate (`unsigned`,
  `bad_signature`); only the signed element is read, which defeats signature-wrapping attacks;
- the issuer is not the configured IdP entity ID (`wrong_issuer`);
- the audience is not this tenant's entity ID (`wrong_audience`), or the Destination or SubjectConfirmation recipient is
  not this tenant's ACS URL (`wrong_destination`);
- `NotBefore` / `NotOnOrAfter` are outside the validity window, allowing the library's small clock skew (`expired`,
  `not_yet_valid`);
- `InResponseTo` is not the request this browser started (`wrong_request`), or the browser has no pending request
  (`no_request`);
- the assertion ID was already accepted for this tenant (`replayed`). Accepted IDs are stored until the assertion
  expires;
- the document has a DOCTYPE, is malformed, or is over 256 KiB (`malformed`).

The reason code is shown on the sign-in page and written to the tenant's audit log; the library's detailed error goes
to the server log only.

### How the request is bound to the browser

`GET /api/v1/sso/saml/<tenant>/login` creates the `AuthnRequest` and stores its ID, the tenant and an expiry (10
minutes) in a cookie sealed with the server key (`internal/secret`, AES-256-GCM), `HttpOnly`, `SameSite=Strict`, scoped
to `/api/v1/sso/saml/<tenant>`. Because the IdP posts across sites, the strict cookie is not sent with that post: the
`/acs` endpoint answers with a small page that re-posts the response from NocTower's own origin to `/acs/complete`
(submitted by `/api/v1/sso/continue.js`, which the strict content security policy allows; without JavaScript the user
presses **Continue**). That page is served with `Referrer-Policy: same-origin` instead of the site-wide `no-referrer`,
because under `no-referrer` browsers send `Origin: null` with a form post. `/acs/complete` checks the Origin, reads and deletes the cookie, and only then verifies the
response. One started sign-in accepts one response.

## LDAP / Active Directory

| Field | Example | Notes |
|---|---|---|
| Directory URL | `ldaps://dc1.example.com:636` | `ldaps://`, or `ldap://` with **StartTLS** |
| CA certificate | PEM | Optional. Trust only this CA instead of the system roots. The host name is always verified |
| Service account DN / password | `CN=noctower-svc,OU=Service,DC=example,DC=com` | Read-only account used to find users. The password is sealed at rest and never returned |
| Search base DN | `DC=example,DC=com` | |
| User filter | `(&(objectClass=user)(sAMAccountName={username}))` | Must contain `{username}` |
| Email / name / group attributes | `mail`, `displayName`, `memberOf` | Defaults shown; upper and lower case don't matter |

**Test connection** connects and binds as the service account (limited to 12 tests a minute per tenant).

Sign-in works like this:

1. An empty password is refused before anything is sent to the directory: many directories treat a simple bind with an
   empty password as an anonymous bind and report success.
2. NocTower binds as the service account and searches with the user filter. The username is escaped as RFC 4515
   requires (`*`, `(`, `)`, `\` and NUL become `\2a`, `\28`, `\29`, `\5c`, `\00`), so it is always one literal value and
   can't add wildcards or filter terms. Usernames with control characters, leading or trailing spaces or over 256 bytes
   are refused.
3. Exactly one entry must match; then NocTower binds as that entry's DN with the password.

Unknown user, several matches and wrong password all give the same `invalid username or password`. A directory that
can't be reached gives `directory_unavailable` (HTTP 502) without echoing addresses or directory messages.

**Plain LDAP.** `ldap://` without StartTLS sends passwords in clear text and is refused unless the operator sets
`NOCTOWER_LDAP_ALLOW_PLAINTEXT=true` **and** the tenant ticks **Allow plain LDAP without TLS**. Use it only on an isolated
lab network.

The service account password is reused from storage only while the URL, TLS settings, CA and bind DN stay the same.
Changing any of them requires entering the password again, so someone who can edit the settings but doesn't know the
password can't point NocTower at their own server to capture it.

## Roles, accounts and just-in-time provisioning

- **Group mapping.** Each row maps one group to a role. Groups match ignoring case, either the whole value or the
  common name of a distinguished name, so `NOC Admins` matches `CN=NOC Admins,OU=Groups,DC=example,DC=com`. A person
  gets the highest role any of their groups maps to.
- **Default role.** Used when no group matches. With no default role, people without a mapped group are refused
  (`no_role`).
- **Role sync.** The mapped role is applied at every sign-in, so removing someone from a group at the IdP lowers their
  role next time. A role change ends the account's other sessions and is audited as `sso.role_change`.
- **Just-in-time provisioning** (on by default). A first sign-in with an unknown email creates an account in this
  tenant with the mapped role and no password (`sso.provision`). With JIT off, only existing accounts can sign in
  (`no_account`).
- **Existing accounts.** An existing account of the same tenant with the same email is linked to the IdP on its first
  single sign-on (`sso.link`). It keeps its password, so it can still use password sign-in unless SSO is required.
- **Email domains.** When domains are set, identities with other email domains are refused (`email_domain`). The domains
  also route **Sign in with SSO**: a person types their work email and is sent to the right tenant. A domain belongs to at
  most one tenant. Without domains, people type the organization ID (the tenant slug). An identity provider can't
  create (JIT) accounts in a domain that belongs to another tenant (`account_not_allowed`), and another tenant's
  administrator can't create an account in it by hand either (only a super admin can), so a tenant can't take those
  addresses away from the organization that owns them. Deleting a configuration that has domains also needs a super
  admin, since it removes them.

An identity provider is trusted only for its own tenant. It can never sign in to an account of another tenant, a
disabled account, an account that outranks the administrator who configured it, or a local super admin (the
break-glass accounts). All of these are refused with the same `account_not_allowed`, and the audit entry is written to
the configuring tenant only. Because email addresses are unique across the whole server, an administrator who runs
their own IdP can still tell whether an address is in use somewhere (JIT provisioning succeeds only for unused
addresses, and with JIT off unused addresses are refused as `no_account`); set email domains for each tenant to limit
what its IdP may assert. Note that the ceiling is "not above": an IdP configured by a tenant admin can sign in to other
tenant admin accounts of the same tenant, so only give `sso:manage` holders an IdP you would trust with those accounts.

## Requiring single sign-on

**Require single sign-on** turns off password sign-in for this tenant's users. A user who tries gets
`sso_required` (HTTP 403) after the password is checked, so it reveals nothing to someone guessing. It can only be turned
on while SAML or LDAP is enabled. Turning it on does not end sessions that are already open; disable an account, or
change its role, to end its sessions at once.

**Super admins are exempt**: a local super admin can always sign in with a password, which is the break-glass path if
the IdP is down or misconfigured. So is any account that outranks the administrator who last saved the configuration
(for example MSP admins and operators when the MSP tenant's tenant admin saved it): the identity provider may never sign
those accounts in, so the requirement leaves them their password rather than locking them out. Keep at least one local super admin with a strong password and two-factor
authentication. `noctower reset-password` also still works.

## Two-factor authentication

- **SAML** sign-ins skip NocTower's own TOTP step: the identity provider did the authentication, including any second
  factor it requires. Enforce MFA at the IdP.
- **LDAP** only checks a password, so an account with NocTower two-factor turned on is still asked for its code after a
  directory sign-in. An account created by LDAP has no local password; it turns two-factor off with a valid code alone.
- Accounts created by single sign-on can't use password sign-in, and a password guess against them doesn't count
  toward the lockout. A locked account can't sign in with LDAP until the lockout ends; a SAML sign-in, which uses
  neither the password nor the local code, lifts the lockout.

## Sign-in page

**Sign in with SSO** asks for a work email or organization ID (`POST /api/v1/sso/discover`, 30 attempts per address
per 5 minutes) and then either sends the browser to the IdP or shows the directory username and password form. LDAP
sign-ins share the password sign-in limit per address and add 10 attempts per username per 15 minutes.

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| GET | `/api/v1/sso` | session, `sso:manage` | Configuration; secrets appear only as `bind_password_configured` |
| PUT | `/api/v1/sso` | session, `sso:manage` | Save. `ldap.bind_password` empty keeps the stored one; `saml.idp_metadata_xml` fills the IdP fields; `domains` omitted keeps the current ones |
| DELETE | `/api/v1/sso` | session, `sso:manage` | Remove the configuration, its domains and replay records (with domains set, super admins only) |
| POST | `/api/v1/sso/ldap/test` | session, `sso:manage` | Connect and bind as the service account |
| POST | `/api/v1/sso/discover` | public | `{"identifier": "email or slug"}` → tenant ID and enabled methods |
| POST | `/api/v1/sso/ldap/login` | public | `{"tenant_id", "username", "password"}` → session, like `/api/v1/auth/login` |
| GET | `/api/v1/sso/saml/{tenant}/metadata` | public | Service-provider metadata XML |
| GET | `/api/v1/sso/saml/{tenant}/login` | public | Start a SAML sign-in |
| POST | `/api/v1/sso/saml/{tenant}/acs` | public | Assertion consumer service (re-posts to `/acs/complete`) |
| POST | `/api/v1/sso/saml/{tenant}/acs/complete` | public, same origin | Verify the response and start the session |
| GET | `/api/v1/sso/continue.js` | public | Script that submits the re-post form |

`GET /api/v1/users` now includes `auth_source` (`local`, `saml` or `ldap`) for each user, and `GET /api/v1/auth/me`
includes `auth_source` and `password_login`.

## Audit log

| Action | When |
|---|---|
| `sso.config_update` | Configuration saved (`ok`), or a mapping/domain change refused (`denied`) |
| `sso.config_delete` | Configuration removed |
| `sso.ldap_test` | Connection test |
| `sso.login` | Every SAML or LDAP sign-in; failures carry the reason code |
| `sso.provision` | Account created just in time, with its role |
| `sso.link` | Existing account linked to an identity provider |
| `sso.role_change` | Role changed by the group mapping |
| `auth.login` with outcome `sso_required` | Password sign-in refused because the tenant requires SSO |

## Secrets and storage

Migration `0013_sso.sql` adds `sso_configs` (one row per tenant), `sso_domains`, `sso_saml_replay` and the `auth_source`
and `sso_subject` columns on `users`. The LDAP service password and the SAML service-provider private key are sealed
with the server key, bound to the tenant as additional data, so a sealed value copied to another tenant's row doesn't
open. Back up the key with the database. Removing the configuration deletes the sealed values.

## Limits

- SAML encrypted assertions, single logout and IdP-initiated sign-in are not supported.
- The service-provider key is generated per tenant and kept for the life of the configuration; to rotate it, remove the
  configuration and set it up again, then update the IdP.
- A directory's answers are limited to 1 MiB per connection.
- LDAP group membership is read from the user entry's group attribute (`memberOf` by default); nested groups are
  resolved only if the directory reports them there.
