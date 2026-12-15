# Troubleshooting

Logs are JSON on stdout: `docker compose logs -f nexusnoc`. Set `NEXUSNOC_LOG_LEVEL=debug` for more.

## The container won't start

- **"must be …" errors naming a `NEXUSNOC_` variable:** a value is invalid; the message says which one.
- **"secret key must be at least 32 characters":** `NEXUSNOC_SECRET_KEY` is too short.
- **Permission denied on `/data`:** the volume isn't owned by uid 10001. Fix it with
  `docker run --rm -u 0 -v nexusnoc_nexusnoc-data:/data --entrypoint chown nexusnoc:local -R 10001:10001 /data`.

## ICMP or MTR shows as unavailable

The System page lists `raw_icmp` and `mtr` capabilities. They need `NET_RAW`:

- In Compose, keep `cap_add: [NET_RAW]` and don't add `no-new-privileges` (it blocks the binary's file capability).
- On Kubernetes, don't set `allowPrivilegeEscalation: false` and add `NET_RAW` to the container's capabilities.
- For the binary, run `sudo setcap cap_net_raw+ep ./nexusnoc`. Some filesystems (for example certain network mounts)
  don't keep file capabilities.

## A check says "destination not allowed by policy"

The target resolves to an address the destination policy refuses: loopback or link-local (allow with
`NEXUSNOC_ALLOW_LOOPBACK` / `NEXUSNOC_ALLOW_LINK_LOCAL`), an address outside `NEXUSNOC_ALLOW_CIDRS`, one in
`NEXUSNOC_DENY_CIDRS`, or a cloud metadata or reserved address (never allowed). See
[configuration.md](configuration.md#destination-policy).

## Sign-in problems

- **"cross-origin request refused":** the browser's address doesn't match `NEXUSNOC_PUBLIC_URL`. Set it to exactly the
  URL users open, scheme and port included.
- **"open setup through the NEXUSNOC_PUBLIC_URL host, localhost or the server's IP address":** first-run setup was
  opened through another DNS name. Set `NEXUSNOC_PUBLIC_URL` to that URL, or open setup by localhost or IP address.
- **Signed out right after signing in over plain http:** `NEXUSNOC_PUBLIC_URL` starts with `https`, so cookies are
  `Secure` and the browser won't send them over http. Use https, or set `NEXUSNOC_COOKIE_SECURE=false` for a local test.
- **Account locked:** wait 15 minutes, or reset the password with `nexusnoc reset-password` (see
  [installation.md](installation.md#forgotten-password)).
- **Lost the authenticator app:** sign in with a recovery code, then turn two-factor off and on again.
- **Every user appears to come from the proxy's address:** list the proxy in `NEXUSNOC_TRUSTED_PROXIES`.

## Notifications don't arrive

Open **Alerting → Channels** and press **Send test**; the delivery log shows the error from the receiving service.

- Webhooks to private, loopback or metadata addresses follow the same destination policy as probes.
- Email needs TLS: port 465, or a server that offers STARTTLS. `NEXUSNOC_SMTP_ALLOW_PLAINTEXT=true` is for a local relay
  only.
- A channel only gets messages from rules that list it, and maintenance windows and parent dependencies suppress them.

## Graphs have gaps

A gap means no measurement was stored for that time: the server was down, the check was disabled, the scheduler missed
the tick, or samples were dropped. NexusNOC never fills gaps. Check `nexusnoc_scheduler_missed_ticks_total`
and `nexusnoc_write_dropped_total`. A short database outage (a locked or full disk) doesn't leave a gap: failed writes
are held in memory and retried, and `nexusnoc_write_failing_seconds` shows how long it has lasted. Past 30 s
`/readyz` reports not ready, and past 10,000 held samples the oldest are dropped.

## The ISP report shows low coverage

Coverage below 100 % means expected measurements are missing, as above. Availability counts those periods as
unavailable on purpose; measured uptime shows the result for the periods that were measured.

## Metrics and public status

- A 404 at `/metrics` means that the endpoint is disabled. Configure the dedicated token or the mounted token file and restart. A 401 indicates that the scrape credential is missing or incorrect.
- A public monitor with no recent valid observation displays **Unavailable**. Compare its last observation with the configured interval and timeout, and inspect the tenant monitor before treating this as an outage. A paused monitor displays **Paused**.
- A revoked or replaced status link returns 404. Publish the current monitor from an administrator session to issue a fresh link.
- A 429 with `Retry-After` on a manual check or a channel test indicates bounded worker capacity or a tenant notification limit. The server can keep scheduled work running during this interval.
