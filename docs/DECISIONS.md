# Decisions

Architecture decision records, newest last. Each says what was decided, why, and what it costs.

## D-001 Go backend, single binary

Go gives static binaries, cheap concurrency for thousands of probe loops, and good raw-socket support in
`golang.org/x/net`. One binary embeds the UI and migrations. Cost: one process, no horizontal scale yet.

## D-002 SQLite (pure Go, modernc.org/sqlite) in WAL mode

No external database to install, no cgo, works in a read-only container with one volume. Writes are batched through a
queue, which reached about 144,500 samples/s in batches of 1,000. Cost: single writer, no HA, backups need care
(docs/disaster-recovery.md). A storage interface for PostgreSQL is on the roadmap.

## D-003 React + TypeScript with Vite, embedded, no runtime CDN

Typed UI, small runtime dependency set (react, react-dom, scheduler), served from the binary under a strict CSP with no
inline scripts or third-party origins. Cost: no server-side rendering; the UI needs JavaScript.

## D-004 Never fake a measurement

Statistics use received replies only; missing periods are gaps; SLA shows coverage. Demo data exists only in demo
mode and is labelled. This is the product's main promise and is enforced by tests (`TestSLAHasNoFakeUptime`,
`TestSummarizeAllLost`, `TestValueNoFakeData`).

## D-005 Destination policy enforced at connect time

Checking an address once before connecting leaves a DNS-rebinding window, so the policy is also applied in the
dialer's control function. Cloud metadata addresses are hard-denied. Private ranges are allowed by default because
monitoring your own network is the use case; operators can restrict with an allow list.

## D-006 Raw ICMP through a file capability, not root

The image runs as uid 10001. The binary gets `cap_net_raw` as a file capability set at build time by a small Go helper
(`tools/setcap`), so the final image needs no `libcap` package. Compose adds only `NET_RAW`. Cost: `no-new-privileges`
can't be set, because it would ignore the file capability; documented.

## D-007 Final image without a package-manager step

The Alpine package CDN was unreachable from the build environment, and fewer build steps mean fewer moving parts
anyway. Time zone data is compiled in (`-tags timetzdata`), CA certificates come from the base image, and the
capability is set by the Go helper. The final image is about 55 MB and has no setuid or setgid files.

## D-008 Sessions with CSRF tokens, tokens for scripts

Browsers use an HttpOnly, SameSite=Strict cookie plus a CSRF header and an Origin check. Scripts use bearer tokens whose
rights are their scopes intersected with the owner's role, so a token can't outlive a demotion.

## D-009 OpenAPI generated from the route table

One table declares method, path, permission and handler. The OpenAPI document and the UI's API page come from it, and a
test fails if they diverge.

## D-010 Secrets sealed with AES-256-GCM, key from env or generated

Notification credentials and MFA seeds are encrypted with a key derived by HKDF from `NEXUSNOC_SECRET_KEY` or a
generated key file, with the owning row as additional data. Cost: losing the key loses those secrets; documented.

## D-011 ASN lookup on by default, can be turned off

Owner names on public MTR hops make ISP reports far more useful, so the lookup is on by default. It sends only public
hop addresses to Team Cymru, never private ones, and `NEXUSNOC_ASN_LOOKUP=false` disables it. Documented in
configuration, security and threat-model pages.

## D-012 Apache-2.0

Permissive, with an explicit patent grant, compatible with every dependency (MIT, BSD-3-Clause, ISC). See
THIRD_PARTY_LICENSES.md.

## D-013 No screenshots or GIFs rather than mock-ups

No browser was available to capture the real UI. The plan forbids fabricated interfaces, so the README says the media
aren't recorded yet instead of showing drawings of the product.
