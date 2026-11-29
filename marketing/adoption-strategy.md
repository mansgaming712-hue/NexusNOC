# Adoption strategy

How NexusNOC can find its first users honestly. No paid engagement, no fake stars, no astroturfing: every number in
a post comes from the repository's own reports.

## Who it's for

| Group | Their problem | What NexusNOC gives them today |
|---|---|---|
| Small ISPs and WISPs | Proving to customers or upstreams where loss happens | Continuous MTR with loss attribution, route changes, ASN owners, an ISP evidence report |
| MSPs | Watching many small customer networks without a heavy suite | Multi-tenancy with isolation, per-tenant target scopes, RBAC, webhooks and chat alerts |
| Campus, branch and SMB network teams | Knowing a link or service is down before users call | ICMP, TCP, HTTP(S), TLS expiry, DNS and NTP checks, incidents, maintenance windows |
| Homelab and self-hosting users | A modern, self-hosted monitor that's quick to run | One container, labelled demo, no external services needed |
| Who's On My WiFi users | The tool they used is being replaced | A migration note pointing to NexusNOC (only after the owner updates that README) |

## What sets it apart, stated carefully

- Measurements only: gaps stay gaps, SLA coverage is reported, nothing is estimated (`TestSLAHasNoFakeUptime`).
- Continuous MTR next to the checks, so a failing check comes with the path it took.
- One static binary or one hardened container, SQLite, no external database.
- Security work that can be checked: the tests, gosec, CodeQL and the threat model are in the repository.

What it doesn't have (say this in every launch post): SNMP, agents, flows, BGP, SSO, HA, browser-tested UI. See
[product-comparison.md](product-comparison.md), whose comparisons come from other projects' documentation.

## Where to talk about it

Post by hand, once, following each community's rules; drafts are in this folder.

- Show HN (`hacker-news-show.md`).
- Reddit: r/networking, r/homelab, r/selfhosted, r/sysadmin, r/msp (`reddit-launch.md`). Check self-promotion rules.
- Indonesian communities, in Bahasa Indonesia (`indonesian-announcement.md`).
- LinkedIn and X (`linkedin-post.md`, `x-launch-thread.md`).
- Later, with a working release: the awesome-selfhosted list and similar curated lists, each through their own
  submission process.

## Partners worth approaching

Only with the owner's say-so, and only with something useful to offer:

- Small ISPs or MSPs willing to run the alpha and report problems (a pilot, not an endorsement).
- Network-engineering educators and student groups, who need a safe lab tool (the demo runs entirely on loopback).
- Homelab creators who review self-hosted tools; offer the demo, not a script.

## Making the first hour easy

- The README's quick start is one `docker compose up`; the demo profile needs no network targets.
- [good-first-issues.md](../docs/good-first-issues.md) lists six scoped tasks with the files to start from.
- Answer every issue in the first weeks; correct any claim people find wrong, in the docs and the posts.
- Issue and pull request templates are in `.github/`.

## Demo content still to make

- Screenshots and a short screen recording of the real web UI, from the labelled demo, once a browser is available
  (the current GIF is drawn from API data and says so).
- A two-minute walkthrough: add a check, break the target, watch the incident open and close.
- A write-up of one real MTR investigation, with the owner's permission to share its data.

## What to measure

GitHub stars and forks say little. Better signals: issues from people running it, pull requests from outside, Docker
pulls once an image is published, and questions that show people trying real setups.
