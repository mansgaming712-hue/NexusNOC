# Launch checklist

Nothing here is posted or published automatically. Each step waits for the owner's go-ahead.

## Before the repository goes public

- [ ] Owner approves publishing the repository and the 0.1.0 release
- [ ] All release-blocking gates in RELEASE_CHECKLIST.md pass, with evidence
- [ ] `scripts/secret-scan.sh` clean on the final history
- [x] Demo GIF, MP4 and still from real demo measurements in README (drawn from API data, labelled as not the UI)
- [ ] Screenshots of the web UI once a browser is available
- [ ] Create the GitHub repository `nexusnoc`, push `main`, confirm CI and CodeQL pass so the README badges work
- [ ] Repository settings: description from `github-description.txt`, topics from `github-topics.txt`, social preview
      from `.github/assets/brand/social-preview.png`, private vulnerability reporting on, Discussions on (optional)
- [ ] Branch protection on `main`: require CI, no force pushes
- [ ] Tag `v0.1.0`; the release workflow builds archives, SHA256SUMS and the SBOM into a draft release
- [ ] Review the draft release notes (`release-announcement.md`) and publish

## Announcements (drafts in this folder, post by hand)

- [ ] Hacker News (Show HN) – `hacker-news-show.md`
- [ ] Reddit – `reddit-launch.md`; check each subreddit's rules first
- [ ] X / Twitter – `x-launch-thread.md`
- [ ] LinkedIn – `linkedin-post.md`
- [ ] Indonesian communities – `indonesian-announcement.md`
- [ ] Update the Who's On My WiFi README to point to NexusNOC

## After launch

- [ ] Answer issues and comments for the first week
- [ ] Collect feature requests and update ROADMAP.md
- [ ] Correct any claim people find inaccurate, in the docs and the posts
