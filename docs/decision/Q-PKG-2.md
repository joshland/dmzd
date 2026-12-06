---
id: Q-PKG-2
title: "Where do the downloadable dmzd builds live?"
status: decided
raised: 2026-10-31
decided: 2026-10-31
decider: owner
blocks: []
spec: [dmzd:docs/ci/CI.md, dmzd:docs/ci/FORGEJO-SETUP.md]
related: [Q-PKG-1, Q-PKG-3]
kind: project
superseded_by:
---

# Q-PKG-2: Where do the downloadable dmzd builds live?

## Question

CI builds the packages and binaries. Where should users download them from on git.ashbyte.com, ideally under the Firewallers organization?

## Context

`build-packages.yml` only kept job artifacts (they expire and are not for users). Forgejo offers release attachments on the repository, an Arch package registry (a pacman repository) and a generic package
registry (versioned files) for an owner.

## Options

- **Release attachments**: plain download links on the Releases page; no extra server features.
- **Arch package registry**: one `pacman.conf` block and `pacman -S dmzd`; needs the registry (recent Forgejo) and a signing key users trust.
- **Generic package registry**: versioned files under the org for the other distributions and tarballs.
- Any combination.

## Recommendation

Release attachments first; the registries as well when the instance has them.

## Decision

Owner (2026-10-31), verbatim: "Release attachments (Recommended), Arch package registry, Generic package registry"

All three. A release carries the files as attachments; publishing it copies them into the Firewallers generic registry (`dmzd/<version>/<file>`) and the Arch packages into the Arch registry. The workflows are
`release.yml` (build, draft) and `publish.yml` (registries); the one-time Forgejo settings are in docs/ci/FORGEJO-SETUP.md.

## Actions

- [x] `release.yml`, `publish.yml`, `packaging/ci/release.sh`, tests (tests/test_ci_workflows.py).
- [ ] Owner: the Forgejo settings of docs/ci/FORGEJO-SETUP.md, then its smoke test (the Arch registry's upload path and key are unverified).
