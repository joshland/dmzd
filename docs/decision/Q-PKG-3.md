---
id: Q-PKG-3
title: "What does approving a build mean?"
status: decided
raised: 2026-10-31
decided: 2026-10-31
decider: owner
blocks: []
spec: [dmzd:docs/ci/RELEASING.md, dmzd:docs/ci/CI.md]
related: [Q-PKG-2]
kind: project
superseded_by:
---

# Q-PKG-3: What does approving a build mean?

## Question

Builds should be approved before they are published. What is the approval step?

## Context

Forgejo Actions has no deployment approval gate that I know of, so the gate has to be a thing the owner does in the UI. A release in Forgejo can be a draft (visible only to people with write access) until it is published.

## Options

- **Draft release you publish**: a protected `v*` tag builds everything and creates a draft; nothing is public until the owner clicks Publish; regression runs on every push and gates the build.
- **Manual dispatch by the owner**: builds only start by hand and the files are published straight away.
- **Both**: a tag builds a draft, a second manual workflow promotes it.

## Recommendation

The draft release: the owner reviews the actual files before anything is public, and Publish is the approval.

## Decision

Owner (2026-10-31), verbatim: "Draft release you publish (Recommended)"

A tag `v*` (only the owner can push one: protected tags) starts `release.yml`: verify, regression gate, build, then a DRAFT release with the files and SHA256SUMS. The owner reviews it and publishes it;
publishing starts `publish.yml` (or is dispatched by hand if the instance does not deliver the event). `release.sh` never publishes and never modifies a published release.

## Actions

- [x] Draft-only flow in `release.yml` and `packaging/ci/release.sh`; tests that a published release is never touched.
- [ ] Owner: protect the tags `v*` (docs/ci/FORGEJO-SETUP.md item 5) and require the `ci` check on `master` (item 6).
