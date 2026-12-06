---
id: Q-REPO-1
title: "Where does the Go code live?"
status: decided
raised: 2026-10-26
decided: 2026-10-27
decider: owner
blocks: [delivery plan step 2]
spec: []
related: [Q-RIG-1, Q-REPO-2]
kind: project
superseded_by:
---

# Q-REPO-1: Where does the Go code live?

## Question

A new repository that pins this repository's goldens, or a `go/` directory here?

## Recommendation

A `go/` directory here until parity, so one commit changes a renderer, its golden and the port together.

## Decision

Owner, first answer (2026-10-27), verbatim: "../dmzd will be the repo for this. We'll have to adjust the rigs for rig runs. For now, we can start our deployment"

Owner (2026-10-27), verbatim: "We should build the repo in ../dmzd - a separate repo in the Firewallers Forgejo Organization. The runners for RIG testing are all local to the dmz-formula repo, I need to move the runners before we test"

dmzd is a separate repository in the Firewallers Forgejo organization (alongside this one, `Firewallers/linux-dmzctl`), checked out at `../dmzd`. This repository stays the reference and owns the examples, the goldens, the error goldens, `docs/spec/` and the rig workflows; dmzd pins a commit of them. The rig runners are registered to this repository only, so the owner moves them (for example to the organization) before any dmzd rig run.

## Actions

- [ ] Owner: create `Firewallers/dmzd` on Forgejo
- [ ] Owner: move the rig runners so dmzd's workflows can use them (organization-level runners serve both repositories)
- [x] (void: the formula is deprecated, owner 2026-11-09) dmzd: pin the formula's examples, goldens and error goldens at a commit (submodule or a sync script that records the hash); a test that fails when the pin is stale
- [x] (void: the formula is deprecated, owner 2026-11-09) A change that alters a golden lands in the formula first, then dmzd bumps the pin
- [ ] Rig: a workflow input that deploys a dmzd build instead of running the role (Q-RIG-1)
- [x] The licence: Q-REPO-2 (decided 2026-10-27)
