---
id: Q-PKG-10
title: "Which channel do field units follow?"
status: decided
raised: 2026-12-17
decided: 2026-12-17
decider: owner
blocks: []
spec: []
related: [Q-PKG-6, Q-SEC-9]
superseded_by:
kind: project
---

# Q-PKG-10: Which channel do field units follow?

Decision: Testing, for the foreseeable future; 2.5.7 is to be published as a stable release as well.

## Question

The install guides point a firewall at the testing channel, which every push to master fills. The stable channel is empty. A unit on testing takes each build at its next `pacman -Syu`.

## Options

- **A. Field units on stable**, testing for rigs and labs. Cost: each fix waits for a release, which needs the owner.
- **B. Field units on testing.** Cost: whoever can push to master, or holds the CI signing key, reaches the field units.

## Recommendation

A in time, B for the field test.

## Decision

Owner (2026-12-17), verbatim: "Most field units are running testing, and that is going to remain that way for the foreseeable future."

Option B, with its risk. A push to master is therefore a release to the field.

Owner (2026-12-17), verbatim: "I think we will need to publish a stable release of 2.5.7"

## Actions

- [ ] 2.5.7 in the stable channel (the tag and the release signature are the owner's).
