---
id: Q-LEASE-2
title: "What runs the witness?"
status: decided
raised: 2026-10-26
decided: 2026-10-27
decider: owner
blocks: [R-SW-29]
spec: [formula:docs/spec/11-shared-wan.md 11.14]
related: [Q-LEASE-1, Q-LEASE-5]
superseded_by:
---

# Q-LEASE-2: What runs the witness?

## Question

The optional lease witness grants the lease to one node at a time. What program is it?

## Options

- A separate small `dmz-witness` binary (a Raspberry Pi or any Linux box).
- Any dmzd device acting as one.
- Both.

## Recommendation

A separate small Go binary built from the dmzd module; dmzd can embed the same code later.

## Decision

Owner (2026-10-27), verbatim: "both are possible. We want a small usabel witness which can be run in multiple locations, but a dmzd would be acceptable as well."

Both. The witness is one Go package in the dmzd module, built as a small standalone `dmz-witness` binary that is easy to run anywhere (a Pi, a VM, a container, another site), and also runnable inside any dmzd. The wire protocol is the same in both.

## Actions

- [x] Write R-SW-29 accordingly (done 2026-10-27)
- [ ] Decide whether a pair may use several witnesses at once (Q-LEASE-5)
- [ ] Package `dmz-witness` separately from dmzd
