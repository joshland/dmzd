---
id: Q-LEASE-5
title: "May a pair use several witnesses at once?"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: [R-SW-29]
spec: [formula:docs/spec/11-shared-wan.md 11.14]
related: [Q-LEASE-2, Q-LEASE-6]
superseded_by:
---

# Q-LEASE-5: May a pair use several witnesses at once?

## Question

Q-LEASE-2 asks for a witness "which can be run in multiple locations". Does that mean one witness that is easy to place anywhere, or several witnesses serving one pair at the same time?

## Context

One witness is simple: it grants the lease with an epoch, and a node that cannot reach it cannot be active, so the witness becomes a single point that can stop a takeover. Several witnesses need a majority (two of three): a node is active only while a majority grants it, which survives the loss of one witness but needs three to gain anything over one.

## Options

- One witness per pair; "multiple locations" means it is easy to run anywhere.
- An odd number of witnesses with a majority rule (2 of 3); the protocol carries the epoch per witness.
- One witness now, the protocol designed so a majority can be added later.

## Recommendation

The third: one witness at parity, with the epoch and grant messages shaped so that a majority of several is a later change rather than a new protocol.

## Decision

Owner (2026-10-27), verbatim: "we should prioritize one witness, everythign else is a recipie for disaster. Unsure how to handle this in the future, but we will want to support witneeses on multiple platforms. Add PLATFORM-ALERTING.md Add handling various types of defects/alerts/problem in there - including monitoring the witness availability."

One witness per pair. Several witnesses at once are not planned. "Multiple locations" means multiple **platforms**: `dmz-witness` builds for the common ones (Linux on amd64 and arm64 first, others as needed), and any dmzd can be the witness. The witness's availability is monitored and alerted ([../PLATFORM-ALERTING.md](../../../dmz-formula/docs/PLATFORM-ALERTING.md)). What happens to the lease while the one witness is down is [Q-LEASE-6](Q-LEASE-6.md).

## Actions

- [x] Spec R-SW-29: one witness, several platforms (done 2026-10-27)
- [x] docs/PLATFORM-ALERTING.md with the witness alerts (done 2026-10-27)
- [ ] dmzd: release builds of `dmz-witness` per platform
