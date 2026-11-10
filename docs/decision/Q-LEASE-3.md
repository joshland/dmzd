---
id: Q-LEASE-3
title: "Lease constants and transport"
status: decided
raised: 2026-10-26
decided: 2026-10-27
decider: owner
blocks: [R-SW-24, R-SW-25]
spec: [formula:docs/spec/11-shared-wan.md 11.10.1, formula:11.14]
related: []
superseded_by:
---

# Q-LEASE-3: Lease constants and transport

## Question

Which values do `L`, the renewal interval and `G` take, and which transport carries the heartbeat and the lease?

## Context

the former platform spec proposes `L` = 1 s, renewal every 200 ms and `G` = 0.5 s. The as-built sync channel is HTTP with an HMAC (timeouts of 1.5 s to 3 s), too slow for those values.

## Recommendation

Signed UDP datagrams for the heartbeat and the lease on both paths (the HMAC key and replay rules of 11.10.1); HTTP kept for the lease copy and takeback. Adopt the proposed values and measure them in phase W.

## Decision

Owner (2026-10-27), verbatim: "recommednations are acceptable"

As recommended: signed UDP for heartbeat and lease, HTTP for the lease copy and takeback, `L` = 1 s, `R` = 200 ms, `G` = 0.5 s as starting values to be measured.

## Actions

- [x] Write R-SW-24/25 with the transport (done 2026-10-27)
- [ ] Measure the values in phase W and record them
