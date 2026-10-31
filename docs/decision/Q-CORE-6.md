---
id: Q-CORE-6
title: "Which HA features does dmzd build first?"
status: decided
raised: 2026-10-26
decided: 2026-10-26
decider: owner
blocks: []
spec: [formula:docs/spec/11-shared-wan.md 11.14]
related: [Q-LEASE-1, Q-LEASE-2, Q-LEASE-3]
superseded_by:
---

# Q-CORE-6: Which HA features does dmzd build first?

## Question

Is the shared-WAN guard ported as is, or do the lease, the witness and the watchdog come first?

## Recommendation

Port the guard as is for parity; the lease, witness and watchdog in a later tier.

## Decision

Owner (2026-10-26), verbatim: "Witness and Watchdog can be later, but for single-ip the lease is critical. (Then: "Spec now, build in dmzd".)"

The single-ip lease is core: specified now (11.14, R-SW-23 to R-SW-32) and built in dmzd only, not in the formula. The witness is core-optional: dmzd must run without one. The hardware watchdog is later.
