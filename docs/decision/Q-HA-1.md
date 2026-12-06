---
id: Q-HA-1
title: "`preempt: false` keeps the maintenance weight at -80"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/10-ha.md]
related: []
superseded_by:
---

# Q-HA-1: `preempt: false` keeps the maintenance weight at -80

## Question

Under `nopreempt` a weight of -80 moves nothing, so `dmzctl ha failover` and the WAN check likely do nothing. No golden or rig run covers it.

## Recommendation

Weight 0 for maintenance with `nopreempt` (as the shared mode does), then a rig test.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

As recommended.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with a golden
- [ ] Rig test of failover with `preempt: false`
