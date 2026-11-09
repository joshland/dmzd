---
id: Q-HA-16
title: "Flap handling on every interface"
status: needs-discussion
raised: 2026-11-09
decided:
decider: owner
blocks: []
spec: [ha.md, shared-wan.md, shared-wan-lease.md]
related: [Q-HA-9, Q-HA-14]
superseded_by:
---

# Q-HA-16: Flap handling on every interface

## Question

Owner (2026-11-09), verbatim: "We also need to deal with flapping on all interfacess". What does dmzd do when an interface, a heartbeat path, the overlay or a WAN link goes up and down repeatedly?

## Context

What exists: heartbeat paths are up while a valid frame arrived in the last 3 s and down otherwise, each path on its own (R-SW-36); the guard's takeback has timers (R-SW-27 area, not all built); keepalived `nopreempt` stops a returning node from taking the VIP back; the WAN pivot reacts to each state change. What does not exist: any memory of a flap. A link that drops for 1 s every 10 s makes the path flip between up and down, the guard re-evaluate, VRRP advertisements stop and restart, and the pivot run each time. Nothing says "this is flapping", and nothing waits for stability.

## Options

- A. **Damping, like BGP route-flap damping**, in one place (a small library used by the guard, the paths, the overlay and the link watcher): each interface or path carries a penalty that rises on every down transition and decays with a half-life; above a suppress threshold the interface is held **down** for the purposes of decisions until the penalty falls below a reuse threshold. Reported as `flapping` with the count and the time to reuse. Costs: a flapping link that comes back for good stays suppressed for minutes.
- B. **A hold-up timer only**: a path counts as up only after it has been stable for N seconds (as the keepalived `advert` back-off does), with no memory beyond N. Simple, and it covers most links; it does not stop a link that is stable for N seconds and then drops.
- C. **Alarm only**: count the transitions, raise an alarm over a rate, change no decision. Cheapest, and the failover churn stays.

## Recommendation

A for the decisions that move a role or the VIP (heartbeat paths, the WAN link, the HA link, the overlay), with B's hold-up as its entry condition, and the `flapping` state in `dmzctl ha status` and in the alarm catalogue. The thresholds are config keys with documented defaults. A rig phase injects a flapping link (ip link set down/up at 2 s) on each interface class and asserts: no more than one role change, the alarm, and the recovery after the link is stable.

## Decision

Not decided. The need is the owner's; the shape (A, B or C) is open.

## Actions

- [ ] The owner picks A, B or C and the defaults.
- [ ] Spec requirement (planned): R-HA-25.
