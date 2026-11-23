---
id: Q-HA-16
title: "Flap handling on every interface"
status: decided
raised: 2026-11-09
decided: 2026-11-12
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

Owner (2026-11-12), verbatim: "A with B's hold-up as entry, the max-suppress cap, per-class defaults, and a role-change rate limit as a second requirement. The rig phase you describe covers all of it."

The owner gave this after reading a long-form analysis, which they pasted with their answer ("Your instinct is right. A, with B as the entry condition, is the standard answer ..."). Its refinements are the shape of the work and are adopted as the design points below; the owner's words above are the decision.

- **A, damping, with B's hold-up as the entry condition.** One small library, used by the guard, the heartbeat paths, the overlay and the link watcher (the WAN link, the HA link). Exponential decay with a half-life; a suppress threshold and a reuse threshold.
- **Damp decisions, not observations.** The raw link state is always reported truthfully. Only the consumers that move a role or the VIP (guard, VRRP, WAN pivot) read the damped state. `dmzctl ha status` shows both: raw up, damped `flapping`, the count and the time to reuse.
- **Asymmetric.** A down transition is never delayed; damping only delays the return to up, so a suppressed state ("do not trust this path yet") cannot mask a real failure. The heartbeat paths are checked for this in particular.
- **Max-suppress cap.** The penalty is clamped so suppression is bounded (about four half-lives). Starting point, from interface dampening: penalty 1000 per down, suppress 2000, reuse 1000, half-life 5 s, max-suppress 20 s.
- **Per-class defaults.** Each class (heartbeat path, HA link, overlay, WAN link) has its own half-life, thresholds and cap, as config keys with documented defaults. The half-life is chosen for the flap rate to catch: with a 5 s half-life a 1 s drop every 10 s settles near 330 and is never damped; catching it needs about 30 s. WAN links tolerate long suppression, heartbeat paths do not.
- **Second requirement: a role-change rate limit.** After N role changes in M minutes the node stops initiating failover, raises an alarm, and waits for the operator or a long cool-down. It covers churn that link damping cannot (a flapping health check, a crash loop) and serves the rig assertion of no more than one role change.
- **Design rules.** The library is a pure function of (state, event, now) with an injected clock, unit-tested deterministically; the rig proves the wiring. When every heartbeat path is suppressed the node fails safe: it does not promote. Whether the penalty survives a dmzd restart is decided when the library is written and then documented (proposed: a restart clears it, and the rate limit's counter is persisted).
- **Rig phase.** Inject a flapping link (`ip link set down/up` at 2 s) on each interface class and assert: no more than one role change, the alarm, the recovery once the link is stable, and that a real down is seen at once.

### Note of 2026-11-12 (the owner's refinements)

The owner pasted a second, ordered list of refinements to the decision above (no words of their own with it). It is adopted as the shape of R-HA-25 and R-HA-30 in docs/spec/ha.md (planned). Beyond the points already above, it adds:

- Suppression only ever delays up, never down: a hard rule, written into R-HA-25.
- One penalty per physical down transition, not per event, notification or re-evaluation.
- Max-suppress defaults to four half-lives.
- All paths suppressed: fail safe (no promotion on stale or suppressed data, keep the current role, alarm); a cap on simultaneously suppressed paths is optional.
- Each per-class default is documented with the flap rate it is meant to catch (steady state 1000·f/(1−f), f = 2^(−period/half-life)).
- The WAN pivot has a minimum interval between runs.
- The penalty does not survive a dmzd restart (documented). The rate limit's counter persists (the earlier proposal stands).
- The sliding-window variant and an OSPF-style throttle are left out.
- The rig phase gains two cases: a real down during suppression is acted on at once, and a persistent flap trips the role-change limit.

## Actions

- [x] The owner picked A with B's hold-up as entry (2026-11-12).
- [ ] Spec requirements (planned): R-HA-25 for the damping, a R-HA-30 for the role-change rate limit; their defaults and the alarm ids (docs/admin/ALERT-CATALOGUE.md); then the library, the wiring, the rig phase. Phase 2, after A-3.
