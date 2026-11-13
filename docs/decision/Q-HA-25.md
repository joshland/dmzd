---
id: Q-HA-25
title: "What does a tripped role-change limiter do in a VIP pair?"
status: decided
raised: 2026-11-13
decided: 2026-11-13
decider: owner
blocks: [R-HA-30 (VIP-HA part)]
spec: [ha.md]
related: [Q-HA-16, Q-HA-18]
superseded_by:
---

# Q-HA-25: What does a tripped role-change limiter do in a VIP pair?

## Question

R-HA-30 says that after N role changes in M minutes the node shall "stop initiating failover, raise an alarm and wait for a cool-down or the operator".
In a shared-WAN pair the guard initiates something (the automatic takeback), so the limiter has a thing to stop. In a VIP pair the guard initiates nothing:
keepalived's VRRP election decides, and the guard only counts the changes (the guard runs in a VIP pair since the A-2 work, R-HA-33). So what should a tripped
limiter do there?

## Context

- The limiter counts keepalived's state entering or leaving MASTER and raises AL-HA-30 in both modes; that is built and tested for a VIP-config guard.
- The only lever the guard has over keepalived is the hold file (`track_file dmz_hold`, weight 0: a non-zero file puts the instance in FAULT). Holding a node is
  the opposite of "do not initiate": it forces that node out of the election.
- A held node must never leave the pair dark: R-SW-8 says a node whose peer is dead (no native path answers) is released at once.

## Options

- A. **Alarm only.** AL-HA-30 is raised and listed, the counter persists, `dmzctl ha rate-reset` clears it; nothing is held. R-HA-30's "stop initiating" is read as
  "the guard initiates nothing here". Cost: a churning VIP pair keeps churning; only a person acts on the alarm.
- B. **Hold the node that is not MASTER while tripped.** The standby of a tripped pair is held in FAULT, so it cannot contest the VIP again, until the cool-down
  ends, the operator resets, or no native path hears the peer (then it is released at once). Cost: the standby is not ready while held (R-HA-27 says `NOT ready`);
  a bad health check on the master then costs the pair its failover for the cool-down.
- C. **Raise the VRRP priority gap** (a track_file weight that makes the current master win every election) while tripped. Cost: a new weight, harder to explain
  than B, and the same loss of failover.

## Recommendation

A for now. The limiter's job in a VIP pair is to make the churn visible and to give the rig its assertion (at most one role change under a flapping link,
phase N12); B trades a loud alarm for a pair that cannot fail over, which is a larger risk than the churn it stops.

## Decision

Owner, 2026-11-13: "q-ha-25: option a".

Option A: alarm only. In a VIP pair a tripped limiter raises AL-HA-30, the counter persists, `dmzctl ha rate-reset` clears it, and nothing is held. This is what the code already does; no behaviour changes.

## Actions

- [x] The owner picks (A).
- [x] R-HA-30's VIP-HA statement in docs/spec/ha.md says what the answer is.
