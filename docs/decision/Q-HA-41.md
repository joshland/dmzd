---
id: Q-HA-41
title: "Should a role change the operator caused count toward the AL-HA-30 limiter?"
status: open
raised: 2026-12-04
decided:
decider: owner
blocks: []
spec: [docs/spec/ha.md]
related: [Q-HA-16]
superseded_by:
---

# Q-HA-41: Should a role change the operator caused count toward the AL-HA-30 limiter?

Decision: Not decided.

## Question

The R-HA-30 limiter counts every role change (the node's keepalived state entering or leaving MASTER): 4 in 600 s trips `AL-HA-30` (critical) and blocks the automatic takeback for 1800 s. A failover test run by hand (`dmzctl ha failover`, `takeback`, `maintenance off`, six takeovers in the field run) trips it, and the alert then sits critical for about 22 minutes on a node that did exactly what the operator asked.

## Context

The limiter is the backstop for churn nobody asked for (a crashing process, a bad health check). A role change the operator requested is not churn. The guard knows when the operator asked: `failover`, `maintenance` and `takeback` pass through it.

## Options

- **A. Count only changes the guard did not cause for the operator.** Operator-requested changes are logged and listed in `ha history` but not counted. Risk: a script that loops `failover` is not limited (it is the operator's own loop).
- **B. Count them, but give `AL-HA-30` severity warning when every counted change was operator-requested.** The limit still trips and blocks the automatic takeback (which is what the owner wants after many tests), but it stops being a critical alarm.
- **C. Leave it; document `dmzctl ha rate-reset` as the step after a test run.**

## Recommendation

B: the protection stays, the alarm stops crying wolf. A is the cleaner reading of the limiter's purpose; take it if the owner prefers that an operator test never blocks takeback.

## Decision

Not decided.

## Actions

- [ ] Spec R-HA-30, the guard, the alert catalogue, a test.
