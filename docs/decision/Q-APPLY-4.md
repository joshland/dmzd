---
id: Q-APPLY-4
title: "HA pairs: per-node or coordinated apply"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/12-apply.md part B, formula:docs/spec/10-ha.md]
related: []
superseded_by:
---

# Q-APPLY-4: HA pairs: per-node or coordinated apply

## Question

Per-node apply and confirm, or coordinated (old SPEC 5's "standby first" was never built)?

## Recommendation

Per node at parity.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Per node at parity; coordination is later.

## Actions

- [ ] Spec 12 part B: a requirement
