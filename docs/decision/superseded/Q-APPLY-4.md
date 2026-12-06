---
id: Q-APPLY-4
title: "HA pairs: per-node or coordinated apply"
status: superseded
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/12-apply.md part B, formula:docs/spec/10-ha.md]
related: []
superseded_by: Q-HA-38
---

# Q-APPLY-4: HA pairs: per-node or coordinated apply

> **Superseded** (decision audit 2026-12-05) by [Q-HA-38](../Q-HA-38.md): the coordination this record deferred came with Q-HA-38: one pair document, replicated whole, edited on the primary. The record is kept as history; its open actions are void.

## Question

Per-node apply and confirm, or coordinated (old SPEC 5's "standby first" was never built)?

## Recommendation

Per node at parity.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Per node at parity; coordination is later.

## Actions

- [x] (void: superseded) Spec 12 part B: a requirement
