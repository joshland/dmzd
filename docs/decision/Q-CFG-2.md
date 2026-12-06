---
id: Q-CFG-2
title: "Null values"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/01-config.md R-CFG-3]
related: [Q-CFG-3]
superseded_by:
---

# Q-CFG-2: Null values

## Question

A key set to null is not treated as absent: some give a type error, some count as absent, and some `str()` checks accept "None" (`dns.overrides.hosts[].name: null` becomes the name `none.`).

## Recommendation

Refuse null everywhere, as the JSON Schema already does.

## Decision

Owner (2026-10-27), verbatim: "refuse nulls"

A null value is an error at every key, in the formula and in dmzd (a deviation per Q-PAR-1).

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula: one rule with a fixed text, error goldens
- [x] Spec 01/02: R-CFG-3 and the affected R-VAL rows (R-CFG-3 cites it (decision audit 2026-12-05))
