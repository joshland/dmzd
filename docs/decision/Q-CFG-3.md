---
id: Q-CFG-3
title: "Non-strings and truthiness"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/01-config.md R-CFG-4]
related: [Q-CFG-2]
superseded_by:
---

# Q-CFG-3: Non-strings and truthiness

## Question

`hostname: 123` passes, and `ha.enabled: "no"` turns HA on (schema.py:1517).

## Recommendation

Require strings and a strict boolean.

## Decision

Owner (2026-10-27), verbatim: "Require strings and strict booleans"

String keys accept only strings; boolean keys accept only true and false. Formula and dmzd (a deviation per Q-PAR-1).

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula: the type checks and error goldens
- [ ] JSON Schema: already strict; confirm
