---
id: Q-CFG-1
title: "YAML 1.1 or 1.2?"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/01-config.md R-CFG-2, formula:docs/spec/02-validation.md R-VAL-2]
related: []
superseded_by:
---

# Q-CFG-1: YAML 1.1 or 1.2?

## Question

PyYAML is YAML 1.1: `yes`/`on` load as booleans, an unquoted all-digit MAC loads as a base-60 integer, and an unquoted `dnssec: off` is the boolean false. Does dmzd use a YAML 1.1-compatible loader?

## Recommendation

Yes for v1 (parity); schema v2 is JSON-first.

## Decision

Owner (2026-10-27), verbatim: "yes"

dmzd loads `gateway.yml` v1 with YAML 1.1 semantics. Schema v2 is JSON-first.

## Actions

- [x] dmzd: a YAML 1.1 loader with tests for the three cases above (R-VAL-2 (built) cites it (decision audit 2026-12-05))
