---
id: Q-VAL-2
title: "Validation raises instead of reporting"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/02-validation.md R-VAL-16]
related: []
superseded_by:
---

# Q-VAL-2: Validation raises instead of reporting

## Question

Some wrong types raise an exception instead of an error: a number where a list is expected, a list where a name is expected, a VPN peer that is not a mapping.

## Recommendation

dmzd reports a normal error; fix the formula too.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok, fix both"

Every wrong type is a normal `<path>: <text>` error, in the formula and in dmzd.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with error goldens
- [ ] R-VAL-16 becomes built
