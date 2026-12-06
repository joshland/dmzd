---
id: Q-VAL-5
title: "`ha.wan` not a mapping hides errors"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/02-validation.md]
related: []
superseded_by:
---

# Q-VAL-5: `ha.wan` not a mapping hides errors

## Question

When `ha.wan` is not a mapping, the "only with ha.wan.shared" errors are not reported (schema.py:1080).

## Recommendation

Report them anyway.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Report them.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with an error golden
