---
id: Q-CORE-5
title: "How is validation specified?"
status: decided
raised: 2026-10-26
decided: 2026-10-26
decider: owner
blocks: []
spec: [formula:docs/spec/02-validation.md, formula:tests/golden_errors/]
related: []
kind: project
superseded_by:
---

# Q-CORE-5: How is validation specified?

## Question

Is validation ported from `schema.py` by eye, or pinned by tests?

## Recommendation

Error goldens: a config in, the exact error list out, generated from the Python.

## Decision

Owner (2026-10-26), verbatim: "yes"

Error goldens are the validation contract (93 cases in `tests/golden_errors/`, every R-VAL rule covered).
