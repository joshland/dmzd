---
id: Q-APPLY-2
title: "What the snapshot contains"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/12-apply.md part B]
related: []
superseded_by:
---

# Q-APPLY-2: What the snapshot contains

## Question

What does the pre-apply snapshot hold?

## Recommendation

Owned files, the files written outside the plan (resolv.conf, the resolved drop-in) and the unit states; never roll back generated keys.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

As recommended.

## Actions

- [x] Spec 12 part B: a requirement (R-APPLY-52 cites it (decision audit 2026-12-05))
