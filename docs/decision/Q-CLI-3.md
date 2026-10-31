---
id: Q-CLI-3
title: "Lenient enrolment blob decoding"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/08-vpn.md R-ENR]
related: []
superseded_by:
---

# Q-CLI-3: Lenient enrolment blob decoding

## Question

Floats and numeric strings pass for `created`, `v: true` passes as 1, and bad addresses give Python messages.

## Recommendation

JSON integers only and fixed texts, as a deviation.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

As recommended.
