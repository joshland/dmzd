---
id: Q-VAL-8
title: "Duplicate `to_local` entries"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/04-firewall.md]
related: []
superseded_by:
---

# Q-VAL-8: Duplicate `to_local` entries

## Question

Duplicate `to_local` entries render duplicate rules.

## Recommendation

Refuse them.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Refuse duplicates.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with an error golden
- [x] dmzd: R-VAL-455 (2026-12-06), unit tests in internal/validate/twice_test.go; no error golden yet (writing under reference/ was refused by the session's permission check)
