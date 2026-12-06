---
id: Q-NET-3
title: "A bridge member's stray `untagged` VLAN"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/03-network.md]
related: []
superseded_by:
---

# Q-NET-3: A bridge member's stray `untagged` VLAN

## Question

A bridge member's `untagged` VLAN that is in neither `vlans` nor `pvid` renders nothing and is not refused.

## Recommendation

Refuse it.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Refuse it.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with an error golden
- [x] dmzd: R-VAL-458 (2026-12-06), unit tested; no error golden added (writing under reference/ was refused by the session's permission check)
