---
id: Q-NET-2
title: "A bond mode or bridge option change is never applied"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/03-network.md, formula:docs/spec/12-apply.md]
related: []
superseded_by:
---

# Q-NET-2: A bond mode or bridge option change is never applied

## Question

netlinks.py compares only VLAN parent/id and tunnels, so a changed bond mode or bridge option never reaches an existing device.

## Recommendation

Recreate on any `.netdev` change.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Recreate the device on any `.netdev` change.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with a test
