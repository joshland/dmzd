---
id: Q-DHCP-1
title: "Kea subnet ids follow zone order"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/05-dhcp.md]
related: [Q-FEAT-2]
superseded_by:
---

# Q-DHCP-1: Kea subnet ids follow zone order

## Question

Kea subnet ids follow the order of the served zones, so switching one zone off renumbers the others, and leases are bound to subnet ids.

## Recommendation

Stable ids per zone (a golden change).

## Decision

Owner (2026-10-27), verbatim: "Stable IDs - we will also need to support remote subnets through dhcp helpers, which needs to be considered."

Stable subnet ids. The id scheme must also cover subnets that are not a local zone: remote subnets served through DHCP relays (Q-FEAT-2). So the id is derived from the subnet itself (or set explicitly), not from a zone's position.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula: the id scheme and golden changes
- [ ] Spec 05: the id rule, written so relayed subnets fit (Q-FEAT-2)
