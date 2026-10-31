---
id: Q-APPLY-6
title: "Management-device detection"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/12-apply.md]
related: [Q-RIG-1]
superseded_by:
---

# Q-APPLY-6: Management-device detection

## Question

The formula finds the management device from `SSH_CONNECTION`; dmzd has none.

## Recommendation

The API client's address.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok, this should also be explicitly configurable."

dmzd derives the management device from the API client's address, and a config setting can name the management interfaces explicitly; the explicit setting wins.

## Actions

- [ ] Schema v1: decide whether the key goes into v1 now or waits for v2
- [ ] Spec 12: the rule
