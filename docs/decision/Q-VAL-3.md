---
id: Q-VAL-3
title: "Multi-LAN pinholes"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/02-validation.md, formula:docs/spec/07-ipv6.md]
related: []
superseded_by:
---

# Q-VAL-3: Multi-LAN pinholes

## Question

`firewall.inbound[].to` is checked only against zone 0's prefix, so a pinhole into another zone is refused (schema.py:1863).

## Recommendation

Check all zones.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

A pinhole may target any LAN zone's prefix.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with a test
