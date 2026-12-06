---
id: Q-NET-1
title: "LAN zones 2..n get no link-name preflight"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/03-network.md]
related: []
superseded_by:
---

# Q-NET-1: LAN zones 2..n get no link-name preflight

## Question

LAN zones 2..n matched by MAC or name get their `.link` file but no link-name preflight and no live rename (render/__init__.py:101 uses the first LAN only).

## Recommendation

Check every zone.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Preflight and rename every zone.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with a test
