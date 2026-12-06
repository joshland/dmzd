---
id: Q-APPLY-8
title: "Apply-engine defects"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/12-apply.md]
related: []
kind: project
superseded_by:
---

# Q-APPLY-8: Apply-engine defects

## Question

Turning `ha.wan.shared` off leaves the guard running; stale removal only runs `daemon-reload` (removed `.network`, sysctl and module files are not reloaded, a removed timer is not disabled); handlers are lost when a file fails validation part-way through a component; `dmz-vpn@.service` is not owned, so it stays.

## Recommendation

Fix all four in dmzd, and in the formula where cheap.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

As recommended; each formula fix is a reported deviation (Q-PAR-1).
