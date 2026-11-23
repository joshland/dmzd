---
id: Q-HA-19
title: "Which dmzd versions may run together in a pair?"
status: decided
raised: 2026-11-09
decided: 2026-11-10
decider: owner
blocks: [A-3, F-10, F-11 (docs/dev/REMEDIATION_PLAN.md)]
spec: [ha.md]
related: [Q-HA-11, Q-HA-12, Q-HA-15, Q-APPLY-4]
superseded_by:
---

# Q-HA-19: Which dmzd versions may run together in a pair?

## Question

Upgrading a live pair means that for a while the two nodes run different dmzd versions. Nothing says which versions may run together or what each side does
when they differ (review item A-3). What is the rule?

## Context

- docs/contracts/peer-sync.md section 6 says only "`/v1/`; new sections added on both nodes together".
- `internal/api/sync.go` calls `/v1/version` only as a liveness probe after a peer apply; nothing compares versions.
- The plan hash includes the dmzd version (`internal/apply/preview.go`, Q-APPLY-5), so the drift alarm (AL-HA-15) fires during any rolling upgrade.
- The guard sync scheme (S-3) and the pairing protocol (Q-HA-20) are both about to change version. Without a skew rule, each change forces both nodes to
  be upgraded at once, which means an outage.

## Options

- A. **A pair protocol version with an N/N-1 window.**
  - Each node sends its protocol version in hello and pair-facts.
  - A peer one version behind is accepted. Sync and coordinated apply are refused outside that window, with an alarm.
  - The drift alarm is held back while the versions differ.
  - Upgrade order: the backup goes first, in maintenance (the Q-HA-15 pattern); then a failover; then the old primary.
  - A rig phase runs the pair at N and N-1.
- B. **Same version only.** Sync is refused when the versions differ, and the docs say to upgrade both nodes inside a maintenance window. Simple; every upgrade
  costs an outage window.

## Recommendation

A. A pair exists so that one node can be worked on while the other carries traffic. B gives that up for every upgrade.

## Decision

Owner (2026-11-10), verbatim: "q-ha-19: option a"

A pair protocol version with an N/N-1 window. Each node sends its protocol version in hello and pair-facts. A peer one protocol version behind is accepted; outside the window, sync and coordinated apply are refused with an alarm. The drift alarm (AL-HA-15) is held back while the dmzd versions differ. The upgrade order is backup first, in maintenance (the Q-HA-15 pattern), then a failover, then the old primary. A rig phase runs the pair at N and N-1. Work item A-3.

## Actions

- [x] The owner picks (option A, 2026-11-10).
- [x] (1.34.5) peer-sync contract: the protocol version and the window (R-HA-31). The ha-guard hello is unchanged on purpose (see R-HA-31, gap).
- [x] (1.34.5) ha.md R-HA-31; HA-SETUP.md, Upgrading a pair.
- [ ] Rig phase with mixed versions.
