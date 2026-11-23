---
id: Q-HA-21
title: "One failover-readiness report for both HA modes, with replication lag"
status: decided
raised: 2026-11-11
decided: 2026-11-11
decider: owner
blocks: []
spec: [docs/spec/ha.md, docs/spec/shared-wan.md]
related: [Q-LOG-1]
superseded_by:
---

# Q-HA-21: One failover-readiness report for both HA modes, with replication lag

## Question

Is dmzd safe to fail over right now? Today the answer is spread over several commands and differs between VIP-HA and shared-WAN. Fable's FS-HA-29 and FS-HA-20.

## Decision

Owner (2026-11-11), verbatim: "Item 2: Approved" (the proposal: one report, the same fields in both modes - peer seen, sections equal, conntrackd state, Kea HA state, replication lag - answering ready, or not ready because X) and "3. Sounds good." (replication lag from conntrackd statistics, folded into the report as a metric and a readiness input).

One readiness report, the same checks in both modes. The lag limit is set in the spec when written.

## Actions

- [x] R-HA-27 built with tests (verdict and reasons, both modes; replication counts); gap noted in the spec.
- [ ] R-HA-28: lag as a difference, needs the peer's counts; alert; rig block written, not dispatched.
- [x] Role history (the interim, FS-HA-32): R-HA-29, `dmzctl ha history`, notify.sh writes /run/dmz/ha.history; six HA notify.sh goldens changed (see docs/dev/GOLDEN-CHANGES.md). Durable and peer-inclusive history waits for the event log (Q-LOG-1).
