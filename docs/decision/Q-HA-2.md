---
id: Q-HA-2
title: "HA with a bird WAN"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/09-bird.md, formula:docs/spec/10-ha.md]
related: [Q-SCOPE-1]
superseded_by:
---

# Q-HA-2: HA with a bird WAN

## Question

HA with a bird WAN gates only `dmz_*` protocols, so the operator's own WAN sessions announce from both nodes; the gate's `ExecStartPost` may run before birdc connects.

## Recommendation

Refuse the combination until it is rig-tested (this is Q-SCOPE-1).

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Refuse it until rig-tested; see Q-SCOPE-1.
