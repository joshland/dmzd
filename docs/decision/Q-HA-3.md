---
id: Q-HA-3
title: "WireGuard keys are not copied to the HA peer"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/10-ha.md, formula:docs/spec/08-vpn.md]
related: []
superseded_by:
---

# Q-HA-3: WireGuard keys are not copied to the HA peer

## Question

The operator copies `/etc/dmz/wg/<t>/` to the peer by hand.

## Recommendation

dmzd syncs them over the HA channel.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

dmzd syncs tunnel keys over the HA channel (not in the formula).

## Actions

- [ ] dmzd: key sync; spec it with the HA channel
