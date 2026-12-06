---
id: Q-FW-6
title: "The namespace MSS clamp"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/08-vpn.md, formula:docs/spec/04-firewall.md]
related: []
superseded_by:
---

# Q-FW-6: The namespace MSS clamp

## Question

The namespace MSS clamp sits after `established accept` and has no SYN mask (vpn.py:61).

## Recommendation

Align it with the main ruleset (a golden change).

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Align it with the main ruleset.

## Actions

- [x] (void: the formula is deprecated, owner 2026-11-09) Formula fix with golden changes
- [x] dmzd: R-FW-36 changed with 5 namespace goldens (2026-12-06), TestVPNNs_RFW36_ClampBeforeEstablished, `nft -c` on each
