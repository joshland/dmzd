---
id: Q-FW-5
title: "A peer policy without `egress_ip` NATs to the VIP"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/08-vpn.md]
related: []
superseded_by:
---

# Q-FW-5: A peer policy without `egress_ip` NATs to the VIP

## Question

A peer policy without `egress_ip` NATs to the VIP or masquerades, not to the tunnel's `egress_ip` (firewall.py:449).

## Recommendation

Keep it and document it (R-VPN).

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Keep the behaviour; document it in R-VPN.

## Actions

- [x] Spec 08: state it as a rule (R-NAT-4 states it and cites it (decision audit 2026-12-05))
