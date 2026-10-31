---
id: Q-FW-4
title: "`vpn explain` disagrees with nft"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/08-vpn.md R-VPN-26]
related: []
superseded_by:
---

# Q-FW-4: `vpn explain` disagrees with nft

## Question

Three cases: a `permit <cidr>` into another tunnel; a destination in another tunnel's subnet that is not a peer; `from: <cidr>` (overlap vs exact address). Also two tunnels sharing a namespace.

## Recommendation

Make nft and explain agree in dmzd (route cidr-into-tunnel through the inbound chain, model the namespace drop), and add `explain --from IP`.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

As recommended.

## Actions

- [ ] dmzd implementation; formula fix where cheap (Q-PAR-1)
- [ ] `explain --from IP`
