---
id: Q-FEAT-5
title: "Remote subnets reached through routes"
status: open
raised: 2026-11-05
decided:
decider: owner
blocks: [Q-FW-9]
spec: []
related: [Q-MIG-2, Q-FW-9]
superseded_by:
---

# Q-FEAT-5: Remote subnets reached through routes

## Question

dmzd has no static routes: every LAN host must sit on a directly attached zone. Both OPNsense exports route whole networks (10.77.0.0/16, 10.11.0.0/16, 10.50.0.0/16)
behind a router on a LAN, and most of their port forwards (26 in one) target hosts there. The migrator can only report them (Q-MIG-2, R-MIG-6). The owner wants remote subnets supported.

## Options

- A: a `routes:` list in schema v2: `{to: CIDR, via: IP (inside a LAN or the HA link), zone?: name, metric?}`. A route's `via` must be on a directly attached zone; the destination
  becomes part of that zone's address set (firewall matrix, NAT, DNS `only`, DHCP none). Rendered as systemd-networkd `[Route]` entries; under HA the routes are on both nodes.
- B: as A, and a remote subnet may be its own zone (`networks:` in the v2 design) with its own matrix rules.
- C: BIRD only (`mode: bird`); no static routes. Cost: a static route is the common case and BIRD is heavy for it.

## Recommendation

A first, with the zone attribution (`zone:` defaults to the zone holding `via`), then B when v2 networks land. IPv6 routes follow the same shape.

## Decision

Not decided.

## Actions

- [ ] Schema v2 `routes`, validation (`via` on a zone, no overlap with a zone), the networkd renderer, the zone address sets, goldens (v2 only; v1 unchanged).
- [ ] The migrator maps `staticroutes` and resolves forward targets and DHCP/DNS sources against them.
