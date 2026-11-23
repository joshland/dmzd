---
id: Q-FEAT-5
title: "Remote subnets reached through routes"
status: decided
raised: 2026-11-05
decided: 2026-11-05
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

Owner (2026-11-05), verbatim: "option a and option c ... we need to support bird for internal routing as well ... we also need to probably support OSPF, thought I suck at that protocol ... we will need to have some means of setting up bird, filtering routes, etc. ... We can put option c for a design improvement in the future, but consider that this is coming as we address this feature"

Option A (static `routes:` in schema v2) is built. BIRD is also required for internal routing, and OSPF (v2 and v3) with it; the config needs a way to set BIRD up and to filter
routes (import/export filters, per-protocol). Option B (remote subnets as zones of their own, `networks:` in v2) is a future design improvement, but the route model must not
block it: a route's destination is a named set from the start. (The record's option C, BIRD only, is not chosen as the sole answer; BIRD is the second track beside A.)


## Actions

- [ ] Schema v2 `routes`, validation (`via` on a zone, no overlap with a zone), the networkd renderer, the zone address sets, goldens (v2 only; v1 unchanged).
- [ ] The migrator maps `staticroutes` and resolves forward targets and DHCP/DNS sources against them.
- [ ] BIRD for internal routing: static, OSPF (v2/v3) and a filter language in the config (import/export filters per protocol and per neighbour); today's `bird` section covers the WAN only. Needs its own design note (docs/dev/design/routing-bird-ospf.md) and a record for the filter syntax.
