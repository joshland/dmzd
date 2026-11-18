---
id: Q-FW-13
title: "NAT policy: an explicit choice per zone and network (masquerade, snat, none = pure routing), and public addresses in every zone"
status: open
raised: 2026-11-17
decided:
decider: owner
blocks: [R-NAT-3]
spec: [firewall.md, ha.md, routing.md]
related: [Q-HA-30, Q-RTG-1, Q-RT-1]
superseded_by:
---

# Q-FW-13: NAT policy: an explicit choice per zone and network (masquerade, snat, none = pure routing), and public addresses in every zone

## Question

Owner, 2026-11-17, verbatim (Q-HA-30): "We also may need to support pure routing without DNAT or SNAT. We need to explicitly consider NAT policies, just as we have options with IP6. There will doubtless be circumstances where dmzd is deployed and a firewlal which has public addresses in all zones."

Today the IPv4 side has one NAT behavior (R-NAT-3): when a zone may go to the WAN, its networks are masqueraded (or `snat` to the WAN VIP under HA), with `firewall.snat` entries pinning individual hosts first, and `port_forwards` for DNAT. There is no way to say "route this zone's networks as they are": no DNAT, no SNAT, public addresses on both sides. IPv6 already offers choices (a routed prefix, a tunnel, SLAAC) and never translates.

## Context

- A firewall with public addresses in every zone (colo, routing DMZ, a block of provider addresses) must forward without translation and still apply the zone matrix, rate limits and logging.
- The owner's plan also has networks "with complex depth and routing policies behind the firewall" (Q-HA-30): translation, if any, differs per network.
- Conntrack, HA state sync and failover do not depend on NAT; the firewall rules and the `postrouting` chain do.

## Options

- **A. A NAT policy per zone, overridable per network.** `nat: masquerade | snat | none` on a zone (default `masquerade` when the zone goes to the WAN, so every existing document keeps its output); `snat` names the address or the pool; `none` is pure routing (no `postrouting` rule for that zone's networks, and no DNAT to it unless a `port_forward` is written). The validator says what each choice needs (a routed prefix on the other side, or a provider that knows the networks) and warns when a zone is `none` toward a private-range WAN. Under HA the SNAT address may be a VIP (the existing rule) or one of several VIPs of the zone (Q-HA-30).
- **B. A policy table.** Ordered rules `from network, to zone/network, action nat|none|snat <addr>` that render to `postrouting` as written. Most expressive, matches complex policies, but a larger surface to validate and explain; A can be expressed in it.
- **C. One global switch.** `firewall.nat: false` for a pure router. Smallest, but it cannot hold a firewall that translates one zone and routes another, which the owner's description needs.

## Recommendation

A first, designed so B is its generalization: a per-zone `nat` with a per-network override, `masquerade` as the default (no change for any existing document), explicit `none`, and validation texts that say what each choice needs. Goldens for the existing examples do not change; new examples (a routed DMZ; public addresses in every zone) get their own goldens and rig phase O proves one on rig 1.

## Decision

Not decided.

## Actions

- [ ] Whichever option is chosen: spec firewall.md (R-NAT-3 and a new requirement for the policy), validation texts, render (`postrouting`, `prerouting`), new examples and goldens, tests naming the ids, rig proof in phase O.
