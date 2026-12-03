---
id: Q-HA-39
title: "An IPv6 control plane for a VIP pair, in the manner of BGP unnumbered; and the all-VIP addressing model"
status: needs-discussion
raised: 2026-12-03
decided:
decider: owner
blocks: []
spec: [spec/ha.md, spec/shared-wan.md]
related: [Q-FW-17, Q-HA-9, Q-HA-22, Q-HA-28, Q-HA-31, Q-RTG-2]
superseded_by:
---

# Q-HA-39: An IPv6 control plane for a VIP pair

Decision: Not decided. The owner is thinking; this record keeps the facts.

## Question

Owner (2026-12-03), verbatim, in the Q-FW-17 thread: "I am thinking of a different vip-ha strategy which I have previously built manually.  In that model, all interfaces have local-only addresses, and all actual addresses are VIPs.  In that fashion, I have 100% address re-use on the firewall and no dedicated node-only addresses.  I think that this will be too difficutl for Mere Mortals.  It also doens't really operate with most types of routing protocols.  In our current incarnation, we don't support that.  As far as I know, keepalived and conntrack can't allow me to operate a ipv4 firewaall with all handoffs and connection tracking happening over ipv6. I want to make this operate a lot like BGP Unnumbered, with everything of substance happening over ipv6, and only the routing and reference data happening over ipv4."

Two things are in it: the **all-VIP model** (the owner expects it is too hard for the admin and breaks routing protocols, and does not want it built) and an **IPv6-first control plane** (the goal).

## Facts checked 2026-12-03

- **conntrackd can do it, and dmzd already does.** conntrackd synchronises IPv4 flows over an IPv6 channel: its `UDP { IPv6_address ... IPv6_Destination_Address ... }` form is accepted by conntrackd 1.4.9 (config parse checked; running it needs root). `internal/render/conntrackd.go` already renders exactly that over the pair's WireGuard overlay `wgha0` once it is active (R-SW-43, Q-HA-28); the HA address (IPv4) is used only until then. The IPv4 flows themselves are tracked by the kernel and stay IPv4.
- **keepalived cannot.** keepalived 2.4.3 refuses an IPv4 virtual address in an IPv6 VRRP instance: `address family must match VRRP instance`. A VRRP instance is one family. An IPv4 VIP election by keepalived therefore needs IPv4 advertisements.
- **The heartbeat is already link-local IPv6** (Q-HA-9, `ha.link: linklocal`: signed hello frames, ND and the heartbeat port on `fe80::/10`), and the pair's pairing, sync and overlay run over it. What stays IPv4 in a VIP pair is the VRRP advertisement (keepalived) and the VIP's own addresses.
- **The routing side:** BIRD 2 can carry IPv4 prefixes with an IPv6 next hop (RFC 8950, "extended next hop"); to verify against the BIRD version in use before relying on it (Q-RTG-2).

## Options

- A. **Status quo plus the overlay**: keepalived VRRP over IPv4 elects the VIPs; everything else (heartbeat, sync, conntrack, keys) is over IPv6 link-local and the overlay. Nothing to build; the IPv4 dependency is the VRRP advertisement.
- B. **The guard elects, keepalived leaves the VIP pair.** The Go guard (already: signed link-local hello, flap damping R-HA-25, the shared-WAN pivots that move addresses) decides the active node over IPv6 and adds or removes the IPv4 VIPs itself, sending gratuitous ARP. No IPv4 control traffic at all between the nodes; an unnumbered link needs no IPv4 address on the HA interface. Cost: dmzd owns election semantics that keepalived provides (priority, preemption, fault states, the notify chain), and every VIP rig block is redone.
- C. **The all-VIP model** (no node-only addresses). Not built, not proposed.

## Recommendation

A now (it is built); B as the way to the owner's goal, started where the machinery exists: the shared-WAN guard already moves addresses without VRRP on the WAN side, so a VIP pair on the LAN side can be the second user of it. Before deciding, one proof: a two-node run in which the guard alone moves an IPv4 VIP and conntrackd keeps connections over the overlay.

## Questions for the owner

1. Is B the direction (the guard moves the IPv4 VIPs; keepalived goes from the VIP pair), or is A enough?
2. Is "unnumbered" literal: no IPv4 address on the HA interface at all, with the node's own IPv4 addresses only on the WAN and LANs?
3. Is the BGP-unnumbered goal also about the routing sessions (IPv4 prefixes over IPv6 link-local neighbours, RFC 8950), or only the HA plane?
4. Confirm that C stays out.

## Decision

Not decided.

## Actions

- [ ] Owner answers the four questions.
- [ ] A proof run for B (no spec change before it).
