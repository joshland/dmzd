---
id: Q-HA-49
title: "split-ha node addresses: a non-routed address per node, every routed address a VIP"
status: decided
raised: 2026-12-08
decided: 2026-12-11
decider: owner
blocks: [R-SPLIT-1, R-SPLIT-3]
spec: [spec/split-ha.md, dev/SPLIT-HA.md]
related: [Q-HA-48, Q-HA-47, Q-HA-39, Q-DHCP-4]
superseded_by:
kind:
---

# Q-HA-49: split-ha node addresses: a non-routed address per node, every routed address a VIP

Decision: no node IPv4 address on a live interface: every IPv4 address there is a VIP on the physical NIC with its own MAC; the node's own traffic on a live segment is IPv6 link-local; the HA link stays.

## Question

Today a split-ha node's own address sits inside the zone subnet (`10.30.0.1/24`) and each slice adds a VIP beside it (examples/split-ha/node-a.yml). The owner proposes
(examples/split-ha/node-a-idea.yml, node-b-idea.yml, pushed 2026-12-08) that each node carry only a small non-routed address on each interface (a /30, "some kind of
fake/management address") and that every other address involved in routing, inside and outside, is a VIP. Which model does split-ha use, and what does the other one cost?

## Context

Owner (2026-12-08), verbatim: "The idea with split-ha is that some kind of fake/management address is configured on the interfaces, and that all other addresss are treated as VIPs.  All internal and external addresses involved in routing are VIPs.  This is a bit of a blocker for Kea - so we might have to have valid internal addresses for DHCP Helping."

Then, verbatim: "let's assume, for now, that in order to work we must have real addresses to handle DHCP.  It is also possible that the admin will not use our DHCP which would solve this problem"

What the idea files raise (found in review, not yet checked on the KVM bed):

1. **Slips in the files:** node B's LAN address equals node A's (`172.16.44.1/30` twice); `203.0.133.4/39` is not an IPv4 prefix (and `.133` looks like `.113`); both `ha.vip:` and `ha.slices:` are given (R-SPLIT-1: with split, `ha.vip` is not given); `vip-gateway` is a key the schema does not know.
2. **The WAN gateway is not on-link** from a /30 (`203.0.113.1` from `172.16.34.1/30`): the default route may exist only while the node holds a WAN VIP, which is what `vip-gateway` seems to mean.
3. **Traffic the node originates** (DNS, NTP, updates, the guard) would leave with a non-routed source: it needs SNAT to a held VIP or a route source. A node holding no VIP of a zone has no routable address there (the class of report-111 and report-112).
4. **Kea** picks a subnet from the receiving interface's address; a /30 is outside the zone's subnet, so no subnet matches. Options: Kea's per-subnet `interface` selection (to be verified with `kea-dhcp4 -t` and on the bed); an in-subnet address per node kept for DHCP and relay; or the admin's own DHCP (the owner's remark). A relay also needs a server address that stays reachable, and the server identifier must be one a client can reach after a failover.
5. **Routing daemons and NAT:** router id, neighbor `source` and SNAT sources become VIPs (R-CLI-83 has the precedent for the pair conversion).

## Options

- A: keep the current model (node address in the zone subnet, slice VIPs beside it). Cost: node addresses are routable and consume subnet space; no work.
- B: the idea model, with a real in-subnet address kept per node for DHCP and relay (the owner's working assumption). Cost: node addresses are not all fake; items 2, 3 and 5 still need work.
- C: the idea model fully, with DHCP served only by an external server, or by Kea using interface selection. Cost: the largest; DHCP in split-ha is then optional.

## Recommendation

B as the working assumption, built provisionally: it is the owner's stated assumption, it removes the Kea blocker, and it keeps the VIP-for-routing idea. Fix the slips in the idea files first (item 1). Decide the rest (items 2, 3, 5) in the spec before code, and verify item 4's interface selection on the KVM bed before offering C.

## Review (2026-12-11)

Owner asked whether the question is still valid and useful. Still valid, and [Q-HA-50](Q-HA-50.md) changes its ground:

- **The election no longer needs an IPv4 node address.** Q-HA-50's bed proof (tests/keepalived6, 2026-12-10) ran two nodes whose LAN
  interface had **no IPv4 address at all**, only a fixed `fe80::`, and held the IPv4 VIP through keepalived (`virtual_ipaddress_excluded`). So
  the owner's idea ("all addresses involved in routing are VIPs") can go further than a /30: the node's own address on a live interface can be
  IPv6 link-local only.
- **DHCP is still the blocker** (item 4): Kea picks a subnet by the receiving interface's IPv4 address, and a relay needs a stable source. The
  owner's working assumption (real addresses for DHCP, or the admin's own DHCP) still stands, so B is still the recommendation; the bed check
  of Kea's per-subnet `interface` selection is still the step that would allow C.
- **Items 2, 3 and 5 are unchanged** (the default route that follows the WAN VIP, the source of the node's own traffic, router id and SNAT
  sources); R-HA-58's pin list and the HA log do not touch them.
- **The idea files' slips (item 1) are still there.**
- **Priority:** as for Q-HA-48, no field work waits for it.

What is asked now: B as before, and whether "the node's own address" may be link-local only where no DHCP or relay runs on that interface.

## Decision

Owner (2026-12-11), verbatim: "i think that q-ha-49 is addressed by using a real interface for the addresses on the physical nic, and no MAC
fuckery.  The nodes still have the ha link, since our solution cannot really operate without it. We're abandoning the local ipv4, and depending
upon ipv6ll for other itinerent traffic."

What it means:

1. **No node IPv4 address on a live interface** (LAN or WAN): neither a zone address nor the /30 of the idea files. Every IPv4 address on a live
   interface is a slice's VIP, added to the physical NIC with the NIC's own MAC (Q-HA-48 answer 3; no macvlan, no virtual MAC).
2. **The node's own address on a live interface is IPv6 link-local** (a fixed `fe80::`, as keepalived6's bed ran it, Q-HA-50); the node's other
   traffic on that segment uses it.
3. **The HA link stays**, with its own addresses: the pair's sync, conntrackd, Kea HA and the guard keep it (Q-HA-48 answer 4 is settled here).
4. **DHCP:** Kea answers on the physical NIC, which carries the VIPs of the slices the node holds. It is closest to option C, without the
   external DHCP server.

Then, verbatim, on the two follow-ups (DHCP in a zone where a node holds no slice; a node's own IPv4 traffic without a WAN VIP): "1. We can have
DHCP on or Off, but if it's on, both need to have a slice.  2. There is no condition where a running node needs to route via it's neighbor. In
split-ha the nodes must both have equal ability to route and operate.  I have made no real provision for a sustained outage where we route via
the other node. I can see how this could be advantegous for operations.  However, this is one of the deficiencies of this platform design.
vip-ha covers most other circumstances where we have node-local dedicated addresses which are not participating in HA operations."

5. **DHCP is optional per zone; with it on, both nodes hold a slice** in that zone, so each node's Kea has a VIP of the zone on its NIC.
   Validation refuses DHCP on in a zone where a node owns no slice.
6. **No route through the peer.** A running node routes and operates on its own slice: every slice carries a WAN VIP, so each node has its own
   IPv4 egress. A node that holds no slice (down, or back and waiting out the preemption hold-down) has no IPv4 traffic of its own; that is an
   accepted limit of split-ha, and vip-ha is the mode for node-local addresses outside the HA operation.

## Actions

- [x] The owner's choice.
- [x] Spec (split-ha.md): the node address rule above; refuse a node IPv4 address on a live interface in split mode; the fixed link-local
  address per node and interface. (R-SPLIT-12, a3f3b61f, 2.1.83)
- [x] Validation: with DHCP on in a zone, both nodes own a slice there (5); every slice has a WAN VIP (6). (R-SPLIT-2: every slice has a VIP in
  every zone and both owners appear; R-SPLIT-13)
- [ ] Bed: a returning node in its hold-down holds no slice; with Kea hot-standby, check which Kea answers in that window (the peer holds
  every VIP then).
- [x] Spec: the default route follows the node's WAN VIP (item 2); node-originated IPv4 traffic leaves from a held VIP (item 3); no route
  through the peer (6). (R-SPLIT-12: an on-link default route on a WAN with no node address, so egress is sourced from the held WAN VIP)
- [x] Router id, neighbour sources and SNAT sources become VIPs (item 5). (SNAT per slice to its WAN VIP, R-SPLIT-6; `routing.bgp` is refused
  in split mode for round 1, R-SPLIT-12)
- [x] Replace examples/split-ha/node-a-idea.yml and node-b-idea.yml with this model's examples (item 1's slips go with them). (node-a.yml and node-b.yml are this model; the idea files removed 2026-12-12)
