---
id: Q-HA-48
title: "split-ha, the initial LAN-side mode: a live VIP slice on each node, DHCP hands each client its slice's VIP as gateway"
status: open
raised: 2026-12-06
decided:
decider: owner
blocks: [R-HA-50]
spec: [spec/split-ha.md, dev/SPLIT-HA.md]
related: [Q-HA-39, Q-HA-6, Q-NET-9, Q-FW-15, Q-FW-17, Q-HA-47]
superseded_by:
kind:
---

# Q-HA-48: split-ha, the initial LAN-side mode

Decision: Build an initial split-ha now: a slice is a VIP per LAN zone owned by one node, DHCP gives each client its slice's VIP as gateway. The recommended answers below are provisional.

## Question

[SPLIT-HA.md](../dev/SPLIT-HA.md) was "not scheduled" (owner, 2026-12-03). Owner (2026-12-06), verbatim: "If you can, write the initial split-ha mode - in this mode, we have live vips on each node in a cluster, which fail over to each other. In our current working plan, we'll be working with nodes in a local lan and using DHCP to hand out default gateways associated with one of the VIPs."

That is the decision to build. It leaves the questions of SPLIT-HA.md section 7 open; this record gives each a recommended answer, built provisionally (the spec marks them) until the owner confirms or changes them.

## Options and recommended answers (SPLIT-HA.md section 7)

1. **What is a slice.** Recommended: one VIP per LAN zone, plus an optional WAN VIP, owned by one node in normal operation (`owner: primary|secondary`). Every slice has a VIP in every LAN zone, so the zones follow the slice as one unit. Two nodes, two or more slices, each node owns at least one. Several slices per node and three nodes: later.
2. **Failback.** Recommended: manual by default (`preempt: false`, R-HA-6: a returning node does not take its slice back). `ha.preempt: true` makes it automatic after a hold-down (`preempt_delay`, 300 s). A `dmzctl ha failback` command is not built yet.
3. **Virtual MAC.** Recommended: gratuitous ARP only (keepalived's own). A per-slice virtual MAC (macvlan) when a provider that pins ARP needs it: not in this step, which is LAN-side.
4. **Local addresses.** Recommended: unchanged from vip-ha for now: each node keeps its own address per interface; the HA link is link-local (Q-HA-22). The reserved-IPv4-range question belongs to the WAN side and waits.
5. **Mode.** Recommended: `ha.mode: split` (default `active-standby`), its own mode, not an extension of the shared-WAN pivots; the shared-WAN pivots do not combine with it (refused).
6. **How clients are assigned to slices.** Recommended: both, in the DHCP document: a slice names a pool range per zone (`ranges`) and a list of reservations (`reservations`, by address); a reservation inside a slice's range belongs to it; a reservation that belongs to no slice gets the first slice's VIP. Kea hands the slice's VIP as router (and as DNS and NTP server) per pool and per reservation. A client with a static address simply names a VIP as its gateway.
7. **The elector.** Recommended: keepalived now (Q-HA-39 "A now"), one VRRP instance per slice carrying all the slice's VIPs on their own devices, so no sync group is needed (a sync group is only needed once a slice is split over several instances); opposite priorities (owner 150, the peer 100), `nopreempt`. B (the guard elects, keepalived leaves) is still the direction (Q-HA-39); split-ha is the case that needs B for WAN pivots, not for this LAN-side step.
8. **The proof.** Recommended: the local KVM bed first (tests/vm, scenario `S1`), then rig-1 with a second client.

## Review (2026-12-11)

Owner asked whether the question is still valid and useful. Still valid, but two of the eight answers are no longer this record's to ask:

- **Answer 7 (the elector) is overtaken by [Q-HA-50](Q-HA-50.md) C** (decided 2026-12-10): keepalived over IPv6 link-local on the live
  interfaces, one instance per live interface per slice and a sync group per slice, then keepalive-dmzd. What is built (R-SPLIT-4: one VRRPv2
  instance per slice on the HA link) is the step before; the Q-HA-50 rendering is not built.
- **Answer 4 (node addresses) is [Q-HA-49](Q-HA-49.md)'s question** and stays open there.
- **Answers 1, 2, 3, 5, 6 and 8 are as built** (R-SPLIT-1 to R-SPLIT-8, bed S1) and nothing done since changes them. Today's work reaches
  split-ha too and conflicts with none of them: the pinned failover files (R-HA-58), the HA log (R-HA-56), TZ in keepalived's environment and the
  failover's journal spool (R-TIME-17, Q-HA-57) are rendered for split-ha's keepalived as for a VIP pair.
- **Priority:** split-ha is not on the field plan (the first unit standalone then shared-ha, the second a VIP pair), so this blocks no field
  work. It keeps R-SPLIT honest and lets "provisional" go.

What is asked now: confirm answers 1, 2, 3, 5, 6 and 8 (or change one); 7 is settled by Q-HA-50; 4 waits for Q-HA-49.

## Decision

Owner (2026-12-06), verbatim: "If you can, write the initial split-ha mode - in this mode, we have live vips on each node in a cluster, which fail over to each other. In our current working plan, we'll be working with nodes in a local lan and using DHCP to hand out default gateways associated with one of the VIPs."

Owner (2026-12-11), verbatim, on the answers so far: "q-ha-48: 1:  agreed, 2: agreed, but we should default to preemption, 3: Is it possible
to use the physical interfaces instead of a macvlan?  This is a significant depature from the rest of our config, but it would also solve the dhcp
problem." Then, verbatim: "answer 3: for split-ha, probably an extra address on the physical nic using the nic's own mac."

So far: 1 agreed; 2 agreed, with preemption the default (the hold-down `preempt_delay` stays to be confirmed); 3 the VIP is an extra address on
the physical NIC with the NIC's own MAC, announced by gratuitous ARP, no macvlan (what is built). 5, 6 and 8 are still open; 7 is Q-HA-50's and
4 is Q-HA-49's.

The initial split-ha mode is built (spec/split-ha.md, R-SPLIT-n). The eight recommended answers above are what is built; each is provisional until the owner answers.

## Actions

- [x] spec/split-ha.md, SPLIT-HA.md updated, contract ha-state amended (slice state files).
- [ ] The owner confirms or changes the recommended answers.
- [ ] A rig proof (rig-1 with a second client).
