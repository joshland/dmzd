---
id: Q-HA-44
title: "The standby default route forwards client traffic between the two nodes at a takeover: a loop that leaves NAT-less conntrack entries"
status: decided
raised: 2026-12-04
decided: 2026-12-04
decider: owner
blocks: []
spec: [spec/shared-wan.md, spec/ha.md, spec/firewall.md]
related: [Q-HA-4, Q-HA-42, Q-HA-43, R-SW-35, R-NAT-8, R-NAT-9, report-84]
superseded_by:
---

# Q-HA-44: The standby default route loops client traffic between the nodes

Decision: Option A (the standby route only for the node's own traffic), built and tested together with B (a silent transit drop while the node is not the WAN holder).

## Question

Why does a UDP flow lose its NAT mapping (or stay dead) at a shared-WAN takeover, and what stops it? Owner (2026-12-04), verbatim: "I want to know why this is happening, and what we can do to stop it from happening. I don't think that anyone else is doing shared-ha. It is likely that the kernel will not do the things that we want by nature because this is unusual ... My goal is to find a graceful way to deal with this, avoid false/fake connections, and gracefully failover. Even if that means we have to have both addresses live on the public interface before we run a real final conntrack sync. As long as we don't emit any packets, the switch won't confuse it. If you have better suggestion, I am open to them".

## Evidence

- failover7 (nat snapshots, conntrack events on both nodes): the probe flow gets an entry with no NAT (reply destination = the LAN source) on d0 at 30.9857 and on d1 at 30.9868, 1 ms apart; nat-heal deletes it on d1 at 32.90 and the flow recovers at once (the 2.06 s outage ends at the heal, not when the WAN is up). The masquerade rule, `@lan_nets` and the real ruleset are in place on the standby; nothing is missing there.
- failover8 (`lan0` pcaps on both nodes, 01:18:50 UTC): the client's frames go to d0's LAN MAC (the VIP lives on the node's own MAC). When d0 drops the VIP it ARPs for 10.76.2.5 (0.19 s); at 0.770 d1 takes the VIP and sends its gratuitous ARPs; d0's queued client packets are then forwarded to d1 (src d0 MAC, dst d1 MAC) and d1 forwards them straight back to d0. The two nodes pass the same packets to each other until the TTL runs out: 15 packets per TTL value from 62 down to 1, both directions, in about 3 ms.
- Cause of the loop: R-SW-35 gives each standby `default via <VIP> dev lan0 metric 2000` (see the comment in `internal/render/sharedwan.go`: "its own DNS, NTP, package and alert traffic leaves through the active node"). The route applies to **forwarded** packets too. d0 (just demoted) has it with the VIP not yet resolved; d1 (just promoted) still has it until the MASTER pivot removes it, and its neighbour entry for 10.76.2.5 still holds d0's MAC.
- Consequence: every looped packet is forwarded out of `lan0`, not `wan0`, so the masquerade rule (`oifname "wan0"`) does not apply, conntrack confirms an entry without NAT on both nodes, and a stream refreshes it for ever. Entries committed from the peer then fail with `File exists` (42 and 57 entries in two takeovers), nat-heal deletes the bad ones, and the flow is rebuilt by its next packet, with whatever source port masquerade then picks (37078 became 19796 in failover5).

## Options

- A. **The standby route only for the node's own traffic.** Put it in its own table (`table 2000`) with a policy rule `iif lo lookup 2000`, so a locally generated packet takes it and a forwarded one never does. Transit traffic on a node without a WAN then has no route and is dropped before conntrack confirms it: no entry, no loop.
- B. **A silent drop for transit with no WAN**: `iifname lan oifname lan` with a public destination, dropped in `forward` while this node is not the WAN holder (a flag the notify scripts set and clear). It avoids the ICMP unreachable that "no route" sends to the client, which a connected UDP socket (irtt) may count as an error.
- C. **A and B together**, plus the order at the MASTER pivot: delete the NAT-less entries (nat-heal) before the conntrackd commit as well as after, so the synced entries go in with their original mapping.
- D. **Both nodes with the WAN address up and silent** (the owner's idea). It is not needed: the commit injects entries and their NAT tuples without the address, and the drop of B already keeps the standby silent. It also risks emitting with the shared MAC and a switch that flaps it.

## Recommendation

C. A is the root cause fix and is a kernel rule set once (no tool at takeover time, Q-HA-43); B keeps the client from seeing an ICMP error; the heal before the commit removes the one case left (an entry a loop made before the fix was active). Tests: a render test that the standby route is never in the main table and the rule is `iif lo`; a KVM-bed or rig check that a UDP flow keeps its source port across a takeover and a failback (failover8 shows the loop as a count of frames between the nodes: the check is zero).

## Decision

Owner (2026-12-04), verbatim: "q-ha-44: A might actually fix everything. We should test A & B together."

A is built, B is built beside it and the two are tested together, so the rig shows whether A alone is enough (the check is zero frames between the nodes and a UDP flow that keeps its source port); C's heal before the commit stays a candidate until that run says it is still needed. The same rig evidence: the VRRP-MASTER heal fired on rig-1 (VIP-HA, which has no standby route) as well as on rig-sa, 96 hours of Loki, so the loop is not the only way an entry without NAT is made. **Correction (2026-12-05):** the rig-1 heals of that period were not LAN clients' flows to the internet: they were the entry phase I1 injects on purpose, DHCP broadcasts (before the `forwardable` filter) and cross-rig flows through the site tunnel, which are without NAT on purpose and were deleted because the heal runs before the tunnel routes are back ([report-99](../../bug_reports/report-99.md)). The loop of this record remains the only mechanism found for a client's internet flow.

## Actions

- [x] Owner answers: A, tested with B (2026-12-04).
- [x] Spec: R-SW-35 amended and R-SW-48 added (the route for the node's own traffic in table 2000, a silent blackhole in table 2001 for transit); goldens `wan.sh` and `notify.sh` through `make golden-update` in a scratch worktree (the owner cherry-picks); GOLDEN-CHANGES and DEVIATIONS rows. Built as A with B, see the commit.
- [ ] Test first, named by requirement; rig suite check for the UDP flow across a takeover. (partly: rig run 1259 (rig-sa, phase I1) carried a UDP keepalive through a failover and a takeback with no entry without NAT; the source port and the frames between the nodes are not yet checked)
