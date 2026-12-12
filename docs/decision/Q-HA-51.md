---
id: Q-HA-51
title: "split-ha's keepalived bridge elects on the live interfaces with VRRPv3, which has no authentication: what keeps a LAN host from forging adverts?"
status: decided
raised: 2026-12-10
decided: 2026-12-11
decider: owner
blocks: [R-SPLIT-10]
spec: [docs/spec/split-ha.md, docs/spec/ha-elector.md]
related: [Q-HA-50, Q-HA-39]
superseded_by:
kind:
---

# Q-HA-51: split-ha's keepalived bridge elects on the live interfaces with VRRPv3, which has no authentication: what keeps a LAN host from forging adverts?

Decision: D: split-ha elects with keepalive-dmzd (signed frames, R-ELECT-21) and never runs keepalived on the live interfaces.

## Question

Q-HA-50 (C) puts split-ha's election on keepalived over IPv6 link-local, on the live interfaces (owner: "Keepalived need to operate on the live
interfaces"). VRRP over IPv6 is VRRPv3, and VRRPv3 has no authentication: keepalived accepts an advert whose source is the configured peer
(`vrrp_check_unicast_src`), and nothing else proves who sent it. On the LAN every client is on the segment. How is the election protected
until keepalive-dmzd (whose frames are HMAC-signed, R-ELECT-21) replaces keepalived?

## Context

- **Today** split-ha elects over the dedicated HA link (VRRPv2, `auth_pass`, a link nothing else is on, R-HA-4). Nothing on the LAN sees or can
  reach the election.
- **The attack** on the bridge: a LAN host sends VRRPv3 adverts with the peer's link-local source address (`fe80::` addresses are on-link and the
  rendered ones are fixed and known), priority 255, for a slice's VRID. Each node then sees a "higher" router and goes BACKUP: nobody holds the
  slice's VIPs, an outage for as long as the forged adverts continue. It cannot take the VIPs itself (it does not answer for them), and it does
  not reach the WAN side from the LAN unless the WAN segment is open to it. The same holds on the WAN segment for whatever else is on it.
- **What the firewall can check.** The source address (forgeable on-link), the hop limit (255 for any on-link sender, forgeable), the interface,
  and the source MAC (`ether saddr`): the peer's MAC on each live interface is fixed and known to the pair (each node's node.yml matches its NICs
  by MAC). A host on a switched LAN that forges the peer's MAC as well makes the switch flap the port the MAC is learned on, which breaks the
  peer's own traffic and is visible, but it is not prevented.
- **The bed tried it** (tests/keepalived6/bed.sh, tests/keepalived6/forge.py, 2026-12-10). A host on the LAN sends raw frames: VRRPv3
  adverts, priority 255, each node's peer link-local as the source, to each node's MAC. Within 5 s neither node holds the IPv4 VIP ("Master
  received advert from fe80::b with higher priority 255, ours 150"), and it comes back when the forgery stops. With option B's rule on each
  node (`iifname lan0 meta l4proto 112 ether saddr != <peer MAC> drop`) the same forgery changes nothing: 26 frames dropped, the VIP stays,
  and the pair still elects.

## Options

- **A. Accept, with the source address and interface pinned** in nft (only the peer's link-local may send VRRP on a live interface) and a
  counter plus an alert for VRRP from any other source. A LAN host can still forge the address and cause an outage; the alert says so.
- **B. A, and the peer's MAC pinned too** (`ether saddr` of the peer's live interface in the VRRP accept rule; the pairing exchanges the MACs).
  A forger must also take over the peer's MAC on the switch. Cost: the MACs travel in the pair's sync, and a replaced NIC needs a re-pair
  (the same as its node.yml today).
- **C. Keep the election on the HA link** (VRRP over IPv6 link-local on the HA link, VRRPv3) and only track the live interfaces' carrier and
  the WAN check, as now. Nothing on the LAN sees the election; a partition of a live segment that keeps carrier is not seen (today's gap).
- **D. Bring keepalive-dmzd forward for split-ha** (signed frames on the live interfaces, R-ELECT-21) and skip keepalived on the live
  interfaces altogether.

## Recommendation

B for the bridge, with A's alert (a forged advert is then both harder and visible), and D as the end state Q-HA-50 already plans. If the LAN
is not trusted at all for the bridge period, C.

## Review (2026-12-11)

Owner asked whether the question is still valid and useful. Still valid while the keepalived bridge on the live interfaces (Q-HA-50 C, step 2)
is planned, and what was done since makes B cheaper:

- **B's MAC pin now has a precedent:** [Q-HA-54](Q-HA-54.md) (decided 2026-12-11) pins the peer for keepalive-dmzd's heartbeat and alerts on a
  bad MAC from it. B's `ether saddr` rule and its alert are the same idea for keepalived's adverts on the live interfaces.
- **D (keepalive-dmzd on the live interfaces) is still far:** the elector is a library and a lab daemon (internal/ha/elector, tests/elector/labd);
  R-ELECT has one requirement built and 26 planned. The bridge period is long enough to need an answer.
- **Nothing is built on the live interfaces yet** (the split-ha rendering of Q-HA-50 step 2 waits on this record), so the answer costs no rework.
- **Priority:** split-ha is not on the field plan; this blocks only R-SPLIT-10's keepalived rendering.

Recommendation unchanged: B with A's alert for the bridge, D as the end state. C only if the LAN is not trusted at all for the bridge period, at
the cost of the owner's "Keepalived need to operate on the live interfaces" (Q-HA-50).

## Decision

Owner (2026-12-11), verbatim: "I think that all split-ha depends upon keepalive-dmzd.  I think that we fully build split-ha around that.  Does this change the 3 open questions?" Then, verbatim: "yes, q-ha-51 is decided as D.  Split-ha requires keepalive-dmzd"

D. Split-ha requires keepalive-dmzd: its election frames are HMAC-signed with the pair's sync key and replay-protected (R-ELECT-21), so a LAN
host cannot forge an advert; the keepalived bridge on the live interfaces (Q-HA-50 step 2) is not built for split-ha, so options A to C fall
away. The peer-MAC pin and its alert of Q-HA-54 still apply to the heartbeat as a second layer.

## Actions

- [x] The owner's choice: D.
- [x] split-ha.md R-SPLIT-11 (planned): split-ha elects with keepalive-dmzd; R-SPLIT-4's keepalived over the HA link is the stopgap until then.
