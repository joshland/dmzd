---
id: Q-HA-50
title: "split-ha with an IPv6 link-local control plane for the IPv4 VIPs: keepalive-dmzd built in-house, keepalived in IPv6 mode as a bridge, or both"
status: decided
raised: 2026-12-10
decided: 2026-12-10
decider: owner
blocks: [R-SPLIT-10, R-ELECT-2]
spec: [docs/spec/split-ha.md, docs/spec/ha-elector.md]
related: [Q-HA-39, Q-HA-43, Q-HA-48, Q-HA-49]
superseded_by:
kind:
---

# Q-HA-50: split-ha with an IPv6 link-local control plane for the IPv4 VIPs: keepalive-dmzd built in-house, keepalived in IPv6 mode as a bridge, or both

Decision: C: review keepalived, bridge split-ha with keepalived over IPv6 link-local on the live interfaces, then keepalive-dmzd; conntrackd and Kea stay on the WireGuard link.

## Question

Owner (2026-12-10), verbatim: "I think that split-ha is going to require us to re-implement all of the features of keepalived so that we can purley use ipv6ll to handle the address management. In order to acheive the goals, we need to ipv6 to handle the ipv4 VIPmanagement.  We can do it with internal development or with reviewing the keepalived"

How does split-ha get an election and address management that talk only IPv6 link-local between the nodes while they move IPv4 VIPs: by building the native elector, by running keepalived in its IPv6 mode until then, or both in order?

## Context

- **The direction exists.** Q-HA-39 option B (2026-12-03: "we will eventually eliminate keepalived"; "support using ipv6 between nodes for ipv4 and ipv6") and Q-HA-43 (2026-12-04: the failover path runs in-process and in the kernel, no started tools) are decided. [docs/spec/ha-elector.md](../spec/ha-elector.md) specifies keepalive-dmzd: IPv6-only control on the signed link-local heartbeat (R-ELECT-2), keepalived's functions mapped one by one (section 2, R-ELECT-4), phases 0 (shadow) to 6, and the open points of section 12. One requirement is built (R-ELECT-27, the takeover burst, in the elector lab); the rest are planned.
- **split-ha today** runs one keepalived VRRP instance per slice over IPv4 (R-SPLIT-4). R-SPLIT-10 leaves "the two-owner guard as elector" to the next step, and Q-HA-49 asks whether node addresses become non-routed; an IPv6 control plane is what lets a node need no routable IPv4 address of its own for HA.
- **keepalived can already run this shape on paper.** keepalived 2.4.3 (`keepalived -t`, 2026-12-10) accepts an instance with `native_ipv6`, a `fe80::` `unicast_peer`, one IPv6 link-local VIP (it refuses an instance with no VIP of its own family) and the IPv4 VIPs in `virtual_ipaddress_excluded`. Not verified: that it sends gratuitous ARP for the excluded IPv4 VIPs on takeover, its behaviour with a link-local peer on several interfaces, and failover times against R-HA-5's.
- **keepalived is not the only IPv4 user between the nodes.** conntrackd's sync and Kea's HA peers use the HA link's IPv4 addresses today; the guard's heartbeat is already IPv6 link-local. "Purely IPv6 link-local" also needs conntrackd's IPv6 transport and Kea HA over a link-local URL, both to be verified.
- **Reviewing keepalived.** keepalived is GPL-2.0-or-later and written in C; dmzd is GPL-2.0-only Go. Reading its source to pin down behaviour (advert and gratuitous ARP timing, address add and remove order, startup, FAULT, split-brain handling, what happens to excluded addresses) is the way to make R-ELECT-4 ("no behaviour lost silently") checkable. Porting its code is neither needed nor proposed.

## Options

- **A. In-house only.** Build keepalive-dmzd along ha-elector.md's phases and make it split-ha's elector (R-SPLIT-10); keepalived stays only as the interop fallback (R-ELECT-23). Cost: the longest path before split-ha's control plane is IPv6; nothing to throw away.
- **B. keepalived in IPv6 mode as split-ha's elector, now.** Render each slice's instance with `native_ipv6`, link-local unicast peers, a link-local VIP and the IPv4 VIPs as excluded addresses; prove it on the KVM bed. Cost: a renderer change and goldens for split-ha, a bed proof; keepalived's fork-and-exec notify chain stays on the failover path (against Q-HA-43) until A replaces it.
- **C. Both, in order (recommended).** (1) A bounded keepalived source review: a parity checklist with file and function citations, added to ha-elector.md section 2, every row a requirement or an open point. (2) B on the KVM bed; if its runtime holds (gratuitous ARP for the excluded VIPs, failover time), it is split-ha's control plane until (3). (3) keepalive-dmzd from phase 0 (shadow, compared against B's keepalived), then the phases as written; it replaces B for split-ha first.

## Recommendation

C. The review makes the in-house elector's parity claim testable, B gives split-ha an IPv6 control plane in weeks rather than after phase 5, and B's keepalived is the reference that shadow mode compares against. Answer also: whether conntrackd and Kea HA must move to IPv6 link-local in the same step, or may keep the HA link's IPv4 addresses for now.

## Decision

The owner, 2026-12-10, verbatim: "ok keep the rigs running, and let's start on the keepalive validation. I think that using ip6 reduces our failover modes and overall complexity. q-ha-50: it sounds like C, both in order is the option.  Ideally, conntrackd and kEa would use Ip6 as well, but since they're using a wg tunnel, it doesn't matter as much.  Keepalived need to operate on the live interfaces."

What it means:

1. **C, in order:** the keepalived review (a parity checklist in docs/spec/ha-elector.md section 2), keepalived in IPv6 mode as split-ha's elector once the KVM bed proves it, then keepalive-dmzd from phase 0, compared against that keepalived.
2. **On the live interfaces:** the IPv6 VRRP instances run on the interfaces that carry the VIPs (the LAN and WAN devices), not only on the HA link, so a partition of the segment a VIP lives on is seen by the election itself (the R-ELECT-17 property).
3. **conntrackd and Kea HA keep their current transport,** the WireGuard HA link (wgha0): IPv6 for them is desirable, not required in this step.

## Amended (2026-12-11)

Owner, verbatim: "I think that all split-ha depends upon keepalive-dmzd.  I think that we fully build split-ha around that.  Does this change the 3 open questions?" Then: "yes, q-ha-51 is decided as D.  Split-ha requires keepalive-dmzd"

For split-ha, step 2 (keepalived in IPv6 mode on the live interfaces) is **not built**: split-ha elects with keepalive-dmzd (step 3), and
[Q-HA-51](Q-HA-51.md) is decided D. The keepalived review and tests/keepalived6/ stay as the parity reference keepalive-dmzd is compared
against; IPv6 link-local on the live interfaces and the R-ELECT-17 segment property are kept, now as keepalive-dmzd's.

## Actions

- [x] The owner's choice: C; conntrackd and Kea stay on the WireGuard HA link.
- [x] Step 2, first proof (2026-12-10, tests/keepalived6/bed.sh, keepalived 2.4.3 in network namespaces): two nodes whose LAN interface has no IPv4
  address, only a fixed `fe80::`, run one VRRPv3 instance each on that live interface (`native_ipv6`, link-local unicast peer, a link-local VIP,
  `10.30.0.1/24` in `virtual_ipaddress_excluded`). The MASTER holds the IPv4 VIP; keepalived sends gratuitous ARP for the excluded IPv4 VIP (five
  per takeover) and unsolicited NA for the link-local VIP; a LAN client's neighbour entry follows each takeover without asking. Takeover times: a
  clean stop 0.64 s (priority 0), carrier loss on the live interface 3.62 s (the old MASTER goes FAULT), SIGKILL of both keepalived processes
  3.46 s (the master-down interval). After a SIGKILL the old node keeps the IPv4 VIP: two nodes hold it until its keepalived starts again (the
  case R-ELECT-13's address lifetime is for; under the bridge it needs keepalived's restart by systemd).
- [x] Step 2, split-ha's shape (2026-12-10, tests/keepalived6/slices.sh): a slice per node, each slice a LAN and a WAN VIP; every live interface runs
  its own IPv6 instance per slice and a slice's two instances are one `vrrp_sync_group`. Each node holds its own slice; a stopped node's slice
  moves to the other; carrier loss on one node's WAN moves that node's whole slice (its LAN VIP too) and leaves the other slice; the owner takes
  it back.
- [ ] Step 2, still to prove: conntrackd and Kea on the WireGuard link beside it, then the KVM bed (tests/vm) with dmzd's own rendering; then
  R-SPLIT requirements and the renderer.
- [ ] If A or C: the keepalived review checklist in docs/spec/ha-elector.md section 2.
