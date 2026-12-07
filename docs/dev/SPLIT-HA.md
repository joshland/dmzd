# split-ha: two dedicated nodes, each carrying its own addresses, each able to carry both

Architecture write-up. **The initial LAN-side mode is built** ([spec/split-ha.md](../spec/split-ha.md), R-SPLIT-1 to R-SPLIT-8; [Q-HA-48](../decision/Q-HA-48.md), owner, 2026-12-06: "If you can, write the initial split-ha mode - in this mode, we have live vips on each node in a cluster, which fail over to each other. In our current working plan, we'll be working with nodes in a local lan and using DHCP to hand out default gateways associated with one of the VIPs."). It was "not built, not scheduled" on 2026-12-03 (owner: "We don't want to implement this today, but I will eventually want to implement it"). **What is built is only the LAN-side step**: keepalived with one instance per slice, Kea handing each client its slice's VIP, per-slice source NAT and two-way conntrack sync. **Sections 3 to 5 below (the guard as elector, the WAN side with a per-slice virtual MAC, steering beyond DHCP) are still design**, and the answers to section 7 are the provisional recommendations of Q-HA-48 (section 7 says which).

Source: the owner's description of 2026-12-03, quoted where it matters. Filed under future work ([FUTURE-PLANS.md](FUTURE-PLANS.md) section 2): the owner will bring the configuration directories of the manual implementation as evidence; until then this is design from the description alone.

## 1. The four shapes

| Shape | Addresses | Who carries traffic | State |
|---|---|---|---|
| **standalone** | one node, its own addresses | the node | built |
| **vip-ha** | each node has its own address per interface, plus shared VIPs | the active node carries everything; the standby carries nothing | built (R-HA) |
| **shared-ha** | the WAN address is shared (one address, one MAC), LANs have VIPs | the active node carries everything | built (R-SW) |
| **split-ha** | every interface has a node-local address for the node's own use, and **every WAN and LAN address a client or the ISP sees is a VIP pinned to one node** | **both nodes carry traffic, each its own slice**; a failure moves the failed node's slice to the survivor | this document |

In split-ha both nodes work all the time. No address is shared by two nodes at once; every client-visible address has exactly one owner at any moment, and a failure changes the owner.

## 2. The model

```
              ISP segment (one /29)
        1.1.1.2 (VIP, slice a)   1.1.1.3 (VIP, slice b)
             |                        |
      +------+------+          +------+------+
      |   dmzd-a    |==========|   dmzd-b    |   local addresses only on the
      |  local addrs|  heartbeat/sync/       |   node's own interfaces
      +------+------+  conntrack  +------+------+
             |                        |
        10.1.1.2 (VIP, slice a)  10.1.1.3 (VIP, slice b)
              LAN segment (10.1.1.0/24)

  clients of slice a: gateway 10.1.1.2     clients of slice b: gateway 10.1.1.3
  (DHCP reservation or static)             (DHCP reservation or static)
```

- **Slice.** The set of addresses one node serves in normal operation: `a` = {WAN 1.1.1.2, LAN 10.1.1.2}, `b` = {WAN 1.1.1.3, LAN 10.1.1.3}. A slice is the unit of failover: its WAN and LAN addresses move **together** (a LAN gateway address that stays up with its WAN address gone, or the reverse, blackholes the clients).
- **Local addresses.** Each interface of a node has an address that belongs to the node alone and is up from boot, before any VIP: the node's management, heartbeat, sync and the way the peer reaches it. They are not taken from the ranges the clients use (owner: "they typically don't take anything from local address ranges"): link-local IPv6 first (Q-HA-39), or a small reserved range. No client, ISP or route ever names a local address.
- **VIP.** An address that one node has configured (and announces by ARP/ND) at a time. At boot **no node has any VIP** until it has agreed with its peer which slices it serves; a booting node never claims an address its peer is serving.
- **Recovery.** Owner: "All recovery requires the console or one of the pairs." There is no out-of-band path; a node that cannot be reached is reached through its peer (over the local addresses) or at its console. This is the existing apply-rollback and takeover discipline, with the peer as the second path.
- **Routing for the clients.** Owner: "DHCP with reservations or some static means is used to set routes for the machines which use the split-ha gateways." A client's gateway is its slice's LAN VIP.

## 3. What happens in each failure

| Event | Result |
|---|---|
| Node a dies | b adds a's WAN and LAN VIPs, announces them (gratuitous ARP; unsolicited NA for IPv6), starts SNAT for slice a's source addresses to 1.1.1.2, and injects a's replicated conntrack entries. b now carries both slices. |
| a's WAN link dies, a is up | a's slice moves to b whole, including the LAN address; a keeps its local addresses and says why (AL-HA). |
| a's LAN link dies | the slice moves whole; the WAN address moves with it (a's uplink alone would carry nothing). |
| Heartbeat lost, both nodes up | the dangerous case: both would claim both slices, and two owners of one address break the LAN. Needs several independent heartbeat paths (the local-address link, the LAN, the WAN underlay) and a rule that a node that sees **neither** the peer **nor** a witness serves **only its own slice** (never takes the other's). The lease witness (R-SW-23..33) is the tiebreak. |
| a returns | it does **not** take its slice back by itself (`preempt: false` is the default, R-HA-6). The admin moves it (`dmzctl ha failback`), after conntrack is in step; or it can be automatic with a hold-down timer. |

## 4. What the shapes already built give, and what is new

Reused:

- the guard (`haguardd`): signed link-local heartbeat, flap damping (R-HA-25), maintenance mode, the readiness verdict (R-HA-27), the shared-WAN pivots that **move addresses without VRRP** (R-SW);
- the sealed pair exchange and sync (R-HA-18, R-HA-24), the overlay `wgha0` (Q-HA-9) as the IPv6 carrier of conntrackd (R-SW-43);
- the lease witness for the tiebreak;
- the hold ruleset (R-FW-5/6/42): the hold must admit ssh from the slice's LAN range, which is why Q-FW-18 admits the LAN's configured ranges whatever they are.

New:

- **Two owners.** Today one node is active. Split-ha needs a per-slice owner, a state machine per slice (`serving`, `peer's`, `both`, `none`), and the guard's decisions per slice. keepalived cannot do this (one VRRP instance per address family, and it elects per instance; two instances per slice are possible but the pair of WAN and LAN instances must be a sync group, and keepalived 2.4.3 refuses an IPv4 VIP in an IPv6 instance, Q-HA-39). The guard is the natural elector.
- **Per-slice source NAT.** Each slice masquerades to its own WAN VIP; the survivor keeps the failed slice's SNAT address so established connections keep their source address. This is the Q-FW-15 per-zone NAT with the address named by slice.
- **Two-way conntrack sync.** Both nodes replicate to each other. Each node's external cache holds the peer's slice flows, committed on takeover. The flows of the two slices are disjoint, so a commit injects nothing the survivor already has; on failback a flush of the slice's entries on the survivor is needed (the R-HA-14 behaviour for the standby). conntrackd has no per-slice filter other than by address (`Filter`).
- **ISP-side behaviour.** The ISP segment holds both WAN VIPs on one L2. A move is an ARP change on that segment: gratuitous ARP is enough for most; a provider that pins ARP needs a **per-slice virtual MAC** that moves with the address (a macvlan on the WAN), as the shared-WAN design does for its one address.
- **Config.** A `slices` list (name, owner node, WAN address, LAN addresses) in the shared document; the node's own slice and its local addresses in the node document (Q-CFG-11). Port entries name the address by slice (`address: wan.slice-a`, Q-FW-17), not by "the VIP".
- **DHCP.** Each slice's clients are given that slice's LAN VIP as gateway (a reservation's `router` option). Kea hot-standby (R-DHCP) already serves from either node; the per-client router option is the new part. A failed node's clients keep their gateway address because that address moved.

## 5. Steering clients (the open routing question)

Owner: "If you have a means to coerce routes in bgp to cause certain addresses/blocks to use certain routers, I am open to it, but I have not discovered a way to do this."

BGP selects by **destination**; it cannot, by itself, make *source* A use router 1 and *source* B use router 2. What can be done, from least to most machinery:

1. **Static or DHCP gateway per client** (the baseline above): the choice is made at the client. Predictable, no protocol. A failure changes the owner of the address, not the client's choice.
2. **DHCP option 121 (classless static routes)**, and for IPv6 router preference and Route Information (RFC 4191): per-destination steering at the client, from the same DHCP reservation: "10.0.0.0/8 via 10.1.1.2, default via 10.1.1.3".
3. **Destination split by BGP**, when the other side of the segment is a router running BGP: each node announces the destination prefixes it should carry (for example one announces 0.0.0.0/1, the other 128.0.0.0/1, both announce a default at a worse preference), and withdraws on failure, so the failed node's half falls to the survivor's default. This splits by **destination address space**, not by client; useful for return traffic and for sites behind the router, not for "these clients through this node".
4. **Source steering in the upstream router**: policy-based routing on the router, or **BGP Flowspec** (RFC 8955/8956, source-prefix match with a redirect to a next hop). BIRD 2 speaks flowspec, but the router that acts on it must support it; commonly an enterprise or carrier feature, rarely a home or small-office one.
5. **ICMP redirects** from a node to point a host at the other gateway for a destination: legal, fragile, off by default on dmzd (the firewall's input rules do not send them), and not a basis for a design.

The honest answer: for "these hosts through this node" the mechanism is the client's gateway (1 and 2), and BGP is the tool for destination-based splits (3) and for announcing both slices' networks to the rest of the site. Flowspec (4) is the only protocol answer to source steering and depends on the neighbour.

## 6. Where it meets the decisions in flight

- **Q-HA-39** (decided 2026-12-03: A now, B the direction, keepalived eventually eliminated; C a future state once nothing depends on IPv4; unnumbered means ND/RFC 8950 style, not no IPv4 address; DHCP relay is a named compatibility gap) (IPv6 control plane, the guard elects, keepalived leaves the VIP pair). Split-ha is the case that needs B: with per-slice owners keepalived is the wrong elector. The all-VIP model of Q-HA-39 option C is a different thing: every address a VIP, no node-only address. Split-ha keeps node-local addresses (for operating the nodes, never for clients), so it is not C.
- **Q-FW-17** (ports bound to addresses): `address:` needs a slice form.
- **Q-FW-18** (hold ssh sources): the slice's LAN range is a configured LAN range, so it is already admitted.
- **Q-CFG-11** (node.yml, dmzd.yml): the node document holds the local addresses and the node's own slice; the shared document holds all slices.
- **Q-FW-15** (per-zone NAT): the SNAT address under HA is the slice's.

**The endpoint.** A per-node management and services address outside routing ([Q-NET-9](../decision/Q-NET-9.md), the owner's idea of 2026-12-03) is the natural way to reach and monitor each node as itself while the VIPs move: Prometheus scrapes it, the peer and the admin reach it when a slice has moved, and it can carry an extra heartbeat path independent of the data plane.

## 7. Questions for the owner (answered provisionally by Q-HA-48, 2026-12-06; built so, to be confirmed)

Recommended answers, built: **1** a slice is one VIP per LAN zone plus an optional WAN VIP, owned by one node (two nodes, two or more slices); **2** failback is manual by default (`ha.preempt: false`), automatic after a 300 s hold-down with `ha.preempt: true`; **3** gratuitous ARP only; **4** unchanged (each node keeps its own address per interface); **5** its own mode, `ha.mode: split`, refused beside the shared WAN; **6** the proof is the local bed (`tests/vm/flow.py S1`), then rig-1 with a second client. Clients are assigned by pool range, by reservation, or both (R-SPLIT-3). The elector is keepalived, one VRRP instance per slice (Q-HA-39 "A now"; the guard electing, B, is still the direction). The questions as first asked:

1. Is a slice exactly {one WAN VIP, the LAN VIPs}, or can a node serve several slices (three or more nodes, later)?
2. Failback: manual by default, or automatic after a hold-down?
3. Virtual MAC per WAN VIP from the start, or gratuitous ARP only until a provider needs it?
4. Local addresses: IPv6 link-local only, or a reserved IPv4 range as well, for the WAN segment where an ISP's router may filter link-local?
5. Is the two-owner guard its own mode (`ha.mode: split`) or an extension of the shared-WAN pivots?
6. The proof: which rig? rig-1 (hosta, hostb, cli1) has the two nodes and a client; split-ha needs a second client on the LAN and an ISP stand-in on the WAN segment (rig-sa has sa-isp).

## 8. A first step that is safe to take now

Superseded: the first step was taken, on the LAN side (R-SPLIT). What follows is the 2026-12-03 caution, which still holds for the WAN side. None in the code then. Two things to keep true while the other work goes ahead: the guard's decisions stay free of an "only one active" assumption where it is cheap (state per address group rather than per node), and no new requirement says "the standby carries no traffic".
