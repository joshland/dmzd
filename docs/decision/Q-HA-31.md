---
id: Q-HA-31
title: "May a shared-WAN pair send a signed Layer-2 heartbeat between its underlays on the WAN segment"
status: decided
raised: 2026-11-25
decided:
decider: owner
blocks: []
spec: [docs/spec/shared-wan.md, docs/spec/shared-wan-lease.md, docs/contracts/ha-lease.md]
related: [Q-HA-9, Q-NET-6]
superseded_by:
---

# Q-HA-31: May a shared-WAN pair send a signed Layer-2 heartbeat between its underlays on the WAN segment

## Question

The owner, 2026-11-25: "I am also wondering if we should make a Zig-based Layer-2 only service that can operate on the WAN link for the shared HA.
It depends upon the exact mechanics of how Shared-ha operates and how failover happens. A small packet every 100ms that is intended for the peer
over shared-ha wan would probably be ideal to help with evidence of operation." Should a shared-WAN pair do this, and in what shape? It reverses
R-SW-2 ("No VRRP, multicast or other HA signalling shall ever be sent on the WAN") and R-SW-3 (the standby sends nothing on the WAN).

## Context

**How a shared-WAN pair decides today** (shared-wan.md 11.4): the guard on each node ticks every 1 s and ranks the peer by evidence: `active` or
`up` from the HA link (the peer guard's signed `/state`, or an ICMP echo), `link_down` from a LAN ping or any link-local heartbeat path (R-SW-36:
signed UDP 7946 on IPv6 link-local, 1 s, a path is up while a frame arrived within 3 s), `dead` when nothing answers. VRRP (unicast, HA link only,
`advert_int 1`, `nopreempt`) moves the role; the hold file keeps a node in FAULT while the guard says so. The WAN itself carries nothing of this:
only the active node has the shared device (macvlan, the shared MAC); the standby's underlay is up with no address, no IPv6, no LLDP.

**What the WAN carries no evidence of.** (1) Whether the standby's underlay reaches the same segment as the active node: a dead switch port or a
wrong VLAN with carrier up is found only after a pivot, when DHCP fails. (2) A third liveness path: with the HA link and the LAN both broken, each
node sees the peer `dead` and both take the WAN with the same MAC, the worst failure a shared WAN has.

**Why R-SW-2 forbids it.** The segment belongs to the ISP's equipment. A frame from the standby carries the underlay's own MAC (never the shared
one: a switch would move the shared MAC to the standby's port and black-hole the active node). A broadcast, or a unicast frame before a switch has
learned the peer, is flooded to the modem port. Many cable modems and ONTs learn CPE MACs up to a small limit (often 1) or run port security: a
second MAC can lock out the shared MAC and take the WAN down. When the nodes plug straight into a modem's LAN ports, the modem is the switch. The
segment is also hostile: a frame not signed with the pair key must count for nothing, or anyone on it could hold a survivor dark (the
`link_down` phase has no time bound).

**Zig or Go.** Zig is in the tree for one reason: `kea-leaselink` is forked by Kea per lease event, so process start time matters (Q-DNS-10).
A heartbeat is a long-running sender and receiver whose only consumer is the Go guard: a separate service needs IPC to the guard, a second
implementation of the ha-lease frame signing and replay rules (`internal/ha/ll`), a second key reader, and a toolchain Debian does not package
(docs/dev/DEPS.md). Go opens an `AF_PACKET` socket with the standard library `syscall` package; a 100 ms timer is not a GC problem.

**100 ms.** The guard decides once a second and VRRP adverts once a second, so frames every 100 ms do not move a failover faster unless the
decision loop changes too; at about 10 frames of 100 bytes a second the load is nothing.

## Options

- A: no. R-SW-2 and R-SW-3 stay; evidence stays on the HA link, the LAN and the link-local paths. Cost: neither gap above is closed.
- B: an opt-in WAN path (`ha.wan.heartbeat: true`, off by default) in the guard, in Go: raw Ethernet on the underlay, ethertype 0x88B5 (IEEE local
  experimental), **unicast only** to the peer's underlay MAC learned over the HA link (never broadcast, never the shared MAC), signed and
  replay-checked as the ha-lease frames, 1 s by default (100 ms allowed). It counts like a link-local path (alive, never `up`, R-SW-9 holds), is
  reported in `dmzctl ha status`, and gives the standby a "WAN segment reached" readiness bit. Cost: the underlay's MAC becomes visible to the
  segment; an ISP with a one-MAC limit can lose service, so it stays off unless the owner's segment has its own switch.
- C: B as a readiness probe only: a burst of a few frames before a takeover or takeback, no steady traffic. Cost: closes gap (1) only.
- D: a separate Zig service carrying B. Cost: everything under *Zig or Go* above, for no gain at run time.

## Recommendation

B, opt-in and off by default, built in Go inside the guard, after M3 (bring-up freeze): it closes both gaps where the segment allows a second MAC,
and changes nothing for a pair that does not turn it on. Rig proof on rig-sa, where sa-isp plays the ISP: the frames reach the peer, sa-isp's side
of the segment sees only the learned unicast flow, a forged or replayed frame is dropped, and a broken HA link plus LAN no longer gives two active
nodes.

## Decision

Owner (2026-12-02), verbatim (one message answering six records): "q-ha-31: option B."

Option B: an opt-in, off-by-default signed unicast raw-Ethernet WAN heartbeat in the Go guard.

## Actions

- [ ] Spec: R-SW-2 and R-SW-3 gain the exception; a new requirement for the WAN path; the frame in docs/contracts/ha-lease.md.
- [ ] Build in `internal/ha/ll` (a raw Ethernet path) with tests; firewall: nothing (nftables does not see a non-IP ethertype).
- [ ] Rig proof on rig-sa (above).
