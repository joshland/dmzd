---
id: Q-DHCP-4
title: "K2 (DNAT of the VIP) does not work with Kea's raw sockets: what now?"
status: decided
raised: 2026-11-16
decided: 2026-11-16
decider: owner
blocks: []
spec: [docs/spec/dhcp.md R-DHCP-10, docs/spec/firewall.md]
related: [Q-DHCP-3, Q-HA-14]
superseded_by:
---

# Q-DHCP-4: K2 (DNAT of the VIP) does not work with Kea's raw sockets: what now?

## Question

Q-DHCP-3 (owner, 2026-11-15) chose K2 for the next cycle: "an input-path firewall rule redirects udp dport 67 sent to the HA VIP onto the node's own address ... No Kea change". Before building it, the idea was tried on the dev box with real programs. **The idea as written does not work with the Kea configuration dmzd renders, and the variant that does work has costs.** Which way should it go?

## Evidence (reproducible: `tests/experiments/k2/run.sh SOCKET SERVER [K2]`, about 15 s a run, no root, no rig)

Real `kea-dhcp4` 3.2.1 on the node, real `dhcp-helper` as the relay, a client behind the relay, an iptables DNAT standing in for the nft rule (`nft_nat` cannot be loaded in an unprivileged namespace here; `xt_nat` can; the mechanism is the same). The VIP is added **after** Kea started, as keepalived does.

| Kea socket | relay points at | DNAT | Result |
|---|---|---|---|
| raw (what dmzd renders) | the node's address | no | OFFER (the K9 baseline) |
| raw | the VIP | no | **nothing**: reproduces rig run 375 |
| raw | the VIP | **yes** | **nothing**: the DNAT fires (counter 1) but Kea never answers |
| udp | the VIP | yes | OFFER, but the reply to the relay comes **from the node's address**, not the VIP |

Why: Kea's raw socket is an `AF_PACKET` socket, which sees the frame before netfilter rewrites it (the destination is still the VIP, which Kea does not own). A `udp` socket sits behind netfilter and sees the rewritten packet. And Kea answers to `giaddr`, not to the address the packet came from, so the conntrack entry of the DNAT does not match the reply and the source is not turned back into the VIP (`dhcp-helper` accepted that reply; a stricter relay may not).

A second finding, **not conclusive** (one toy client in a namespace): with `dhcp-socket-type: udp` Kea did not answer a *direct* broadcast DISCOVER at all in the same environment. Raw sockets exist so that clients without an address are served; changing the socket type for every zone could break them. Only a rig run with real clients can tell.

## Raw against udp: measured (owner asked 2026-11-16: "if the performance is identical, we should always use UDP")

`tests/experiments/k2-perf/run.sh SOCKET MODE RATE COUNT` (Kea 3.2.1, 4 threads, memfile, no root, no rig; perfdhcp for relayed, `kea-dupes/storm.py` for direct):

| Clients | raw | udp |
|---|---|---|
| relayed (dhcp-helper), 500/s | 499.8 DORA/s, avg 0.25 ms, max 0.9 ms | 499.8 DORA/s, avg 0.24 ms, max 1.3 ms |
| relayed, 2000/s (16000 clients) | 1999.4 DORA/s, avg 0.24 ms, 1 drop | 1999.5 DORA/s, avg 0.23 ms, 1 drop |
| direct (no address, broadcast), 300/s | 1500 of 1500 acked | **0 of 1500**: Kea never answered |

So performance is the same for relayed clients, and udp cannot serve directly connected clients at all: a DISCOVER broadcast from 0.0.0.0 is not delivered to Kea's udp socket (bound to the interface address) and a reply could not reach a client that has no address yet without L2 delivery. That is why Kea defaults to raw sockets: a raw (AF_PACKET) socket receives the broadcast and answers by hardware address. The cost is that it sees packets before netfilter (the DNAT of K2 never applies, the input rules cannot drop them). Not measured: a CPU difference (identical within noise at 2000/s). "Always udp" is therefore right only when every client is relayed; the rendered config does not know that, so udp would need an explicit per-LAN choice (relay only) and keeps the reply-source problem of option A.

## Options

- **A: K3 as built, and no K2.** Relays point at both nodes' own addresses (what K9 proves); `ip_nonlocal_bind` stays for the other services (decided 2026-11-16). Nothing changes in the product; R-DHCP-10 keeps its sentence about the VIP. The cost: a relay that can name one server only must be given one node's address.
- **B: K2 with `dhcp-socket-type: udp` on HA pairs only.** Builds the DNAT rule and the Kea setting. Needs a rig proof that direct clients (DHCP broadcast, renewals, a client with no address) are still served, and the reply-source caveat accepted. The cost: a change to the Kea golden of every HA example and a risk to direct clients.
- **C: Kea keeps raw sockets and listens on the VIP when it is present (K1: `re-detect` and a reconfigure on a role change).** No process restart, but the sockets reopen on every change and the hook must run each time. Not tested.
- **D: both, per zone: a key such as `lan[].dhcp.relay_via_vip: true` that turns B on for that zone only.** Direct clients keep raw sockets everywhere else.

## Recommendation

**A now**, and keep B as an opt-in (D) only if the owner has a relay that can name one server. The local result shows K2 is not a free change, and the rig is the only place that can say whether direct clients survive `udp` sockets.

## Decision

Option A, built as in the recommendation. Owner, 2026-11-16, asked "Can we use the raw socket for local clients and the UDP for relay at the same time?" (no: `dhcp-socket-type` is one global setting, and a second Kea would need its own lease store) and then answered: "Use 3 - we must answer consistently.  We'll just let peopel know that's required." (3 = keep raw sockets and the relay pointed at the node address, no K2).
K2 is not built; Q-DHCP-3's K2 decision is superseded.

## Actions

- [x] Owner picks A, B, C or D: A.
- [x] Update Q-DHCP-3 (K2 not built, with this record as the reason) and NEXT-RELEASE section 2.
- [ ] Not applicable (B, C, D not chosen): spec R-DHCP-10 and R-FW, a named test, the goldens by the golden-change rules, and rig blocks for direct clients and a role change in a relayed storm.
