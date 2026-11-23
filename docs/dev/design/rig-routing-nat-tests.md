# Rig tests for routing (BIRD), inbound NAT and SNAT: feature plan

Status: **plan; implementation deferred** (owner, 2026-11-11: "we can continue to defer this, but with clear feature plans from this"). Nothing here is dispatched, and
it is not part of docs/ci/RIG-CAMPAIGN-2026-11.md until the owner adds a stage. The bird WAN (R-BGP-9) stays open and is not the first step ([bird-routing.md](bird-routing.md) lists the
routing gaps this work would close).

## Principle

The `cli*` nodes are Linux boxes: they can create **isolated network namespaces** to stand in for remote networks, run **bird** as a router in them, and run small
**test services**. One cli node can then play several things at once (a LAN client, a remote site, an "internet" host) without new hardware.

## Layer 0: the harness (do this first; everything else stands on it)

| Piece | What | Why |
|---|---|---|
| Namespace builder | `tests/rig/` helper that creates named namespaces on a cli node with veth pairs, addresses and routes from a small spec, and removes them (idempotent, one cleanup path) | the remote networks (`site-a`, `internet`, a second LAN) |
| Connectivity baseline | before any scenario: every namespace pings the DUT's address on its side, the DUT pings back, and the expected-allowed flows work (the rules that "generally work") | a scenario failure then means the scenario, not the lab |
| Reachability probes | one tiny test service per namespace: an HTTP echo (`GET /whoami` returns the namespace and the peer address it saw), an API-style JSON endpoint, ICMP via `ping`, UDP echo | a flow is proven by what the far end saw, not only that a connection opened |
| Result record | each probe prints one line `PROBE <name> <expect> <got>`; the block's verdict is the set of lines | rig blocks already read plain lines; Loki keeps them |

Unit-testable without a rig: the namespace spec parser, the probe line format. These are the parts to write first, with tests, like `birdfix.py`.

## Layer 1: bird

| Block | Setup | Proves | Spec |
|---|---|---|---|
| BI-1 LAN bird | bird in a cli namespace on a zone's isonet, peering with the DUT's `routing:` OSPF/BGP | a live session; routes in and out through the rendered filters; `dmzctl routing status` | R-RTG-*, R-BGP-2 to R-BGP-4 |
| BI-2 site bird | a namespace as a remote site behind a VPN tunnel with its own bird (extends K10) | import filter admits one prefix, refuses the other; a reachability probe through the learned route | R-BGP-3, R-VPN |
| BI-3 HA gating | cli1's bird peers with the VIP | the session is up to the master only, drops on failover, returns on the new master | R-BGP-8 |
| BI-4 operator file | break `bird.config_file` | the apply fails at `bird -p`, rolls back, the session survives | R-BGP-1, R-APPLY-52 |
| BI-5 OSPF | two namespaces, OSPFv2 and v3 | adjacency, `passive` (B5), the md5 key file format (B3) | R-RTG-*, bird-routing.md B3, B5 |

Not here: bird as a WAN (R-BGP-9), which needs a "provider" namespace with its own bird and an HA pair; it follows when BI-1 to BI-4 are stable.

## Layer 2: inbound NAT (DNAT, port forwards)

The existing blocks F3 to F7 and F11 cover forwards with one client. The new blocks check the behaviour generally, from namespaces that look like the internet:

| Block | Check | Spec |
|---|---|---|
| NA-1 tcp forward | an `internet` namespace connects to `<wan_ip>:port`; the LAN service reports the source address it saw (the namespace's address, no rewrite) | R-NAT-1, R-FW-26 |
| NA-2 udp forward | same with a UDP echo | R-NAT-1 |
| NA-3 remap and bound | `to_port` differs from `port`; a forward bound to a secondary `wan_ip` answers there and only there | R-NAT-1, R-NAT-2 |
| NA-4 not forwarded | a port with no forward is refused (or dropped) and the counter moves; a forward to zone A cannot reach zone B | R-FW-28 |
| NA-5 throughput | `iperf3` through a forward, tcp and udp, with `flowtable` on and off; the number is recorded, the check is "no loss of the stream" (a floor, not a benchmark) | R-FW-26, performance block P |
| NA-6 under HA | the forward on the VIP survives a failover (existing F-HA block, now with the probe) | R-NAT-3 |

Hairpin (a LAN client reaching the forward through the WAN address) is not a requirement today; NA-7 would be raised as a decision if wanted.

## Layer 3: SNAT

| Block | Check | Spec |
|---|---|---|
| SN-1 masquerade and pin | a LAN namespace reaches `internet`; the far end sees the WAN address; a `firewall.snat` pin makes that network appear as its pinned address and others as the default | R-NAT-3 |
| SN-2 static port mapping | **blocked on Q-FW-12.** After the decision: with the option on, a client's source port is preserved where it is free (collisions are expected to rewrite it, and the spec says so); the far end's probe reports the source port it saw | Q-FW-12 |
| SN-3 many clients | N namespaces open M connections each; no cross-talk, conntrack count matches, nothing leaks outside the pinned address | R-NAT-3 |

## Order and gates

1. Layer 0 helpers with unit tests (no rig). Needs nothing else.
2. NA-1 to NA-4 and SN-1 (single node, rig-2): they replace guesswork in F1 to F7 with what the far end saw.
3. BI-1, BI-2, BI-4 (single node, cliw/cli): first live bird sessions.
4. BI-3, NA-6 (rig-1 HA).
5. NA-5, SN-3, BI-5.
6. SN-2 after Q-FW-12; the bird WAN after 3.

Each block gets an id in docs/ci/RIG-TEST-PLAN.md and a row in the spec requirement it proves, so a `built` requirement can name a rig block. Dispatch needs the owner to
add the stage to the campaign (CLAUDE.md pre-authorisation covers only the listed stages).

## Open points for the owner

- Q-FW-12 (what "static port" means).
- Whether the rig nodes already carry bird, iperf3 and a small HTTP server, or provisioning (`tests/rig/provision.sh`) must add them.
- Whether namespaces are created by the harness per block (clean, slower) or kept for a whole run.
