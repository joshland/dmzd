---
id: Q-HA-30
title: "HA with several LAN zones: one VIP per zone, so a routing DMZ and the LAN can both sit behind a VIP pair?"
status: open
raised: 2026-11-17
decided:
decider: owner
blocks: [R-HA-19]
spec: [ha.md, firewall.md, routing.md, not-built.md]
related: [Q-HA-18, Q-RTG-1, Q-DHCP-2, Q-CLI-6]
superseded_by:
---

# Q-HA-30: HA with several LAN zones: one VIP per zone, so a routing DMZ and the LAN can both sit behind a VIP pair?

## Question

An HA pair is refused when the configuration has more than one LAN zone (`ha: several LAN zones with HA are not supported yet (ha.vip.lan is one address)`, R-HA-2, R-HA-19 "not built",
docs/spec/not-built.md). The owner's plan needs it:

Owner, 2026-11-17, verbatim: "The second will be VIP-HA, and it will ahve a traditional setup + internal BGP with multiple peers." and "I will be building a colo routing simulation using the VIP-HA, and once we have thet working, we'll probabyl pivot the existing OpnSense to dmzd. It has 4 BGP peers in a routing DMZ, and then many remote networks which we must reliably provide dhcp through dhcp-helpers."

The OpnSense box has a routing DMZ (four BGP peers) as its own interface and zone, next to the LAN side that the relays reach. With one VIP per pair (`ha.vip.lan`), dmzd cannot hold that on a VIP pair.

## Context

- Several LAN zones work on a single node (the zone matrix, `lan.mode`, per-zone DHCP) and a BGP neighbor can sit in a zone (`via`, R-RTG-5), so the pieces exist; HA is the missing part.
- `ha.vip.lan` is one address, keepalived has one VRRP instance for the LAN VIP and one for the WAN VIP, and Kea HA, conntrackd and the guard assume one LAN.
- Remote networks reached through relays (`relay_subnets`, Q-DHCP-2) are not zones: they are routed networks behind a zone and need no change.
- Rig evidence: BGP with one neighbor works on a VIP pair (phase H, run 507); no phase runs more than one neighbor or more than one zone under HA.

## Options

- **A. One VIP per zone.** `ha.vip.lan` stays for the first zone; a list `ha.vip.zones` names a VIP per other zone; one VRRP instance per VIP in a single sync group, so every VIP moves together; the zone's firewall rules, DHCP and BGP follow the VRRP state as today. Cost: render, validation, the guard and Kea per zone, new rig phases (a routing DMZ with four netns peers on the VLAN trunk, relay networks behind the LAN). Matches the OpnSense design.
- **B. Keep the refusal; put the DMZ peers in the LAN zone** as a second network (`lan.networks`) or a VLAN network of the same zone. No code; the DMZ loses its zone isolation (one policy for LAN and peers), which the owner's design does not want.
- **C. Routing-only second zone.** Allow a second zone that holds BGP neighbors only (no DHCP, no clients), with its own VIP. Smaller than A; covers the routing DMZ, not a second client zone.

## Recommendation

A, built in two steps: first C's subset (a second zone with a VIP and BGP neighbors, proven on rig 1 with four peers on a tagged VLAN), then the rest (DHCP in every zone). It is the owner's stated destination, and the first step is also what the colo simulation needs.

## Decision

Not decided.

## Actions

- [ ] Whichever option is chosen: spec ha.md (R-HA-2, R-HA-19) and not-built.md, validation, render (keepalived, firewall, conntrackd, Kea), tests naming the ids, and the rig phase for four peers.
