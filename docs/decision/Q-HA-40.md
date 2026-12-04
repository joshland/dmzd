---
id: Q-HA-40
title: "Faster learning of the shared MAC on a pivot: more gratuitous ARPs, a seeded gateway neighbour entry, rapid gateway pings"
status: decided
raised: 2026-12-03
decided: 2026-12-03
decider: owner
blocks: []
spec: [spec/shared-wan.md]
related: [Q-HA-39, Q-HA-35]
superseded_by:
---

# Q-HA-40: Faster learning of the shared MAC on a pivot

Decision: Proceed: six gratuitous ARPs (four in the first 1.5 s), the router's MAC seeded from the old active node's neighbour table, five seconds of rapid gateway pings that also time the first answer.

## Question

A shared-WAN pivot to active leaves 0.1 to 1 s unexplained between "address and default route installed" (about 1.0 s after the fault) and "first packet through" (1.1 to 2.0 s, field irtt records of 2026-12-03). The pair's WAN is a macvlan with one MAC that moves between two VMs on Proxmox hosts, behind a Cisco switch (docs/dev/FAILOVER-WHITEPAPER.md). What should the pivot do to make the bridges and the switch learn the MAC, and the node learn the gateway, as fast as possible?

## Decision

Owner (2026-12-03), verbatim, in the conversation after the second field run: "We may need more aggressive arps on address migration. We have proxmox + cisco to get through. proxmox bridge needs to learn and propagate and the switch does too. Maybe we need to have a better ping process for attempting a few pings on failover rapidly." and "It's also possible that we need to program the arp table during failover - we have the arp from the running machine, and if we're waiting to learn the router addresses, we're missing a clear golden timing opportunity." and, on the same night: "Yes work on the other parts that you found ... implement anything pending".

Built as R-SW-47 and the changed R-SW-11: GARP at 0, 0.2, 0.5, 1, 2, 30 s (six, was four at 0, 1, 2, 30 s); the active node's guard adds the router's MAC from its neighbour table to the lease the standby pulls, and `wan.sh` seeds `ip neigh` with it; the burst and `ping -c 25 -i 0.2` start before dhcpcd and the pings log the time of the first answer. The field capture (tcpdump on `wan0p`, irtt) decides whether it is enough.
