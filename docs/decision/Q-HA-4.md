---
id: Q-HA-4
title: "How does traffic reach and leave the standby node while it is standby?"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: [PLATFORM-ALERTING D-4 on a shared WAN]
spec: [formula:docs/spec/11-shared-wan.md 11.13 item 2, formula:docs/spec/10-ha.md, formula:docs/PLATFORM-ALERTING.md 4]
related: [Q-LEASE-4, Q-LEASE-6, Q-RIG-1, Q-FEAT-4]
superseded_by:
---

# Q-HA-4: How does traffic reach and leave the standby node while it is standby?

## Question

The owner asked (2026-10-27): "HA passive node: no default route to the internet, I think. How do we handle traffic from/to that unit while it's in standby mode?"

## Context

**It depends on the HA shape.**

- **HA with static VIPs (10-ha):** no problem today. Each node has its own WAN address and gateway (golden `gateway-ha-vpn`: `Address=203.0.113.2/29`,
  `Gateway=203.0.113.1`), so the standby has a default route. Its own traffic leaves from its own WAN address; only LAN traffic is NATed to the VIP.
- **HA with a shared WAN (single-ip, 11):** the owner is right. The standby has no WAN at all: the shared device exists only on the holder, and the physical NIC has no
  address in the production shape. So the standby has **no default route**. The lab shape (`underlay_address`, `underlay_gateway`) gives the rig a route over the management
  network; that is not a production answer. This is 11.13 item 2, never built.

**What the standby needs the internet for:** its own DNS (Knot recurses, and the box resolves through it), NTP (TLS, log times, certificates; the lease itself needs no
clock, R-SW-25), package updates, and pushing alerts ([Q-LEASE-6](Q-LEASE-6.md), PLATFORM-ALERTING D-4). Everything else it does is on the LAN or the HA link: the
heartbeat and lease, conntrackd, Kea hot standby, the witness.

**Inbound, to the standby:** from the LAN, its own LAN address works today (ssh and the services `lan_to_local` admits). VPN clients reach it through the active node like
any LAN host, if their policy allows the LAN. From the internet it is unreachable (it has no public address); a port forward on the active node to the standby's LAN
address would point at the wrong node after a failover.

## Options

- **(a) A default route via the LAN VIP while standby.** The active node treats the standby as one more LAN host: its forward chain already accepts `lan -> wan` and its
  masquerade already covers the standby's LAN address (it is in `@lan_nets`), so the active node's ruleset does not change. The standby's BACKUP pivot adds
  `default via <ha.vip.lan> dev <lan> metric 2000`, and its MASTER pivot removes it **before** the VIP and the shared WAN come up (a route via an address that has become
  local is invalid). Cost: the standby's traffic crosses the LAN.
- **(b) A route via the peer's HA-link address.** Avoids the LAN, but needs new `ha -> wan` forward and NAT rules on the active node, and puts bulk traffic (updates) on
  the link that carries VRRP, conntrackd and the lease. Risky for HA itself.
- **(c) Proxies on the active node** (DNS forward to its dnsdist, NTP from it, an HTTP proxy for updates and webhooks). No general routing, but every service needs its own
  setting, and e-mail alerts need a relay anyway.
- **(d) As built:** the standby stays dark. NTP, updates and its alerts fail.
- **(e) Through the admin WireGuard overlay** ([Q-FEAT-4](Q-FEAT-4.md) f): (a) with encryption on the LAN; over the HA link it carries option (b)'s risk.

## Recommendation

(a), in dmzd with the lease work (it is what makes standby alerts possible), and in the formula only if a rig run needs it. Management of the standby stays LAN or VPN only:
no internet-side access, the dmzd API on the LAN/management address (Q-RIG-1).

Two limits to state in the user documentation:
- when the active node dies, the standby's route has no gateway until it takes over; that is exactly when the standby needs to report. So the alert channel should be
  reachable over the LAN, or the witness reports (PLATFORM-ALERTING D-3); queued pushes go out after a takeover;
- the standby's own flows through the active node are synced back by conntrackd like any LAN flow; harmless, but visible in `dmzctl conn`.

Tests: a phase W scenario in which the standby resolves a name, syncs time and passes `dmzctl alerts test` through the active node; after a takeover the route is gone
on the new active node and present on the new standby.

## Decision

Owner (2026-10-27), verbatim: "let's try option a, we have a record of the decision, and we can revisit later if we don't like the results."

Option (a): while standby, the node has `default via <ha.vip.lan> dev <lan> metric 2000`, added by the BACKUP pivot and removed by the MASTER pivot before the VIP and the shared WAN come up; the active node treats it as a LAN host (no ruleset change). Built in dmzd with the lease work. Tried first and revisited if the results are poor (the records of options (b) to (e) stay above).

## Actions

- [ ] Spec 11: a requirement in 11.14 or a new section, replacing 11.13 item 2
- [ ] dmzd: the route in the pivots
- [ ] Rig: the phase W scenario in the recommendation
