---
id: Q-RT-1
title: "May a static route's destination network be a legal source on its LAN (anti-spoof)?"
status: decided
raised: 2026-11-08
decided: 2026-11-08
decider: owner
blocks: ["R-RT-1", "rig phase N7 (route-ping)"]
spec: ["R-SEC-1", "R-RT-1", "R-RT-2"]
related: []
superseded_by:
---

# Q-RT-1: May a static route's destination network be a legal source on its LAN (anti-spoof)?

## Question

The firewall's anti-spoof chain (internal/render/firewall.go:535) drops every packet that enters a LAN interface with a source outside that LAN's own
networks (`iifname "<lan>" ip saddr != { <lan networks>, 0.0.0.0/32 } counter drop`). Only a LAN in `bird` mode is exempt. A static route (schema v2, R-RT-1) says a
network lies behind a router on that LAN, but its `to` network is not added to the allowed sources. So traffic from the routed network arrives on the LAN
interface and is dropped as "spoofed". The route is in the table and the packets leave, but the replies never get in.

Evidence: rig run 144 (phase N7, `N.N7.route-ping`, hosta, hostb, hostc): `tcpdump` on the DUT shows echo requests out and the echo replies from 172.30.99.1 in
on the LAN interface (`ens19`), and `ping` reports 100 % loss. No `dmz-drop` log line (the anti-spoof rule counts and drops without a log).

## Options

- A. Add each route's `to` network to the allowed sources of the LAN zone that carries the route. Small; no new config; anti-spoof stays strict for everything else.
- B. As A, but only when the route sets an explicit opt-in key (`routes[].allow_source: true`). More typing; nothing changes for existing documents.
- C. Leave anti-spoof alone and tell operators to use `mode: bird` on that LAN. Routed networks stay blocked for static routes, which makes routes useless for return traffic.

## Recommendation

A. A route is the operator's own statement that the network sits behind that LAN, so its sources are legitimate there (the same reasoning that exempts `bird` LANs,
whose routes decide). Not changing the packets' reverse-path check: the kernel's `rp_filter` still requires the route back through the same interface.

## Decision

Owner (2026-11-08), verbatim: "recommendation A is good, seems obvious, and is required for functioning."

Option A: each static route's `to` network (IPv4) is an allowed source of the LAN zone that carries the route. The anti-spoof rule of every other LAN is unchanged, and
`rp_filter` still requires the route back through the same interface. IPv6 routes are not covered (the IPv6 anti-spoof rule is per LAN prefix and no v6 route
test needs it yet).

## Actions

- [x] Render (1.24.4): the route's `to` joins the LAN's anti-spoof set (internal/render/firewall.go), with a requirement id and a golden for a v2 example with routes.
- [x] docs/dev/DEVIATIONS.md row (dmzd only: the formula has no static routes).
