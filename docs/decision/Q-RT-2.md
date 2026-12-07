---
id: Q-RT-2
title: "A static route to a network that contains the LAN zone, and routes inside another route"
status: decided
raised: 2026-12-07
decided: 2026-12-07
decider: owner
blocks: []
spec: [docs/spec/routing.md R-RT-1, R-RT-6]
related: [Q-RT-1]
superseded_by:
kind:
---

# Q-RT-2: A static route to a network that contains the LAN zone, and routes inside another route

Decision: A route may contain a zone's network, or another route's destination, when its next hop is behind the same zone; equal and more specific than the zone stays refused.

## Question

R-RT-1 refused every route whose `to` overlaps a LAN zone, the WAN network or another route. A field unit (`dmzd-1`, 2.1.54, being converted to a VIP pair) could not apply
`routes: [{to: 10.0.0.0/8, via: <a router on the LAN>}]` because its LAN (10.76.2.0/24) is inside 10.0.0.0/8: `routes[0].to: 10.0.0.0/8 overlaps the LAN zone lan0`. Its other static
routes (10.12.1.0/24, 10.50.1.0/24, ...) lie inside 10/8 too.

## Options

- **A: allow it, behind one zone.** A destination that strictly contains the zone's own network is valid when the next hop is in that zone; routes may nest when their next hops are in the same zone. The kernel's longest prefix does the rest. Equal to, or inside, the zone's network, the WAN network (unchanged) and a nesting across two zones stay errors.
- **B: keep refusing.** The admin lists every network by hand. Not workable when the LAN sits inside a corporate 10/8.

## Recommendation

A. The connected route is more specific, so the zone's own addresses stay on the LAN; the rest goes through the gateway, which is what the admin means.

## Decision

Owner (2026-12-07), verbatim: "I added route support for 10/8, but it won't allow me to apply.  This shouldn't be a problem."

A (the recommendation): the validator accepts a supernet of a zone's network when its next hop is in that zone, and nested routes behind one zone, for IPv4 and IPv6 alike (R-RT-6). Each route is its own `[Route]`; the supernet is a legal source on the zone and part of `lan_nets` (R-RT-1, Q-RT-1).

## Actions

- [x] `internal/validate/routes.go`, tests `TestRoutes_RRT1` (cases for Q-RT-2), `TestRoutes_RRT5_6_IPv6`, `TestRoutes_QRT2_SupernetOverTheLAN` (render).
- [x] R-RT-1 and R-RT-6 text.
