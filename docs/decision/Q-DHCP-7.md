---
id: Q-DHCP-7
title: "Whether a DHCP relay subnet may overlap a routes: entry"
status: decided
raised: 2026-12-22
decided: 2026-12-22
decider: owner
blocks: []
spec: [validation.md R-VAL-442, dhcp.md R-DHCP-11]
related: [Q-DHCP-2]
issues: []
superseded_by:
kind:
---

# Q-DHCP-7: Whether a DHCP relay subnet may overlap a routes: entry

Decision: Relay subnets and routes are not checked against each other; only an identical prefix (two next hops for one destination) is refused.

## Question

A field node taking over an OPNsense secondary had `routes: 10.77.0.0/16 via <core>` and three relay subnets inside it (10.77.0.0/24,
10.77.1.0/24, 10.77.5.0/24); validation refused them (`overlaps routes[0]`), so DHCP could not be enabled.

## Context

R-VAL-442 refused any overlap between a relay subnet and a `routes:` entry. The rule was a choice made while building Q-DHCP-2 (each relay
subnet is a synthesized route of its zone, and plain routes did not overlap), not an owner decision. A relay subnet inside a wider route is
ordinary longest-match routing.

## Options

- A. Keep the refusal: the field must drop its summary route and rely on BGP for it.
- B. Allow a relay subnet strictly inside a route of the same zone; refuse equal prefixes and nesting across zones.
- C. Do not check relay subnets against routes at all; refuse only an identical prefix (networkd cannot hold one destination twice).

## Recommendation

B, as the narrowest change.

## Decision

Owner (2026-12-22), verbatim: "Is there a reasone why routes would conflic tiwth DHCP relays?" and then "I think that there is no reason for these to be connected."

C. Validation no longer compares a relay subnet with the `to` of a `routes:` entry, in either direction or across zones. The same prefix as a
route stays an error, because it is one destination with two next hops, not an overlap. Overlaps with the zones, the WAN, the HA addresses
and other relay subnets are refused as before.

## Actions

- [x] R-VAL-442 and R-DHCP-11 say so; `internal/validate/relay.go`; TestRelay_RVAL442_Section; TestRelay_QDHCP7_RelaySubnetInsideARoute
      renders both routes and `nft -c` accepts the ruleset (2.5.29).
