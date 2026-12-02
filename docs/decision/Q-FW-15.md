---
id: Q-FW-15
title: "The shape of the per-zone NAT policy (Q-FW-13): keys, defaults, precedence and the HA address"
status: decided
raised: 2026-11-19
decided:
decider: owner
blocks: [R-HA-19]
spec: [firewall.md, config.md, ha.md]
related: [Q-FW-13, Q-HA-30, Q-FW-14]
superseded_by:
---

# Q-FW-15: The shape of the per-zone NAT policy (Q-FW-13): keys, defaults, precedence and the HA address

## Question

Q-FW-13 decided a NAT policy per zone ("nat policy per zone, which may actaully cause us to nat between any zone and any other zone ... default VIPs for NATs by zone, as well as SNATs for specific addresses or subnets") but left the schema open, and the remaining gap of R-HA-19 (NAT per zone pair under HA) cannot be built without it. No requirement names a key, so nothing is built (CLAUDE.md: no behaviour without a requirement).

## Options

- **A. `lan[].nat`** (schema 2): `{mode: masquerade|snat|none, to: <zone|wan>[], address: <CIDR4 or ip>}`; `mode` default `masquerade` toward the WAN only, so existing documents render unchanged; `to` widens it to other zones (the "between any zone and any other zone" case); `address` is the zone's default SNAT address (under HA it must be one of the zone's VIPs or `ha.vip.wan`, validated). `firewall.snat` entries stay first and win (R-NAT-3).
- **B. A rule table** `firewall.nat: [{from, to, action, address?}]`, rendered in order. Most general; larger validation surface. A is a subset of B.

## Recommendation

A, with B as its later generalization. Questions inside it for the owner: is `none` toward the WAN a warning or an error when the WAN address is private; does a zone-to-zone `masquerade` use the egress zone's VIP under HA; is `nat` a shared section in the HA peer sync.

## Decision

Owner (2026-12-02), verbatim (one message answering six records): "q-fw-15: a + b is fine"

Option A (`lan[].nat`) with B (the `firewall.nat` rule table) as its generalization; both are accepted.
