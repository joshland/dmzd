---
id: Q-NET-12
title: "A loopback address on the box, and BGP sessions sourced from it"
status: decided
raised: 2026-12-20
decided: 2026-12-20
decider: owner
blocks: []
spec: [docs/spec/network.md, docs/spec/routing.md, docs/spec/migrate.md]
related: [Q-HA-60]
issues: []
superseded_by:
kind:
---

# Q-NET-12: A loopback address on the box, and BGP sessions sourced from it

Decision: A, as an `interfaces` entry with `kind: dummy` (R-NET-17) and a BGP neighbour `source` naming it; the migrator writes both.

## Question

A field HA pair being migrated (Q-HA-60) has a loopback with a routable `/32` on OPNsense (`lo1`, interface `opt1`), and both of its eBGP
neighbours on the LAN use it as the update source: the routers on the other side peer with the loopback address, not with the node's LAN
address. Owner (2026-12-20), verbatim: "it has a scrubbed config with an unusual shape.  I added a loopback interface that we're not planning
to change.  Working on the migration process."

dmzd has no loopback or dummy interface, and a BGP neighbour has no source address: BIRD picks the LAN address, the neighbours refuse the
session. The migrator now reports the loopback (report-166) but cannot carry it.

## Options

- **A. A loopback in the configuration, and a source per neighbour** (recommended). A node key, e.g. `loopbacks: [{name: lo1, address:
  10.255.0.1/32}]`, rendered as a networkd `dummy` device with the address; the address counts as the box's own (`self` in the rules, answered
  by the services that listen on all addresses); a BGP neighbour takes `source: lo1` (or the address), rendered as BIRD's `source address`.
  In a pair each node has its own loopback in its `node.yml`; it is never a shared address. The migrator writes both from the export.
- **B. Only the BGP source address.** The admin keeps the loopback by hand (a networkd file dmzd does not own); dmzd writes `source address`.
  Less to build, but the takeover and the rules do not know the address, and a hand file beside dmzd's is what the takeover cleans up.
- **C. Change the peers** to the node's LAN address. No dmzd work; the owner said the loopback is not to change.

## Recommendation

A: the address is part of the box, the peers depend on it, and the owner keeps it. The migrator fills it in, so the migrated file brings the
BGP sessions up on the cutover.

## Decision

Owner (2026-12-20), verbatim: "q-net-12: I think that A is correct.  There are times when the loopback address is the correct solution and we need to support it.  How will impact our existing rules configuration?"

A: each node may carry loopback addresses (`loopbacks:` in node.yml, a networkd dummy device each), never shared; a BGP neighbour may name one as its `source`; the migrator writes both from the export.

## Actions

- [x] The owner chooses (2026-12-20): A.
- The rules, as answered to the owner's question: the input chain matches by arrival interface, so `self` and the BGP admit rule
  (iifname, saddr, dport 179, no daddr) already cover the loopback; it is not a zone (a rule cannot name it as an interface), a forward rule to
  its address is refused with "use self", and the rule list shows it among the box's own addresses.
- The shape, decided (owner, 2026-12-20, verbatim: "yeah, dummy is fine"): an entry of the plain `interfaces` list (R-NET-17, schema 2, node.yml) with
  `kind: dummy` and no `match`/`link`, rather than a new `loopbacks:` key; it keeps R-NET-17's `addresses`, `routes`, file ownership and
  firewall treatment (R-FW-51). A neighbour's `source` (it exists: an address or a zone, BIRD `local <addr> as`) also takes an interface name.
- [x] R-NET-17 `kind: dummy`, R-RTG-5 `source` naming an interface, the migrator (R-MIG-5), a netns test with BIRD sourcing from the
  loopback (TestNetns_QNET12_BGPFromADummyLoopback): 2.5.16.
- [x] The rules answer, built: a dummy is refused as a rule's interface or a group member (R-FW-54); the rule list shows it as kind
  `loopback` with its address and no rows (R-FW-57, the CLI and the page). The forward-rule check of that answer is not needed and not built:
  every rule is rendered in the input chain as well (R-FW-55), so `to: <its address>` already matches traffic to the loopback.
