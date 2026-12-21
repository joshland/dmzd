---
id: Q-NET-12
title: "A loopback address on the box, and BGP sessions sourced from it"
status: open
raised: 2026-12-20
decided:
decider: owner
blocks: []
spec: [docs/spec/network.md, docs/spec/routing.md, docs/spec/migrate.md]
related: [Q-HA-60]
issues: []
superseded_by:
kind:
---

# Q-NET-12: A loopback address on the box, and BGP sessions sourced from it

Decision: Not decided.

## Question

A field HA pair being migrated (Q-HA-60) has a loopback with a routable `/32` on OPNsense (`lo1`, interface `opt1`), and both of its eBGP
neighbours on the LAN use it as the update source: the routers on the other side peer with the loopback address, not with the node's LAN
address. Owner (2026-12-20), verbatim: "it has a scrubbed config with an unusual shape.  I added a loopback interface that we're not planning
to change.  Working on the migration process."

dmzd has no loopback or dummy interface, and a BGP neighbour has no source address: BIRD picks the LAN address, the neighbours refuse the
session. The migrator now reports the loopback (report-166) but cannot carry it.

## Options

- **A. A loopback in the configuration, and a source per neighbour** (recommended). A node key, e.g. `loopbacks: [{name: lo1, address:
  10.12.160.1/32}]`, rendered as a networkd `dummy` device with the address; the address counts as the box's own (`self` in the rules, answered
  by the services that listen on all addresses); a BGP neighbour takes `source: lo1` (or the address), rendered as BIRD's `source address`.
  In a pair each node has its own loopback in its `node.yml`; it is never a shared address. The migrator writes both from the export.
- **B. Only the BGP source address.** The admin keeps the loopback by hand (a networkd file dmzd does not own); dmzd writes `source address`.
  Less to build, but the takeover and the rules do not know the address, and a hand file beside dmzd's is what the takeover cleans up.
- **C. Change the peers** to the node's LAN address. No dmzd work; the owner said the loopback is not to change.

## Recommendation

A: the address is part of the box, the peers depend on it, and the owner keeps it. The migrator fills it in, so the migrated file brings the
BGP sessions up on the cutover.

## Decision

Not decided.

## Actions

- [ ] The owner chooses.
- [ ] (A) Requirements in network.md and routing.md, the dummy device and its address, `source` on a neighbour, the migrator, a netns test
  with BIRD sourcing from the loopback.
