---
id: Q-RTG-9
title: "May a zone's remote_networks be an envelope that holds the box's own networks?"
status: decided
raised: 2026-12-21
decided: 2026-12-21
decider: owner
blocks: [R-VAL-443, R-RTG-15]
spec: [docs/spec/validation.md R-VAL-443, docs/spec/routing.md R-RTG-15, docs/spec/config.md R-CFG-53]
related: [Q-RTG-7, Q-RTG-8, Q-FW-13]
superseded_by:
kind:
---

# Q-RTG-9: May a zone's remote_networks be an envelope that holds the box's own networks?

Decision: A: an allow entry may hold the box's own networks, routes and relay subnets; they are carved out of the zone's client networks.

## Question

A field unit (2.5.14) lost every route of a WireGuard mesh neighbour: its zone's `remote_networks` listed two /24s, the zone is the ceiling of
every neighbour's import (Q-RTG-8), so the neighbour's `accept: [192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12]` came to those two /24s and the
five routes it sent were refused (report-171). The owner expected `remote_networks` to be an envelope of what may be behind the zone. Written
as one (`allow: [10.0.0.0/8, ...]`), it is refused: `10.0.0.0/8 overlaps the LAN zone lan0 (10.76.2.0/24)` (R-VAL-443).

## Context

`remote_networks` does two jobs: the BGP import ceiling of the zone's neighbours (R-RTG-15) and the zone's client networks for the firewall,
NAT, the resolver and the time service (R-NAT-7). One list for both keeps a route and the trust of its replies together. The overlap rule is
older than the mapping form: the import already refuses the box's own networks first (`DMZ_RTG_OWN`, R-RTG-12; R-RTG-15 calls them implicit
denies), so the rule protects nothing there and only forbids the envelope.

## Options

- **A. Envelope (recommended).** An allow entry may hold (be wider than) a LAN zone's network, the WAN's, the HA link's, a static route's
  destination or a relay subnet; those are carved out wherever the entry becomes client networks, so every rendered set holds disjoint
  prefixes. An entry inside or equal to one of them, and two remote networks that overlap, stay errors. Cost: all of the envelope becomes legal
  sources and NAT clients of the zone (broader anti-spoofing, as the *Sense box had); the carve-out in the model.
- **B. List each site.** No code; every new site is an edit on both nodes, the trap the field unit fell into.
- **C. Split the jobs** (a BGP envelope key beside `remote_networks` for trust). Two lists in step again; a route believed whose replies the
  firewall drops.

## Recommendation

A.

## Decision

Owner (2026-12-21), verbatim: "Let's do option A"

An allow entry (list form or mapping form) may hold the box's networks elsewhere; the BGP import keeps the wide envelope behind the guards,
the zone's client networks are the envelope with every LAN zone's network, the WAN's networks, the HA link's network and the other zones'
routes, relay subnets and remote networks carved out. No golden changes: no example has an envelope.

## Actions

- [x] R-VAL-443: an entry may hold those networks; inside, equal or overlapping another remote network stays an error (TestRemoteNetworks_RVAL443_Section, TestRemoteNetworks_QRTG9_EnvelopeOverTheZone).
- [x] R-CFG-53, R-RTG-15: the envelope and its carve-out (`model.ClientNets`, `internal/model/envelope.go`; TestRemoteEnvelope_QRTG9_CarvedClientNetsAndTheWideImport, which loads the ruleset in `nft -c`).
- [ ] The field unit: `remote_networks: {allow: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16], learn: bgp}` on lan0 of both nodes after the build with this change.
