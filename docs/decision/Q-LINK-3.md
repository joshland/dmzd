---
id: Q-LINK-3
title: "LLDP on link files, the neighbour metric and alerts, and what comparing a pair's cabling means"
status: decided
raised: 2026-12-06
decided: 2026-12-11
decider: owner
blocks: [R-LINK-16]
spec: [docs/spec/network.md, docs/admin/ALERT-CATALOGUE.md, docs/admin/OBSERVABILITY.md]
related: [Q-LINK-1, Q-LINK-2]
superseded_by:
---

# Q-LINK-3: LLDP on link files, the neighbour metric and alerts, and what comparing a pair's cabling means

Decision: L1, M1, A1, A2, C1 and P1, as recommended and built.

## Question

[Q-LINK-2](Q-LINK-2.md) left R-LINK-16 open ("complete LLDP", owner, 2026-12-06): LLDP on the `10-dmz-link-*` and bond member files, the metric
`dmz_lldp_neighbor`, the alerts and "both nodes' cabling compared on a pair". The record fixed the key, not these. Which are the rules?

## Options

- L1. The top-level `lldp:` default also reaches a declared ethernet link that carries no WAN, LAN or HA interface (its `10-dmz-link-*.network`) and every bond or
  bridge member NIC (declared or matched in place); a bond, bridge or VLAN device never gets a line. A link has no `lldp:` key of its own (it is not a role), so
  nothing can switch one off while the default is on. Alternative: a per-link `lldp:` on each `links:` entry (a schema change).
- M1. Metrics: `dmz_lldp_neighbor{interface,chassis,port,system}` = 1 per neighbour, `dmz_lldp_link_enabled{interface}`, `dmz_lldp_up` (0 when `networkctl` failed),
  only on a box that receives LLDP somewhere. A moved or lost neighbour is a series that ends: Prometheus `changes()` or `absent()` sees it; dmzd keeps no history.
- A1. AL-LINK-2, severity `info`, held 10 minutes: a link with LLDP on and a carrier hears no neighbour. `info`, not `warning`: an unmanaged switch or a host never
  sends LLDP. Alternative: `warning`, which would page for every plain cable.
- A2. AL-LINK-3, a doctor warning only (no engine rule, exit 1): the two nodes' readings differ in a way that matters. Alternative: an engine rule, which needs the
  peer's readings on every collection.
- C1. What a "difference" is, per interface name (both nodes share the configuration): (a) crossed cables: a chassis heard on interface A of one node is heard on a
  different interface B of the other and not on A there; (b) one-sided: one node hears a neighbour on an interface and the other hears none. Different switches on the
  same interface are not a difference (each node may have its own). Alternative: require the same chassis on both nodes (wrong for a pair behind two switches).
- P1. How the peer's reading arrives: `GET /v1/lldp` (read scope, like `/v1/ha/pair-facts`), asked by `dmzctl doctor`.

## Recommendation

L1, M1, A1, A2, C1, P1: nothing is reported that a plain cable or a two-switch pair does in normal operation, and the two real faults (swapped cables, one
cable on a switch that does not speak LLDP) are named.

## Decision

Owner (2026-12-11), verbatim: "q-link-3: recommendations accepted."

R-LINK-14 and R-LINK-16 stand as built: LLDP on link and member files, the neighbour metric, AL-LINK-2 (info), AL-LINK-3 (doctor), the pair comparison by chassis over `GET /v1/lldp`; "provisional" is dropped.

## Actions

- [x] Built provisionally (R-LINK-14 text, R-LINK-16, tests named there).
- [x] The owner's answer (all recommended); "provisional" dropped from R-LINK-14 and R-LINK-16.
