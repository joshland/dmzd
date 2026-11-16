---
id: Q-RTG-1
title: "Internal BGP in `routing:` (neighbors, filters, redistribution), and migrating the OPNsense FRR BGP into it"
status: open
raised: 2026-11-16
decided:
decider: owner
blocks: [R-BGP-10]
spec: [docs/spec/routing.md R-RTG, docs/spec/bird.md R-BGP-10, docs/spec/migrate.md]
related: [Q-FEAT-5, Q-MIG-2, Q-MIG-3, Q-HA-24]
superseded_by:
---

# Q-RTG-1: Internal BGP in `routing:` (neighbors, filters, redistribution), and migrating the OPNsense FRR BGP into it

## Question

dmzd renders BIRD for VPN site peers (R-BGP-3) and, since Q-FEAT-5, for OSPF and static routes (`routing:`, R-RTG-2). It cannot express **an ordinary BGP neighbor**:
an address, an AS, a source address, filters, a default route, redistribution. The owner's primary firewall runs internal BGP, and both posted OPNsense exports use the
`os-frr` plugin for it, so the migrator (R-MIG) reports "BGP ... no automatic mapping yet" and drops it. What shape should it take, and should the migrator map it?

Evidence (the two exports, read for structure only; secrets not read): one HA pair with two neighbors in a peer group, four route maps (two enabled), seven prefix lists,
redistribution of connected routes, a route map that sets the next hop to the VRRP address, `defaultoriginate` and `nexthopself`; one single node with four neighbors, one
route map with several matches, three prefix lists and redistribution of connected, kernel and static routes. OSPF is present in the HA export and disabled.

## Context

- `bird -p` now runs on the dev box (BIRD 3.4.0). The rendered `dmz-routing.conf` of the design sample parses (`TestRouting_RRTG2_BirdParses`); no BGP file exists to test.
- R-RTG-3 refuses HA with `routing.ospf` (design B4). The HA export's BGP is exactly the HA case: both nodes peer with the core switches and the next hop is the VIP.
- The existing VPN peers use `dmz_*` protocol names gated by VRRP state (R-BGP-8). Operator sessions in `bird.config_file` are not gated.

## Options

**Shape (model).**
- A: `routing.bgp` beside `routing.ospf`: `{enabled, asn, neighbors: [{name, address, asn, source, multihop, next_hop_self, default_originate, import, export}], redistribute: [connected, static, kernel]}`, using the typed filters of `routing.filters` extended with prefix length ranges (`ge`/`le`), source `bgp`, and `set: {next_hop: ADDR | vip, local_pref, med}`. One BIRD file, `dmz-routing.conf`.
- B: a separate top-level `bgp:` section and file. Cost: a second place for filters and redistribution.
- C: leave BGP to the operator's own `bird.config_file` (today's state); only migrate-report it. Cost: the owner's main use case stays hand-written.

**HA.**
- H1: BGP neighbors under HA are named `dmz_bgp_<name>`, disabled on the VRRP backup like the VPN peers (R-BGP-8), and the next hop defaults to the VIP. OSPF stays refused.
- H2: both nodes speak BGP always (the standby's routes carry a worse preference). Needs a rig run to prove no loss.
- H3: refuse HA with BGP as with OSPF until a rig run.

**Migrator.**
- M1: map enabled neighbors, the enabled route maps whose matches are prefix lists, prefix lists, `defaultoriginate`, `nexthopself`, `updatesource` (as `source`), `multihop` and redistribution of connected, static and kernel; everything it cannot express (communities, AS-path lists, disabled maps, `asoverride`, BFD) goes in the report. Never authentication keys.
- M2: report only.

**Translation notes (for M1).** An FRR prefix list `A.B.C.D/N le M` is `net ~ [A.B.C.D/N{N,M}]`; `network any` is accept all. A route map's matches and prefix lists are linked by UUID and have to be resolved. A route map that sets the next hop to the VRRP address becomes `next_hop: vip`. `defaultoriginate` needs a static default route and an export rule in BIRD (it is not a switch). `soft_reconfiguration_inbound` has no BIRD equivalent and is not needed (route refresh). A peer group becomes one BIRD `template`.

## Recommendation

A, H1 (with the rig proof listed as a gap, like R-BGP-9) and M1, in this order: the model and renderer first (tested with `bird -p` and a session against a BIRD fixture, the C.K10 pattern), then the migrator mapping with the two exports' `<quagga>` sections as fixtures (secrets removed, addresses replaced by documentation ranges before they go into git). OSPF with HA stays refused (B4).

## Decision

Not decided.

## Actions

- [ ] Spec: R-RTG-5 (BGP neighbors and redistribution), the filter extensions, R-RTG-3 text for HA, R-BGP-10 pointer; `docs/design/bird-routing.md` B6 and B7 closed.
- [ ] Model, validation, renderer, goldens (a new schema 2 example with `routing.bgp`), `bird -p` in the golden validators.
- [ ] Rig block: a BGP session to the BIRD fixture, import and export filters, the HA gate.
- [ ] Migrator mapping and fixtures (Q-MIG-3 for pfSense follows).
