---
id: Q-CFG-12
title: "DHCP (and the other shared zone keys) move from node.yml to dmzd.yml: the shape in dmzd.yml and what stays per node"
status: decided
raised: 2026-12-05
decided: 2026-12-05
decider: owner
blocks: [R-CFG-58, R-CFG-60, R-CFG-61]
spec: [spec/config.md]
related: [Q-CFG-11, Q-HA-38, Q-CLI-21]
superseded_by:
kind:
---

# Q-CFG-12: DHCP (and the other shared zone keys) move from node.yml to dmzd.yml

Decision: C: every zone's whole `dhcp` moves to a `zones:` map in dmzd.yml keyed by zone name; a node.yml copy is still read; dmzd.yml wins, with a warning.

## Question

The owner, after running 2.1.15 on the field units (2026-12-05), verbatim: "The dhcp reservations, and most dhcp configuration belong in the dmzd.yml.
I think that we should tolerate _reading_ them in node.yml, but we should move them to dmzd.yml. They are part of the shared configuration document
since they affect the "cluster"."

Today `lan` is a node key (R-CFG-58, `NodeKeys` in `internal/config/split.go`), so every zone's `dhcp` (pools, reservations, options, relay subnets)
sits in node.yml. The split already knows that `dhcp`, `domain`, `dns`, `to_local`, `to_wan` and `ipv6.ra` are the same on both nodes
(`SharedZoneKeys`): a change confined to them may rewrite node.yml without the node permission. To carry them in dmzd.yml, the shared document needs a
way to name a zone whose interface, address and match stay in node.yml.

## Options

- **A. A `zones:` mapping in dmzd.yml, keyed by the zone name** (`zones: {lan: {dhcp: ..., domain: ..., dns: ...}}`); the merge puts each entry's keys
  into the `lan` entry of the same `name`. node.yml's `lan[]` keeps `name`, `match`/`link`, `address`, `mode`, `secondary`, `ipv6` (without `ra`),
  `ntp`, `remote_networks`, `lldp`. Cost: a new top-level key and a merge by name.
- **B. `lan:` in both files, merged by `name`**: dmzd.yml's `lan` entries carry only the shared keys. Cost: the same key in two files, which the merge
  refuses today, and a reader sees two `lan` lists.
- **C. Only `dhcp` moves** (reservations, pools, options), the other shared zone keys stay in node.yml. Cost: the "shared keys" rule of the split stays
  split across two files.

Reading a shared key in node.yml (the tolerance asked for): accepted when dmzd.yml has none for that zone; when both have one, an error naming both
files (or dmzd.yml wins with a warning). Writing: always into dmzd.yml; the first apply or `dmzctl migrate split` moves node.yml's copies over with a
backup, as R-CFG-61 does for gateway.yml.

## Recommendation

A, with all the shared zone keys (not only `dhcp`): one rule ("what both nodes must agree on is in dmzd.yml"), the pair sync (Q-HA-38) replicates them
whole, and node.yml becomes only the node's interfaces and addresses. Both-files is an error, so nothing is silently ignored. Per node within `dhcp`:
nothing found so far (Kea's HA peers come from `ha`, not from `lan.dhcp`); the owner's "most" may name something to keep in node.yml.

## Decision

Owner (2026-12-05), verbatim, the direction quoted under Question, then the answers to the three questions put in the conversation:
shape "C: dhcp only, A's shape"; both files "dmzd.yml wins, warn"; per node "Nothing stays (Recommended)".

So: dmzd.yml gets a top-level `zones:` mapping, keyed by the zone name (the `lan` entry's `name`, else its `link`, else `lan0`), whose entries hold
only `dhcp`; the whole `lan[].dhcp` of every zone lives there. `domain`, `dns`, `to_local`, `to_wan` and `ipv6.ra` stay in node.yml (option C).
A `dhcp` in node.yml is still read when dmzd.yml has none for that zone; when both have one, dmzd.yml's is used and a warning names the zone and both
files. The next write of the configuration (`dmzctl edit`, the API and webbs, the pair sync, a restore) moves node.yml's copy to dmzd.yml without the node permission; a plain apply writes no file. Spec: R-CFG-62.

## Actions

- [x] Owner: shape C, nothing per node, dmzd.yml wins with a warning (2026-12-05).
- [x] Spec: R-CFG-62 (new), R-CFG-58 gap sentence amended.
- [x] Code with tests first: `internal/config/split.go` (Split, MergeWarn, ReadFileWarn, foldZones), the doctor row `config.zones`, the apply warning.
- [x] Pair sync, unit level: `TestPush_RCFG62_ZoneDhcpTravelsBetweenSplitNodes` (the push carries a zone's dhcp as the Q-HA-11 zone set and it lands in the peer's dmzd.yml, also from a peer that still had it in node.yml). The sync carries the zone keys, not dmzd.yml whole.
- [x] Guides: QUICKSTART, PRODUCTION-FIRST-PAIR and HA-SETUP say where `lan.dhcp` goes (TWO-FILES has the section).
- [x] Rig or bed: a pair on 2.1.16 or later whose dhcp moved serves the same pool from both nodes after a push (run 1338 on 2.1.36, rig-1 phase I 139/139: I4.dhcp-shared on hosta and hostb, each zone's dhcp in dmzd.yml and none in node.yml after the sync push; the phase's DHCP blocks serve from the pair).
