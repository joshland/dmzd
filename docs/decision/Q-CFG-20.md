---
id: Q-CFG-20
title: "Where zones are defined: the zone in dmzd.yml zones:, node.yml lan: only this node's attachment, in schema 3"
status: decided
raised: 2026-12-30
decided: 2026-12-30
decider: owner
blocks: []
spec: [docs/spec/config.md R-CFG-58 R-CFG-60 R-CFG-62 R-CFG-66, docs/spec/cli.md R-CLI-124]
related: [Q-CFG-12, Q-CFG-18, Q-CFG-19, Q-WEB-16]
issues: [17]
superseded_by:
kind:
---

# Q-CFG-20: Where zones are defined

Decision: A, in schema 3: the zone in dmzd.yml zones:, node.yml lan: only this node's attachment; an unattached zone a warning on a single box, refused on a pair.

## Question

Owner (2026-12-30, reviewing the page on Cliff's branch `ui-links`), verbatim from issue #17: "nodes have interfaces, and interfaces live in
zones, but zones are definitely a DMZD features. Where does the definitions of zones belong?"

## Context

- Today a zone exists because node.yml `lan:` names it. Each entry holds the node's attachment (`link`/`match`/`name`, `address`,
  `secondary`, split-ha's `network`, the IPv6 address) and the zone's own settings (`domain`, `dns`, `to_local`, `to_wan`, `ntp`,
  `remote_networks`, `mode`, `ipv6.ra`). dmzd.yml `zones: {NAME: {dhcp}}` (Q-CFG-12, R-CFG-62) holds only DHCP.
- Everything that uses zones is in dmzd.yml (`firewall.zones`, `firewall.nat`, routes, DHCP). R-CFG-60 already calls five of the zone keys
  "shared keys" while they are stored per node. On a pair the zone set is two hand edits that nothing checks agree.
- Field evidence (x707, 2026-12-30): a node.yml built by `dmzctl links` has no `remote_networks`, and the copied dmzd.yml's SNAT sources
  behind BGP then fail validation ("not in the LAN"): the zone's settings were missing on the second node.
- Cliff's proposal (#17): A, the zone in dmzd.yml and node.yml only attaches to it; B, keep it as it is.

## Proposal

A, in schema 3 (Q-CFG-19), in the same migration as `ha_shared`:

1. dmzd.yml `zones: NAME:` holds the zone: `domain`, `dns`, `to_local`, `to_wan`, `ntp`, `remote_networks`, `mode`, `ipv6.ra`, `dhcp`.
2. node.yml `lan:` entries hold this node's attachment only: `zone: NAME`, `link`/`match`/`name`, `address`, `secondary`, `network`, the IPv6
   address. The WAN and uplinks stay node roles, not zones.
3. The merge folds each zone's settings into its `lan` entry: the merged document, validation and every rendered file are unchanged.
4. An attachment naming an undefined zone is refused. A zone defined but not attached on this node: a warning on a single box (the page can
   define a zone first and bind it afterwards); refused on an HA pair (a zone one node does not serve drops out at failover).
5. The old layout is read with a warning and moved by the schema migration (automatic: nothing to choose).
6. `dmzctl links role LINK zone NAME --address CIDR` attaches a further zone (R-CLI-124 sets a single `lan:` today).

## Decision

Owner (2026-12-30), verbatim: "1. Option A from cliff's proposal sounds good.  I think that I agree with all of your other concerns."

The other concerns, as put to the owner: in schema 3 with `ha_shared` (one migration on the field units, not a schema 4 later); a zone
defined but not attached on this node a warning on a single box and refused on an HA pair; an attachment to an undefined zone refused. The
proposal above, as written.

## Actions

- [x] R-CFG-67 (config.md), the merge and split, `migrate split` (keeps each file's opening comments), the snippets, examples/home and
  examples/standalone, TWO-FILES.md (2.5.37, schema-3).
- [ ] As built, the zone is named by its `lan` entry's `name` (else `link`, else `lan0`) as R-CFG-62 does: no `zone:` key in node.yml, so the
  merged document stays the same. An attachment to a zone dmzd.yml does not define is the old layout (a zone with every setting in node.yml) and
  stays valid. `zone: NAME` and `dmzctl links role LINK zone NAME` are not built (R-CFG-67 gap).
- [ ] The pair's zone sync (Q-HA-11) to carry `ntp`, `remote_networks` and `mode`.
- [ ] The schema-3 migration (Q-CFG-19) stamps the layout; the page (Cliff, #17).
