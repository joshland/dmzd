---
id: Q-CFG-18
title: "The shared part of ha (the VIPs, vrid, secrets, sync port) moves to dmzd.yml; node.yml keeps the node's own side"
status: decided
raised: 2026-12-30
decided: 2026-12-30
decider: owner
blocks: []
spec: [docs/spec/config.md R-CFG-58 R-CFG-63, docs/spec/cli.md R-CLI-124]
related: [Q-CFG-11, Q-CFG-12, Q-CFG-15, Q-CFG-17, Q-CLI-28]
issues: []
superseded_by:
kind:
---

# Q-CFG-18: The shared part of ha moves to dmzd.yml; node.yml keeps the node's own side

Decision: A: `ha_shared:` in dmzd.yml holds vip, vrid, auth_pass_file, sync_key_file, sync_port; node.yml keeps the node's own side.

## Question

R-CFG-58 puts the whole top-level `ha:` in node.yml. The VIPs (`ha.vip.*`), the VRRP id, the secret files and the sync port are the same on
both nodes of a pair, so a pair node built by command (field x707, fw0, 2026-12-30) has a dmzd.yml copied from its peer and still none of the
shared addresses: 79 validation problems, about 75 of them port forwards and SNAT naming a VIP that is "not a configured WAN address".

## Context

- Q-CFG-11 (owner, 2026-12-03): "Anything node specific and configurable to the node only should be in node.yml." The record reads the test as
  "whether the value differs between the nodes of a pair (interface identities, addresses, MACs, `ha`'s own side)". The implementation moved
  whole top-level keys, so the shared part of `ha` went with it. No owner answer put the VIPs in node.yml.
- The same correction was made twice: Q-CFG-12 moved every zone's `dhcp` to `zones:` in dmzd.yml, Q-CFG-15 the HA timing to `ha_timing:`.
- Owner (2026-12-30): "Before we build more, we shold consolidate.  We're fixing absent design with ugly hacks.  The steps needed to build
  and configure the local box are not sprawl.  The VIP management exists in node.yml.  Is there a reason that we need to keep it there?  I
  can't recall the decision that led to this.  Links, node-specific addresses, etc belongs in node.yml."

## Options

- **A. A separate key `ha_shared:` in dmzd.yml** (the Q-CFG-12 and Q-CFG-15 pattern): `vip` (whole), `vrid`, `auth_pass_file`,
  `sync_key_file`, `sync_port`. node.yml keeps `enabled`, `role`, `interface`, `peer` and the rest. Merge folds it into `ha`, so the merged
  document, validation and every rendered file are unchanged. A copy still in node.yml is read; in both files dmzd.yml's wins with a warning;
  the next write (or `dmzctl migrate split` on a split box) moves it. `dmzctl links role LINK ha --address CIDR --peer IP --as primary|secondary`
  writes only the node's own side. `links role` takes `--address` only when given; the files wait until every role has one.
- **B. `ha:` in both files.** Rejected before for `lan:` (Q-CFG-12) and for the timing (Q-CFG-15).
- **C. Keep it.** A pair node needs its peer's `ha:` copied by hand, or a mirror command.

## Recommendation

A.

## Decision

Owner (2026-12-30), verbatim, to the proposal of option A (the shared part under a key beside `ha_timing:`, a node.yml copy read and moved at the
next write, `links role ... ha` writing only the node's three facts, addresses optional, no `ha mirror`): "yes, and if you have the answers you
need, build."

A, as written under Options.

## Actions

- [x] R-CFG-66 (R-CFG-64 was taken): `ha_shared:` split, merge, warnings, the write without the node permission, `migrate split` on a split box, the doctor's `config.ha_shared`, the API (R-API-28, R-API-30), the snippets; R-CFG-58 amended.
- [x] R-CLI-124: the ha role by command, addresses optional.
- [x] SENSE-HA-TAKEOVER and TWO-FILES name the new layout.
- [ ] The pair sync carries `ha_shared` (as `ha_timing`, an open action of Q-CFG-15).
