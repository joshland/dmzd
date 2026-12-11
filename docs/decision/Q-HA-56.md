---
id: Q-HA-56
title: "A sync block in dmzd.yml: all or per category, and how it behaves while dmzd.yml itself is replicated"
status: decided
raised: 2026-12-11
decided: 2026-12-11
decider: owner
blocks: []
spec: [docs/spec/ha.md, docs/contracts/peer-sync.md]
related: [Q-HA-38, Q-HA-12, Q-HA-45]
superseded_by:
kind:
---

# Q-HA-56: A sync block in dmzd.yml: all or per category, and how it behaves while dmzd.yml itself is replicated

Decision: B: a per-category sync.block in dmzd.yml; a block on either node wins; AL-HA-32 (info) after 7 days (R-HA-57).

## Question

Owner (2026-12-11), verbatim: "We should have a setting in dmzd.yml which blocks sync. I agree that routing exceptions or othr features belong int
he node.yml.  However, we should be able to explicitly block replication. This ends up being important during upgrdes and migrations.  Let's build a
way to block.  a. what is synced by type/category/whatever, b. how difficult would be be to build a way to block selectivtly?"

The block is decided. Open: its granularity, and its behaviour once dmzd.yml is replicated whole (Q-HA-38 B).

## Context

What crosses between the nodes today:

| Category | What | How | Blockable today |
|---|---|---|---|
| Configuration, shared sections | `firewall`, `vpn`, `dns`, `monitor`, `performance` | pushed by hand (`dmzctl ha sync push`; R-HA-18, R-CLI-87); the peer plans, applies under its rollback timer, confirms | all or nothing, `dmzctl ha sync off` (a state file, not the config) |
| Configuration, the rest of dmzd.yml | `routing`, `bird`, `links`, `logging`, `time`, `ipsec`, `lldp`, `sysctl`, `api`, `doctor`, ... | **not synced, and drift is not reported** (field, 2026-12-11: a `routing` edit stayed on the primary) | — |
| API tokens | every token's hash and metadata | the backup pulls them sealed (R-API-23) | with `sync off` |
| Tunnel keys | WireGuard / IPsec private keys, shared zone keys | the backup pulls and adopts, never overwrites (R-HA-21, Q-HA-45) | with `sync off` |
| node.yml | `hostname`, `wan`, `lan`, `ha` | never synced (R-CFG-58) | — |
| Runtime state | conntrack (conntrackd), DHCP leases (Kea HA), VRRP | not configuration sync: this is the failover itself | no, and should not be |

## Options

- **A. All or nothing.** `sync: {block: all, reason: ...}`. The existing switch moved into the config. Small (about a day with tests).
- **B. Per category** (recommended). `sync: {block: [routing, firewall, tokens, keys], reason: ...}`, each top-level section of dmzd.yml
  plus `tokens` and `keys`, or `all`. The push already works section by section (`config.Sections`, `ReplaceSections`), so a blocked section
  is filtered out on the sender and refused on the receiver, which keeps its own copy; tokens and keys are one switch each. Drift in a blocked
  category is shown as intended, never alarmed. Moderate: a few days, most of it tests and the doctor and status output.
- **C. Below a section** (one BGP neighbor, one firewall rule). Needs merge rules for every section. Hard, and a per-node difference belongs
  in node.yml anyway (owner, above). Not recommended.

In every option:
- the `sync:` section itself is never copied, and a block on **either** node wins (the sender does not send, the receiver refuses with a message
  naming the block and its reason), so one node cannot unblock the other by a push;
- `dmzctl ha sync off` stays as the quick switch that needs no apply;
- an alert (info) after a block has stood for 7 days, so a block made for an upgrade or migration is not forgotten;
- runtime state (conntrack, DHCP leases, VRRP) is never blockable through `sync`.

## Recommendation

B, with the rules common to all options.

## Decision

Owner (2026-12-11), verbatim: "q-ha-56: option b. the alert is the correct approach, exactly what I thoguht."

Option B with the rules common to every option: `sync: {block, reason}` in dmzd.yml (schema 2), categories per top-level section of dmzd.yml plus `tokens`, `keys` and `zones`, or `all`; the `sync` section is never copied; a block on either node wins; a blocked difference is intended, never alarmed; AL-HA-32 (info) after 7 days; `dmzctl ha sync off` stays. Built as R-HA-57.

## Actions

- [x] R-HA-57, the peer-sync contract, schema_v2.json, the validator, the push and receive filters, keys and tokens, doctor and `ha sync status`, AL-HA-32, FIELD-OPERATIONS 11a (2.1.75).
- [ ] A bed scenario on a pair (a blocked `routing` or `firewall` stays different with no alarm; unblocked, it is pushed); rig I4.
