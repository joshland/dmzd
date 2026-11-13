---
id: Q-HA-27
title: "A schema 2 HA pair without ha.sync_key_file cannot pair: require it or default it?"
status: decided
raised: 2026-11-13
decided: 2026-11-13
decider: owner
blocks: [R-SW-43]
spec: [ha.md, shared-wan-lease.md]
related: [Q-HA-18, Q-HA-22, Q-HA-23]
superseded_by:
---

# Q-HA-27: A schema 2 HA pair without ha.sync_key_file cannot pair: require it or default it?

## Question

Every pair is link-local now (Q-HA-22), and the pairing hello is signed with the sync key (`ha.sync_key_file`, R-SW-38, R-HA-33). The key is required with `ha.wan.shared` but optional in a VIP pair (validate/ha.go, `checkSyncKey`). The three VIP reference examples (`gateway-ha-vpn`, `gateway-ha-6in4`, `gateway-bird-ha`) name none, and `reference/examples` is the owner's. So a VIP pair written like the examples renders the link-local transport and can never be paired, hence never gets the overlay (R-SW-43), and nothing says so except a refusal in `dmzctl ha pair`. `dmzctl bootstrap` now skips its `linkpair` step for such a pair with a line that names this record.

## Options

- A. Default `ha.sync_key_file` to `/etc/dmz/ha/sync.key` in every schema 2 pair that does not name one. The examples stay valid; bootstrap generates the key for a VIP pair too (R-HA-33 already says it does). The path is in the HA key directory of S-2. No example changes.
- B. Require the key in every schema 2 HA pair (an error otherwise). The three VIP examples become invalid until the owner edits them; their goldens and a golden error case change.
- C. Leave it optional, as now: a pair without it has the link-local transport and no pairing, no overlay, no guard, and `dmzctl doctor` says "not paired".

## Recommendation

A. It keeps the examples and gives every pair the one path to pairing that Q-HA-22 asked for. B is right in principle but needs the owner's edit of three examples; C leaves the divide Q-HA-22 meant to remove.

## Decision

Owner, 2026-11-13: "Wouldn't B actually be the correct solutioN?", then "Option B, please, I will authorize the golden edits", then "updated the examples, you have my permissions to add yml and errors files".

Option B: `ha.sync_key_file` is required in every schema 2 HA pair (R-VAL-441). The owner added the key to the three VIP reference examples; the golden error case `ha-v2-no-sync-key` was added.

## Actions

- [x] The owner answers (B).
- [x] Done as B instead (validation, bootstrap's secrets step for a VIP pair, dmz-setup, migrate opnsense, the rig VIP configs); was, for A: the default in `internal/model/resolve.go`, bootstrap's primary secrets step for a VIP pair (`internal/ctl/bootstrap/bootstrap.go`, which still requires `Shared != nil`), the render of the guard unit for a VIP pair (A-2) and its golden change.
