---
id: Q-HA-26
title: "Does the key ha.link.mode survive now that v4 is gone?"
status: decided
raised: 2026-11-13
decided: 2026-11-13
decider: owner
blocks: []
spec: [shared-wan-lease.md]
related: [Q-HA-9, Q-HA-14, Q-HA-22]
superseded_by:
---

# Q-HA-26: Does the key ha.link.mode survive now that v4 is gone?

> Note (merge, 2026-11-13): S-7 step 2a (every pair link-local, `ha.link.mode: v4` refused, R-SW-44) was built on branch `worktree-agent-a0f8339d6ab9002a2` (commit 2826457) and is **not merged**: a VIP pair that names no `ha.sync_key_file` would get the link-local transport but no guard and so no heartbeat (see Q-HA-27). Until Q-HA-27 is answered, master keeps `v4` as it was; this record and Q-HA-27 and Q-HA-28 stand for the state after step 2a.

## Question

Q-HA-22 removed the `v4` mode and left one open point: "Whether `ha.link.mode` survives as a key at all is the owner's call (proposed: it goes, as `overlay` did)." S-7 step 2 removed `v4`: `mode: v4` is refused, `mode: linklocal` is accepted and says nothing, and an absent `ha.link` is the link-local default. The key now has exactly one legal value.

## Options

- A. Keep the key as it is now (`linklocal` only, optional, no effect). No document breaks; the key is dead weight in the schema.
- B. Remove it like `overlay`: a config that sets `ha.link.mode` is refused with "this key is gone". Cleaner schema; breaks the documents (and rig configs, `tests/rig/rigcfg.py` `ha_ll`, QUICKSTART.md) that still write `mode: linklocal`.

## Recommendation

B, in a release of its own, after the rig configs and the documentation stop writing the key. Until the owner answers, A is what the code does, so nothing breaks.

## Decision

Owner, 2026-11-13: "q-ha-26: option b".

Option B: `ha.link.mode` is removed like `overlay`; a config that sets it is refused with "this key is gone". The owner then said "Just fix q-ha-26 now, we have no actual deployments in the field", so it was done at once, with the rig configs and the documentation, in 1.35.2.

## Actions

- [x] The owner answers (B).
- [x] Done (1.35.2, owner: "Just fix q-ha-26 now, we have no actual deployments in the field"). Was, if B: refuse the key in `internal/validate/halink.go`, drop it from `HALinkSchemaFragment`, change `rigcfg.ha_ll`, QUICKSTART.md, BOOTSTRAP.md.
