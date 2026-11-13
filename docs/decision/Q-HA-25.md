---
id: Q-HA-25
title: "Does the key ha.link.mode survive now that v4 is gone?"
status: open
raised: 2026-11-13
decided:
decider: owner
blocks: []
spec: [shared-wan-lease.md]
related: [Q-HA-9, Q-HA-14, Q-HA-22]
superseded_by:
---

# Q-HA-25: Does the key ha.link.mode survive now that v4 is gone?

## Question

Q-HA-22 removed the `v4` mode and left one open point: "Whether `ha.link.mode` survives as a key at all is the owner's call (proposed: it goes, as `overlay` did)." S-7 step 2 removed `v4`: `mode: v4` is refused, `mode: linklocal` is accepted and says nothing, and an absent `ha.link` is the link-local default. The key now has exactly one legal value.

## Options

- A. Keep the key as it is now (`linklocal` only, optional, no effect). No document breaks; the key is dead weight in the schema.
- B. Remove it like `overlay`: a config that sets `ha.link.mode` is refused with "this key is gone". Cleaner schema; breaks the documents (and rig configs, `tests/rig/rigcfg.py` `ha_ll`, QUICKSTART.md) that still write `mode: linklocal`.

## Recommendation

B, in a release of its own, after the rig configs and the documentation stop writing the key. Until the owner answers, A is what the code does, so nothing breaks.

## Decision

Not decided.

## Actions

- [ ] The owner answers.
- [ ] If B: refuse the key in `internal/validate/halink.go`, drop it from `HALinkSchemaFragment`, change `rigcfg.ha_ll`, QUICKSTART.md, BOOTSTRAP.md.
