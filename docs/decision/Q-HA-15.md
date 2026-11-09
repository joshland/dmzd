---
id: Q-HA-15
title: "How do the VRRP password and the guard's sync key rotate?"
status: open
raised: 2026-11-09
decided: 
decider: owner
blocks: []
spec: [ha.md]
related: [Q-HA-8, Q-HA-13]
superseded_by:
---

# Q-HA-15: How do the VRRP password and the guard's sync key rotate?

## Question

Both secrets reach the backup only at `bootstrap --join`. Should they rotate over the sealed exchange, and how, given that keepalived has no overlap window for the VRRP password?

## Options

- A. Rotate neither automatically; an explicit, operator-started `dmzctl ha rotate` for both. Accepts a brief double-master for the VRRP password.
- B. Rotate the guard's sync key with an overlap (accept the old and the new key for a window, by key id, zero risk) and the VRRP password only on the operator's command, in two phases: stage sealed on the backup, then reload the master and the backup together.
- C. Drop VRRP rotation: `auth_pass` is eight plain characters on a link the pair owns, the protection is the isolated link, and document that.

## Recommendation

B. The sync key is the one that matters and rotates safely; the VRRP password is not a strong secret, so rotating it is a maintenance act, not a scheduled one.

## Decision

Not decided. The owner asked for advice (2026-11-09): "q-ha-13:give me advice".

## Actions

- [ ] The owner picks A, B or C.
