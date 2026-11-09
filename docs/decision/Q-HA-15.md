---
id: Q-HA-15
title: "How do the VRRP password and the guard's sync key rotate?"
status: decided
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

The owner asked for advice (2026-11-09): "q-ha-13:give me advice". The advice was B.

Owner (2026-11-09), verbatim: "q-ha-13: we should enforce a maintenance on the backup node while we rotate"

Rotation of the VRRP password and the guard's sync key (option B's two phases) is **only done with the backup node in maintenance, and the tool enforces it**: `dmzctl ha rotate` refuses unless the backup is in maintenance (it puts it there itself and lifts it afterwards, naming the state it found). In maintenance the backup does not contest the VIP, so the one moment the two nodes hold different VRRP passwords cannot make two masters. The sync key can still use the key-id overlap; the maintenance covers it as well.

## Actions

- [ ] Build `dmzctl ha rotate`: maintenance on the backup (enforced), stage sealed, reload the master then the backup, verify the handshake and VRRP state, lift maintenance; rig phase.
