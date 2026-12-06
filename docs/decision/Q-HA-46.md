---
id: Q-HA-46
title: "An apply on the active shared-WAN node interrupts the WAN for seconds: may the guard give the role away for it?"
status: decided
raised: 2026-12-05
decided: 2026-12-06
decider: owner
blocks: [R-SW-46]
spec: [docs/spec/ha.md R-HA-25, docs/spec/shared-wan.md R-SW-46, docs/contracts (guard link fitness 9.14)]
related: [Q-HA-34, Q-HA-35, Q-HA-45]
superseded_by:
kind: spec
---

# Q-HA-46: An apply on the active shared-WAN node interrupts the WAN for seconds: may the guard give the role away for it?

Decision: A, no link yield while the apply lock is held nor for the hold-up after it (owner, 2026-12-06).

## Question

Rig run 1281 (rig-sa, phase I, 2.1.20): the base apply on the active node (sa-a) restarted `dhcpcd-wan` for a changed pin (R-SW-46) and reloaded networkd.
The WAN had no lease from 07:14:50 (the old pin refused the ISP's offer) to 07:15:00 (dhcpcd restarted with the new pin). The WAN class's hold-up (10 s,
R-HA-25 rule 1: suppression only delays up) kept the guard's WAN input "down" until 07:15:10. At 07:15:08 the peer became fit, and the guard yielded
("link failover: the wan link is down and the peer is fit"). sa-b took the role and, with takeback manual, kept it. R-SW-46 says the holder "has its lease
again without a pivot"; the apply message itself says the interruption is expected. Report-104.

## Options

- **A. The guard does not give the role away for a link while an apply runs** (the apply lock `/run/dmz/apply.lock` is held, R-APPLY-54), nor for the
  link's hold-up after it. A WAN that is still down when the hold-up ends is a real failure and moves the role as today. Cost: a real WAN failure during an
  apply waits for the apply (at most its run time, seconds to a minute).
- **B. The handlers that interrupt the WAN on purpose** (`restart dhcpcd-wan`, a networkd reload that touches the WAN) write a planned-interruption marker
  with an end time (for example 30 s) that the guard honours. Narrower than A; each new handler that touches the WAN must remember it.
- **C. The holder's own WAN hold-up does not count for link failover**: only "down" (the misses of Q-HA-34) yields, a WAN that answers again is trusted at
  once for the yield decision (hold-up still applies to taking the role). Changes R-HA-25 rule 1 for one consumer.
- **D. Keep it.** An apply that interrupts the WAN may move the role; the admin takes it back (`dmzctl ha takeback`). R-SW-46 is amended to say so.

## Recommendation

A, with C's reasoning as its limit: an apply is a deliberate, bounded act on this node, and the lock already says when it runs. B leaves the next
WAN-touching handler to forget the marker; D makes every pin change or networkd change a failover on a shared-WAN pair.

## Decision

Owner, 2026-12-06 (written as q-ha-45, answering the explanation of the changed pin in this record): "q-ha-45: yes, your recommendation is good.  I think that almost no one will use this feature, it's mostly only valuable for the rigs.  But your plan is correct."

Built in 2.1.30: the guard reads the apply lock from `/proc/locks` (never taking it) into `Obs.Applying`; no link yield while it is held nor for 13 s after (R-HA-41, contract ha-lease 9.14). A changed pin is the main case and, as the owner notes, rarely used outside the rigs.

## Actions

- [x] Amend R-HA-25 / R-SW-46 and the guard's link-fitness contract to the chosen option.
- [x] Guard change and a test that fails today (a holder's WAN down during the apply lock, the peer fit: no yield).
- [x] Rig: phase I's SW1 passes on rig-sa after a base apply that changes the pin (run 1318 on 2.1.30: 88/88, SW1's 23 checks pass, no link failover in Loki).
