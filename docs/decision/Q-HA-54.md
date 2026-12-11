---
id: Q-HA-54
title: "keepalive-dmzd with a different heartbeat key on each node is a permanent split brain. What should a node do with frames from its pinned peer that fail the MAC?"
status: open
raised: 2026-12-11
decided:
decider: owner
blocks: [R-ELECT-21]
spec: [docs/spec/ha-elector.md]
related: [Q-HA-51, Q-HA-39]
superseded_by:
kind:
---

# Q-HA-54: keepalive-dmzd with a different heartbeat key on each node is a permanent split brain. What should a node do with frames from its pinned peer that fail the MAC?

Decision: Not decided.

## Question

R-ELECT-21 says a frame without a valid MAC never changes the election. When the two nodes hold different keys (a key rotated on one node,
a config pushed to one, a hand-edited key file), each drops the other's every frame and takes MASTER: both hold the VIPs until someone
notices. What should keepalive-dmzd do instead?

## Context

- **The lab** (tests/elector/lab.py `key-mismatch`, 2026-12-11, 2 runs): the standby restarted with another key takes MASTER after its
  startup grace (4.0 s); **26 s of two holders, and both still hold at the end of the run**. Nothing in the core distinguishes "the peer
  is dead" from "the peer speaks with another key".
- keepalived has the same failure with a mismatched `auth_pass` (VRRPv2) and none to have under VRRPv3, which has no authentication.
- R-HA-8 already requires the key's equality on every node at apply, and `dmzctl ha peer sync` pushes it (2.0.37); the mismatch needs a
  path around those (a hand edit, a restore of one node, a half-finished rotation).
- Any rule that lets an unauthenticated frame hold back a takeover gives an attacker who can send from the peer's address a way to block
  failover (an outage, not a hijack). The peer's link-local address and MAC are pinned (R-ELECT-21; Q-HA-51 B proposes nft pinning of the MAC
  on the live interfaces), and on a direct HA cable no third party can send at all.

## Options

- **A. Alert only.** Frames from the pinned peer that fail the MAC raise an alert at once (`AL-HA-...`: "the peer is heard but its
  heartbeat key differs") and `dmzctl ha status` says so; the election is unchanged. The split brain stays until an operator acts, but it
  is named within a second instead of found by its symptoms.
- **B. A, and the failed frames count as "the peer is alive" for a node that is not MASTER.** A BACKUP that hears the pinned peer, from its
  pinned address and MAC, with a bad MAC does not take over; the MASTER keeps the role. In the lab case: no dual hold, the old master
  stays. Cost: a forger on the peer's address and MAC holds back a takeover when the real master is dead (an outage while the forgery lasts).
- **C. Two keys during a rotation.** A node accepts the current and the previous key (as the sync channel could), so a rotation done in two
  steps never mismatches; with A for the rest.
- **D. Leave it.**

## Recommendation

A and C, and B only on the HA link (where the peer's address and MAC cannot be forged from a LAN). A names the failure at once, C removes
its most likely cause, and B on the HA link closes the split brain where it cannot be abused.

## Decision

Not decided.

## Actions

- [ ] The owner's choice; then R-ELECT-21 and an alert in docs/admin/ALERT-CATALOGUE.md, a simulator fault (a peer with another key), and
  the lab's `key-mismatch` becomes a check.
