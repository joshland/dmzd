---
id: Q-HA-10
title: "How does a shared-ha pair approve and pin each other over link-local (the pairing step)?"
status: decided
raised: 2026-11-03
decided: 2026-11-03
decider: owner
blocks: [Q-HA-9]
spec: [formula:docs/spec/10-ha.md, formula:docs/spec/08-vpn.md]
related: [Q-HA-9, Q-FEAT-4, Q-CLI-12, Q-CLI-13, Q-HA-3]
superseded_by:
---

# Q-HA-10: How does a shared-ha pair approve and pin each other over link-local (the pairing step)?

## Question

Q-HA-9 lets the two nodes of a pair find each other by IPv6 link-local (LL) on the HA link and build the admin overlay on top of it. LL discovery is a multicast hello, so
any host on the segment can answer. The owner decided (2026-11-03) that bootstrap needs an explicit approval step. What is that step, and what does the overlay pin?

## Context

- Today `dmzctl bootstrap` (Q-CLI-12, Q-CLI-13) uses a token that carries `vrid`, `vip.lan` and the peer's address; the admin copies it to the other node (`--join`).
- The overlay's pairing commands (`dmzctl admin`, docs/dev/design/overlay-api-v2.md S1) are still open: "one node issues a request, the other approves".
- Without a pin, a first-contact hello is trust on first use (TOFU) on the most sensitive link of the pair.

## Options

- **A. A pinned peer key in `gateway.yml`** (`ha.peer_key`, the peer's WireGuard public key). Approval is copying the key. Simple and auditable, but a key must exist
  before the first contact, so it is awkward for a fresh pair.
- **B. Compare and confirm** (`dmzctl ha pair`): each node shows the discovered peer's key fingerprint and a short code derived from both keys; the admin checks that the
  two consoles show the same code and confirms on both (like a Bluetooth numeric compare). The result is stored as the pin. No secret is typed, and a wrong neighbour on
  the link shows a different code.
- **C. The existing bootstrap token carries the peer's fingerprint.** The first node prints the token with its fingerprint; `--join` on the second pins it. Reuses the
  flow of Q-CLI-12, but the token has to be transported, and it proves only one direction unless both nodes issue one.

## Recommendation

**B, run inside `dmzctl bootstrap`, with the result written as the pin that A would hold** (so A stays the way to pre-seed or to repair a pin). C is a later convenience.
The reason: it asks the admin for an explicit decision at the moment the risk exists, and needs no pre-shared secret. A re-pair (new NIC, new keys) is the same command and
is logged. Until a pin exists the overlay and the LL hello carry no state, only the hello.

## Decision

**Option B** (owner, 2026-11-03): compare and confirm a short code on both consoles, run inside `dmzctl bootstrap`; the result is stored as the pin that A would hold (A stays the way to pre-seed or repair). C is a later convenience.

## Actions

- [x] The owner picks B.
- [x] Implement `dmzctl ha pair` and the pin store (1.19.0; plan step 6, first half). Running it from inside `dmzctl bootstrap` and the overlay's use of the pin are still open.
