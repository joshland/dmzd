---
id: Q-HA-20
title: "Should the pairing code resist an attacker who can choose keys?"
status: decided
raised: 2026-11-09
decided: 2026-11-10
decider: owner
blocks: [S-4 (docs/dev/REMEDIATION_PLAN.md)]
spec: [shared-wan-lease.md, ha.md]
related: [Q-HA-9, Q-HA-13, Q-HA-19]
superseded_by:
---

# Q-HA-20: Should the pairing code resist an attacker who can choose keys?

## Question

The six-digit pairing code can be ground by an attacker on the link (review item S-4). Should the pairing protocol change so that the code means something
even against an attacker on the path?

## Context

- The code is `SHA-256("dmzd-ha-pair-code\n" + sorted keys)`: the first 32 bits, mod 10^6, about 20 bits (`internal/ha/pairing/keys.go`, `Code`). There is no
  commitment step: each side's key is sent in the clear before the code is shown.
- An on-path attacker who holds the sync key (needed to sign hellos) can sit between A and B. It sees both real keys, presents its own key M to A and M' to B,
  and generates about 2^20 X25519 keys (seconds of work) until Code(A, M) equals Code(B, M').
- Both consoles then show the same code, the admin confirms, both nodes pin the attacker, and the sealed tunnel keys (R-SEC-33) go to the attacker.
- So against this attacker the code adds almost nothing beyond the sync key. Against a wrong neighbour on the link (the case it was built for), it works.

## Options

- A. **Commit then reveal**, the Bluetooth numeric-comparison pattern:
  1. Each node first sends H(pub ‖ nonce).
  2. Only after receiving the other's commitment does it reveal pub and nonce.
  3. The code is computed over both keys and both nonces.
  - An attacker must commit before it sees the value it needs to match, so it gets one guess in 10^6 per attempt.
  - Old nodes cannot pair with new ones. Pairing is rare, and Q-HA-19 sets the window.
- B. **A longer code** (8 or 9 digits) over the same hash: 2^27–2^30 work, still feasible offline. Cheaper, weaker.
- C. **Keep it** and document that the code protects against a wrong neighbour, not an attacker who holds the sync key.

## Recommendation

A. The code is shown to the admin as the security check of pairing; it should hold against the attacker the threat model names (e, a rogue node on the HA
link). The protocol change is small and contained in `pairing`.

## Decision

Owner (2026-11-10), verbatim: "q-ha-20: option a"

Commit then reveal. Each node sends H(pub ‖ nonce) first and reveals pub and nonce only after it holds the other's commitment; the six-digit code is computed over both keys and both nonces. The pairing protocol version goes up (Q-HA-19 sets which versions may pair). Work item S-4.

## Actions

- [x] The owner picks (option A, 2026-11-10).
- [x] Spec: R-SW-38 in shared-wan-lease.md and the contract docs/contracts/ha-lease.md (pairing protocol version 2, with a test vector), 1.33.5. The protocol version is the pairing version in the frame (`pv`); Q-HA-19's N/N-1 window (A-3) does not cover pairing: both nodes need version 2 to pair.
- [x] Tests: `TestCode_RSW38_GrindingCannotChooseTheCode`, `TestVerifyReveal_RSW38_TheCommitmentBinds`, `TestDiscover_RSW38_RefusalsAndTheCommitmentBinds`, `TestPair_RSW38_AttackerAndOldPeerAreRefused` (1.33.5).
- [ ] Rig proof pending: rig block L2 (`tests/rig/suite_l.py`, `dmzctl ha pair --yes` on both nodes, same code) runs the new exchange unchanged (the output line `code  ddd ddd` is as before); it has not been run on the new build. No rig-side code change was needed.
