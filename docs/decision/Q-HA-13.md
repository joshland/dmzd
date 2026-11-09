---
id: Q-HA-13
title: "Seal the keys and secrets the HA nodes share to the nodes' own paired WireGuard keys"
status: decided
raised: 2026-11-09
decided: 2026-11-09
decider: owner
blocks: ["R-HA-21"]
spec: ["docs/spec/ha.md R-HA-8, R-HA-21", "docs/contracts/peer-sync.md"]
related: ["Q-HA-8", "Q-HA-10", "Q-HA-9"]
superseded_by:
---

# Q-HA-13: Seal the keys and secrets the HA nodes share to the nodes' own paired WireGuard keys

## Question

Owner idea (2026-11-09, on Q-HA-8): the HA nodes have their own WireGuard keys, and starting a connection involves approving them (Q-HA-10). Those keys are a public-key basis for exchanging **other** encrypted material: use the nodes' WireGuard keys to encrypt and synchronise every other key between the nodes. Does that improve the process, is it redundant, should it replace what Q-HA-8's implementation does?

## Context

Today (1.28.0) the backup pulls the primary's site-to-site and road-warrior tunnel keys over the admin overlay's API: TLS 1.3 with a pinned certificate, an apply-scope bearer token, and, where the overlay or the link-local transport is on, inside WireGuard as well. That protects the transport; the request itself proves "someone with the token" and not "the paired node". Other secrets the nodes must share are still copied by hand: the VRRP password (`ha.auth_pass_file`, R-HA-8) and the guard's sync key. The nodes' identity keys already exist and are approved: the pair key and pin store (`dmzctl ha pair`, `/var/lib/dmz/ha/pair.key`, `peer.json`; WireGuard keys are X25519) and the admin overlay's node keys.

## Options

- **A. Keep it as built.** The pinned, token-authenticated API carries the keys. Nothing redundant is added; the VRRP password and the sync key stay manual.
- **B. Add a sealed layer, keep the outer layers.** A key bundle (tunnel keys, and later the VRRP password and the sync key) is sealed to the peer's paired node key: an ephemeral X25519 key for confidentiality (HKDF to an AEAD key) plus the sender's static key in the derivation, so only the paired node could have produced it. Go 1.27's standard library has what is needed (`crypto/ecdh`, `crypto/hkdf`, `crypto/hpke`); no new dependency. The TLS pin and token stay as outer layers; the sealed payload also works over any carrier, including the guard's signed-but-not-encrypted channel and a file copied by hand on a pair without the admin overlay.
- **C. Replace the outer layers with the sealed payload.** Drop the token and pin for key sync: one trust root, the pairing.

## Recommendation

**B.** It is not redundant: the transport already hides the bytes, but only B ties the message to the approved node identity (the token proves a holder of a token), carries the secrets that are still copied by hand today (VRRP password, sync key) with the same mechanism, and does not depend on the admin overlay being up. It does not give forward secrecy against the recipient's key (the recipient holds the plaintext anyway) and it does not remove a layer: the cost is one more small crypto step to build and test, and a dependency of key sync on the nodes having been paired (the pair key exists in link-local mode and with the admin overlay; a v4-mode pair without either has no node keys, and keeps using the API path). C trades defence in depth for fewer settings; not now.

## Decision

Owner (2026-11-09), verbatim: "q-ha-13: option b."

Option B: the tunnel keys (and later the VRRP password and the guard's sync key) are sealed to the peer's paired node key, as a layer on top of the pinned, token-authenticated API, which stays. The sealed payload also works over any carrier. A pair without node keys keeps using the API path alone.

## Actions

- [x] (1.30.0) A sealed bundle format (sender and recipient node public keys, ephemeral key, nonce, ciphertext, a version byte) in a small package (internal/ha/seal) with test vectors; `GET /v1/keys/tunnels` answers sealed to the caller's node key when the pair keys exist.
- [ ] (open, 2026-11-08 finding) The VRRP password and the guard's sync key already reach the backup at `dmzctl bootstrap --join` (SSH, one-time nonce; R-HA-8 now says so). What stays open is *rotation*: both secrets would ride the sealed key exchange so one `dmzctl ha keys rotate` on the primary changes them on both nodes. Not built: changing the VRRP password on a running pair needs a coordinated keepalived reload on both nodes (a brief window where they disagree breaks the election), a design the owner has not seen yet.
- [x] (1.30.0) docs/contracts/peer-sync.md, docs/spec/ha.md R-HA-21 and the new R-HA-24. [ ] open: R-HA-8 and a rig phase for the sealed exchange.
