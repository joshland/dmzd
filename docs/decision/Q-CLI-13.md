---
id: Q-CLI-13
title: "dmzctl bootstrap: how do the HA secret and shared keys reach the secondary?"
status: decided
raised: 2026-10-31
decided: 2026-10-31
decider: owner
blocks: []
spec: [dmzd:docs/install/BOOTSTRAP.md, formula:docs/spec/10-ha.md R-HA-8]
related: [Q-CLI-12]
superseded_by:
---

# Q-CLI-13: dmzctl bootstrap: how do the HA secret and shared keys reach the secondary?

## Question

The VRRP secret and the shared tunnel keys are secrets that exist on the primary and must reach the secondary unchanged. How do they travel?

## Context

A secret in a token, on a command line or in a log would leak it. The two nodes already share the HA link, and an administrator who can reach the secondary can normally
reach the primary over SSH.

## Options

- **Pairing token + SSH**: the primary prints a one-time token (its HA address, the SHA-256 fingerprint of its SSH host key, an expiry and a nonce; no secret). The
  secondary connects over SSH with the host key pinned to that fingerprint (a mismatch is refused, never a prompt) and pulls the secret and keys through a fixed command on the
  primary, so nothing crosses in the clear and a wrong host is refused.
- **Copy by hand, we verify**: bootstrap writes the files on each node and prints the exact commands to copy them; it only verifies that both nodes hold identical keys
  (compares hashes).

## Recommendation

Pairing token + SSH.

## Decision

Owner (2026-10-31), verbatim: "Pairing token + SSH (Recommended): The primary prints a one-time token with its HA address and a fingerprint. The secondary pulls the secret
and keys over SSH using that fingerprint, so nothing crosses in the clear and a wrong host is refused."

## Actions

- [x] token, pinned SSH pull and hash verification in `internal/ctl/bootstrap`
- [x] the secret never appears in the token, in arguments, in logs or in errors (tests)

## Addendum: `--primary ADDR` (2026-10-31, the implementer, not a separate owner answer)

`--join` normally dials the primary's HA address from the token. A secondary that joins before its own takeover may not have the HA link up yet, so `--primary ADDR` dials a management
address of the primary instead. The host key stays pinned to the fingerprint in the token; a mismatch is still a hard refusal. Not asked of the owner: confirm or remove it.
