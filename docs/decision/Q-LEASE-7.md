---
id: Q-LEASE-7
title: "Is the lease witness optional, and is it built as its own binary?"
status: decided
raised: 2026-11-09
decided: 2026-11-09
decider: owner
blocks: []
spec: [shared-wan-lease.md]
related: [Q-LEASE-1, Q-LEASE-2, Q-LEASE-5, Q-LEASE-6]
superseded_by:
---

# Q-LEASE-7: Is the lease witness optional, and is it built as its own binary?

## Question

R-SW-23 to 33 (the single-ip lease, self-fencing, the witness) are not built. Is this the next big piece, what is optional, and what is the witness binary?

## Context

Q-LEASE-2 (2026-10-27): one Go package, built as a small standalone binary and also runnable inside any dmzd. `cmd/dmz-witness` and `internal/witness` are stubs.

## Recommendation

Build the witness and the lease; a pair without a witness keeps working as it does today.

## Decision

Owner (2026-11-09), verbatim: "r-sw-23: the witnes is supposed to be optional.  We should build it dmzd-witness"

The witness is optional (a pair runs without one, with the Q-LEASE-1 and Q-LEASE-6 behaviour). It is built now. Owner (2026-11-09), verbatim, on the name: "dmzd-witness should b the package, we should make the bin name match"

The package and the binary are both `dmzd-witness` (renamed from the stub `dmz-witness`).

## Actions

- [ ] Build `internal/lease`, `internal/witness`, `cmd/dmz-witness` (R-SW-23 to 33), with the ha-lease contract and a rig phase.
- [x] Rename `cmd/dmz-witness` to `cmd/dmzd-witness` and every reference (2026-11-09).
- [ ] Package `dmzd-witness` separately from `dmzd` (arch, deb, rpm), as Q-LEASE-2 already asks.
