---
id: Q-OVL-1
title: "One WireGuard key per node for every admin overlay path, or one keypair per path"
status: decided
raised: 2026-11-30
decided: 2026-11-30
decider: owner
blocks: []
spec: [docs/spec/overlay.md (R-OVL-1, R-OVL-2, R-OVL-5), docs/spec/cli.md (R-CLI-84)]
related: [Q-FEAT-4, Q-HA-38]
superseded_by:
---

# Q-OVL-1: One WireGuard key per node for every admin overlay path, or one keypair per path

## Question

report-79: each admin overlay path (`wgadm-lan`, `wgadm-ha`) has its own private key, but `admin.peer` holds one `public_key`, which the
renderer writes into the peer section of every path; with `paths: [lan, ha]` the `ha` tunnel gets the peer's `lan` key and never
completes a handshake. Fix it by giving a node one overlay key for all its paths, or by carrying one peer key per path.

## Context

`dmzctl ha peer setup` (2.0.36) sets up the `lan` path only and refuses `--paths lan,ha` for this reason. No field node uses the `ha` path.

## Options

- **A. One overlay key per node.** Both interfaces of a node read the same private key; `admin.peer.public_key` stays one value. No schema
  change.
- **B. One keypair per path.** `admin.peer` carries the peer's public key per path; a schema change.

## Recommendation

A (fewer values to keep in sync, no schema change).

## Decision

Owner (2026-11-30), verbatim: "each tunnel must have it's own keypair. There is no other way to make this work"

Option B. Every overlay tunnel keeps its own keypair (`/etc/dmz/admin/<iface>.key`, as R-OVL-2 has it); `admin.peer` carries the peer's
public key for each path (for example `public_keys: {lan: ..., ha: ...}`; the shape is settled in the spec change, with `public_key` read as
the `lan` key so that existing documents stay valid); the renderer writes each path's own peer key; `dmzctl ha peer setup` writes every path's
key from the keys the peer already sends, and `--paths lan,ha` is accepted. The Terraform provider and the peer sync treat the per-path keys as
per-node values.

## Actions

- [ ] Spec: R-OVL-1 (the per-path keys in `admin.peer`, validation), R-OVL-2 (each path's peer key), R-OVL-5 and R-CLI-84 (`ha peer setup`
  writes every path).
- [ ] Build with tests naming the R-ids (TestAdminOverlay_ROVL2_EachPathHasItsPeersKey), V20 on the local bed with `--paths lan,ha`; report-79
  fixed.
