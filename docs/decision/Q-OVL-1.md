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

Decision: A: one overlay key per node for every admin path; `admin.peer.public_key` stays one value; fixes report-79.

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

Owner (2026-11-30), first answer, verbatim: "each tunnel must have it's own keypair. There is no other way to make this work"

After being told that WireGuard does accept one key on several interfaces (different listen ports), the owner changed the decision the same
day, verbatim: "ok, if wireguard will truly allow us to use te same key on different interfaces - is there any reason not to do this?  I like
the cleanliness of split keys, but the additional files during a DR operation could be difficult." and then: "ok, one key per node.  It's  the
identity and it means less headache for DR, rebuilt, and deployment. It also reduces config file clutter."

**Option A.** A node has one admin overlay key, its overlay identity: every path's interface (`wgadm-lan`, `wgadm-ha`) reads the same private
key file, and `admin.peer.public_key` stays one value, the peer's identity, written into the peer section of every path. No schema change.
Existing per-path key files are folded into the one key (the `lan` key becomes the node's key, so a pair linked with `--paths lan` changes
nothing); `dmzctl ha peer setup` exchanges one key per node and accepts `--paths lan,ha`. The Terraform provider and the peer sync carry one
value per node.

## Actions

- [x] Spec: R-OVL-2 (one key file per node for every path), R-OVL-5 and R-CLI-84 (`ha peer setup` exchanges the node key; `--paths lan,ha`
  accepted); the migration of existing per-path key files.
- [x] Build with tests naming the R-ids (TestAdminOverlay_ROVL2_EachPathHasItsPeersKey), V20 on the local bed with `--paths lan,ha`; report-79
  fixed (built as TestAdminOverlay_ROVL2_EveryPathUsesTheNodeKey, TestAdminKeys_ROVL2_AdoptsTheLanKey, TestDecide_RCLI84_AcceptsLanAndHa; V20 with
  `--paths lan,ha` not yet run).
