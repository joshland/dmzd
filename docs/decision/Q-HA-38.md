---
id: Q-HA-38
title: "How a pair keeps its configuration, common secrets and tokens in sync"
status: decided
raised: 2026-11-29
decided: 2026-11-29
decider: owner
blocks: []
spec: [docs/contracts/peer-sync.md, docs/spec/ha.md (R-HA-18, R-HA-21), docs/spec/overlay.md (R-OVL-5), docs/spec/cli.md (R-CLI-79), docs/spec/api.md (R-API-2), docs/spec/security.md (R-SEC-41)]
related: [Q-HA-8, Q-HA-12, Q-HA-13, Q-HA-32, Q-SEC-6, Q-FEAT-4]
superseded_by:
---

# Q-HA-38: How a pair keeps its configuration, common secrets and tokens in sync

Decision: B: one pair document with a `nodes:` block replicated whole by generation, common secrets and tokens with it; edit on the primary.

## Question

Owner (2026-11-29, after the field `ha add`), verbatim: "We need to talk about keeping nodes in sync.  We have focussed on dns as well as dhcp but not
enough on rules themselves.  We need a prooper way to propagate changes from node to node - even if this means schema changes.  We should talka bout the
best approach.  dmz-mcp tokens should work across all units in a HA clustr, as should promtheus tokens."

## Context

The peer sync (peer-sync contract, R-HA-18) copies the shared top-level sections (`firewall`, `vpn`, `dns`, `monitor`, `performance`) to the peer on
request, replacing them whole; AL-HA-14 and AL-HA-15 raise on drift. It needs `admin.peer` and the admin overlay, which `ha add` does not set up (R-OVL-5
not built), so on the field pair nothing was synced and a stale port forward on the secondary went unnoticed. Either node can be edited; a push happens
only when asked. API tokens are per node (R-API-2), so a dmz-mcp or Prometheus token works on one node.

## Options

- **A. Two documents, automatic push.** A confirmed apply on the primary pushes the shared sections; the secondary refuses local edits of them. No schema
  change; still split by top-level section, and no rule edits while the primary is down.
- **B. One document for the pair.** A schema change: `gateway.yml` is the same on both nodes, with a `nodes:` block for what is a node's own (hostname,
  own addresses, NIC MACs, role, priority). An apply on either node gets a generation number and is sent whole to the peer; the standby applies first
  under its rollback timer, then the active node. Drift is a digest difference; a concurrent edit is caught by the peer's higher generation. Common
  secrets and the API token list travel the same sealed channel, so one dmz-mcp or Prometheus token works on both nodes and the VIP. `ha convert`
  migrates a pair.
- **C. An outside source of truth** (git or Terraform drives both nodes). Helps Terraform users only.

Whatever the choice, the first step is `ha add` building `admin.peer` from the pairing it already does (keys and certificate pin).

## Recommendation

B.

## Decision

Owner (2026-11-29), verbatim: "Sync: ok, I have been too focussed on bootstrap to remember.  that is all excellent news.  I thought we had a sync plan,
and that is accepted.  I think that Option B. sounds best.  For terraform, we expect that the TF repo will be responsible for keeping both nodes in
sync. If there are node-specific secrets and common-secrets, we'll just need to ensure that management for those is predictable and handled properly
with dmzd and the terraform state."

Option B: one pair document with a `nodes:` block, replicated whole by generation, common secrets and API tokens carried with it; per-node secrets stay
on their node (owner's rule, report-77). Under Terraform the TF repository keeps both nodes in sync (it applies to each node); dmzd's own replication
must not fight it, and the split of node-own and common secrets must be predictable for the Terraform state.

**Where edits are made** (owner, 2026-11-29, verbatim): "edits: If we have a node preference, it should be on the primary. The VIP provides a
convenient way to reach the primary.  However, changes in the secondary during HA will mean that generation managed documents are a must.  I think that
we strongly encourage the user not to change the standby node." So: edits go to the primary (reached on the VIP); the secondary can be edited (it may be
the active node after a failover), so the document carries a generation and a stale edit is refused; dmzctl, dmz-mcp and the docs strongly discourage
an edit on the standby (a warning that names the active node).

**On a Terraform-managed pair** (owner, 2026-11-29, verbatim): "q-ha-38: let's do option c - we should test this, but I think it's the best
result." Option (c) of the follow-up: dmzd's replication stays on under Terraform, and a write whose content equals the current generation's changes
nothing (no new generation, no apply, no push). Terraform writes both nodes; its second write finds the document already replicated and is a no-op; a
Terraform run that stops after the first node is completed by dmzd's own replication. The owner asks for a test of it: a Terraform apply to both nodes
of a pair (provider tests and a bed or rig run) shows one generation, one apply per node and no drift.

Still to answer before the spec is written: the apply order, standby first then active (proposed).

**Access keys common, identity per node** (owner, 2026-11-30, verbatim): "Per-node should be wireguard and actual signed certificate.  But, API tokens, Prom tokens, MCP tokens should all be held in common for the stac.  The Stack is essntially a cluster, and the access keys for external services should work across all of them.  The per-node identity items, such as ha wireguard or certificates should be unique". So the line is: **common to the pair** are the credentials an external service holds (API tokens of every scope, Prometheus tokens, dmz-mcp tokens, the Terraform provider's token) and the pair CA (R-API-18, a certificate authority, not an identity); **unique per node** are the identity items (the WireGuard key, Q-OVL-1; the API certificate and its key, R-API-19; the HA pair key). Until built, a token made on one node is not accepted by the other (R-API-2, docs/admin/OBSERVABILITY.md says one token per node).

## Actions

- [ ] `ha add` builds `admin.peer` and the admin overlay from its pairing (R-OVL-5).
- [ ] Schema: the `nodes:` block and the migration in `ha convert`; the peer-sync contract rewritten for whole-document replication by generation.
- [x] (2.0.45, R-API-23; local bed, rig and field pair not yet run) The API token list replicated (every scope; revoking on one node revokes on both; the token's secret never leaves the sealed channel, only its hash and metadata), so one Prometheus, dmz-mcp or Terraform token works on both nodes (owner, 2026-11-30); common secrets replicated; per-node secrets never (R-SEC-41 list); the Terraform provider's handling of both kinds.
- [ ] An identical write is a no-op (no new generation); Terraform applying to both nodes of a pair is tested (provider tests, a bed or rig run).
- [ ] Tests naming the new R-ids; a bed scenario; a rig run.
