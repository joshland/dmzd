---
id: Q-HA-11
title: "DHCP and DNS-registration settings of a zone are not kept equal between the HA nodes"
status: decided
raised: 2026-11-05
decided: 2026-11-06
decider: owner
blocks: []
spec: [formula:docs/spec/05-dhcp.md, formula:docs/spec/10-ha.md]
related: [Q-DNS-5, Q-HA-8, Q-HA-9, Q-CFG-5]
superseded_by:
---

# Q-HA-11: DHCP and DNS-registration settings of a zone are not kept equal between the HA nodes

## Question

The owner wants the firewalls kept in sync. Which settings must be equal on both nodes, and who makes them equal?

## Context

- Kea runs hot-standby (`libdhcp_ha`, R-DHCP-7): **leases** are replicated to the standby over the HA link.
- The config sync (`internal/api/sync.go`) carries only `SharedSections = firewall, vpn, dns, monitor, performance`. The `lan` section stays per node because it holds the node's own address, MAC and name. But `lan[].dhcp` (range, lease time, **reservations**), `lan[].domain`, `lan[].dns` (including `register_leases`) and `lan[].to_local` are **shared in meaning** and live there. Each node renders its own Kea config from its own file; nothing syncs or compares them (neither the sync nor `dmzctl doctor`). A reservation added on one node alone is unknown to the other; after a failover the standby may serve other addresses or none.
- Lease names for dnsdist (Q-DNS-5) come from each node's own Kea, so they converge through the replicated leases; they do not need syncing, but they need the same zone table (`domain`, `register_leases`) on both.

## Options

- A: sync at key level: the sync carries the shared keys of each zone (`dhcp`, `domain`, `dns`, `to_local`, `to_wan`, `ipv6.ra`) matched by zone name, and leaves `match`, `name`, `address`, `secondary` and `ipv6.address` to the node. The sync's plan shows the per-zone diff.
- B: a new shared top-level section for zone policy in schema v2 (`zones:`), the per-node `lan` keeping only the node's own facts. Cleaner, a larger change to the schema, validator, model and every example.
- C: no sync, a check: `dmzctl doctor` and the validator on the pair compare the shared keys and raise an alert (AL-HA-n) on a mismatch.

## Recommendation

A with C as its safety net (the doctor check also catches a node that was not synced yet); B when schema v2 gets its zone restructure.

## Decision

Owner (2026-11-06), on the DNS-names design: "for sane HA, we need to have consistent override behavior. The firewalls should stay in lock step as much as possible. If we have split dhcp entries, it will lead to confusion at each reconcile cycle."

Option A with C, and stricter: the shared zone keys are synced, and the validator on a pair **refuses** a mismatch (not only a warning), since Kea HA needs equal subnets and pools and the DNS names depend on the same keys. The doctor check stays as the safety net. Design: docs/dev/design/dns-names.md.

## Actions

- [ ] Key-level zone sync, the doctor/alert check, the pair validator refusal, tests with two documents that differ only in a reservation.
