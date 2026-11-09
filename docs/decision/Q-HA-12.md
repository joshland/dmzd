---
id: Q-HA-12
title: "How does the pair 'refuse a zone mismatch' (Q-HA-11) when a validator sees one document?"
status: open
raised: 2026-11-09
decided:
decider: owner
blocks: ["R-HA-18"]
spec: ["docs/spec/ha.md R-HA-18"]
related: ["Q-HA-11", "Q-DNS-6"]
superseded_by:
---

# Q-HA-12: How does the pair "refuse a zone mismatch" (Q-HA-11) when a validator sees one document?

## Question

Q-HA-11 decided that the shared zone keys (`dhcp`, `domain`, `dns`, `to_local`, `to_wan`, `ipv6.ra`) are kept equal on a pair and that "the validator on a pair **refuses** a mismatch, not only a warning". A validator reads one
document, so it cannot see the peer's. Today a difference is reported by `dmzctl doctor` as AL-HA-14 (a defect) and repaired by the sync push; nothing refuses it (docs/spec/ha.md R-HA-18, "gap"). What does "refuse" mean, concretely?

## Context

The sync push (`POST /v1/sync/push`) sends this node's shared sections to the peer, which applies them under the rollback timer; then this node applies its own document. Between those two steps the nodes differ for a short time. Kea HA needs equal subnets and
pools, and the DNS names depend on the same keys, so a long difference is a defect; a deliberate, short one during a change is not.

## Options

- **A. Refuse at apply, against the live peer.** `apply` and `plan` on a node with HA and a configured peer ask the peer for its shared zone keys; when the peer answers and the new document's keys differ, the apply is refused, naming the zone and key and saying "push the sync first". An unreachable peer is a warning, not a refusal (fail open: a dead peer must not stop the survivor from applying). A zone key is then changed with the sync push (peer first, then this node).
- **B. Refuse only inside the sync flow.** The peer's plan refuses a pushed document whose zone keys differ between the two shared copies; direct applies stay allowed and only AL-HA-14 reports the difference afterwards.
- **C. Alert only.** Drop the refusal from Q-HA-11: AL-HA-14 and the doctor stay the safety net, the push stays the repair.

## Recommendation

A. It is what Q-HA-11 says ("refuses, not only a warning") without a new service: the peer call already exists (`GET /v1/sync/shared`), and failing open keeps a down peer from blocking the survivor. The cost is one more step when an operator changes a shared zone key (push first), which is the point of "lock step".

## Decision

Not decided.

## Actions

- [ ] The check in `Service.Plan` and `Service.Apply` (internal/api), the message, tests with two documents that differ only in a reservation (Q-HA-11's test), an unreachable peer (warn, not refuse) and the sync push itself (which must not be refused by its own difference).
- [ ] docs/spec/ha.md R-HA-18: the gap closed; docs/contracts/peer-sync.md.
