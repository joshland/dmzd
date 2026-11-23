---
id: Q-HA-12
title: "How does the pair 'refuse a zone mismatch' (Q-HA-11) when a validator sees one document?"
status: decided
raised: 2026-11-09
decided: 2026-11-09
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

Owner (2026-11-09), verbatim: "I think that we need a configuration drift alarm. It may happen on other things as well. Most of the time, we want all of the firewall configurations to be entirely compatible, unless we're doing a stepped migation of some kind. We should also offer a way to forcibly disable sync - then substantial changes could be made on the backup and a/b testing could be completed. I think that means options B and C? We also need a clear message indicating the sync failure if fw-a cannot transmit the messages it expects to be accepted"

So: B and C, not A. A mismatch is **not refused at apply**; it is **alarmed**, and the sync push is the repair. Meaning, in plain words:
1. **A configuration drift alarm, general:** not only the six zone keys (AL-HA-14) but every shared section (`firewall`, `vpn`, `dns`, `monitor`, `performance`) is compared between the nodes; a difference raises an alarm. "May happen on other things as well": the mechanism is a drift check any shared state can join (tunnel keys already have AL-HA-11).
2. **A forced "sync off" switch,** for a stepped migration or an A/B test: while it is on, nothing is pushed to this node, this node pushes nothing and pulls no keys, and the drift is shown as intended (with who set it, when and why), not as a defect. It is explicit, visible in `dmzctl ha status` and the doctor, and never silent.
3. **A clear sync-failure message:** when this node cannot transmit what it expects the peer to accept (peer unreachable, certificate pin mismatch, token refused, the peer refused because its sync is off, the peer's apply failed and was rolled back, the peer's API did not answer afterwards), the message says which, what was expected, and what to do. The last result is kept, shown in the status and the doctor, and a failing sync raises an alarm.

## Actions

- [x] (1.29.0) **Sync switch:** `dmzctl ha sync off [--reason TEXT]`, `on`, `status`; a state file on each node (who, when, why); a node with sync off refuses an incoming sync plan/apply and key pull with a message naming the switch; its own push and pull are refused locally with the same message.
- [x] (1.29.0) **Sync result:** the last push, pull and key sync (when, ok or the failure with its cause and the fix) kept in a state file; shown by `dmzctl ha status` and the doctor.
- [x] (1.29.0, AL-HA-15 and AL-HA-16) **Drift alarm:** the doctor and the alert engine compare every shared section (digest) and the zone keys; a difference is an alarm (a new id, AL-HA-14 stays for the zone keys), reduced to an info line "intended: sync off since ..." while the switch is on; a failing sync is an alarm of its own.
- [x] docs/spec/ha.md R-HA-18, docs/contracts/peer-sync.md, docs/admin/ALERT-CATALOGUE.md; tests.
