---
id: Q-APPLY-5
title: "What goes into the plan hash"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/12-apply.md R-APPLY-51]
related: []
superseded_by:
---

# Q-APPLY-5: What goes into the plan hash

## Question

Plans are content-addressed (R-APPLY-51). What does the hash cover?

## Context

**What the hash is for.** A plan is shown, read, then applied, maybe minutes later and maybe from another client (Terraform plans in one step and applies in
another). If the box changed in between, the plan no longer describes what the apply would do. dmzd refuses such an apply (R-APPLY-51) by comparing a hash taken at plan
time with one taken at apply time. What goes into the hash decides which changes make a plan stale.

Examples:
- 10:00 you plan; 10:01 a colleague changes the config through the WebUI; 10:02 you apply your plan. It must be refused: it would undo their change without showing it.
- You plan; someone edits `/etc/kea/kea-dhcp4.conf` by hand; you apply. The plan said "no change to Kea", but the apply would overwrite the hand edit.
- You plan; dmzd is upgraded and renders one file differently; you apply. The plan did not show that change.
- You plan; a DHCP client on the LAN renews its lease, a counter moves, the clock ticks. This must **not** refuse the apply, or no plan would ever apply.

**The candidates:**
1. the configuration document (normalised), which catches the first example;
2. the rendered output and the dmzd version, which catch the third;
3. the observed state, but only the facts the diff actually read: the hashes of the files the plan owns or writes, the links and their properties that the plan compares,
   the enabled/active state of the units it touches. This catches the second example and ignores the fourth. Not included: counters, leases, addresses the plan does not
   depend on, time.

Secrets enter as hashes, never in plain text. With HA each node plans and confirms for itself (Q-APPLY-4), so each node's hash covers its own state.

**When a plan is refused,** dmzd says which part changed (the document, the version, or which observed facts) and the client plans again; Terraform does that itself.

## Recommendation

All three: the normalised document, the rendered plan with the dmzd version, and only the observed facts the diff read. No time limit on a plan: staleness is detected by content, not age.

## Decision

Owner (2026-10-27), verbatim: "need more info"

Owner (2026-10-27), verbatim: "I accept your proposal ehere."

The plan hash covers the normalised document, the rendered plan with the dmzd version, and only the observed facts the diff read (owned and written file hashes, compared link properties, the state of touched units). Secrets enter as hashes. Plans do not expire by age. A refused apply names what changed.

## Actions

- [ ] Spec 12 part B: R-APPLY-51 with this content
