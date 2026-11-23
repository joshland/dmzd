---
id: Q-APPLY-9
title: "A dropped virtual link is waited for before networkd is reloaded"
status: decided
raised: 2026-11-02
decided: 2026-11-02
decider: owner
blocks: []
spec: [formula:docs/spec/12-apply.md]
related: [Q-APPLY-8]
superseded_by:
---

# Q-APPLY-9: A dropped virtual link is waited for before networkd is reloaded

## Question

When an apply drops a virtual link (here: the 6in4 tunnel `he-wan0` on a shared WAN) the engine waits for the link to come back (R-APPLY-18: 21 attempts, one second
apart). The link comes back when systemd-networkd reads its files again, which is the `reload networkd` handler. The engine ran the wait at step 12 and the networkd
steps at step 14, so the wait could only succeed if networkd recreated the link on its own.

## Context

Integration mesh run 62 (rig-mesh-suite, 2026-11-02), sa-a, its `site add rig1` apply: `he-wan0` was dropped at 21:18:29 (keepalived: "Interface he-wan0 deleted"), the
wait ran from 21:18:28 and gave up at 21:18:49 (`dmzctl: the virtual link he-wan0 did not come up`). The link was back at 21:18:49, when the next apply reloaded networkd.
The apply failed, so the peer was not added on sa-a while the other peer was. rig-1's `he-wan0` (local VIP) was not dropped in its own peer step and passed.

## Change made (1.14.6, dmzd only)

Before the wait, when a link was dropped, the engine runs `networkctl reload` (`internal/apply/engine.go`, step 12). Nothing else changes: the wait is still R-APPLY-18,
and the handlers still run at their step. A test that pins this order is not written yet; the mesh rig run (`M.M.peer.*` on sa-a) is the check.

## Options

- A (done): reload networkd before the wait when a link was dropped. The wait then measures what the reload produced.
- B: lengthen the wait for tunnel devices. Changes R-APPLY-18's 21 attempts; not chosen, because it hides the ordering.
- C: find why the apply drops `he-wan0` at all (a netdev change, or the stale-link teardown of Q-APPLY-8). Still worth doing: a drop should be rare.

## Recommendation

A now, and C as a follow-up. The formula's apply order (the same as dmzd's before this change) is the reference; the formula's copy of this defect needs a bug report
(bug_reports/) before dmzd and the formula disagree on purpose. Decided dmzd only (see Decision).

## Decision

Owner (2026-11-02), verbatim: "dmzd only. We're not changing dmz-formua at all any more. It was a boot strap and basic concept test framework. It provided us with a
baseline for this implementation."

So: option A is kept in dmzd only. The formula is no longer changed, so no bug report or formula fix follows from this. The difference from the formula's apply order is
recorded in docs/dev/DEVIATIONS.md (Q-APPLY-9). Option C (why a drop happens at all) stays open as dmzd work.
