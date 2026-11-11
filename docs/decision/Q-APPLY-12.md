---
id: Q-APPLY-12
title: "Impact class in the plan"
status: decided
raised: 2026-11-11
decided: 2026-11-11
decider: owner
blocks: []
spec: [docs/spec/apply.md]
related: [Q-APPLY-11]
superseded_by:
---

# Q-APPLY-12: Impact class in the plan

## Question

plan.json says what changes but not how risky the change is. Fable's FS-APPLY-1. The owner asked whether it helps with the many vectors that threaten firewall stability.

## Decision

Owner (2026-11-11), verbatim: "Item 5: Do your best, and we will have to find some real world problems to help us harden" (and: 'Will this help us deal with the many vectors which may threaten the firewall stability?')

The answer given: it covers the operator's own change, not external vectors (floods, a failing peer, a full disk). Classes proposed: none, control-plane, flows, role, and a fifth for a change that may drop management access; one class on the whole plan, the worst effect. The class names are provisional and are hardened against real cases as they appear. Changes every plan.json golden.

## Actions

- [x] R-APPLY-57 built (plan field `impact`, one class on the plan, TestImpact_RAPPLY57). No golden changes: the class is derived from the apply's actions at plan time, not from the rendered files, so `plan.json` goldens are untouched (the earlier note that every plan golden changes was wrong).
- [ ] One class per action, print it in `dmzctl apply` and the confirm prompt, and the management-session class once a real case exists.
- [x] Owner (2026-11-11), verbatim: "That's fine, and leans on 1a for collecting more evidence" (leaving out the management-access class for now; the evidence comes from odd-signal reports, Q-LOG-2).
