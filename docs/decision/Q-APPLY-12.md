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

- [ ] Spec in apply.md, a test first, golden harness update with the golden log rows.
