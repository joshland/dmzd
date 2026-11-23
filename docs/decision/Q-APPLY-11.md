---
id: Q-APPLY-11
title: "Expiry on runtime switches; schedulable maintenance, gated"
status: decided
raised: 2026-11-11
decided: 2026-11-11
decider: owner
blocks: []
spec: [docs/spec/cli.md R-CLI-20, R-CLI-22, R-CLI-26, docs/spec/ha.md]
related: [Q-HA-21]
superseded_by:
---

# Q-APPLY-11: Expiry on runtime switches; schedulable maintenance, gated

## Question

Runtime switches (monitor on, ha maintenance, live dns override) stay on until someone turns them off. Fable's FS-APPLY-14.

## Decision

Owner (2026-11-11), verbatim: "Item 4: yes, ha maintenance should not be overriden.  A timed option for the admin could be reasonable.  'Schedulable Maintenance' should be allowed, it should have clear gating, etc." (after: 'I have no objections unless there is nuance here that I do not understand')

monitor and dns override take an optional --for that reverts them at the deadline. ha maintenance is never reverted by dmzd on its own: it raises an alert after a default time (proposed 4 hours). An admin may schedule a maintenance window explicitly, with clear gating (what the gate is - readiness from Q-HA-21, a confirmation, an audit entry - is to be specified in the spec). A mandatory --for is refused as a design (it would break scripts and the rig).

## Actions

- [x] Spec written as planned: R-CLI-38 (expiry), R-CLI-39 (maintenance alert, never reverted), R-CLI-40 (scheduled maintenance, with five proposed gates awaiting the owner's confirmation).
- [x] Owner (2026-11-11), verbatim: "good start - let's see how it tests and then get some real-world." The five gates stand as a first version; build it, test it, then learn from real use (odd signals, Q-LOG-2).
- [ ] Build R-CLI-38..40, tests first.
- [ ] Tests first; alert id in docs/admin/ALERT-CATALOGUE.md.
