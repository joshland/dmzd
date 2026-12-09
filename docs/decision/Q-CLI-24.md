---
id: Q-CLI-24
title: "One layered state model for a node: holds instead of stops, one view, one way forward"
status: open
raised: 2026-12-09
decided:
decider: owner
blocks: []
spec: [cli.md, apply.md, ha.md]
related: [Q-CLI-22, Q-CLI-23, Q-APPLY-10]
superseded_by:
kind:
---

# Q-CLI-24: One layered state model for a node: holds instead of stops, one view, one way forward

Decision: Not decided.

## Question

Owner, 2026-12-09: "we have built a finite state machine without properly dealing with it. [...] A fault in higher layers blocks us from dealing
with the lower layers. [...] I want to avoid the admin needing 1,000 tedious commands, but I also don't want an admin in crisis to have a blocked
deployment due to confusion."

The design note is [docs/dev/design/layered-state.md](../dev/design/layered-state.md).

- About 40 markers hold a node's state, and a dozen commands each read their own subset.
- The apply stops at the first failure, behind gates that each stop every layer: whole-document validation, the secret modes and the NIC-name
  preflight.
- There are two confirm commands.
- The field pair of report-115 took about 30 commands to finish.

## Options

- A: a state model and a read-only `dmzctl state` matrix (the layers by node, and the next step). Every refusal is built from it. This widens
  Q-CLI-23 option A. Cost: read-only, testable without a box.
- B: A, one `confirm` for both windows, and holds for the service layers. A failure in dhcp, dns, time, bird, vpn or ha holds that service and
  the rest applies; the foundation (NICs, network, hold, firewall) stays fail-fast with rollback. This changes R-APPLY-28 and needs the KVM bed.
- C: B, and `dmzctl bootstrap` driving the whole lifecycle (first apply, `ha pair` step, `ha peer setup`), run again until it reports done.

## Recommendation

C, in the order of the note:

1. The six defects the survey found.
2. A.
3. One confirm.
4. Holds.
5. `bootstrap` end to end.

Each step is useful on its own, and the field units get A within days.

## Decision

Not decided.

## Actions

- [ ] The owner's choice.
