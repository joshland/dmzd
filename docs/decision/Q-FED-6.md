---
id: Q-FED-6
title: "rig-fedora addresses and CI group"
status: decided
raised: 2026-12-01
decided: 2026-12-01
decider: owner
blocks: []
spec: [docs/dev/FEDORA-PLAN.md]
related: [Q-FED-1]
kind: project
superseded_by:
---

# Q-FED-6: rig-fedora addresses and CI group

Decision: rig-fedora addresses stay; renumber if the overlap bites.

## Question

rig-fedora addresses and CI group. Raised by [docs/dev/FEDORA-PLAN.md](../dev/FEDORA-PLAN.md) (section 5, proposed record Q-FED-6).

## Options

The owner supplies the addresses; the 10.77.9.x range overlaps rig SA's .160-.163.

## Decision

Owner (2026-12-01), verbatim (one message answering all seven): "don't forget to log the qestions; q-fed-1: second supported family; q-fed-3: we should have enforcing as a goal; q-fed-3: let's find an altrnative; q-fed-4: good; q-fed-5: I have started signing rpms in the workflow; q-fed-6: if we need to we, we can renumber.; q-fed-7: already fedora"

For this record: if we need to we, we can renumber. The nodes may be renumbered if the overlap bites. Own concurrency group `fed` (workflow `rig-fed-*`, `ci_run.rig_groups`); runner labels rig-fed-1a, rig-fed-1b, rig-fed-cli, rig-fed-isp. The inventory (run 1068, 2026-12-01) ran on all four.

Touches: docs/ci/RIG-NETWORK.md; tests/rig/ci_run.py.

## Actions

- [ ] The change the decision names, in the order of the work list in docs/dev/FEDORA-PLAN.md.
