---
id: Q-FED-2
title: "SELinux on supported Fedora boxes"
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

# Q-FED-2: SELinux on supported Fedora boxes

Decision: Enforcing SELinux with a shipped policy is the goal; rig nodes run permissive until it exists.

## Question

SELinux on supported Fedora boxes. Raised by [docs/dev/FEDORA-PLAN.md](../dev/FEDORA-PLAN.md) (section 5, proposed record Q-FED-2).

## Options

(A) enforcing with a shipped local policy; (B) document permissive; (C) disabled.

## Decision

Owner (2026-12-01), verbatim (one message answering all seven): "don't forget to log the qestions; q-fed-1: second supported family; q-fed-3: we should have enforcing as a goal; q-fed-3: let's find an altrnative; q-fed-4: good; q-fed-5: I have started signing rpms in the workflow; q-fed-6: if we need to we, we can renumber.; q-fed-7: already fedora"

For this record: we should have enforcing as a goal (the owner's first "q-fed-3", read as Q-FED-2: the list gives q-fed-3 twice and this is the SELinux answer). Option A as the goal: enforcing with a shipped policy. The rig-fedora nodes run with SELinux disabled for now (owner, 2026-12-01); the policy is built from AVC evidence once they run permissive.

Touches: docs/dev/FEDORA-PLAN.md section 4.

## Actions

- [ ] The change the decision names, in the order of the work list in docs/dev/FEDORA-PLAN.md.
