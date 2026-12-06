---
id: Q-FED-5
title: "rpm signing and channel"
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

# Q-FED-5: rpm signing and channel

Decision: rpms are signed per package in the workflow; the key and release signing stay the owner's.

## Question

rpm signing and channel. Raised by [docs/dev/FEDORA-PLAN.md](../dev/FEDORA-PLAN.md) (section 5, proposed record Q-FED-5).

## Options

(A) signed index, unsigned packages; (B) sign each rpm with a dmzd key; (C) release attachments only.

## Decision

Owner (2026-12-01), verbatim (one message answering all seven): "don't forget to log the qestions; q-fed-1: second supported family; q-fed-3: we should have enforcing as a goal; q-fed-3: let's find an altrnative; q-fed-4: good; q-fed-5: I have started signing rpms in the workflow; q-fed-6: if we need to we, we can renumber.; q-fed-7: already fedora"

For this record: I have started signing rpms in the workflow. The owner has started signing rpms in the workflow (per-rpm signing, option B); the key and the release signing stay the owner's. Nothing for the session to do except use the signed channel.

Touches: docs/ci/RELEASING.md; .forgejo/workflows.

## Actions

- [ ] The change the decision names, in the order of the work list in docs/dev/FEDORA-PLAN.md.
