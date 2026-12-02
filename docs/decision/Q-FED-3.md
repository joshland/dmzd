---
id: Q-FED-3
title: "Knot Resolver 6 on Fedora (Fedora 43 ships 5.7.6)"
status: decided
raised: 2026-12-01
decided: 2026-12-01
decider: owner
blocks: []
spec: [docs/dev/FEDORA-PLAN.md]
related: [Q-FED-1]
superseded_by:
---

# Q-FED-3: Knot Resolver 6 on Fedora (Fedora 43 ships 5.7.6)

Decision: Knot Resolver 6 is not on Fedora and not waiting: find an alternative resolver path.

## Question

Knot Resolver 6 on Fedora (Fedora 43 ships 5.7.6). Raised by [docs/dev/FEDORA-PLAN.md](../dev/FEDORA-PLAN.md) (section 5, proposed record Q-FED-3).

## Options

(A) CZ.NIC's upstream repository; (B) render the v5 layout too; (C) another resolver; (D) wait for Fedora to ship 6.

## Decision

Owner (2026-12-01), verbatim (one message answering all seven): "don't forget to log the qestions; q-fed-1: second supported family; q-fed-3: we should have enforcing as a goal; q-fed-3: let's find an altrnative; q-fed-4: good; q-fed-5: I have started signing rpms in the workflow; q-fed-6: if we need to we, we can renumber.; q-fed-7: already fedora"

For this record: let's find an altrnative (the owner's second "q-fed-3"). Not option D and not waiting: find an alternative. Which one (upstream repository, a v5 render, another resolver, a build of 6) is the open action; dns stays out of the Fedora stages until it is chosen.

Touches: internal/render/knot.go; packaging/deps.tsv (the Fedora knot-resolver row is wrong); docs/dev/FEDORA-PLAN.md.

## Decision, second part

Owner (2026-12-02), verbatim: "for fedora, yes, just use dnsdist for forwarding for the moment, and we'll return to knot later"

So on the Fedora family the DNS path is dnsdist forwarding only, with no Knot Resolver; Knot Resolver 6 (CZ.NIC repository, if it serves a supported Fedora) is a later decision.

## Actions

- [ ] The change the decision names, in the order of the work list in docs/dev/FEDORA-PLAN.md.
