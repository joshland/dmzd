---
id: Q-FED-1
title: "Is Fedora a supported platform, and what happens to R-APPLY-3"
status: decided
raised: 2026-12-01
decided: 2026-12-01
decider: owner
blocks: []
spec: [docs/dev/FEDORA-PLAN.md]
related: [Q-PKG-1]
superseded_by:
---

# Q-FED-1: Is Fedora a supported platform, and what happens to R-APPLY-3

Decision: Fedora is a second supported family; the Arch-only gate (R-APPLY-3) becomes a distribution table.

## Question

Is Fedora a supported platform, and what happens to R-APPLY-3. Raised by [docs/dev/FEDORA-PLAN.md](../dev/FEDORA-PLAN.md) (section 5, proposed record Q-FED-1).

## Options

(A) second supported family, apply engine abstracted; (B) test target only; (C) stay Arch only.

## Decision

Owner (2026-12-01), verbatim (one message answering all seven): "don't forget to log the qestions; q-fed-1: second supported family; q-fed-3: we should have enforcing as a goal; q-fed-3: let's find an altrnative; q-fed-4: good; q-fed-5: I have started signing rpms in the workflow; q-fed-6: if we need to we, we can renumber.; q-fed-7: already fedora"

For this record: second supported family. Option A: Fedora is a second supported family. The apply engine gets a distribution and package-manager table (family, package manager, package-name map, unit overrides); R-APPLY-3 and Q-PKG-1's "Arch only" no longer hold for Fedora.

Touches: docs/spec/apply.md R-APPLY-3; internal/cli/core.go osFamily; internal/apply/engine.go; internal/ctl/host.

## Actions

- [ ] The change the decision names, in the order of the work list in docs/dev/FEDORA-PLAN.md.
