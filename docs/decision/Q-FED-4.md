---
id: Q-FED-4
title: "systemd-networkd on Fedora and Debian 13"
status: decided
raised: 2026-12-01
decided: 2026-12-01
decider: owner
blocks: []
spec: [docs/dev/FEDORA-PLAN.md]
related: [Q-FED-1]
superseded_by:
---

# Q-FED-4: systemd-networkd on Fedora and Debian 13

Decision: The takeover installs systemd-networkd and masks NetworkManager on Fedora and Debian 13, as on Arch.

## Question

systemd-networkd on Fedora and Debian 13. Raised by [docs/dev/FEDORA-PLAN.md](../dev/FEDORA-PLAN.md) (section 5, proposed record Q-FED-4).

## Options

(A) the takeover installs systemd-networkd and masks NetworkManager; (B) the administrator installs it first; (C) support NM-managed boxes.

## Decision

Owner (2026-12-01), verbatim (one message answering all seven): "don't forget to log the qestions; q-fed-1: second supported family; q-fed-3: we should have enforcing as a goal; q-fed-3: let's find an altrnative; q-fed-4: good; q-fed-5: I have started signing rpms in the workflow; q-fed-6: if we need to we, we can renumber.; q-fed-7: already fedora"

For this record: good. Option A as recommended: the takeover installs systemd-networkd and masks NetworkManager, as on Arch; the same path serves Debian 13.

Touches: docs/spec/apply.md R-APPLY-14; docs/spec/network.md R-NET-11; internal/ctl/host.

## Actions

- [ ] The change the decision names, in the order of the work list in docs/dev/FEDORA-PLAN.md.
