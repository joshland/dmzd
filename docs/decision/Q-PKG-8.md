---
id: Q-PKG-8
title: "A meta-package that installs every box-side dmzd package"
status: decided
raised: 2026-11-21
decided: 2026-11-21
decider: owner
blocks: []
spec: [docs/spec/paths.md]
related: [Q-CLI-18, Q-PKG-7]
superseded_by:
---

# Q-PKG-8: dmzd-all

## Question

A box needs `dmzd-tools`, `dmzd`, `dmzd-features`, `dmzd-webbs` and `dmzd-keyring`; INSTALL.md listed them wrongly (`dmzctl` is in `dmzd-tools`). One name should
install everything.

## Options

- A: a new meta-package `dmzd-all` that only depends on the box-side packages (recommended: nothing that exists changes).
- B: rename `dmzd` to `dmzd-core` and make `dmzd` the meta-package (nicer name; moves files between packages on every installed box, and in the deb/rpm builds).

## Decision

Owner (2026-11-21), verbatim: "we should also publish a meta-packages that installs all dmzd packages - like dmzd-all or something which onyl exists to pull in everything as a dependency. Either that, or we rename dmzd to dmzd-core and we make 'dmzd' be the compelte meta-pacakge"

Taken: A, `dmzd-all` (the implementer's recommendation; the owner may still ask for B). It depends on `dmzd-tools`, `dmzd`, `dmzd-features`, `dmzd-webbs` and
`dmzd-keyring`; not on the workstation packages (`dmzd-admin`, `terraform-provider-dmz`). It has no files.

## Actions

- [ ] PKGBUILD `package_dmzd-all`, the deb/rpm equivalents where the packaging has them, a packaging test
- [ ] INSTALL.md and FIELD-RUNBOOK.md install `dmzd-all`
