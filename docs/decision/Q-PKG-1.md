---
id: Q-PKG-1
title: "The apply engine on Debian, Ubuntu, Fedora and CentOS"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/12-apply.md R-APPLY-3, formula:R-APPLY-43]
related: [Q-APPLY-7]
superseded_by:
---

# Q-PKG-1: The apply engine on Debian, Ubuntu, Fedora and CentOS

## Question

The owner wants dmzd packaged for Debian, Ubuntu, Fedora and CentOS as well as Arch (`packaging/`). The apply engine refuses to run on anything but Arch
(R-APPLY-3: `dmz supports Arch Linux only`) because it installs feature packages with `pacman` (R-APPLY-43) and knows Arch's unit and package names. What do the other packages do?

## Context

A package for another distribution installs the binaries and the base dependencies (`docs/dev/DEPENDENCIES.md`, `packaging/deps.tsv`). `dmzctl apply` then stops at the
platform check. To work there the engine needs, per distribution: the package manager (`apt-get install`, `dnf install`), the package names of every feature
(the table already exists), and the unit names where they differ (Kea is `isc-kea-dhcp4-server.service` on Debian and Ubuntu; Knot Resolver 6 and bird come
from other repositories on some of them). Tier 0 tests can cover the command sequences with the recording runner; the rig is Arch only.

## Options

- **Packages now, engine later**: build and publish the packages; document that `dmzctl apply` supports Arch only until the engine learns the other distributions
  (the current state of `packaging/`).
- **Engine support per distribution**, one at a time: a platform table (package manager, package names from deps.tsv, unit names), the check relaxed to the
  table, tests with the recording runner; the rig stays Arch.
- **No apply on other distributions, by design**: the other packages are for the tools (`dmzctl status`, `dmz-client`) only.

## Recommendation

Packages now, engine support per distribution next (Debian and Ubuntu first, then Fedora and CentOS), driven by the same deps.tsv, each with its tier-0 tests.
Say which distributions matter first.

## Decision

Owner (2026-10-27), verbatim: "q-pkg-1: we care only about arch until the next phase, order for dockers: fedora, ubuntu, debian, centos"

The apply engine supports Arch only (R-APPLY-3 stays) until the next phase. The packages for the other distributions are built and checked, but not supported by `dmzctl apply`. The order in which the container builds are brought up, and later the engine support, is Fedora, Ubuntu, Debian, CentOS. The docker runner is `git-ci-0` (the owner); `.forgejo/workflows/packages.yml` builds on it by dispatch only.

## Actions

- [x] `packaging/build.sh all` builds Arch first, then fedora, ubuntu, debian, centos; `.forgejo/workflows/packages.yml` (dispatch only, on `git-ci-0`)
- [ ] Next phase: the platform table in `internal/apply` and R-APPLY-3 / R-APPLY-43 for dmzd, in the order above
