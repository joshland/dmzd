---
id: Q-PKG-5
title: "Licence of the vendored Zig hook (hook/kea-leaselink)"
status: decided
raised: 2026-11-16
decided: 2026-11-16
decider: owner
blocks: [final public release]
spec: [dmzd:hook/kea-leaselink/README.md, dmzd:docs/dev/NEXT-RELEASE.md]
related: [Q-DNS-10]
kind: project
superseded_by:
---

# Q-PKG-5: Licence of the vendored Zig hook

## Question

The hook source in `hook/kea-leaselink/` was copied from the owner's leaselinkd repository (commit `37cd339`, branch `dmz-leased`). That checkout has no LICENSE file and no SPDX headers; its PKGBUILD declares `license=('MIT')`. The vendored files carry `SPDX-License-Identifier: GPL-2.0-only`, the licence of the rest of this repository. Which licence do they carry?

## Context

The hook's README already names the question and says the owner should confirm it. The packaged dmzd is GPL-2.0-only as a whole (`packaging/arch/PKGBUILD`); MIT code can sit inside a GPL-2.0 work, so either answer builds.

## Options

- A. Keep GPL-2.0-only for the vendored files (no change).
- B. MIT, as the owner's own leaselinkd declares: the SPDX headers, a LICENSE file in the hook directory, and the README note change. leaselinkd itself is not changed.

## Recommendation

B, since the code is the owner's and he declares it MIT. The change touches only the hook directory and changes no rendered output.

## Decision

Owner (2026-11-16), verbatim: "Leaselink is all MIT license. Let's set it to that."

The vendored hook files (`build.zig`, `src/main.zig`, `src/common.zig`) carry `SPDX-License-Identifier: MIT`. `hook/kea-leaselink/LICENSE` holds the MIT licence, and the README's licence paragraph says so. The rest of the repository stays GPL-2.0-only. The Arch package remains GPL-2.0-only as a whole, which the MIT hook sits inside.

## Actions

- [x] SPDX headers of the three hook files changed to MIT, and `hook/kea-leaselink/LICENSE` added, and the README licence note changed (commit in this change set).
- [x] Item 3.1 of `docs/dev/NEXT-RELEASE.md` marked decided; the gate on the final public release is closed by this decision.
