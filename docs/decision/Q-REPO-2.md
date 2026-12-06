---
id: Q-REPO-2
title: "Under what licence is dmzd published?"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: []
related: [Q-REPO-1]
kind: project
superseded_by:
---

# Q-REPO-2: Under what licence is dmzd published?

## Question

Q-REPO-1 asked about the licence too; the answer settled the repository only.

## Decision

Owner (2026-10-27), verbatim: "Maybe we just start with GPL v2 and then we'll re-evaluate later."

dmzd starts under the GPL version 2, to be re-evaluated later. Two points to settle when the LICENSE file is added: the SPDX id (`GPL-2.0-only` or `GPL-2.0-or-later`), and how contributions are taken, because relicensing later is simple only while the owner holds all the copyright (or contributors agree to it in advance).

Owner (2026-10-27), verbatim: "version 2 only for th moment."

SPDX `GPL-2.0-only` for now.

## Actions

- [ ] dmzd: LICENSE (GPL-2.0 text) and `SPDX-License-Identifier: GPL-2.0-only` headers
- [x] Choose `GPL-2.0-only` or `GPL-2.0-or-later`: `GPL-2.0-only` (2026-10-27)
- [ ] Decide how outside contributions are accepted (DCO or CLA) before the first one
