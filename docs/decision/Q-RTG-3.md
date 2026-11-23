---
id: Q-RTG-3
title: "BIRD: native, and optional"
status: decided
raised: 2026-11-16
decided: 2026-11-16
decider: owner
blocks: []
spec: [docs/spec/routing.md R-RTG-1, R-RTG-11]
related: [Q-RTG-1, Q-RTG-2]
superseded_by:
---

# Q-RTG-3: BIRD: native, and optional

## Question

Who owns BIRD's main configuration? Until 1.40.15 it was the operator's: dmzd rendered the files BIRD includes and an example to copy, and the first rig runs of the BGP phases failed twice on exactly that (runs 469 and 472: no main config, the apply failed on the reload and on starting the unit).

## Decision

Owner (2026-11-16), verbatim: "bird should be native but not required for operationn.  Routing protocols are a natural part but entirely acceptable to skip"

Built as R-RTG-11 (1.40.17): with `routing:` and no `bird:` block dmzd renders `/etc/bird/dmz-bird.conf`, links `/etc/bird.conf` to it and starts BIRD; with a `bird:` block (and `config_file`) the operator's file is left alone; with neither, nothing of BIRD is installed or rendered.

## Actions

- [x] R-RTG-11, the renderer, the apply link, rig checks `bird.native` in phases Y and H, docs/admin/BGP.md.
