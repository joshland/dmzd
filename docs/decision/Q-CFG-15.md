---
id: Q-CFG-15
title: "HA timing settings in dmzd.yml: under which key, and which settings move"
status: decided
raised: 2026-12-06
decided: 2026-12-06
decider: owner
blocks: []
spec: [docs/spec/config.md R-CFG-58 R-CFG-62, docs/spec/ha.md R-HA-25, docs/spec/shared-wan.md R-SW-21 R-SW-22]
related: [Q-CFG-12, Q-HA-47, Q-HA-43]
superseded_by:
kind:
---

# Q-CFG-15: HA timing settings in dmzd.yml: under which key, and which settings move

Decision: A: a separate `ha_timing:` key in dmzd.yml for every pair-wide HA timing value; a node.yml copy is still read, dmzd.yml wins with a warning.

## Question

The owner (2026-12-06): "HA timing entries belong in dmzd.yaml, but we should not supply them. Put an example in snippets if people really want to
tinker with them." Today every HA setting is under `ha:`, which R-CFG-58 puts wholly in node.yml. The timing settings that exist:

- `ha.takeback.delay`, `ha.takeback.period` (seconds; R-SW-21, R-SW-22);
- `ha.damping.<class>.{penalty, suppress, reuse, half_life, ...}` and `ha.damping.pivot_min_interval` (R-HA-25).

Q-HA-47's 2B switch (promote at once on a dead peer) joins them when the elector is wired.

## Options

- **A. A separate key, `ha_timing:`, in dmzd.yml** (as Q-CFG-12 chose `zones:` rather than a second `lan:`): `ha_timing.takeback.{delay, period}`,
  `ha_timing.damping.*`, later `ha_timing.dead_peer`. Rules as Q-CFG-12: a copy under `ha:` in node.yml is still read; when both files have one,
  dmzd.yml wins and apply and the doctor warn; the next edit, API write or pair sync moves it. Nothing is written by default; an example goes in
  docs/snippets/.
- **B. `ha:` in both files**, dmzd.yml's holding only the timing keys under their present names. Same rules. Cost: an `ha:` section in each file for
  a reader, the shape the owner turned down for `lan:` in Q-CFG-12.
- **C. Only new timing settings go to dmzd.yml** (the 2B switch); the existing ones stay in node.yml. Cost: timing split across the two files.

## Recommendation

A: one place for every pair-wide timing value, the same pattern as Q-CFG-12, and nothing changes for a box that sets none (the defaults hold).
`ha.takeback.mode` stays in node.yml: it is a policy, not a timing.

## Decision

Owner (2026-12-06), verbatim: "A: ha_timing: (Recommended)"

A separate key, `ha_timing:` in dmzd.yml: `takeback.{delay, period}`, `damping.*`, later the 2B switch. Nothing is written by default; an example
goes in docs/snippets/. The Q-CFG-12 rules apply.

## Actions

- [x] R-CFG-63: the split and merge, the warning (doctor `config.ha_timing`), the write without the node permission, the snippet `docs/snippets/ha-timing.yml` and its test, TWO-FILES.md; the goldens unchanged (2.1.46).
- [ ] The pair sync carries `ha_timing` (an optional field, as the zones of Q-HA-11).
