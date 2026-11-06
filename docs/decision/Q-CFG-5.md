---
id: Q-CFG-5
title: "Schema v2 is the standard"
status: decided
raised: 2026-11-05
decided: 2026-11-05
decider: owner
blocks: []
spec: [formula:docs/spec/01-config.md]
related: [Q-CFG-4, Q-MIG-1, Q-MIG-2, Q-PAR-1]
superseded_by:
---

# Q-CFG-5: Schema v2 is the standard

## Question

`schema_version` 1 was the formula's format, kept for parity; 2 adds dmzd's own sections. Is the split still worth having?

## Options

- Keep both: tools write v1 when a file needs nothing from v2.
- v2 is the standard: everything new is written as v2; v1 files are still read.

## Recommendation

v2 is the standard. The formula is frozen; the split only served the parity milestone.

## Decision

Owner (2026-11-05), verbatim: "make v2 the standard. We are officially beyond all of the dmz-formula days. This was always the target, I just needed something that would help me structure the thought an intent."

New files, examples, docs and generated output (the migrator included) are `schema_version: 2`. A v1 file is still accepted and validates and renders as before (the reference goldens stay v1 and stay byte-identical), so nothing existing breaks; v1 is the legacy input format, not a target. New features land in v2 only.

## Actions

- [x] The migrator writes `schema_version: 2` (1.21.1).
- [ ] The examples and their README move to v2; `dmzctl` offers a v1 to v2 upgrade of a file (Q-MIG-1).
