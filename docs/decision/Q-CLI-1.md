---
id: Q-CLI-1
title: "argparse prefix abbreviations"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/13-cli.md]
related: []
superseded_by:
---

# Q-CLI-1: argparse prefix abbreviations

## Question

argparse accepts `--dry` for `--dry-run`. Should Go `dmzctl`?

## Recommendation

Yes, unique prefixes, for script compatibility.

## Decision

Owner (2026-10-27), verbatim: "recommendation ok"

Go `dmzctl` accepts unique prefixes of long options.
