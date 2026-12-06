---
id: Q-CLI-9
title: "Small differences of the Go CLI and daemons"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/13-cli.md]
related: []
kind: project
superseded_by:
---

# Q-CLI-9: Small differences of the Go CLI and daemons

## Question

While porting the CLI the agents found small places where the formula prints a Python traceback or its text depends on Python: `addr` on a list-form `lan:`, the guard client timeout (spec 2 s, Python 5 s), the text of OS errors in `dmz-client`, a corrupt pending request in `dmz-client import`. Record them?

## Recommendation

Record them as deviations.

## Decision

Owner (2026-10-27), verbatim: "Log to deviations"

Each is a row in docs/dev/DEVIATIONS.md.

## Actions

- [x] docs/dev/DEVIATIONS.md rows
