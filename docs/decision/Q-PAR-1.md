---
id: Q-PAR-1
title: "Does dmzd reproduce formula bugs for parity, or fix them?"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/README.md 0]
related: [Q-SCOPE-2]
kind: project
superseded_by:
---

# Q-PAR-1: Does dmzd reproduce formula bugs for parity, or fix them?

## Question

Parity means byte-identical output. When the formula is wrong, does dmzd copy the bug or fix it?

## Recommendation

Fix in the formula first, with a test and a golden or error-golden change where needed, so parity stays byte-identical to the reference. The few that cannot be fixed in Python cheaply are fixed in dmzd and listed as deviations.

## Decision

Owner (2026-10-27), verbatim: "fix and report the deviation"

Bugs are fixed, never copied. Each fix is reported: the spec file's "Deviations" list names the old behaviour, the new one, the decision id and the commit. A fix made in the formula changes the reference, so dmzd matches it byte for byte; a fix made only in dmzd is a listed deviation from the formula's output.

## Actions

- [x] docs/spec/README.md conventions: how a deviation is reported (done 2026-10-27)
