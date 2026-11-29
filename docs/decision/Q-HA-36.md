---
id: Q-HA-36
title: "`ha add` recommends dmzctl's command journal, and the second box gets the journal when the first node has it"
status: open
raised: 2026-11-29
decided:
decider: owner
blocks: []
spec: [docs/spec/cli.md, docs/spec/logging.md]
related: [Q-HA-32, Q-HA-33]
superseded_by:
---

# Q-HA-36: The command journal when adding a node

## Question

Owner (2026-11-29), verbatim: "I also think that when we're adding ha, we should turn recommend turning on journaling, and if the master has journaling,
the secondary should have it as well."

Where should `ha add` recommend it, and how should the second box get it?

## Context

- `dmzctl journal on` (R-LOG-12) records every dmzctl and dmzd command with its exit code. In report-73 the first node's journal was the only timed
  record of what `ha add` did there. The second box had no journal, so its side of the pairing failure is known only from the screen and `ip monitor`.
- The journal is a local switch on each box. `ha add --receive` carries the document and the secrets, not the switch.

## Options

- A. **As the owner says.**
  - `ha plan` and `ha add` print a recommendation when the first node's journal is off: one line before the last question.
  - When it is on, `ha add --receive` turns it on on the second box, before its takeover, so the takeover and the pairing are recorded.
- B. A, and `ha add` also asks at the last question whether to turn the journal on for both boxes (default yes) when it is off.
- C. A, and the journal is always on on both boxes for the length of the `ha add` run, then left as the admin had it.

## Recommendation

B. It is the owner's request, with the choice made where the admin is already answering. The second box's journal starts before its takeover, so a
failure like report-73 is recorded on both sides.

## Decision

Not decided.

## Actions

- [ ] cli.md: R-CLI-79 and R-CLI-81 (the recommendation, and the switch carried to the second box); a test for each.
- [ ] The bed: an `ha add` scenario checks the second box's journal holds its takeover.
