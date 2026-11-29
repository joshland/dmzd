---
id: Q-HA-36
title: "`ha add` recommends dmzctl's command journal, and the second box gets the journal when the first node has it"
status: decided
raised: 2026-11-29
decided: 2026-11-29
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

Owner (2026-11-29), verbatim: "q-alert-4: option b; q-ha-36: add a --no-journal option.  If it's not set, we journal; q-ha-37: options c, no takeover until confirmed;"

None of the listed options as written: the journal is on by default. `ha add` turns dmzctl's command journal on on both boxes (on the second box by
`ha add --receive`, before its takeover) unless the admin passes `--no-journal`. Without the flag nothing is asked; the plan says the journal will be on.
The journal stays on after `ha add` (the admin turns it off with `dmzctl journal off`). With `--no-journal`, `ha add` leaves both boxes' journals as
they were.

## Actions

- [x] cli.md R-CLI-79 and the plan text of R-CLI-81 (`--no-journal`; the journal on on both boxes by default, the second box's at `--receive`) (2.0.29); tests
  `TestBringUp_RCLI80_SafeOrder`, `TestBringUp_QHA36_NoJournalLeavesBothAsTheyWere`, `TestReceive_RCLI79_DocAndSecretsIdentical`.
- [x] The bed: V15 and V18 check that `ha add` switched both journals on and that the second box's journal holds its takeover.
