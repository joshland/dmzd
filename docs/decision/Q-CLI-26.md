---
id: Q-CLI-26
title: "Is `dmzctl bootstrap` a failed concept: keep it for one box, retire it, or leave it?"
status: open
raised: 2026-12-11
decided:
decider: owner
blocks: []
spec: [cli.md R-CLI-103, install/INSTALL.md, install/BOOTSTRAP.md]
related: [Q-CLI-25, Q-CLI-12, Q-CLI-13, Q-CLI-24]
superseded_by:
kind:
---

# Q-CLI-26: Is `dmzctl bootstrap` a failed concept: keep it for one box, retire it, or leave it?

Decision: Not decided.

## Question

Owner (2026-12-11), answering Q-CLI-25, verbatim: "I think that dmzctl ha add is probably the most natural path.  I think that bootstrap might be
a failed concept". Q-CLI-25 made `ha add` the way to pair. What becomes of `bootstrap`?

## Context

`dmzctl bootstrap` (R-CLI-103, Q-CLI-12, Q-CLI-13) brings a base-installed box up to its first apply: it writes a draft configuration from the
running network when there is none (R-CLI-101), creates the secrets that are missing, takes the box over and applies, and resumes a run that
stopped. `--join TOKEN` on a second box pulls the secrets from the primary over ssh.

What each path covers today:

- **One box, configured in the browser:** `dmzctl takeover`, then webbs (FIELD-RUNBOOK). No bootstrap.
- **One box, with the admin's own node.yml and dmzd.yml:** `dmzctl bootstrap` (INSTALL.md section 3). `dmzctl takeover` followed by `dmzctl
  apply` does the same steps by hand; whether takeover also creates the missing secrets and writes the draft has not been checked for this record.
- **A pair:** `ha add` (Q-CLI-25). `bootstrap --join` still works.

Field history: reports 114 and 116 (2026-12-08) were bootstrap's pairing token and its root login; the field unit was paired with it.

## Options

- A. **Keep bootstrap for one box, drop `--join`.** One way to pair (`ha add`). `--join` prints that `ha add` on the primary replaces it, for a
  release, then goes. Cost: small; the token code (Q-CLI-13) is removed later.
- B. **Retire bootstrap.** Whatever it does that `takeover` does not (the draft, the missing secrets, the resume) moves into `takeover` or `apply`
  first; then `bootstrap` prints the commands that replace it, for a release, then goes. Cost: the larger; needs the check above first.
- C. **Leave it as it is.** Two ways to pair, the documentation pointing at `ha add`. Cost: two paths to keep working and tested.

## Recommendation

A now, and B once the check shows takeover can carry the draft and the secrets: one way to set up a box and one way to pair, which is what the
admin UX bar asks for.

## Decision

Not decided.

## Actions

- [ ] The owner's choice.
- [ ] For B: list what bootstrap does that takeover and apply do not.
