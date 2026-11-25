---
id: Q-CLI-20
title: "dmzd.service off after a bring-up: host confirm enables it, doctor warns"
status: decided
raised: 2026-11-25
decided: 2026-11-25
decider: owner
blocks: []
spec: [docs/spec/cli.md (R-CLI-72), docs/spec/doctor.md]
related: [Q-CLI-18, Q-CLI-19]
superseded_by:
---

# Q-CLI-20: dmzd.service off after a bring-up: host confirm enables it, doctor warns

## Question

Without the daemon, `dmzctl apply` runs in-process with no rollback timer and is confirmed at once. With it, the same command arms a rollback. Nothing tells the admin which one happened (audit 2026-11-21; FIELD-RUNBOOK step 6 enables the daemon by hand). R-CLI-72 already enables dmzd at the first confirm of the takeover-first path. Should every bring-up do it, and should doctor say when it is off?

## Options

- **A. Both** (recommended). `host confirm`, and every other confirm that ends a bring-up, enables and starts `dmzd.service` (as R-CLI-72 does). `doctor` gives a warning when the daemon is off on a managed box, and `apply` prints one line saying it runs without a rollback window.
- **B. Doctor and apply warn only.** The admin enables it.
- **C. Confirm enables it, no warning.**

## Recommendation

A. The rollback window is the safety net the whole change path is built on (R-CLI-63). It should not depend on remembering a runbook step, and a box where it is off should say so.

## Decision

Owner (2026-11-25), verbatim: "Q-CLI-20: option a"

What it means: A, both: `host confirm`, and every other confirm that ends a bring-up, enables and starts `dmzd.service` (as R-CLI-72 does); `doctor` and `apply` warn when the daemon is off on a managed box.

## Actions

- [ ] R-CLI-72 extended to every bring-up confirm with a test; a doctor check (an alert id in ALERT-CATALOGUE.md if it raises one) with a test; the apply line with a test; FIELD-RUNBOOK step 6 shortened.
