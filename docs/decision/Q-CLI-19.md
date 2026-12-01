---
id: Q-CLI-19
title: "The CLI for ordinary admins: task verbs, a smaller help, one confirm and one rollback"
status: decided
raised: 2026-11-25
decided: 2026-11-25
decider: owner
blocks: []
spec: [docs/spec/cli.md]
related: [Q-CLI-18, Q-WEB-6, Q-CLI-20]
superseded_by:
---

# Q-CLI-19: The CLI for ordinary admins: task verbs, a smaller help, one confirm and one rollback

## Question

Owner, 2026-11-24: "Our command line is still far too complex for ordinary mortals ... TOo many commands, too many switches, too much complexity ... we have to actually fix the cli and the UI flow." The inventory and the plan are in docs/dev/NEXT-RELEASE.md section 14. Which shape do we build?

## Context

- **Inventory (1.40.87).** 43 top-level commands, 119 distinct long flags, 10 binaries. Nine overlapping bring-up entry points, three of them with their own `rollback` or `confirm`.
- **Field baseline (the first field unit, 2026-11-25).**
  - 14 commands and 6 flags were used.
  - Three bring-up entry points were used in one session (`setup`, `bootstrap`, `host takeover`).
  - `--help` was needed on `apply`, `migrate opnsense` and `host takeover`, and the 55-line top-level help went through `less`.
  - Typos (`confimr`, `migrae`) print the 45 command names with no suggestion.
  - Some commands need root and some do not, and a refusal reads like a service fault ("Kea not reachable").
  - Diagnosis went through `status`, `routing status`, `journal`, and `dmz-mcp` with the skill, not `doctor`, `test` or `diag`.

## Options

- **A. Task verbs plus `advanced`** (recommended).
  - **About eight verbs, named for the admin's task:** bring up, status, change (plan, apply and confirm in one), undo (rollback and restore points), migrate (convert, check, cutover), ha, doctor, help.
  - **Everything else under `advanced`:** kept, but hidden from the main help.
  - **At most three flags per task command in the help.** Everything else comes from gateway.yml, detection, or the dialog.
  - **One guided flow, two faces:** the console dialog and webbs walk the same steps on the same state file.
  - **Fewer things to remember:** one `confirm` and one `rollback`, and `dmz-setup` folds into bring-up.
  - **Old commands stay** as hidden aliases for one minor line, each printing its new form.
  - Spec: cli.md rewritten by verb; tests for every alias. The rig harness and the skill move to the new names.
- **B. Polish only.** Keep the commands, trim the main help to the field's 14, add near-match suggestions, say "needs root: run with sudo" where a refusal is a permission error, and add `status` hints that point to the next command. Small and safe, but the nine bring-up entry points remain.
- **C. A full-screen TUI** as the admin's front end. The most guided, but it is a third face beside the console dialog and webbs, and it does not work in every terminal the field uses.

## Recommendation

A, with B's three fixes (near-match suggestions, root hints, short help) built first because they are cheap and A needs them too. Measured, not argued: ten field tasks (bring up a single box, pair it, migrate beside the old box, cut over, add a port forward, add a zone, recover from a bad apply, rotate a secret, read why the box is unhealthy, hand it to Terraform), each with the commands and flags it takes today and with the new shape. The owner runs the list on the local KVM bed (tests/vm) before and after.

## Decision

Owner (2026-11-25), verbatim: "Q-CLI-19: write me a docuemnt to review of the current commands and proprosed simplification to review, I want more detail.  Scenarios would be nice as well"

The review document is [docs/dev/CLI-REVIEW.md](../dev/CLI-REVIEW.md). After it, owner (2026-11-25), verbatim: "q-cli-19: your plan is good."

What it means: option A in the shape of CLI-REVIEW.md, with its 13 open points settled as recommended there: the verbs `setup`, `status`, `change`, `undo`, `doctor`, `migrate`, `ha`, `help` (plus `secret` and `vpn`); `change` asks "keep this change?" on a terminal; object edits under `change`; `advanced` is a help section, not a prefix; webbs stays a binary started by `dmzctl setup`; `dmz-setup` folds into `dmzctl setup`; old names are hidden aliases through the 2.0 line, removed in 2.1 (NEXT is 2.0, owner 2026-11-25: "I think that we should pursue this as 2.0"); nothing is MCP-only; the operations journal on by default; rig-only flags out of the help; the root rule (stop with "run with sudo", `status` shows a partial view and says what it could not see); the build order of CLI-REVIEW.md section 5 (typo suggestions, the root rule and the short help first); `vpn` reviewed separately later.

## Actions

- [x] B's three fixes with tests (2026-11-30), no command renamed: typo suggestions (R-CLI-88), the root rule with every command's need declared in its `cli.Spec` (R-CLI-89), the short help with `help advanced` and `help --all` (R-CLI-90); MAP.md and the skill say so.
- [x] Build step 2, first slice (2026-11-30): `dmzctl change [FILE] [--check] [--window] [--yes]` with `Keep this change?` and `change keep` (R-CLI-91); `dmzctl undo`, `undo list`, `undo to POINT` (R-CLI-92); the short help names them. Open in step 2: `change --stage`, `change --edit`, the object edits, session-loss warning in the plan, local `--host` forms.
- [ ] The ten-task table (today's column from the field baseline).
- [ ] The verb map and alias table in cli.md; the build (steps 2 to 6 of CLI-REVIEW.md open point 12); the harness, skill and docs moved; the before/after run on tests/vm.
