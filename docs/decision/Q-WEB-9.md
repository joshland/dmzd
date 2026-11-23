---
id: Q-WEB-9
title: "The webbs flow's rules: going back, the checks that refuse, the rollback, one driver, the local-managed route"
status: decided
raised: 2026-11-21
decided: 2026-11-21
decider: owner
blocks: [R-WEB-46]
spec: [spec/webbs.md, spec/cli.md, spec/validation.md]
related: [Q-WEB-3, Q-WEB-6, Q-WEB-7, Q-CLI-12]
superseded_by:
---

# Q-WEB-9: The flow's rules

## Question

The action plan (docs/dev/webbs-action-plan.md, sections 6 and 9) left open: whether the admin may go back, what refuses and what only warns, what a rolled-back takeover restores, whether the console and the page drive at once, whether a raw `gateway.yml` entry is wanted, and how a box not managed by Terraform applies a changed file.

## Options

See the questions as put on 2026-11-21; the recommended option came first in each.

## Recommendation

As the first option of each.

## Decision

Owner (2026-11-21), verbatim, per question:

- Step order: "Four steps, back allowed, import kept (Recommended)". Going back to Device re-validates the import against the new device; changes that conflict (a renamed NIC, a moved address) are listed and must be answered again. A standalone box hides the pair parts, not the steps.
- Checks: "Refuse, with an explicit override (Recommended)". A DHCP range that contains an address static elsewhere (BGP neighbour, route next hop: the 10.76.2.11 case) and a planned address that already answers ping from the device itself are errors; the admin can force either with a named override, which is logged.
- Rollback (report-39): "Save live addresses before, restore them (Recommended)". The takeover snapshots the addresses and routes before it changes anything and restores them on rollback; the output says whether the restore worked and the manual command.
- One driver: "One driver at a time; no raw entry (Recommended)". The session has one driver, the page or the console; the other shows `status` read-only until released. The raw `gateway.yml` entry of Q-WEB-6 option C stays unbuilt.
- Local-managed route: "Edit, then `dmzctl apply`, documented and tested (Recommended)". For a box that is not Terraform-managed (Q-WEB-7) the one supported path is edit, `dmzctl validate`, `dmzctl apply --check`, `dmzctl apply`, `dmzctl confirm`. The owner's field finding that hand edits did not take effect is a **bug to reproduce and fix first** (a report in `bug_reports/`); the spec calls the path built only when a test proves it.
- Takeover over an ssh session (Q-WEB-3): first "Warn and proceed", revised the same day to a detached run now and a staged pivot later; see Q-WEB-3 and Q-CLI-15.

## Actions

- [x] Owner answered (2026-11-21).
- [ ] Reproduce the hand-edit finding; a bug report, then the fix, before the spec marks the local route built.
- [ ] Spec: R-WEB-46 onward (step order and back, the two refusals and the override, one driver), the rollback in R-CLI-52, the local-managed path in cli.md.
