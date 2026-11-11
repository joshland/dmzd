---
id: Q-APPLY-10
title: "Should dmzctl apply, edit, host and vpn key go through the daemon's socket, and with which semantics?"
status: decided
raised: 2026-11-10
decided: 2026-11-10
decider: owner
blocks: [R-APPLY-49]
spec: [docs/spec/apply.md, docs/spec/cli.md]
related: [Q-APPLY-1, Q-APPLY-3, Q-CLI-12]
superseded_by:
---

# Q-APPLY-10: Should dmzctl apply, edit, host and vpn key go through the daemon's socket, and with which semantics?

## Question

A-1 of the remediation plan says: `dmzctl apply`, `edit`, `host` and `vpn key` go through `/v1/plan`, `/v1/apply`, `/v1/confirm` when `dmzd serve` runs, and the
in-process engine stays for `--root`, bootstrap and a box with no daemon. That makes R-APPLY-49 built. Doing it changes what every caller of `dmzctl apply`
sees, and the spec does not say how. The lock (R-APPLY-54), the durable state (R-APPLY-55) and the refusal under a pending apply (R-APPLY-56) are built without it.

## Context

Differences between the two paths today:

- The CLI engine applies at once: no snapshot, no timer, no confirm. Through the socket the apply waits for `confirm` (default window 5 minutes) and rolls back
  unless confirmed. Every rig suite, `dmz-setup`, `dmzctl host takeover` (which has its own dead-man timer and `host confirm`, Q-CLI-12) and `vpn key` would need a confirm step.
- The API takes a document and options the daemon fixes (`DefaultOptions`). The CLI has `--check`, `--tags`, `--force-network` and `-e VAR=VALUE`, and prints the
  Ansible-style recap line the rig reads (R-APPLY-47). The API has none of those inputs.
- `dmzctl edit` applies after the editor; with the API the edited text would be sent as `document` and saved on confirm.

## Options

- **A. Socket for plain `apply` and `edit` only.** With a daemon running they go through the API with a window, print the deadline and the pending id, and `dmzctl confirm` confirms. `--check`, `--tags`, `-e`, `--force-network`, `host`, `vpn key`, bootstrap and `--root` stay in-process (they hold the lock, and refuse under a pending apply). Rig suites add `dmzctl confirm`, or pass `--now` (below). R-APPLY-49 says which clients are covered.
- **B. As the plan says, every one of the four commands**, with the API growing `tags`, `force_network`, `vars` and a "confirm at once" flag, and `host`/`vpn key` confirming themselves after their own checks.
- **C. Keep the CLI in-process** (it holds the lock and refuses under a pending apply) and change R-APPLY-49 to say that the in-process engine is the second path by decision. Cheapest; the CLI change has no rollback.

## Recommendation

A, with a `--confirm-now` (or `--no-rollback`) flag for scripts and the rig, so that existing suites change by one flag. It removes the unprotected path for the interactive commands, which is where a mistake costs a box, and leaves the commands whose semantics differ.

## Decision

Owner (2026-11-10), verbatim: "q-apply-10: option a; ... no fears on upgrade paths or compatibility. All existing deployments are in rigs only."

Option A. With the daemon running, `dmzctl apply` and `dmzctl edit` go through it (`POST /v1/apply`, under the rollback timer, then `dmzctl confirm`); `--confirm-now` (and
`$DMZ_CONFIRM_NOW`) confirms at once and `--window MIN` sets the window. The in-process engine keeps `--check`, `--tags`, `-e`/`$DMZ_APPLY_VARS`, `--force-network`, a scratch
root (`$DMZ_ROOT`), a config file other than the daemon's own, `host`, `vpn key`, the editing commands that apply with their own last step, and a box with no daemon; it holds the
apply lock and refuses under a pending apply (R-APPLY-54, R-APPLY-56). An edit through the daemon is saved by the daemon when it is confirmed, so a rolled-back edit leaves
`gateway.yml` as it was (Q-DNS-9). The rig suites set `DMZ_APPLY_VARS`, so they stay in-process and are unchanged.

## Actions

- [x] The owner picks A (2026-11-10); the flag is `--confirm-now`.
- [x] Amend R-APPLY-49 and R-CLI-16; implement (1.33.0).
- [x] Rig block written 2026-11-11: `daemon-path` in `tests/rig/suite_a.py` (ids `AP.*`: confirm-now, pending, confirm, unconfirmed-applied, rollback). Run on the rig 2026-11-11: run 215 found `dmzctl confirm` shadowed by a stub (report-08); after the fix, run 222 passed all six checks on hosta and hostc, including the rollback at the end of the window.
