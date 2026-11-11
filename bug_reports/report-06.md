# report-06: the apply is not serialised, and its state is not durable

- **Status:** fixed in three steps (lock 1.32.2; durable state 1.32.3; pending refusal 1.32.4; the socket path waits for Q-APPLY-10), rig proof: run 194 for the rollback timer (in-process path); the daemon-path apply, confirm and rollback block AP is written (`tests/rig/suite_a.py`, 2026-11-11) and not yet run
- **Found:** 2026-11-09, security and architecture review (A-1)
- **Area:** apply (`internal/apply`, `internal/cli/core.go`)
- **Requirements:** R-APPLY-49, R-APPLY-54 (lock), R-APPLY-55 (durable state)
- **Severity:** high: a lost rollback is the case the confirm timer exists for

## What happens

1. `Manager.Apply` checks `pending == nil`, unlocks, plans and snapshots, and only then sets `pending`. Two `/v1/apply` calls (an operator apply and a
   peer `SyncApply`) both pass the check and both run the engine.
2. `dmzctl apply`, `edit`, `host`, `vpn key` run the engine in-process (`internal/cli/core.go`) with no lock, snapshot or timer, and ignore a pending API
   apply. A later rollback then overwrites the CLI's change.
3. `snapshot.json` and `pending.json` are written with a plain `WriteFile` (no fsync, no rename). A power loss leaves a truncated snapshot and no rollback;
   `RecoverAtBoot` then returns an error at every start.

## Expected

One exclusive lock (`/run/dmz/apply.lock`, flock) held for the whole of an apply by the engine and the Manager. State written temp file, fsync, rename,
fsync of the directory; a corrupt snapshot raises an alert and leaves the daemon running with the apply routes refused until an operator clears it.
The CLI goes through the socket when the daemon runs (R-APPLY-49).

## Reproduction

`TestApply_RAPPLY54_TwoConcurrentAppliesOneWins` (before the fix, several of the eight calls succeed).

## Fix and test

Commit 1 (lock): `internal/apply/lock.go`, `Manager.Apply`, `Engine.Apply`, rollback paths; R-APPLY-54. Commit 2 (1.32.3, durable state): `FS.WriteDurable`, `Manager.persist`, `BlockedError`, the metric and AL-APPLY-2; R-APPLY-55. Commit 3 (1.32.4): the CLI refuses an in-process apply under a pending one (R-APPLY-56). Moving the CLI to the socket is not done: the spec is silent on the semantics, Q-APPLY-10 is raised and R-APPLY-49 stays not built with the gap named.
Rig: the apply, confirm, rollback block.

## Related decisions

None.
