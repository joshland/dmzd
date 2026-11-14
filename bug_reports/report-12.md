# report-12: a `dmzctl confirm` that arrives while the dead-man rollback is running is accepted and saves a configuration that is no longer live

- **Status:** fixed in 1.36.1 (rig proof pending: phase T/A `AP.rollback` failed in run 312 on build 1a7049f and must pass on the fix)
- **Found:** 2026-11-14, rig run 312 (single lane, phase T, hostc): after the confirm window ended the name was gone from DNS (the live state was rolled back) but `dmzctl confirm` answered `confirmed` and the saved file contained the edit (`file unchanged=False`).
- **Area:** apply
- **Requirements:** R-APPLY-53
- **Severity:** medium: the saved configuration and the running state disagree until the next apply; no crash.

## What happens

`Manager.expire` takes the apply lock and runs `rollback`, which restores files, reloads services and only then clears the pending record. `Manager.Confirm` takes no lock, only the manager's mutex, and the record is still pending during that time, so a confirm in the middle succeeds, and the API's confirm handler commits the edited document to the saved file.

## Expected

Once the window has ended, a confirm is refused (R-APPLY-53: an unconfirmed apply is rolled back).

## Reproduction

`TestConfirmDuringRollback_RAPPLY53_Report12` (internal/apply): a confirm sent from inside the rollback's reload is accepted on the old code. Rig: phase A/T `AP.rollback`.

## Where in the code

`internal/apply/manager.go`: `Confirm`, `rollback`.

## Fix and test

`Manager.rolling` is set for the length of `rollback`; `Confirm` returns "the confirm window ended and the apply is rolling back" while it is set. The test above fails on the old code.
