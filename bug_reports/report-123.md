# report-123: a rollback restarts a service that was stopped before the apply

**Status:** fixed (2.1.68)
**Found:** 2026-12-10, rig-fed pair run 1515 (Fedora 43, both nodes)
**Area:** internal/apply (Manager.rollback)
**Requirements:** R-APPLY-53
**Severity:** medium: a failed first HA apply ends "rolled back, with errors" and leaves a failed keepalived unit

## What happens

Fedora's keepalived package is installed and stopped, with its sample `/etc/keepalived/keepalived.conf` (interface `eth0`). The pair's apply
writes dmzd's keepalived.conf; a later handler fails (here dmz-ha-guard, whose binary the harness had not installed), so dmzd rolls back. The
rollback restores the sample and runs the apply's handler `restart keepalived`, which starts keepalived on the sample: "Non-existent interface
specified in configuration", and the rollback ends "rolled back, with errors".

## Cause

report-88 dropped the rollback's restart of a service whose package came with the apply, but not of one that existed and was stopped. The
restart starts a unit that was not running; restoreUnit then stops it anyway.

## Fix

The rollback drops the restart and reload handlers of every unit the snapshot saw not running (absent or inactive); restoreUnit puts the unit
back stopped. Test: TestRollback_RAPPLY53_Report123_StoppedServiceIsNotRestarted (fails on the old code).
