# report-88: `dmzd serve` exits 1 at start when boot recovery cannot reload a handler for a file the rollback already removed

- **Status:** fixed in 2.0.52, 2.0.55 (rig proof pending)
- **Found:** 2026-12-02, the local KVM bed, Fedora 45 guest (tests/rig/fed_stage.py phases `proof` then `stage1`)
- **Area:** apply (boot recovery of a pending apply)
- **Requirements:** R-APPLY-53 (rolls back to the snapshot), the boot rollback of R-APPLY-52
- **Severity:** low: systemd restarts the unit (`Restart=on-failure`) and the second start is clean; the first start's failure shows as a failed unit and a restart counter

## What happens

An apply was left unconfirmed (10 minute window), then dmzd was stopped (the external dead-man of the harness removed dmzd's files and stopped the unit). Starting dmzd again logs
"rolling back: the box restarted before the apply was confirmed", then `dmzd: boot recovery: handler "reload sysctl" failed: sysctl -e -p /etc/sysctl.d/90-dmz.conf: sysctl:
cannot open "/etc/sysctl.d/90-dmz.conf": No such file or directory` and the process exits with status 1.

## Expected

A rollback that restores "no file" has nothing to reload for it: the `reload sysctl` handler (and the like) must be skipped or its failure must be non-fatal when the file it
names does not exist (as `reload nftables` is skipped when `/etc/nftables.conf` is gone, internal/apply/manager.go). A boot recovery that fails on a missing file must not stop the daemon.

## Reproduction

Apply through the daemon with a long window, remove `/etc/sysctl.d/90-dmz.conf` and the other dmz files by hand (or run `fed_stage.py` phase proof, block B), restart dmzd.

## Where in the code

Boot recovery in `Manager` (internal/apply/manager.go, the handler flush after the restore); the `reload sysctl` handler in internal/apply/handlers.go.

## Fix and test

Fixed in 2.0.52 (R-APPLY-53): the rollback does not run `reload sysctl` when `/etc/sysctl.d/90-dmz.conf` no longer exists (the handler would read the file the rollback removed), and `RecoverAtBoot` reports a handler that fails during the boot rollback on the daemon output and returns nil, so `dmzd serve` starts (the pending record and snapshot are already removed). Test: TestBootRecovery_RAPPLY53_MissingFileIsNotFatal (two cases, both failed on 2.0.51 with the exact message of this report). 2.0.55 (found on the bed with the daemon apply of `lan.dhcp`, report-89's path): the boot rollback of an apply that had installed kea ended "with errors" because it restarted kea with no configuration; the rollback now drops the restart handlers of a unit the box did not have before the apply and puts that unit back as not enabled and not running (TestRollback_RAPPLY53_ServiceOfAPackageTheApplyBrought). Not changed: the sysctl values the apply loaded stay in the kernel after a rollback; the takeover path restores them from its own record (R-CLI-52).

## Related decisions

none.
