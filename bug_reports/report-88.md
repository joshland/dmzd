# report-88: `dmzd serve` exits 1 at start when boot recovery cannot reload a handler for a file the rollback already removed

- **Status:** open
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

Open. A test with the recording runner: the snapshot says "no /etc/sysctl.d/90-dmz.conf", the file is already gone, boot recovery returns without error (TestBootRecovery_RAPPLY53_MissingFileIsNotFatal).

## Related decisions

none.
