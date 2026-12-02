# report-90: a rolled-back first apply leaves `05-dmz-unused-<nic>.network` and the LAN address behind

- **Status:** fixed in 2.0.54 (rig proof pending)
- **Found:** 2026-12-02, rig-fed-1a, run 1096 (tests/rig/fed_stage.py phase `proof`, block A; Fedora 45, dmzd 2.0.50); the local bed did not show it (it has no unused NIC)
- **Area:** apply (rollback of the files and the networkd state), network (R-NET-13)
- **Requirements:** R-APPLY-52, R-APPLY-53 (the timer rolls back to the snapshot), R-NET-13 (files for NICs the configuration does not use)
- **Severity:** low to medium: the node is reachable, but "rolled back" is not the state before the apply, and an unmanaged-NIC file and an address stay

## What happens

`dmzctl apply --window 1` (first apply, never confirmed) installs, among others, `10-dmz-wan.*`, `10-dmz-lan.*` and `05-dmz-unused-ens20.network` (the third NIC, which the document does not use).
At the end of the window dmzd logs `rolling back: the apply was not confirmed in time`. Three minutes later `/etc/systemd/network` still holds `05-dmz-unused-ens20.network`
next to the owner's `10-fedora-wan.network` (the `10-dmz-*` files are gone), and `ens19` still carries 192.168.93.1/24, an address that only the rolled-back document gave it.
(`table inet dmz` also stays: report-87.)

Note (run 1100): the rollback is slow. Ten seconds after the `rolling back` line the `10-dmz-*` files were still there and a new `dmzctl apply` was refused ("an apply is waiting for its confirm"); they were gone later. The unused-NIC file and the address were not.

## Expected

After a rollback the files of `/etc/systemd/network` and the addresses are those of the snapshot: the unused-NIC file is removed (it did not exist before) and `reload networkd` plus a reconfigure of
the links that lost their `.network` removes the address.

## Reproduction

A box with a third NIC that the document does not name, no earlier dmzd state: `dmzctl apply --window 1`, wait 3 minutes, `ls /etc/systemd/network; ip -4 a`.

## Where in the code

The snapshot's file list (`Manager` snapshot, internal/apply/manager.go) probably does not contain the files written by the unused-NIC step (R-NET-13), so the restore does not remove them; the address stays because networkd
does not drop addresses of a link whose `.network` disappeared on `networkctl reload`.

## Fix and test

Fixed in 2.0.54 (R-APPLY-53, R-APPLY-56): (1) `Manager.rollback` removes a file of the unused-NIC glob that the snapshot does not hold (the engine adds those files to its plan after the snapshot, so the snapshot never listed them); (2) it runs `ip addr del` for each static `Address=` of a removed `.network` file that names one link by `Name=`, after `networkctl reload` (networkd keeps the address when the file goes; no flush of a link, so the owner DHCP link and its address are untouched); (3) the log says after `rolling back:` that a new apply is refused until `rolled back` follows and ends with `rolled back` (or `rolled back, with errors`); (4) an apply refused while the rollback runs, in the daemon (`PendingError.Rolling`, also when the lock is held by the rollback or the deadline is past) and in the in-process `dmzctl apply` (deadline read from pending.json), says that the apply is rolling back and how to see it end. Tests: TestRollbackOnTimeout_RAPPLY53_RemovesUnusedNICFilesAndAddresses, TestRollback_RAPPLY53_SaysWhatIsPending, and the third case of TestApply_RAPPLY56_TheCLIRefusesUnderAPendingApply. Not done: why the rollback takes about a minute (not found by reading; the log now shows when it ends, the journal timestamps show which handler is slow).

## Related decisions

none. The dead-man of tests/rig/fed_stage.py removes the same files and flushes the LAN address.
