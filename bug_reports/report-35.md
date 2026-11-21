# report-35: `dmzctl host takeover` fails on a box without NetworkManager and rolls back

- **Status:** fixed (1.40.56 skip; 1.40.57 hardening and regression matrix, R-CLI-52), field proof pending
- **Found:** 2026-11-20, owner field test on dmzd-0 (Arch, 1.40.55): `host check` said "NetworkManager: not active, not enabled"; `sudo dmzctl host takeover` then printed "disabling NetworkManager failed: ... Unit NetworkManager.service does not exist" and rolled back.
- **Area:** internal/ctl/host (runTakeover, runConfirm, rollback script)

## Cause
The takeover ran `systemctl disable --now` on the three NetworkManager units unconditionally; systemctl fails on a unit that is not installed, so a clean box (no NetworkManager) could never be taken over.

## Fix
Only units that exist (`systemctl cat`) are disabled; none installed skips the step. `host confirm` skips the mask the same way. The rollback script restores NetworkManager only when its unit exists. Test: TestTakeover_NoNetworkManagerInstalled.

## Also seen in the same paste (not defects)
`dmz` is not a command (`dmzctl` is); `dmzctl validate` and `takeover` as a normal user cannot read /etc/dmz/gateway.yml (mode 0600): use sudo.
