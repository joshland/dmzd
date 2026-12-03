# report-95: on Fedora the rollback of a first apply keeps `table inet dmz` loaded, and dropping `routing:` leaves a failed bird.service in the failed list

- **Status:** fixed in 2.0.66 (rig proof: run 1199 `proof` A.table and A.addr pass; run 1200 `stage1` has no failed unit)
- **Found:** 2026-12-03, rig-fed-1a, runs 1170 and 1171 (2.0.65); both survived the fixes of report-87 (2.0.51) and report-91 (2.0.58)
- **Area:** apply (rollback, BIRD component)
- **Requirements:** R-APPLY-53, R-BGP-2
- **Severity:** low to medium: a filter with nothing describing it after a rollback; a failed unit and a doctor DEFECT (`boot AL-BOOT-4`)

## What happens

1. Report-87's fix deletes the table after a rollback only when `/etc/nftables.conf` was absent before the apply (Arch ships none). Fedora ships one, so the snapshot "had" a ruleset file, nothing is deleted, and `table inet dmz` stays loaded after the rollback (proof phase `A.table`, runs 1103 to 1170).
2. `systemctl disable --now bird.service` on a unit that is already `failed` leaves it `failed`; `systemctl --failed` and AL-BOOT-4 go on naming it after the apply that removed it (stage1 `S1.failed`, `S1.doctor`, run 1171).

## Expected

1. After the rollback of a first apply the box has no dmz table, whatever the distribution ships.
2. After dmzd stops BIRD for good, no failed state is left.

## Fix and test

1. The rollback also treats the absence of dmzd's own `/etc/dmz/nftables.nft` in the restored state as "no ruleset": TestRollbackOnTimeout_RAPPLY53_FirstApplyRemovesTheTable (new case: the distribution's nftables.conf and no dmzd file).
2. `birdNativeOff` runs `systemctl reset-failed bird.service` after the disable: TestBird_RBGP2_NativeBirdIsStoppedWhenRoutingIsDropped.

## Related decisions

Q-RTG-6, Q-FED-1.
