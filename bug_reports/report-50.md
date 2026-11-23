# report-50: a zone added to a running box can never be applied through dmzd (the new NIC is not renamed, and the rollback removes its .link file)

- **Status:** fixed in 1.40.84 (local KVM proof: tests/vm/flow.py V14; rig proof pending)
- **Found:** 2026-11-22, local KVM scenario V14 (a VIP pair that starts with one LAN and grows a second zone with `ha.vip.zones`)
- **Area:** apply (link-name preflight)
- **Requirements:** R-APPLY-21
- **Severity:** high: growing a box by a NIC (the second field unit's plan) needed the console and an apply without the rollback timer

## What happens

A new LAN zone is added to `gateway.yml` with `match: {mac: ...}` and `name: core`; its NIC is present but unused (`eth3`, down). `dmzctl apply`
(through dmzd, with the rollback timer) installs `10-dmz-core.link`, then the link-name preflight (step 15) finds no `core` and fails with "These
interfaces are not named as configured yet ... Either reboot and run the apply again, or re-run with -e dmz_rename_links=true". The failed apply
rolls its files back, so the `.link` file is gone: a reboot changes nothing and a second apply fails the same way. The only way through was the
console with `-e dmz_rename_links=true`, which applies in-process without the rollback timer.

## Expected

The rename gate exists because renaming a link drops it. A NIC that is administratively down carries nothing, so renaming it drops nothing:
the apply should rename it and go on.

## Fix and test

`linkPreflight` renames a missing name whose NIC has no `UP` flag, with or without `dmz_rename_links`; a NIC that is up is still left to the
option. Spec R-APPLY-21 updated. Tests: `TestPreflight_RAPPLY21_AnIdleNICIsRenamedWithoutTheOption` (fails on the old code),
`TestPreflight_RAPPLY21` (a NIC that is up is not renamed). V14: both nodes apply the grown file through dmzd and confirm.

The same applies to a new HA NIC on the static-VIP conversion (`ha0` is idle before the pair). The shared-WAN conversion renames `wan0`, which is up,
and still needs the option (report-49).
