# report-14: a leftover Kea overlay drop-in makes Kea's start wait 60 s and fail on a pair that is no longer paired

- **Status:** fixed in 1.37.1 (rig proof pending: rig-sa phase L and N after phase K, runs 323 and 325 failed on build 3175b51)
- **Found:** 2026-11-14, rig runs 323 (L.apply.health) and 325 (N.apply.health), sa-a, after phase K had paired the pair
- **Area:** render, apply
- **Requirements:** R-SW-43 (Q-HA-28), R-APPLY-41
- **Severity:** medium: the first apply after the pairing is reset (a re-provision, a new test phase) fails after 62 s with Kea's start timing out.

## What happens

report-13's fix writes `/etc/systemd/system/kea-dhcp4.service.d/dmz-overlay.conf` only while the overlay is active, with an `ExecStartPre` that waits 60 s for the inner address on wgha0. The path was not owned, so when a later document is unpaired (the harness resets the pairing between phases, an operator re-pairs) the file stays. Kea's restart then waits the full 60 s for an address that no longer exists and fails, and the apply fails with rc=1.

## Expected

A drop-in that only a paired document renders is removed by the apply that does not render it (R-APPLY-41, stale files).

## Fix and test

`plan.OwnQuiet` owns a glob without writing it to plan.json (so no golden changes); `AllOwned` is used by the stale check, the engine and the snapshot. `keaOverlayDropinFile` owns the path in every document. `TestOverlayUnits_RSW43_Report14_LeftoverDropinIsRemoved` fails on the old code (the leftover is not stale).
