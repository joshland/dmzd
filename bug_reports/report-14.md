# report-14: a leftover Kea overlay drop-in makes Kea's start wait 60 s and fail on a pair that is no longer paired

- **Status:** open again (1.37.4 and 1.37.5 do not fix rig-1 phase K: runs 390 and 396 fail the same way; 1.40.24 fails the same way in phase S on both rigs, runs 521 and 522; evidence below). The first three parts stay as history.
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

## Second part (rig runs 336 to 345, build 1aedc90)

The first fix (own the path so the stale pass removes it) was too late: stale files are removed at step 24 of the apply, but Kea restarts at step 16, still under the old drop-in (the unit text stays loaded until `daemon-reload`), so Kea's start waited 60 s and failed the apply on every pair that had been paired before (62 to 67 s `apply.health` failures in W, L, K, N, M, X, C on sa-a and hosta). `removeStaleKeaOverlayDropin` now removes the leftover and reloads systemd right after the network step, before step 16. `TestStaleKeaOverlayDropin_RAPPLY41_Report14` fails on the old order (daemon-reload at 16, Kea's start at 13).

## Third part (rig run 349, build cb62e62)

Removing it after the network step was still too late: on a node whose links were dropped, step 13 try-restarts Kea before that point (hosta, rig-1 phase K: `restart kea` failed after 142 s). The removal and the daemon-reload now happen first, right after the stale list is computed (before packages, links and every restart).


## Fourth part (rig runs 390 and 396, builds 1.37.4 and 1.37.5, 2026-11-15)

Rig-1 phase K, the first apply after the mesh, cross-rig and failover runs: `hosta` `K.apply.health FAIL role rc=1 in 142s, changed=14` with `dmzctl: handler "restart kea" failed: systemctl restart kea-dhcp4.service: Job for
kea-dhcp4.service failed because the control process exited with error code.` Run 391 (the same document, a few minutes later) applied fine. hosta's journal for run 390: Kea's restart starts at 11:22:40 as the LAN address is reassigned
(`Assigned address 192.168.17.2 for interface ens19`, `Deassigned ... ens20`), `Failed to start ISC Kea IPv4 DHCP daemon` at 11:23:40 (60 s: the overlay wait), and `ens20` gets `10.254.0.1` only at 11:23:41, after the failure. While it waited,
hostb (10.254.0.2) kept opening tcp 7307 to 10.254.0.1 and hosta's firewall dropped each SYN (`dmz-drop`, 11:22:44 onwards). So the apply restarted Kea under a drop-in that waits for `wgha0`'s inner address while the HA link itself was not yet
configured. Report-14's third fix removes a *leftover* drop-in first; it cannot help when the document being applied renders the drop-in itself (or a stale pin makes the node believe it is paired) and the overlay is not up.
What is not known: whether the drop-in was in force from the previous state or rendered by this document, and what the pin said. The apply failure diagnostics now list the drop-in, `wgha0`, `wg show`, the pin directories and the Kea unit
(`tests/rig/suitelib.py` `diagnose`, "kea overlay"); the next failing run shows it.

Expected: an apply never starts Kea under a wait for an address that its own earlier steps have not created; either the overlay (and the HA link) is up before Kea restarts, or the drop-in is not rendered until it is.

## Fifth part (rig runs 521 and 522, build 1.40.24, 2026-11-17)

The same failure, on both rigs at once, in the first standard phase after the mesh-class runs (M 514, F G 517, with P Q 513 and X 511 before them): phase S with the torture options, rig 1 (run 521, `hosta`) and rig-sa (run 522, `sa-a`):
`S.apply.health FAIL role rc=1 in 142s / 149s, changed=14`, `overlay wgha0 has no address fdb6:129a:c00e::1 within 15s: the units that bind it retry (Restart=on-failure)`, and `dmzctl: handler "restart kea" failed: ... control process exited`.
Kea's start began at 14:51:15 (hosta) and 14:52:12 (sa-a) and failed exactly 60 s later (the overlay wait). Everything after the apply failed in both runs (no pair, no `lan` namespace on cli1, 0 of 50000 holders; run 521: 25 pass, 14 fail; run 522: 30 pass, 7 fail).
What the diagnostics of run 522 add (the "kea overlay" section works): at the start of S's first apply the node still had the mesh state: `wgha0` present with no address, `vh-remote` (10.99.255.1/30, the VPN namespace link), `wan0@ens18` holding the lease, routes via 10.99.255.2, `ens19` with both 192.168.17.2 and 10.100.17.1, and the apply printed `deleted he-wan0 (no longer in links:)`.
So the previous run's rollback did not restore the node, and the first apply of the next phase restarted Kea under the overlay wait while `wgha0` had no address.
Two short runs of S on the same nodes a few minutes later (523 rig 1: 55 pass, 0 fail; 524 rig-sa: 62 pass, 0 fail) applied fine, as run 391 did after run 390: the failed apply (or its clean-up) is what removed the leftovers.
What is not known: whether the product should survive this state (an apply that starts Kea while a stale `wgha0` exists) or whether the mesh-class clean-up must remove the overlay, the namespace link and the HE link. The expectation in the fourth part holds either way.
Harness consequence today: after a mesh-class run (M, X, F, G, P, Q) the next standard phase on that rig can fail its first apply; a cheap phase run first (or a second dispatch) absorbs it.
