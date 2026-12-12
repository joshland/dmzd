# report-135: an apply that starts to use a spare NIC keeps it unmanaged through the networkd reload; a VLAN put on it never comes up

**Status:** fixed in 2.1.88 (TestUnusedNICs_RNET13_ANICNamedNowLosesItsFileBeforeTheReload); proved on rig-1 run 1666 (all ten applies rc=0 on both nodes, vlan-add in 5 to 6 s)
**Found:** 2026-12-12, rig-1 runs 1655 (2.1.87, torture) and 1663 (2.1.87, applies without the torture), the `vlan-add` apply on hosta and hostb
**Area:** internal/apply (the step order of stale files)
**Requirements:** R-NET-13, R-APPLY-18, R-APPLY-42
**Severity:** high for a box that grows: putting a VLAN (or a zone) on a NIC that was spare fails the apply with "the virtual link v10 did not come up",
and every apply after it fails the same way until the change is taken back

## What happens

1. While `ens21` is not in the configuration, the apply gives it `/etc/systemd/network/05-dmz-unused-ens21.network` (R-NET-13, Q-NET-7):
   `Name=ens21`, `Unmanaged=yes`. It sorts before every other `.network` file.
2. The `vlan-add` apply declares `ens21` and `v10` on it and installs `10-dmz-link-ens21.network` (with `VLAN=v10`) and the netdev. The unused-NIC
   file is now stale, but stale files are removed at step 24, after the networkd reload (steps 12 to 14) and after the link wait (R-APPLY-18, 21 s).
3. At the reload the 05 file still matches first, so networkd keeps `ens21` unmanaged and never creates `v10`. The rig diagnostics of run 1663
   (Loki, `[S.vlan-add.hosta]`): `ens21 ether carrier unmanaged`, `Network File: n/a`, `Interface "v10" not found`, no networkd line at the reload.
4. The wait fails the apply; the next applies fail the same way (fwd-rm, dhcp, fwd-add) until `vlan-rm` takes `v10` away.

In run 1652 (2.1.86) report-134's udev rename failure came first and hid this one.

## Fix

The engine removes stale unused-NIC files at the network step, before the network files converge, and queues the networkd reload that the same
step's handler flush runs (`removeStaleUnusedNICFiles`). The other stale files keep their place at step 24. A file it cannot remove stays in the
stale list, and step 24 tries again.
