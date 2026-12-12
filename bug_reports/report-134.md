# report-134: a VLAN on a NIC that dmzd names by MAC is not configured in time; udev tries to rename it to the NIC's name

**Status:** fixed in 2.1.87 (TestLink_RLINK1_MacMatchExcludesVirtualChildren); rig proof pending (phase S `applies`, phase V)
**Found:** 2026-12-12, rig-1 run 1652 (2.1.86, torture: ten applies under load), the `vlan-add` apply on hosta and hostb
**Area:** internal/render (network, `.link` files)
**Requirements:** R-LINK-1, R-APPLY-18
**Severity:** high for a box with VLANs: an apply that adds a VLAN fails with "the virtual link v10 did not come up", and every apply after it
fails the same way until the VLAN is removed

## What happens

1. The apply adds `v10` (VLAN 10 on `ens21`, a declared `ethernet` link matched by MAC). networkd creates the netdev; it carries the
   parent's MAC.
2. The parent's `.link` file matched by `MACAddress=` alone, so udev applied it to `v10` too and tried to rename it to `ens21`:
   `v10: Failed to rename network interface 77 from 'v10' to 'ens21': File exists`, `v10: Failed to process device, ignoring: File exists`
   (journal of rig1-hosta, Loki).
3. udev dropped the device's event, networkd waits for udev before it configures a link, and the apply's wait (R-APPLY-18, 21 s) ran out:
   `dmzctl: the virtual link v10 did not come up`. The VLAN came up about a minute later. The same rename failure is in the journal for `v20`.

The role `.link` files (`10-dmz-wan.link`, `10-dmz-lan.link`, `10-dmz-ha.link`) match the same way, so a VLAN on the LAN NIC, or a bridge or bond
that takes a member's MAC, met the same rename.

## Fix

Every `.link` that matches by MAC also says `Type=!vlan bridge bond` (systemd.link: the type as `networkctl list` shows it, from udev's
DEVTYPE; a physical NIC is `ether`, a wireless one `wlan`), so it names the NIC and never its virtual children. 59 goldens changed (the line
added to each `.link` with a MAC match, nothing else).
