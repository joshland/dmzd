# report-180: `dmzctl takeover` on VLANs of one trunk writes a configuration that does not validate

**Status:** fixed in 2.5.34 (R-APPLY-66, R-CLI-52, R-MIG-27, R-CLI-70; bed V34)
**Found:** 2026-12-22, the fast takeover of a field node whose WAN and LAN are VLANs on one PCI passthrough NIC
**Issue:** -
**Area:** the fast takeover (`internal/ctl/fasttakeover`, `internal/ctl/host/discover.go`); the takeover's live links (`internal/apply/links.go`)
**Requirements:** R-CLI-70, R-APPLY-15, R-APPLY-66, R-CLI-52, R-MIG-27, R-LINK-6, R-LINK-8
**Severity:** high for a VLAN-only box: the fast takeover cannot be used on it at all

## What happens

`dmzctl takeover --wan ens16.421 --lan ens16.427` refuses, with nothing changed:

    dmzctl: the minimal configuration does not validate, nothing was changed: interfaces: two interfaces share the same MAC

Discovery reads `ip -j addr show` and keeps every `link_type: ether` device. A VLAN device carries its parent's MAC, so both VLANs were
listed as NICs, and the minimal configuration matched `wan:` and `lan:` to the same MAC.

## Two gaps

1. **The configuration.** When a role is a VLAN device, the minimal configuration should declare the parent as an `ethernet` link and the role
   as a `vlan` link on it (`links:`, then `wan: {link: wan0}` and `lan: {link: lan0}`), as the migrator does with `--nic` (R-MIG-26).
2. **The live devices.** The host already has `ens16.421` and `ens16.427`. The kernel allows one VLAN id per parent, so networkd cannot create
   `wan0` (VLAN 421 on the trunk) while `ens16.421` exists. The apply removes only links that an earlier plan or this plan names
   (R-APPLY-15), so a foreign VLAN device on a NIC that the configuration claims is left in place. The administrator's session arrives on one
   of them (R-SEC-27). The rollback must bring them back. This needs a run on the local KVM bed, which has no VLAN scenario yet.

## Workaround

From the console: make the configuration with `dmzctl migrate opnsense --nic` (it writes the trunk and its VLANs), remove the OS's VLAN devices so
that only the trunk is left, and run `dmzctl host takeover`.

## The fix

- **The live devices (R-APPLY-66).** The apply drops a live VLAN device that is not dmzd's when a planned VLAN takes its id on the same parent
  (the parent found by link name, `match.name` or MAC). When it is the device of the admin's session, the drop goes ahead only if the planned
  replacement carries the session's address (`with the address of your session`); otherwise it is blocked as R-APPLY-16 says, unless forced.
- **The rollback (R-CLI-52).** The rollback deletes the links the takeover made (a dmz netdev's `Name=` that was not live before it), so the OS's
  own networkd files can make their VLANs again. The rename back (Q-CLI-18) found NICs by MAC, and a VLAN carries its parent's MAC: on the bed
  it renamed the trunk to `eth0.450`, then `eth0.421`, then `eth0.427`. It now renames physical NICs only.
- **The configuration (R-MIG-27).** The migrator names a trunk given with `--nic` as its NIC, so the takeover renames nothing (a rename takes the
  NIC down with every VLAN on it), and `--mgmt-vlan ID=ADDRESS/PREFIX` keeps the management address on a VLAN `mgmt0`, so the session moves.
- **The fast takeover (R-CLI-70)** refuses on a box with VLAN devices, before anything changes, and names that path. Gap 1 (the minimal
  configuration writing trunk and VLAN links) is not built: the migrator or a hand-written file is the way, and docs/install/SENSE-HA-TAKEOVER.md
  is the recipe.
