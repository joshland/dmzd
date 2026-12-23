# report-180: `dmzctl takeover` on VLANs of one trunk writes a configuration that does not validate

**Status:** open
**Found:** 2026-12-22, the fast takeover of a field node whose WAN and LAN are VLANs on one PCI passthrough NIC
**Issue:** -
**Area:** the fast takeover (`internal/ctl/fasttakeover`, `internal/ctl/host/discover.go`); the takeover's live links (`internal/apply/links.go`)
**Requirements:** R-CLI-70, R-APPLY-15, R-LINK-6, R-LINK-8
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
