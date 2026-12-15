# report-137: `match: {name}` renders `OriginalName=`, which never matches a predictable NIC name: the NIC is not renamed and its zone stays unconfigured

**Status:** partly fixed in 2.1.93: `dmzctl config import` and `dmzctl host takeover` bind a device name to its NIC's MAC before anything is rendered (Q-WEB-13 1A, R-CLI-104; TestImport_QWEB13_DeviceNamesBindWithoutPrompts, TestTakeover_QWEB13_BindsDeviceNamesFirst). Open: a name written into node.yml by hand and applied directly still renders `OriginalName=`
**Found:** 2026-12-14, while designing NIC placeholders for webbs (Q-WEB-13); not seen in the field (no field or rig config uses `match: {name}`)
**Area:** links (`.link` and member `.network` files)
**Requirements:** R-LINK-1, R-LINK-2
**Severity:** high when used: a config that names its NICs `ens18`, `enp1s0` and so on validates and applies, and after the next boot the WAN or
the zone has no address

## What happens

R-LINK-1 renders `[Match] OriginalName=<match.name>` for a slot bound by name (`internal/render/network.go:40`, `:122`); R-LINK-2 does the same in a
bond or bridge member's `.network`. systemd.link(5) (systemd 262): `OriginalName=` matches "the device name, as exposed by the udev property
"INTERFACE". This cannot be used to match on names that have already been changed from userspace." The kernel names a NIC `eth0`; `ens18` or
`enp1s0` is given by udev's `99-default.link` afterwards. So `OriginalName=ens18` never matches: no dmzd `.link` applies, the NIC keeps (or gets)
its predictable name, and the `.network` that matches the interface name dmzd expected (`wan0`, `lan0`) finds nothing.

The golden `gateway-ipv6-slaac` renders exactly this (`10-dmz-wan.link`: `OriginalName=enp1s0`; `10-dmz-lan.link`: `OriginalName=enp2s0`).
R-LINK-1 says "`OriginalName=` (match by name): no golden"; no rig block and no bed scenario has ever booted a name-matched config.

## Expected

A slot bound by name ends up on that NIC after every boot, or the configuration is refused before it is applied.

## Reproduction

Not yet run. On the KVM bed: a config with `wan.match: {name: ens3}` (the bed's predictable name), apply, reboot, `ip -br link`: expect `ens3`
still present and no `wan0`.

## Where in the code

`internal/render/network.go` (`matchLine`, member match), R-LINK-1 and R-LINK-2 in docs/spec/network.md.

## Fix and test

Waits for Q-WEB-13, which decides what a name binding means: the recommendation there resolves a name to the NIC's MAC on the node (config import,
takeover, `dmzctl ifconfig`) so no `OriginalName=` is rendered for a predictable name, and refuses an unresolved one. Test first: a bed scenario
that boots a name-bound config, then the render and validation tests, and the `gateway-ipv6-slaac` golden through the harness.

## Related decisions

Q-WEB-13, Q-WEB-12 (R-CLI-104, R-WEB-70).
