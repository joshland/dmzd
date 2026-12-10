# report-118: an apply that adds a VLAN with DHCP fails Kea's check before networkd has made the VLAN

**Status:** fixed in 2.1.68 (rig proof pending: phase V)
**Found:** 2026-12-09, rig-1 run 1421 phase V (master fb1e7272, dmzd 2.1.67)
**Area:** apply
**Requirements:** R-APPLY-18, R-APPLY-11 (steps 12 to 17)
**Severity:** high: adding a VLAN zone that serves DHCP fails on the first apply; the next apply passes (the link exists by then)

## What happens

The network component writes `v20.netdev`/`.network` and networkd is reloaded; networkd makes the link a moment later. The apply waited for planned virtual links (R-APPLY-18) only when it had dropped one, so it went on to the dhcp component at once, and its validator refused the file:

    dmzctl: failed to validate /etc/kea/kea-dhcp4.conf: ... Failed to select interface: interface 'v20' doesn't exist in the system

Earlier phase V runs passed because `v20` survived from the previous run; it no longer does.

## Expected

One apply adds a VLAN zone with DHCP.

## Reproduction

A box without `v20`; add a VLAN zone with `dhcp` on; `dmzctl apply`.

## Where in the code

`internal/apply/engine.go`, steps 12 to 14: `waitLinks` only under `e.dropped`.

## Fix and test

After step 14 (networkd started) the apply waits for every planned virtual link when nothing was dropped; an existing link answers at the first look. `TestNewLinkWaited_RAPPLY18` (fails on 2.1.67).

## Related decisions

Q-APPLY-9.
