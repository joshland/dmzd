# report-62: the 6in4 update timer never told the broker anything on a DHCP WAN (no CAP_NET_ADMIN to re-point the tunnel)

- **Status:** fixed in 1.40.100
- **Found:** 2026-11-25, owner, on the first field unit after a long uptime: `dmzctl ipv6 tunnel status` showed `device ... local any` and
  `update last never`; a manual `sudo dmzctl ipv6 tunnel update` ran.
- **Area:** IPv6 tunnel broker update (`dmz-he-update.service`)
- **Requirements:** R-HE-5, R-HE-6, R-SEC-25
- **Severity:** high for a DHCP WAN with a tunnel: IPv6 never comes up without a manual update

## What happens

The tunnel follows the WAN address (DHCP, no fixed local), so `update` first runs `ip tunnel change he-<wan> local <ip>` (R-HE-6 step 4). The
unit had an empty `CapabilityBoundingSet=` (R-SEC-25, SR-027), so root without `CAP_NET_ADMIN` got EPERM; `update` returned
`cannot re-point ...` with exit 1 before it wrote the state file, every 5 minutes. Status reads that file, so it said `never`. Run by hand
(full root) it worked. The two requirements contradicted each other: "no capabilities" and a step that needs one. Not yet confirmed from the
unit's journal (`journalctl -u dmz-he-update.service` should show `cannot re-point he-wan0 to ...`); the mechanism is certain from the unit.

## Fix

`internal/render/tunnel6.go`: `CapabilityBoundingSet=CAP_NET_ADMIN` (only that); the rest of the confinement unchanged. Goldens: the two
`dmz-he-update.service` files. Tests: TestHE_RHE5_Report62_UpdateUnitMayRepointTheTunnel, TestSEC_RSEC25_UnitHardening.

Also: the rig's tunnel proof (V.T5) ran the update by hand, never the timer's unit, so the confinement was not exercised.

## Related decisions

Q-V6-2. report-61 (the same unit, the broker's `good 127.0.0.1`).
