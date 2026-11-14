# report-13: the HA link overlay endpoint unit has an unescaped `%` and Kea and conntrackd start before the inner address of wgha0 exists

- **Status:** fixed in 1.36.2 (rig proof pending: phase K run 317 must pass on the fix)
- **Found:** 2026-11-14, rig run 317 (vip-ha, phase K, hosta, build b8b21d8)
- **Area:** render, apply
- **Requirements:** R-SW-43 (Q-HA-28 option Z), R-SW-36
- **Severity:** high: a paired pair's Kea and state sync do not start after an apply or a boot.

## What happens

1. `dmz-ha-overlay-endpoint.service` carries `endpoint [fe80::...%ens20]:51910` in its ExecStart. systemd reads `%e` as a specifier: "Failed to resolve unit specifiers", "Unit configuration has fatal error, unit will not be started". The endpoint is never set after a boot.
2. With a paired pair, Kea's HA hook listens on `http://[<inner>]:8000/` and conntrackd binds the inner address. Nothing ordered them after wgha0 and its address, so Kea died with `CmdHttpListener::run failed ... bind: Cannot assign requested address` and conntrackd with `can't open channel socket: Cannot assign requested address`. Neither had a restart policy.

## Expected

Every `%` in a unit file is escaped. Kea and conntrackd start only after the overlay device and its inner address exist, and a bind failure heals itself.

## Where in the code

- `internal/render/admin.go` `linkOverlayEndpointUnit` (the zone id).
- `internal/render/kea.go`, `internal/render/conntrackd.go` (no ordering), `internal/apply/overlay.go` (waited for the link only), `internal/apply/links.go` (no restart after a recreated device).

## Fix and tests

- `unitEsc` (`internal/render/unitfile.go`) writes `%` as `%%`; used by the endpoint unit, the NIC-tuning unit and the shaping unit. `TestUnitEsc_RSW43_Report13`.
- `internal/render/overlayunits.go`: when the overlay is active, a Kea drop-in (`kea-dhcp4.service.d/dmz-overlay.conf`) and the conntrackd drop-in get `After=systemd-networkd.service dmz-ha-overlay-endpoint.service`, `Wants=` the endpoint unit, an `ExecStartPre` that waits up to 60 s for the inner address on wgha0, `Restart=on-failure`, `RestartSec=5`, `StartLimitIntervalSec=0`. `TestOverlayUnits_RSW43_Report13`.
- `internal/apply/overlay.go`: after the link, the apply waits (15 s) for the inner address before the dhcp and ha components run; when the apply deleted wgha0, Kea and conntrackd are try-restarted after the address is back. `TestOverlayAddress_RSW43_Report13`.
- The endpoint unit's golden in `internal/render/testdata/ha-linklocal-overlay` changes (`%%ha0`); `reference/golden` does not (the Kea drop-in is owned only when the overlay is active, so plan.json is unchanged).

Rig proof pending: phase K run 317.
