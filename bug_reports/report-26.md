# report-26: an apply that removes a virtual link restarts keepalived and conntrackd on the active node

- **Status:** fixed in 1.40.46 (rig proof pending: phase S `applies`)
- **Found:** 2026-11-20, rig run 646 (torture with `applies: on` and `holders: 50000`, rig-1): `S.holders` (28193 of 50000 held connections lost, allowed 5000), `S.applies.hold` (2000 held connections lost in an apply window, want 0), `S.applies.dip` (10.5 s probe outage, want < 5 s).
- **Area:** apply (internal/apply)
- **Requirements:** R-APPLY-19 (amended), R-APPLY-13, R-HA-14
- **Severity:** high: a config change that removes a VLAN on a live HA pair drops the active node's VIPs and the connection-sync state, so a routine apply loses most established connections.

## What happens

Apply 6 of the torture (`vlan-rm`, a VLAN removed from `links:`) ran step 13, "try-restart of the services that hold sockets on a recreated link" (R-APPLY-19), which restarted `kea-dhcp4 knot-resolver dnsdist keepalived conntrackd` whenever any link was dropped. Loki for rig1-hosta at 23:20:08: `(DMZ) sent 0 priority`, `removing VIPs`, `wan0: removing interface`, `pivot dir=standby`. conntrackd restarted on both nodes at the same time, so the new master had no synced state. The held connections all stopped answering at about 23:20:07; apply 6 ended 23:20:17 on hosta and 23:20:16.9 on hostb. The other applies did not do this. The `applies` and `holders: 50000` options had never run on a rig before.

## Expected

keepalived and conntrackd are restarted only when a dropped device is an interface they bind.

## Where in the code

`internal/apply/engine.go` step 13; `internal/apply/links.go` (dropped names); `internal/apply/options.go` (`haInterfaces()`, `Extras.HAInterfaces`).

## Fix and test

keepalived and conntrackd join the try-restart only when a dropped device is the WAN (underlay of a shared WAN), a LAN zone or the link it rides, or the HA link. R-APPLY-19 amended in docs/spec/apply.md and paths.md. Tests: `TestDropRunsAndWaits_RAPPLY15_19` (changed, red on the old code), `TestDropRestartsHADaemons_RAPPLY19`, `TestHAInterfaces_RAPPLY19`.

Open: a dropped link that really is an HA interface still restarts keepalived on the active node; a staged apply (standby first, then switchover) is not built.

## Related decisions

None raised; the owner may want to confirm the narrowing of R-APPLY-19.
