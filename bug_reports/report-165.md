# report-165: A multi-WAN member whose link went down and up stays down: its routes are not put back

**Status:** fixed in 2.5.14 (rig proof: run 1908, MW3.up: the uplink back 24.3 s after its link came up)
**Found:** 2026-12-20, rig run 1887 (phase MW, MW3.up: ens21 still `down` 90 s after its link came back); reproduced on the bed (V30.uplink-bounce)
**Issue:** none
**Area:** multi-WAN selector (`internal/mwansel`), networkd files (`internal/render/network.go`)
**Requirements:** R-MWAN-3, R-MWAN-6
**Severity:** high: after a NIC driver reset or an `ip link set down`/`up` an uplink (or the WAN) is never usable again until dmzd applies or networkd restarts; with the other member down too, the box has no internet

## What happens

Every member's `.network` has `IgnoreCarrierLoss=yes` (R-MWAN-3: the WAN's rules must outlive a carrier loss). When the link itself goes down,
the kernel deletes its routes, among them the member's default route in its own table. When the link comes up, networkd still considers the
member configured and does not put the route back, and the DHCP lease does not renew it before its time. The selector's probes leave by the
member's mark and table, find no route, and are never answered: the member stays `down`. A carrier loss alone (a cable, a switch port) keeps the
routes, so the bed's carrier test passed.

## Expected

A member is `up` again after its link comes back, once its targets have answered for `up_after`.

## Reproduction

`tests/vm/flow.py V30`, step uplink-bounce: `ip link set wan1 down; sleep 3; ip link set wan1 up`. Before the fix: wan1 `down`, 100 % loss,
`ip route show table 201` empty, networkctl shows the link up with its lease.

## Where in the code

`internal/mwansel/selector.go`, `Round`: it read the gateway for the probe target but did nothing when the table had no route.

## Fix and test

The selector watches each member's table: with carrier and no default route for `RouteLostAfter` (10 s; a lease being acquired is well inside
that) it logs one journal line and runs `networkctl reconfigure <member>`, at most once per `RouteRetry` (a minute). This is recovery, not the
failover path, so a started tool is within Q-HA-43. Tests: TestSelector_RMWAN6_RouteLostIsConfiguredAgain; bed V30.uplink-bounce (up again,
table 201 has its route, the journal line). The rig's MW3.up is the rig proof.
