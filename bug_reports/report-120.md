# report-120: dmzctl vpn status and the IPsec metrics never read charon (vici packet types off by one)

**Status:** fixed in 2.1.68 (rig proof pending: the next phase IP run, `IP.S2S.status` without "not reachable")
**Found:** 2026-12-10, rig run 1475 (phase IP): `n/a (charon not reachable: vici: charon does not know the event list-sa)` on hosta and hostc while both held the SAs
**Area:** ipsec, vici client
**Requirements:** R-IPSEC-16, R-IPSEC-17
**Severity:** high for IPsec users: the tunnel state, its counters, the metrics and anything judged from them read as "charon not reachable" on every box

## What happens

`internal/vici` numbered the packet types EVENT_CONFIRM 4 and EVENT_UNKNOWN 5. strongSwan sends EVENT_CONFIRM 5 and EVENT_UNKNOWN 6 (4 is
EVENT_UNREGISTER). charon's confirmation of the `list-sa` registration was read as "unknown event", so `ListSAs` failed every time. The unit
test's fake charon used the same constants and agreed with the client; the local IPsec bed drives charon with swanctl, not with dmzd's client,
and the rig's `IP.S2S.status` check accepted the "n/a" row.

## Fix and test

The constants are strongSwan's wire values. TestPacketTypes_RIPSEC16_StrongSwanWireValues pins them to the numbers of strongSwan's vici
README (fails on the old code). The rig check `IP.S2S.status` now fails on a row that could not ask charon.

## Related

report-121 (the same run: the tunnel carried no traffic; a separate defect).
