# report-148: in split-ha the second slice's DHCP clients get an offer and never a lease

**Status:** fixed in 2.5.5, proven on rig-1 (run 1802: both clients had their slice's lease at once)
**Found:** 2026-12-16, run 1801 (rig-1, phase SP, 2.5.4): cli3 had no lease after 240 s; hosta offered 192.168.17.51 to each of its DISCOVERs and ignored each REQUEST
**Area:** split-ha, Kea
**Requirements:** R-SPLIT-3, R-SPLIT-12
**Severity:** high: no DHCP client of the second slice gets an address while both nodes are up

## What happens

The node whose Kea is active answers both slices' clients. Each slice's pool and reservations name the slice's VIP as server identifier (option 54). The client's REQUEST names that VIP. Kea accepts
a REQUEST only when the server named is an address it has a socket on, or one set on a subnet, a shared network, the globals or a class the query is in (`Dhcpv4Srv::acceptServerId`, the same in 2.6.3,
3.0.0 and 3.2.1). It does not look at pools or reservations. The second slice's VIP is on the other node, so the REQUEST is dropped, with no log line at the INFO level.

Bed scenarios S1 and S2 passed. On that bed, restarting Kea while each node holds only its own slice gives the failure every time, so most likely their Kea opened its socket while that node still held
both slices.

## Expected

A client of either slice gets its lease from whichever node's Kea is active. A REQUEST that names another server on the LAN is still ignored.

## Where in the code

`internal/render/kea.go` (`keaSplitPools`, `withServerID`).

## Fix and test

One class per slice and served zone, whose test is that the query names the slice's VIP (`option[54].hex == 0x...`) and which carries that identifier (`keaSliceClasses`).
TestKea_RSPLIT3_Report148_AcceptsARequestThatNamesAnySlice; bed check `S1.slice-b-lease-after-restart` (S1 and S2). Tried on the bed: lease, renewal and rebind for both slices with each node on its
own slice and with one node on both; a REQUEST that names another server stays unanswered.

## Not looked at

A real client renews by unicast to its slice's VIP, which is on the node whose Kea is the hot standby. The renewals tried here were broadcast. If the standby ignores the unicast one, the client
gets its answer at the rebind.
