# report-147: both split-ha nodes carry every slice when a NIC kept a generated link-local address

**Status:** fixed in 2.5.4, proven on rig-1 (runs 1801 and 1802: each node held only its own slice from the apply on)
**Found:** 2026-12-16, run 1799 (rig-1, phase SP, 2.5.3): hosta and hostb were both MASTER of slices a and b for the whole phase; each logged "no live master"
**Area:** split-ha elector (keepalive-dmzd)
**Requirements:** R-ELECT-21, R-SPLIT-12
**Severity:** high: duplicate VIPs on the LAN and the WAN from the first apply, with no alert that names the cause

## What happens

In split-ha the peer sends its adverts to the node's fixed address (`fe80::1` or `fe80::2`). The elector bound its socket to the first link-local address in `/proc/net/if_inet6`. That list is in
hash order, so on a NIC that still has the address the kernel generated before the apply, the socket can be on the generated one: the node hears nobody and its own frames come from an address the
peer does not take. Both nodes then hold every slice.

A node that was rebooted after the conversion has only the fixed address, and so had every guest of the local bed (S1, S2): neither shows it.

## Expected

The node listens on and sends from its fixed address, whatever else the NIC holds.

## Reproduction

On the bed's split pair, a generated address added to `ha0` and `lan0` and chosen so that the kernel lists it first: both nodes MASTER of both slices. With the fix, in the same state, each node
holds its own slice. Unit test: TestLinkLocal_RELECT21_Report147_TheFixedAddressWhateverTheOrder.

## Where in the code

`internal/ha/ll/sock.go` (`WaitLinkLocal`), `internal/ha/elector/host/sock.go` (`OpenTransport`), `internal/haguardd/split.go`.

## Fix and test

`OpenTransport` takes the node's fixed address and waits for that one only. If it does not come, the guard fails and is started again, as before.

## Also seen, not fixed

The rig's nodes were still paired from VIP phases, so the apply set the overlay's endpoint to the peer's generated address, which goes at the peer's next reboot. Pairing under split-ha is planned
(R-SPLIT-10). A VIP pair converted to split-ha should be looked at then.

The other way has the same cause: a pair taken from split-ha back to VIPs without a reboot keeps the fixed address beside the generated one. WireGuard may then send from the fixed one, the peer's
endpoint follows, and every apply sets it back and reports a change (rig run 1808, after phase SP). The rig's cleanup removes the address now; dmzd does not.
