# report-104: an apply on the active shared-WAN node gives the role to the peer

- **Status:** fixed in 2.1.30 (Q-HA-46 A: no link yield while the apply lock is held nor for 13 s after); rig check pending (phase I SW1 on rig-sa)
- **Found:** 2026-12-05, rig-sa run 1281 (phase I, block sw1, on 2.1.20)
- **Area:** the HA guard's link fitness (internal/ha/links.go `applyLinks`), WAN damping (internal/ha/damp, class `wan`), `restart dhcpcd-wan` (R-SW-46)
- **Requirements:** R-SW-46 ("the holder restarts dhcpcd and has its lease again without a pivot"), R-HA-25 rule 1, the guard's link-fitness contract
- **Severity:** medium: on a shared-WAN pair with manual takeback, an admin's apply on the active node can leave the secondary active until someone runs
  `dmzctl ha takeback`; each such move is a second WAN interruption for every flow

## What happens

The phase I base apply on sa-a (active) changed the pin (`wan.dhcp_servers`) and reloaded networkd. sa-a's WAN had no lease from 07:14:50 to 07:15:00
(dhcpcd with the old pin refused the ISP's offer: "non whitelisted DHCP packet"; then `restart dhcpcd-wan` leased at 07:15:00). The WAN class's hold-up
(10 s) kept the guard's WAN input down until 07:15:10. sa-b's guard became ready at 07:15:08, so sa-a was "a holder with one link down and a fit peer":
`yield: link failover: the wan link is down and the peer is fit`, FAULT, BACKUP; sa-b MASTER at 07:15:09. Takeback manual: the role stayed on sa-b, and
SW1 (`active`, `mac`, `route`, `dhcpcd`, `state`, `standby-state`, `standby-no-wan`) failed. Phase R, after a takeback by its own setup, passed 115/0.

## Expected

The apply's own, announced interruption ("the WAN is interrupted until the lease is confirmed") does not move the role; a WAN that is still down after
it does.

## Fix and test

Q-HA-46 A, 2.1.30: the guard reads `/run/dmz/apply.lock` from `/proc/locks` into `Obs.Applying` (internal/haguardd/system.go `FlockHeld`, internal/ha/guard.go); `applyLinks` does not yield while it is set nor until 13 s after (internal/ha/links.go). Tests: TestLinks_RHA41_NoYieldDuringAnApplyNorItsHoldUp (fails on 2.1.29), TestGuard_RHA41_ApplyLockFeedsTheMachine, TestFlockListed_RHA41_ReadsProcLocks, TestFlockHeld_RHA41_SeesARealFlock.
