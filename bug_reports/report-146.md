# report-146: conntrackd fails at boot on an HA node that is not paired

**Status:** open
**Found:** 2026-12-16, local bed, scenario S2 (split-ha, 2.5.1 and the publish work): after a reboot `conntrackd.service` is failed and stays so
**Area:** HA (conntrackd's drop-in)
**Requirements:** R-HA-13, R-SW-43
**Severity:** low: before pairing only (a paired pair's drop-in waits for the overlay's address); until someone starts conntrackd a failover loses the open connections. AL-BOOT-4 names it

## What happens

conntrackd starts before systemd-networkd has given the HA link its address: "can't open channel socket: Cannot assign requested address" at 16.2 s, `ha0` configured at 17.1 s. Without pairing the
drop-in has no `After=` and no `Restart=`.

## Expected

State sync runs after every boot, paired or not.

## Fix and test

Proposed: `Wants=`/`After=network-online.target`, `Restart=on-failure` and no start limit in the unpaired drop-in. It changes the `dmz-ha.conf` golden of the HA examples, so it waits for the end of the 2.5.x
regression. Test: the drop-in's lines, and conntrackd active after the reboot in S2.
