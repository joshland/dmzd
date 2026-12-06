# report-102: a no-op standby call starts the pivot interval, so a shared-WAN takeover waits 3.35 s

- **Status:** fixed in 2.1.22 (rig check pending: the next failover suite on rig-sa)
- **Found:** 2026-12-05, rig run 1274 (failover suite, G: kill -9 and a forced reboot of sa-a), sa-b's journal
- **Area:** the shared-WAN pivot script `/usr/lib/dmz/ha/wan.sh` (internal/render/sharedwan_tmpl.go)
- **Requirements:** R-HA-25 rule 8 (ha.md, (d))
- **Severity:** medium: 3.35 s of a shared-WAN takeover after a dead peer, on every node whose pivot record is gone (after a reboot, or a cleanup of /run/dmz)

## What happens

sa-b took the VIPs at 06:47:25 but its WAN came up at 06:47:29: `pivot rate limit: the last pivot ended less than 5s ago, waiting 3.35s`. The pivots
before it were the FAULT call (06:47:19) and the BACKUP call (06:47:22, itself paced 1.93 s), both on a node whose WAN was already down: they changed
nothing, yet each stamped the pivot time (`now > $LAST` after every call). The exception of run 574 (a MASTER pivot after a standby pivot waits for
nothing) reads the pivot record, which the rig cleanup between phases had removed; a reboot removes it too.

## Expected

Only a pivot starts the interval. A BACKUP, FAULT or STOP call that finds the WAN down changes nothing the ISP can see and stamps nothing.

## Fix and test

`wan.sh` stamps the pivot time only after `up` or a `down` that removed a WAN (`pivoted=1`). Test:
TestPivot_RHA25_Rule8_ANoOpCallIsNotAPivot (fails on the old script). Goldens: 3 × `usr__lib__dmz__ha__wan.sh`.
