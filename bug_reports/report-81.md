# report-81: a conntrackd restart on the standby leaves out every idle flow; nothing asks for a resync, and failover still says ready

- **Status:** fixed on branch (field proof pending: after the upgrade `journalctl -t dmz-ha | grep "conntrackd role step"` on both nodes, and `dmzctl ha status` shows the `pair` line)
- **Found:** 2026-11-30, the field pair (shared-WAN HA), a controlled failover after the upgrade to 2.0.38 (INV-4, promoted)
- **Area:** HA state replication (conntrackd, `internal/render/keepalived.go` notify, `internal/render/conntrackd.go`), `dmzctl ha status` readiness
- **Requirements:** R-HA-9 (the notify steps), R-HA-13 and R-SW-43 (the conntrackd drop-in), R-HA-27 (readiness); the fix: R-HA-35, R-HA-36
- **Severity:** high. A failover drops long-lived idle sessions (the oldest ones) while every status says the standby is ready.

## What happens

The standby's external cache is filled by events for flows that change, and by one full resync it asks for with `conntrackd -n`. The notify
script asks only on the transition to BACKUP. A conntrackd that starts or restarts at any other moment comes up with an empty external cache and
never asks: an established idle flow produces no event, so it never reaches the standby and is lost at the next failover.

Field timeline (the dmzd command journal of both nodes, 2026-11-30, local time):

- 10:20:07 the 2.0.38 apply on the primary: `systemctl daemon-reload`, `systemctl restart conntrackd.service` (the R-SW-43 drop-in changed).
- 10:20:11 the same on the secondary (BACKUP): conntrackd restarted, no `-n` follows; keepalived is not restarted, so no BACKUP transition.
- 10:43:01 `dmzctl ha failover` on the primary; 10:43:02 the secondary is active (its `ipv6 tunnel update` runs).
- The owner: "I did lose some of my oldests sustained sessions"; the SSH sessions (active) survived. The takeback at 10:49 lost nothing:
  the secondary's MASTER step sends a bulk update (`-B`) and the primary's conntrackd had been running since its BACKUP transition.

The same gap follows the late start of conntrackd at boot (report-80: keepalived went BACKUP while conntrackd waited for `wgha0`; the `-n`
failed with conntrackd not running) and a restart by hand. `failover ready` checks that conntrackd is available, not that the standby's cache
holds the active node's flows.

## Expected

Whenever conntrackd starts on a node that is not MASTER, the node asks the peer for a resync; on a MASTER it resyncs its internal cache with the
kernel and sends a bulk update. Readiness (`ha status`, the doctor) warns when the standby's external cache is far below the active node's
internal cache.

## Reproduction

A healthy pair with a long idle TCP session through it (for example `ssh -o ServerAliveInterval=0` left idle, or an idle database connection).
On the standby `systemctl restart conntrackd`; compare `conntrackd -s` (external cache on the standby) with the active node's internal cache:
the idle flow is missing. Fail over: the idle session is reset.

## Where in the code

`internal/render/keepalived.go`: the notify script's BACKUP branch is the only `-n`. `internal/render/conntrackd.go`: the drop-in has no
start-time resync. The apply restarts conntrackd on both nodes of a pair when its drop-in or configuration changes (report-26 is the same class
for the active node).

## Fix and test

Fixed on the branch, in two parts:

1. **conntrackd's start-time role step** (R-HA-35; R-HA-13, R-HA-3 amended; the ha-state contract). The conntrackd drop-in runs
   `ExecStartPost=-+/usr/lib/dmz/ha/conntrackd-role.sh` in every pair shape (VIP, guarded VIP, shared WAN; the paired overlay's drop-in too). The
   script reads `/run/dmz/ha.state`; on FAULT, STOP or no state it only logs (keepalived's notify drives conntrackd at its next transition, and a
   FAULT node passes through BACKUP, where notify asks for the resync); else it waits for the control socket (`-s` every 0.5 s, at most 10 s), then
   runs `-n` on BACKUP, `-R` and `-B` on MASTER, logging each step and each failure under `dmz-ha` as notify.sh does. It always exits 0 and the `-`
   prefix ignores a failure, so a peer that is down never fails conntrackd's start, and keepalived (ordered after conntrackd) waits 10 s at most.
   `dmzctl ha resync` runs it by hand (`--print` shows the lines). This also covers the late start at boot (report-80) and a restart by hand.
   Tests: TestHA_RHA35_DropinRunsTheRoleStep (fails on 2.0.38: no ExecStartPost, no script), TestHA_RHA35_RoleStepFollowsTheState (runs the
   rendered script under sh with a fake conntrackd: BACKUP, MASTER, FAULT, STOP, no state, a slow socket, a socket that never answers),
   TestResync_RHA35. Goldens: 18 files (GOLDEN-CHANGES.md, 2026-11-30).
2. **Readiness compares the caches** (R-HA-36; R-HA-27, R-HA-28 and the peer-sync contract amended). The `GET /v1/ha/pair-facts` answer carries the
   node's conntrackd counts (`conntrack`, optional, no protocol change). `dmzctl ha status` and `dmzctl doctor` (`ha.replication`) compare the standby's
   external cache with the active node's internal cache from either node; under 50 % of at least 100 flows is `failover NOT ready` (a doctor
   warning) with the counts and the fix (`sudo dmzctl ha resync` on the standby). It needs the pair's API link (`ha peer setup`); without it nothing is
   compared. Tests: TestShort_RHA36 (the field case 146 of 700 is short), TestStatus_RHA36_StandbyHoldsTooFewFlows, TestDiagnose_RHA36_Replication,
   TestPairFacts_RHA36_ConntrackCounts.

Bed: V21 (`python3 tests/vm/flow.py V21`, a VIP pair): an idle TCP flow, conntrackd restarted on the standby, a failover, the server speaks first.
Run 2026-11-30 on the local bed, 12 of 12 passed: with the step disabled (replaced by a script that does nothing, as before the fix) the restarted
standby held no copy of the idle flow and the flow was lost at the failover (V21.without-standby-copy, V21.without-flow); with the step the
standby logged `conntrackd role step: BACKUP, conntrackd -n (request resync)`, held the copy, and the flow survived (V21.with-standby-copy,
V21.with-logged, V21.with-flow). The shared-WAN shape has the same drop-in line and script (the goldens); it was not run on the bed.

Interim advice until both nodes run the fix: [FIELD-OPERATIONS.md](../docs/admin/FIELD-OPERATIONS.md) section 13 (`conntrackd -n` on the standby
before a planned failover; on a shared-WAN pair maintenance on and off on the standby does the same).

Not built (proposals): `dmzctl ha failover` could check R-HA-36 before it demotes and warn (it is where the field operator was); the apply could
skip the conntrackd restart on the active node when only the drop-in changed (a restart there loses the events of that moment; the bulk update
`-B` of the new step covers the standby's copy, so this is an optimisation, not a fix); an alert and a metric for the lag stay R-HA-28.

## Related decisions

report-26, report-80, INV-4.
