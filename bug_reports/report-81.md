# report-81: a conntrackd restart on the standby leaves out every idle flow; nothing asks for a resync, and failover still says ready

- **Status:** open
- **Found:** 2026-11-30, the field pair (shared-WAN HA), a controlled failover after the upgrade to 2.0.38 (INV-4, promoted)
- **Area:** HA state replication (conntrackd, `internal/render/keepalived.go` notify, `internal/render/conntrackd.go`), `dmzctl ha status` readiness
- **Requirements:** R-HA-14 (the notify steps), R-SW-43 (the conntrackd drop-in); new ids for the fix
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

To build: a start-time step for conntrackd (an `ExecStartPost` that reads `/run/dmz/ha.state` and runs `-n` on BACKUP, `-R` and `-B` on
MASTER, after the control socket answers), the readiness comparison, and a bed scenario: restart conntrackd on the standby with an idle flow
open, fail over, the flow survives. Consider whether an upgrade's apply should restart conntrackd on both nodes at all.

## Related decisions

report-26, report-80, INV-4.
