# INV-4: a controlled failover drops the oldest long-lived sessions

- **Status:** promoted to [report-81](../../bug_reports/report-81.md) (2026-11-30: the dmzd command journal shows the 2.0.38 apply restarting conntrackd on both nodes at 10:20, no resync after it, the failover at 10:43); fixed on the branch: conntrackd asks for the resync after every start (R-HA-35, `dmzctl ha resync`) and `ha status` and the doctor compare the two caches (R-HA-36)
- **First seen:** 2026-11-30, the field pair (shared-WAN HA)
- **Promote to:** a bug report if the standby's journal shows the resync request failing, or its conntrackd starting after its last BACKUP transition

## Sightings

| Date | Pair | dmzd | What was seen |
|---|---|---|---|
| 2026-11-30 | field pair, `dmzctl ha failover` on the primary, the secondary takes over | 2.0.38 | some of the oldest long-lived sessions through the pair were lost; the owner's SSH sessions survived. Root cause unknown. |
| 2026-11-30 | the same pair, after the primary's reboot, `dmzctl ha takeback` on the primary | 2.0.38 | under 1 s, no session lost. SSH survived both moves. |

Before the first failover the secondary had a broken boot (report-80): `wgha0` absent, conntrackd looping in its start step, keepalived
reaching BACKUP while conntrackd was not running; conntrackd started only after the directory was fixed by hand, minutes later. Its external
cache then showed far fewer flows than the primary's internal cache (`ha status`: 146 external on the secondary; the primary had about 700
internal earlier that day, at another time).

## Leading guess

**The standby never asked for a resync after its conntrackd started late.** The standby fills its external cache in two ways: events for
flows that change, and a full resync it asks for with `conntrackd -n`. The notify script asks only on the transition to BACKUP
(`internal/render/keepalived.go`, R-HA-14). If conntrackd is not running at that moment, `-n` fails (logged as `conntrackd -n (request
resync) failed`) and nothing asks again: an established, idle flow never produces an event, so it never reaches the standby, and it is lost
at the failover. The oldest sessions are exactly those that existed before the standby's conntrackd came up. The takeback lost nothing
because the primary had just rebooted and its BACKUP transition found conntrackd running (and the MASTER side sends a bulk update `-B` on
taking over). The same gap would follow any restart of conntrackd on a standby (an apply that notifies "restart conntrackd").

`failover ready` does not compare the standby's external cache with the active node's internal cache, so it said ready.

## Evidence wanted

On the secondary, from the boot before the first failover (`-b -1` or older; `journalctl --list-boots`):

    journalctl -b <boot> -t dmz-ha -o short-monotonic | grep -E 'VRRP state|conntrackd'
    journalctl -b <boot> -u conntrackd -o short-monotonic | head -30

Confirmed if `conntrackd -n (request resync) failed` appears at the BACKUP transition, or conntrackd's successful start comes after it.

A test that does not need the past journal: on a healthy pair, `systemctl restart conntrackd` on the standby, then compare
`conntrackd -s` (external cache, standby) with the active node's internal cache over a few minutes, with a long idle TCP session open.

## If confirmed

A bug report; candidates: conntrackd's drop-in asks for a resync after it starts on a node that is not MASTER (`ExecStartPost`), or the guard
requests one when conntrackd (re)starts; `failover ready` (and the doctor) warn when the standby's external cache is far below the active
node's internal cache.
