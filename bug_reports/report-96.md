# report-96: a shared-WAN failover takes 1.2 to 2.4 s of which more than half is dhcpcd's start-up, and the new active node drops replies of flows it just committed

- **Status:** open
- **Found:** 2026-12-03, a field pair on 2.0.59 (shared WAN, keepalived, dhcpcd on a macvlan), three irtt voice probes (20 ms) through the pair: a maintenance failover and failback, a reboot of the active node, a reboot of the other node. Evidence is kept local (`bug_reports/field_irtt/`, not committed: it names the field unit)
- **Area:** shared WAN (pivot), HA (conntrackd commit)
- **Requirements:** R-SW-10 to R-SW-12 (the pivot, to be checked), R-HA-14 (the state commit); a new target for the time to the first forwarded packet needs a decision record
- **Severity:** medium: every failover costs every flow 1.5 to 2 s, and established TCP flows from the WAN side are dropped for up to a minute afterwards

## What happens

Measured from the journals of both nodes (UTC, one pair, five takeovers):

1. **The outage is the time to a default route, not the election.** keepalived's priority-0 advertisement to MASTER is 0.41 to 0.61 s; `wan0` is added within 0.1 s; dhcpcd starts at once but its first REQUEST (`rebinding lease`) comes **0.77 to 1.5 s later** (3 of 3 takeovers: 1.30, 1.51, 1.41 s after "dhcpcd starting"; the failback 0.77 s) and the ACK 0.05 to 0.1 s after that. The notify-to-first-ACK figure the node prints is 1.5 to 1.8 s. The irtt records show a total outbound loss of 1.2 to 1.6 s plus 0.4 s of partial loss and held packets (RTT 450 to 530 ms falling 20 ms per packet), 1.6 to 1.9 s in all. The address is known (`lease=copied`) and the default route could be in before the first REQUEST.
2. **The new active node drops inbound replies of existing connections.** After each takeover `dmz-drop: IN=wan0` logs 5 to 12 replies a second for 10 to 80 s (487 in the 3-minute window), destinations being the clients' existing TCP flows (HTTPS, a push service). conntrackd's commit ran ("Committed 311 new entries", "commit-create: File exists", "1 entries can't be committed"), so the flows were in the table; the likely cause is stale TCP sequence tracking in the committed entries (not confirmed), which `nf_conntrack_tcp_be_liberal` or `nf_conntrack_tcp_loose` handling would address.
3. Not a defect, noted: the role-rate limiter trips on the third change in three minutes (AL-HA-30), as designed (R-HA-12), so tests in quick succession are partly under it.

## Expected

1. On a pivot the address and default route are in place within the election time plus a few tens of milliseconds, from the copied lease, and dhcpcd renews in the background (or is started with no delay). A target and a probe (irtt voice, 20 ms) in the rig's shared-WAN failover phase come with the fix.
2. A flow that was established before the failover keeps passing after it: no `dmz-drop` for a reply whose flow was committed.

## Reproduction

A shared-WAN pair with traffic through it, `irttflow.py probe <host> voice --seconds 60` from a client, then `dmzctl ha maintenance on` on the active node, or a reboot. Read `journalctl --utc -o short-precise` on both nodes for keepalived, `dmz-ha`, dhcpcd and conntrackd.

## Where in the code

The shared-WAN pivot (guard notify, `dmz-ha pivot`) and the dhcpcd unit for the WAN macvlan; the conntrackd commit in the notify chain. To be located in the fix.

## Fix and test

To do: (1) route before REQUEST from the copied lease, test names R-SW-10/-11 and a rig phase block with irtt; (2) find why committed flows drop, on the local KVM bed first (`tests/vm`), then a rig block that holds 50 TCP flows across a takeover and counts resets. Both go through a decision record first because they change the pivot's order of steps.

## Related decisions

Q-HA-39 (the native elector, which cuts the election to about 9 to 60 ms in the lab for planned handovers but does not touch this).
