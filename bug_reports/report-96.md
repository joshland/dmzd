# report-96 (corrected 2026-12-03, see the note below): a shared-WAN failover takes 1.3 to 2.5 s of which more than half is dhcpcd's start-up, and the new active node drops replies of flows it just committed

- **Status:** open
- **Found:** 2026-12-03, a field pair on 2.0.59 (shared WAN, keepalived, dhcpcd on a macvlan), three irtt voice probes (20 ms) through the pair: a maintenance failover and failback, a reboot of the active node, a reboot of the other node. Evidence is kept local (`bug_reports/field_irtt/`, not committed: it names the field unit)
- **Area:** shared WAN (pivot), HA (conntrackd commit)
- **Requirements:** R-SW-10 to R-SW-12 (the pivot, to be checked), R-HA-12 (conntrackd); a new target for the time to the first forwarded packet needs a decision record
- **Severity:** medium: every failover costs every flow 1.5 to 2 s, and established TCP flows from the WAN side are dropped for up to a minute afterwards

> **Correction.** Point 1 below is wrong as written. `wan.sh` already installs the address and the default route from the copied lease before it starts dhcpcd (`up()`), so dhcpcd's REQUEST wait is not on the connectivity path: the irtt records show traffic back 0.4 to 0.6 s before the first REQUEST. The outage is 1.1 to 2.0 s; the journals account for about 1.0 s (election, wan0, notify chain) and nothing timestamps the rest. The defect is now: *the time between the route being installed and the first packet passing is not measured*; the next field run captures the taker's `wan0p` (white paper, section 5). Point 2 stands.

## What happens

Measured from the journals of both nodes (UTC, one pair, four takeovers):

1. **The outage is the time to a default route, not the election.** keepalived's priority-0 advertisement to MASTER is 0.41 to 0.61 s; `wan0` is added within 0.1 s; dhcpcd starts at once but its first REQUEST (`rebinding lease`) comes **0.77 to 1.5 s later** (3 of 3 takeovers: 1.30, 1.51, 1.41 s after "dhcpcd starting"; the failback 0.77 s) and the ACK 0.05 to 0.1 s after that. The notify-to-first-ACK figure the node prints is 1.5 to 1.8 s. The irtt records show a total outbound loss of 1.2 to 1.6 s plus 0.4 s of partial loss and held packets (RTT 450 to 530 ms falling 20 ms per packet), 1.6 to 1.9 s in all. The address is known (`lease=copied`) and the default route could be in before the first REQUEST.
2. **The new active node logs inbound replies that it drops after a takeover; whether any live connection is hurt is not yet shown.** After each takeover `dmz-drop IN=wan0` lines (ACK and PSH segments of existing connections to the WAN address) come at up to 10 a second for 10 to 80 s; against 0.2 a second on the active node in steady state (34 in 150 s). The kernel-log copy is rate-limited to 10 a second, and the second run counted 49 distinct remote flows over 60 s after one takeover (28 TCP to port 443, others UDP, 32400, 5228). Two causes were given as benign by design: "conntrackd syncs TCP only" (**wrong**, corrected 2026-12-05: the rendered `conntrackd.conf` accepts TCP, UDP and ICMP, and the local bed's V21 pair holds UDP entries in both the internal and the external cache; the `conntrackd -s` error in the field bundle is the collector's permissions, the journal shows the commits), and a connection already closing on the old node (FIN or TIME_WAIT, not synced) gets late segments from the remote. What is not benign would be an established, idle TCP flow dropped on its first data after the takeover, which stalls a client. The records cannot tell the two apart: the TCP drops begin 5 to 18 s after the takeover and run to 58 s, the pattern of idle flows that the remote wakes (a push), but also of stragglers. `conntrackd -c` reports "Committed 311 to 573 new entries, 1 to 16 can't be committed" with `commit-create: File exists` for those (entries already in the kernel table of the new master); `nf_conntrack_tcp_loose` and `be_liberal` are 1 on both nodes. The order in `notify.sh` is wan.sh first, then the commit, so the route is in place 0.1 to 0.3 s before the committed entries, and a packet in between creates a fresh entry that blocks the committed one (the `File exists`); the commit takes 18 ms.

3. Not a defect, noted: the role-rate limiter trips on the third change in three minutes (AL-HA-30), as designed (AL-HA-30), so tests in quick succession are partly under it.

## Expected

1. On a pivot the address and default route are in place within the election time plus a few tens of milliseconds, from the copied lease, and dhcpcd renews in the background (or is started with no delay). A target and a probe (irtt voice, 20 ms) in the rig's shared-WAN failover phase come with the fix.
2. A TCP flow that was established before the failover keeps passing after it. Measured by `tests/rig/tcpflows.py` (docs/ci/TESTING.md): N flows through the pair, none dead, the longest gap bounded. The probe is the next field test's second probe; if it shows dead flows the commit is moved before the pivot in `notify.sh` (a golden change, decision record first).

## Reproduction

A shared-WAN pair with traffic through it, `irttflow.py probe <host> voice --seconds 60` from a client, then `dmzctl ha maintenance on` on the active node, or a reboot. Read `journalctl --utc -o short-precise` on both nodes for keepalived, `dmz-ha`, dhcpcd and conntrackd.

## Where in the code

The shared-WAN pivot (guard notify, `dmz-ha pivot`) and the dhcpcd unit for the WAN macvlan; the conntrackd commit in the notify chain. To be located in the fix.

## Fix and test

To do: (1) route before REQUEST from the copied lease, test names R-SW-10/-11 and a rig phase block with irtt; (2) find why committed flows drop, on the local KVM bed first (`tests/vm`), then a rig block that holds 50 TCP flows across a takeover and counts resets. Both go through a decision record first because they change the pivot's order of steps.

## Related decisions

- [Q-HA-47](../docs/decision/Q-HA-47.md) (raised 2026-12-06): the time left on the new master, the conntrackd commit on a VIP pair and the FAULT detour after a violent failover, measured in rig run 1274.

Q-HA-39 (the native elector, which cuts the election to about 9 to 60 ms in the lab for planned handovers but does not touch this).
