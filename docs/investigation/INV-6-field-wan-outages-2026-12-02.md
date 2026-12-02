# INV-6: two WAN outages overnight on the field pair, 2026-12-02

- **Status:** open (cause upstream of the box is likely, not proven)
- **First seen:** 2026-12-02 night, field unit x762 (dmzd-0 active, dmzd-1 standby)
- **Promote to:** a bug report for the alert gap below, if the owner wants it

Evidence: Prometheus (instance 10.76.2.6) and the journals saved in `bug_reports/field01/` (git-ignored).

| Time (Pacific) | What |
|---|---|
| 00:18:12 | on dmzd-0 `dmz_wan_check` returns 1; 00:18:16 priority 150 to 90 |
| 00:19 to 00:24 | wan0 rx and tx both 0 Mb/s, carrier up, conntrack 1.1k to 12.3k; external ping probes fail |
| 00:24:27 | check returns 0, priority back to 150 |
| 02:22:26 | the same check failure; 02:23 to 02:27 wan0 rx and tx 0; conntrack 1.4k to 8.8k |
| 02:27:31 | recovered |

- A 68 Mb/s receive burst on wan0 at 02:22 (normal 1 to 15) came one minute before the second outage; 15-minute cadence bursts at 02:07, 02:22, 02:37, 02:52.
- dmzd-1 also failed its own upstream lookups in both windows (dnsdist secpoll 00:24 and 02:24, kresd root refresh), so the loss was on the path, not on dmzd-0.
- No restart, reboot, HA state change, networkd or dhcp message in either window; both nodes stayed MASTER/BACKUP. The shared-WAN pair renders `nopreempt`, and the standby shares the path, so no failover is expected.
- After recovery, wan0 dropped about 600 inbound UDP datagrams a minute (162.254.195.x, replies for NAT mappings the outage had cleared); not a cause.

Gap noticed: the wan check failed for 5 to 6 minutes and the priority dropped, but no alert (AL-WAN-1 or another) fired in Prometheus for these windows. Whether that is the alert's own hold time or a missing feed is not yet known.

To find the cause: the ISP's modem or ONT log for 00:18 and 02:22 and the volume of the 15-minute download job.
