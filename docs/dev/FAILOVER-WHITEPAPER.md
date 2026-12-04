# How a dmzd pair fails over, and what it costs: measurements from a field pair and the lab

A short technical paper. It describes the failover of a dmzd HA pair step by step, shows where the time goes with measurements from one field pair (2.0.59, shared WAN, keepalived) and from the local failover lab ([ELECTOR-LAB.md](ELECTOR-LAB.md)), and says what dmzd will change. Defect: [report-96](../../bug_reports/report-96.md). Field unit details are not in this repository.

## 1. What "failover" is made of

A takeover on a shared-WAN pair is five steps in a row. The client sees none of them separately: it sees one gap in its packets.

1. **Detection.** The backup learns that the master is gone: a priority-0 advertisement (planned stop, reboot, maintenance) or three missed adverts (a crash or power loss, 3 s with a 1 s advert interval).
2. **Election.** keepalived waits its *skew time* after the last advert, `(256 - priority) / 256` s: 0.41 s for the priority-150 node, 0.61 s for the priority-100 node. Then it is MASTER and sets the LAN VIPs.
3. **The WAN device.** The shared WAN is a macvlan with a fixed MAC that follows the master; the new master adds it and the notify chain pivots (`dmz-ha`: conntrackd commit, GARP, the lease copied from the old master).
4. **The address and the route.** dhcpcd starts on the new master and asks for the copied lease (a REQUEST in the *rebinding* state); the ACK installs the default route.
5. **Convergence of the flows.** Packets of connections established before the failover are accepted again only when conntrackd's committed entries match.

A client's gap is from the fault to step 4, and the quality of what comes after is step 5.

## 2. Where the time went: four takeovers on a field pair

> **Correction, 2026-12-03 (owner's question: "we should take [the lease] as fact ... we should not wait").** Sections 2 and 2a call dhcpcd's wait before its first REQUEST "the" gap. That is wrong. `wan.sh` already takes the copied lease as fact: in `up()` it adds the address and the default route from the lease env at once (`ip addr replace`, `ip route replace default ... metric 10`, `lease=copied`) *before* it starts dhcpcd, which only confirms the lease (`-b`, no waiting). The `dhcpcd: adding default route` lines in the journal are dhcpcd re-adding a route that is already there, not the moment connectivity returned. The irtt records agree: traffic came back 0.4 to 0.6 s *before* dhcpcd's first REQUEST in all three probed failovers. What the journal does show is that address and route are in place about 1.0 s after the fault (election 0.4 to 0.6 s, wan0 added, notify chain); the probes show 1.1 to 2.0 s of outage. **The remaining 0.1 to 1 s is between "route installed" and "first packet through" and nothing in the journals timestamps it.** Candidates: the ISP side learning the shared MAC on a new port and the gateway's ARP, a lease binding the ISP checks on the port, the kernel's neighbour entry. The next run must capture it (section 5).


Journals of both nodes, UTC, 20 ms irtt probes through the pair. "To route" is from the fault (or the priority-0 advert) to the default route in the kernel.

| Takeover | Cause | Taken by | Election | wan0 added | dhcpcd start to REQUEST | To route | Probe outage |
|---|---|---|---|---|---|---|---|
| 1 | maintenance on dmzd-0 | dmzd-1 | 0.61 s | +0.18 s | 1.30 s | 2.36 s | 1.9 s |
| 2 | the failback (hold released on dmzd-1) | dmzd-0 | 0.42 s | +0.03 s | 0.77 s | 1.30 s | none above 2 packets |
| 3 | reboot of dmzd-0 | dmzd-1 | 0.61 s | +0.16 s | 1.51 s | 2.50 s | 1.6 s |
| 4 | reboot of dmzd-1 | dmzd-0 | 0.41 s | +0.04 s | 1.41 s | 1.95 s | 1.0 s outage, 0.2 s degraded |

(The probe's outage is shorter than "to route" because packets sent in the last part of the gap are held and released together, a staircase of 450 to 530 ms RTT that falls by 20 ms per packet; the gap a user feels is "to route" minus what the hold hides. The probe starts counting when the client's first packet is lost.)

**What this says**

- The election is the small part: 0.4 to 0.6 s. Half to two thirds of every gap is **dhcpcd's wait between starting and sending its first REQUEST**, 0.77 to 1.51 s, and it varies by almost a factor of two between takeovers of the same node. The address being asked for is already known to the node (`lease=copied`).
- **dmzd-1 looked slower, on average 0.8 s, in the first run; the second run (2a) does not confirm it.** As the taker it needed 2.36 and 2.50 s; dmzd-0 needed 1.30 and 1.95 s. About 0.2 s is by design (priority 100 against 150: 0.61 s against 0.41 s of skew). About 0.13 s is the macvlan: dmzd-1 added `wan0` 0.16 to 0.18 s after becoming MASTER, dmzd-0 0.03 to 0.04 s. The rest, roughly 0.5 s, is in the dhcpcd wait, but there are two samples per node and dmzd-0's own two differ by 0.6 s, so this is a hint, not a result. Whatever the cause, the slow node is not the whole story: dmzd-0's best takeover is still 1.3 s.
- dmzd-1's virtual disk, CPU and hypervisor are the same model (QEMU Q35) as dmzd-0's; whether the host under it differs is for whoever runs the hypervisor to say.
- After every takeover the new master logged 5 to 12 `dmz-drop IN=wan0` a second for 10 to 80 s (487 in three minutes): replies to connections that were open before. conntrackd had committed ("Committed 311 new entries", one that could not be). Both nodes show it. The probable cause is stale TCP sequence state in the committed entries; it is not confirmed.

## 2a. A second field run: six takeovers with the diagnostic window (2.1.1, 2026-12-03 05:54 to 06:09 UTC)

Run from one node with `dmzctl diag start` and `stop` on both ([R-CLI-100](../spec/cli.md)): `failover`, wait, `maintenance off` (the node returns), wait, three times. dhcpcd 10.5.3 this time. "Fault" is the moment the active node enters FAULT (a failback: the moment the old active node steps down, 1.7 to 2.2 s after `maintenance off`).

| # | Direction | Taker | Election | wan0 added | dhcpcd start to REQUEST | REQUEST to ACK | Fault to route |
|---|---|---|---|---|---|---|---|
| 1 | failover | dmzd-1 | 0.61 s | +0.26 s | 2.10 s | 0.03 s | 3.18 s |
| 2 | failback | dmzd-0 | 0.41 s | +0.03 s | 1.96 s | 0.50 s | 2.94 s |
| 3 | failover | dmzd-1 | 0.61 s | +0.24 s | 1.32 s | 0.05 s | 2.38 s |
| 4 | failback | dmzd-0 | 0.41 s | +0.04 s | 1.82 s | 0.04 s | 2.34 s |
| 5 | failover | dmzd-1 | 0.62 s | +0.25 s | 1.05 s | 0.05 s | 2.13 s |
| 6 | failback | dmzd-0 | 0.41 s | +0.04 s | 1.17 s | 0.04 s | 1.69 s |

- **dmzd-1 is not slower in itself.** Mean fault-to-route: dmzd-1 2.56 s, dmzd-0 2.32 s; the spread inside one node (2.13 to 3.18 s; 1.69 to 2.94 s) is five times the difference between them. What differs by design is 0.2 s of election (priority) and 0.2 s in adding `wan0` (0.25 s on dmzd-1, 0.04 s on dmzd-0, in every one of six cases; this one is a real node difference, cause unknown). Section 2's earlier hint of a slower dhcpcd on dmzd-1 does not hold up.
- **Both nodes get faster over the run**: dhcpcd start-to-REQUEST 2.10, 1.96, 1.32, 1.82, 1.05, 1.17 s. The wait is not a constant of the node; it is a start-up delay that varies (a random initial delay in dhcpcd is the first thing to check) and it is where the time is, 1.0 to 2.1 s of 1.7 to 3.2 s.
- **A failback is not gentler than a failover.** `maintenance off` makes the node BACKUP at once, the guard hands the WAN back 1.7 to 2.2 s later, and from then on the cost is the same as a failover: 1.7 to 2.9 s of no default route, though planned.
- **`dmzctl ha takeback` did nothing while the node was still in maintenance** (`failover` leaves the node demoted: it must be restored with `maintenance off` first). The takeback after `maintenance off` is the guard's own; the `takeback` command issued at the same instant added no step.
- **Inbound drops after every takeover, as before**: `dmz-drop IN=wan0`, ACK and PSH segments of existing connections, 79 to 100 in the first 10 s, 44 to 90 in the next 20 s, then fading; conntrackd's commit reports 16 entries it could not commit and a `commit-create: File exists` for many more. This is in all six takeovers, in both directions.
- **The takeback delay grows by itself**: dmzd-0 ended at `delay 1200 s (doubled 2x after failed takebacks)`; the limiter on dmzd-1 was TRIPPED at the end (4 role changes in 600 s). Manual tests count: use `dmzctl ha rate-reset` and `dmzctl ha takeback --reset` between cycles.

## 3. Against the lab

The no-root lab ([ELECTOR-LAB.md](ELECTOR-LAB.md)) removes the WAN and measures the election alone, with the real keepalived 2.4.3 and with keepalive-dmzd's election core:

| Fault | keepalived | keepalive-dmzd |
|---|---|---|
| Planned stop | 0.63 s | 9 ms |
| Maintenance switch | 3.4 s (waits out the dead interval) | 63 ms |
| Power loss, HA link on a bridge | 3.4 s | 2.7 s |
| Master's HA unit killed, kernel keeps the VIPs | 3.4 s, then two nodes answer ARP for the VIP to the end of the run (26 s) | 2.6 s, never two |

The field figures of section 2 are election plus 1.0 to 2.1 s. Replacing keepalived (R-ELECT) would cut the election to tens of milliseconds for planned handovers, **but the field gap would stay at 1.3 to 2.5 s unless the WAN step is changed**: the election is not where the field's time is.

## 4. What changes

1. ~~**The address and route before the REQUEST.**~~ Already done by `wan.sh` (see the correction under section 2); what is open is the unmeasured 0.1 to 1 s after the route is in. The text below is kept as written. On a pivot with `lease=copied` the node holds a valid lease from the old master; adding the address and the default route at once, and letting dhcpcd renew behind them, removes the wait. The target is to-route at the election time plus a few tens of milliseconds, 0.5 to 0.7 s for a keepalived pair. Needs a decision record and a rig block that probes with irtt (the `f_irtt_verify` block of phase F already has the probe; the limit moves from the 45 s of today to a measured number).
2. **`wan0` as part of the election, not after it.** The macvlan is added by keepalived's notify; creating it ahead of time on the backup (with the same MAC, link down) is the way to cut the 0.04 to 0.18 s and to remove the difference between nodes. Decision record needed: two nodes with the same MAC up at once is the danger.
3. **Flows that were open.** Find why committed entries drop replies (`nf_conntrack_tcp_be_liberal`, the commit order against the GARP) on the KVM bed first.
4. **Per-node timing in the field.** Keep the journal and the irtt probe of every failover test, and add the priority skew to the report so that the node's rank is not mistaken for a node's slowness. A repeat of the field test with each node as the taker three times would settle whether dmzd-1 is slower in itself.

## 5. How to repeat the field measurement

On a client behind the pair (any host with irtt, a server behind the WAN):

    python3 tests/rig/irttflow.py probe <server> voice --seconds 60 --out DIR

Also run, from the same client, `python3 tests/rig/tcpflows.py probe <server> --flows 20 --seconds 90 --out flows.json` (the far end: `tcpflows.py serve`): it says whether the TCP connections that were open before the failover survive it, which the irtt UDP stream cannot (docs/ci/TESTING.md "tcpflows").

With 2.1.1 or later (R-CLI-100), on each node before the test and after it:

    sudo dmzctl diag start                    # records the start; survives a reboot of the node
    ... run the probe and cause the failover ...
    sudo dmzctl diag stop --out $(hostname)-failover.tar.gz     # the whole journal of the window, the kernel, the previous boot, HA and network state

or in one command afterwards: `sudo dmzctl diag --since 5m --until now --out FILE` (`--anonymize` strips identities). Times in the journal files are UTC with microseconds, so the two nodes' files line up. Run `dmzctl ha rate-reset` first if two role changes have happened in the last three minutes. Do three failovers per node as taker, so that the spread of one node is visible.

For the open question above, also capture the taker's WAN underlay during the failover: `sudo tcpdump -i wan0p -nn -e -w $(hostname)-wan.pcap 'arp or icmp or udp port 2112 or port 67 or port 68'` on both nodes (about 60 s), started before the failover. The first outbound packet, the gateway's ARP exchange and the gratuitous ARPs say where the time goes.

Before 2.1.1, by hand: `journalctl --utc -o short-precise --since "<local start>" --until "<local end>"` (journalctl reads `--since` in the node's *local* zone even with `--utc`).
