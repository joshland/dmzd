# The HA failover lab: keepalived against keepalive-dmzd

`tests/elector/lab.py` runs the real keepalived and the keepalive-dmzd election core through the same failures on real packets, in network namespaces, without root. It is layer 2 of [ELECTOR-TORTURE.md](ELECTOR-TORTURE.md). It answers two questions about every failure: **how long is there no gateway** (the failover gap) and **is there ever more than one** (dual holders).

    python3 tests/elector/lab.py list
    python3 tests/elector/lab.py run [--impl keepalived dmzd] [--scenario NAME ...] [--reps 3] [--out DIR]    # needs keepalived, arping, nft, tc, irtt ($IRTT)

## What it runs

- **keepalived**: the real keepalived 2.4.3, a config shaped like R-HA-4 (unicast over the HA link, `advert_int 1`, priorities 150 and 100, `track_interface` on the LAN and WAN, a `track_file` of weight -80, `nopreempt` unless the scenario preempts). It is not dmzd's rendered file.
- **keepalive-dmzd**: `tests/elector/labd`, a **test host** around the election core (`internal/ha/elector`): IPv6 link-local multicast adverts signed with an HMAC, the VIPs as kernel address lifetimes set with `ip`, the announcement by `arping`, the epoch in a file. It is **not the guard**: nothing is wired into the shipping product (no damping, role limiter, witness or notify chain), and a product host would use netlink and its own ARP. The election behaviour transfers; exact millisecond figures will move.

Topology: a switch with LAN, WAN and HA bridges (MAC learning on). `n1` (priority 150) and `n2` (100) hold the LAN VIP 10.77.0.1, which is `cli`'s default gateway, and the WAN VIP 10.77.2.1, which is `srv`'s route back. `cli` sends a 20 ms voice stream (irtt, 172 bytes) to `srv`, which is always up (irtt keeps a session on its server, so the server cannot be the node that fails). The HA link is a bridge port, as on the rig; `power-off-direct` uses a direct cable instead.

Measured per run: **gap** = the longest outage of the stream, **takeover** = from the fault until `n2` holds the LAN VIP (a 30 ms sampler of the kernel's addresses), **dual** = milliseconds with two nodes holding the VIP, **holders at end**. A gap of 0 with a takeover of seconds means traffic never stopped: the old master kept forwarding because only its HA unit died, so read gap and dual together.

## Results, 2026-12-03 (3 runs each; keepalived 2.4.3; the election core at commit 5cb8f6da)

Times in milliseconds. gap and dual are median (max), takeover is the median.

| Scenario (the fault at 10 s) | keepalived: gap / takeover / dual / end | keepalive-dmzd: gap / takeover / dual / end |
|---|---|---|
| `stop`: clean stop of the master's HA unit | 0 / 628 / 0 / n2 | 0 / 9 / 0 (35) / n2 |
| `kill9`: the whole HA unit killed, kernel addresses stay | 0 / 3365 / **26657** / n1+n2 | 0 / 2635 / 0 / n2 |
| `power-off`: the node dies, HA link on a bridge | **3360** / 3379 / 0 / n2 | **2700** (2580-2900) / 2696 / 0 / n2 |
| `power-off-direct`: the same, HA link a direct cable | **29940, never** / - / 0 / none | 2760 / 2764 / 0 / n2 |
| `freeze`: the master's HA unit frozen 12 s | 0 / 3403 / **8605** / n1 | 0 / 2586 / 0 / n2 |
| `ha-down`: the HA link down on the master for 15 s | 0 / 3375 / 0 / n2 | 0 / 2545 / 0 / n2 (**12693** dual before the carrier rule of R-ELECT-16, 2026-12-03) |
| `ha-down-segment`: the same, heartbeat also on the LAN (dmzd only) | n/a | 0 / none / 0 / n1 |
| `cold-start`: both nodes start together; time to the first VIP holder | 3458 (3431-3467) / dual 0 / n1 | 3036 (3024-3039) / dual 0 / n1 |
| `lan-down` / `wan-down`: the master's carrier down 8 s | 620 / 631 / 0 / n2 | 60 (80) / 83 / 0 / n2 |
| `oneway`: n2 hears nothing from n1 for 20 s | 0 / 3380 / **17025** / n1 | 0 / 2760 / 0 (34) / n2 |
| `loss50`: 50% loss both ways on the HA link, 20 s | 0 / 4400 / 381 (1769) / n1 | 0 / 2766 / 0 (**4205**) / n2 |
| `maint`: maintenance on the master (preempt on) | 0 / 3357 / 0 / n2 | 0 / 63 / 0 / n2 |
| `preempt-return`: stop, takeover, the primary returns and preempts | 0 / 625 / 0 / n1 | 0 / 20 / 0 (97) / n1 |

## What each failure mode showed

1. **A planned stop or a maintenance switch.** keepalive-dmzd hands over in single-digit to tens of milliseconds because the STOP advert and the new priority are told at once; keepalived needs 0.6 s (its skew time after a priority-0 advert) for a stop and 3.4 s for a maintenance switch, which waits out the master-down timer. Neither drops a packet here.
2. **The HA unit dies and the kernel keeps its addresses** (`kill9`, an OOM kill, `systemctl kill -s KILL`). keepalived leaves its VIPs on the old master for as long as the box is up: **two nodes answer ARP for the gateway for the rest of the run** (26 s here), with a stateful firewall behind it a connection can land on either. keepalive-dmzd's VIPs are kernel address lifetimes (two seconds, refreshed every half second): they expire on their own, no second holder at any point. This is the case R-ELECT-13 was written for, now measured.
3. **Power loss.** keepalive-dmzd takes over in about 2.7 s, keepalived in 3.4 s. keepalived's takeover is exactly 3 adverts plus its priority skew; keepalive-dmzd's is three adverts from the last one heard, so 2.5 to 2.9 s.
4. **A direct HA cable.** When the master dies, its end of the cable loses carrier, and the survivor's keepalived sees its own VRRP interface go down and enters FAULT (`Netlink reports ha0 down`, `Entering FAULT STATE`): **no takeover, ever**. keepalive-dmzd does not depend on the HA interface's carrier and takes over in 2.8 s. A bridge or a switch in the HA path hides this from keepalived, which is why the rig has never shown it.
5. **A frozen master** (a hung process, a paused VM). keepalived's master comes back believing it is master: 8.6 s with two holders, and the VIPs end on the node that was frozen, a second needless switch. keepalive-dmzd's stalled master gives up its VIPs before it acts and ends on the node that took over.
6. **The HA link fails on the master only.** keepalived's master puts itself in FAULT (its VRRP interface is down) and the peer takes over cleanly. keepalive-dmzd's master, hearing nothing from the peer and seeing no carrier problem on a VIP device, **stayed master: 12.7 s of split brain** in the first run. The test host now applies R-ELECT-16 as written (FAULT when every heartbeat interface has lost carrier): `ha-down` ends with takeover in 2.5 s and no dual holder, as keepalived; question 1 below is decided that way. With the heartbeat also on the LAN (`ha-down-segment`) the peer stays heard, nothing fails over and there is no dual: the segment heartbeat of R-ELECT-17 is what closes it.
7. **One-way loss.** keepalived: the node that cannot hear takes over and the other, with the higher priority, ignores it: **17 s of two masters**, ending on the original. keepalive-dmzd: 34 ms, ending on the node that took over (the `hears` rule and the epoch).
8. **Carrier loss on a VIP device.** keepalive-dmzd reacts in 60 to 80 ms (an interface poll every 200 ms); keepalived 0.62 s. Gaps of the stream: 60 ms against 620 ms.
9. **Loss on the HA link** (a takeover burst, R-ELECT-27, cut the worst dual time from 4.4 s to 1.9 s and the median from 1.1 s to 0.7 s over 8 runs each on 2026-12-04; the table above is the earlier 3-run measurement). Neither is clean. keepalived flaps (takeover 4.4 s, up to 1.8 s with two masters); keepalive-dmzd takes over sooner but its worst case is **4.2 s with two masters**, longer than keepalived's: with half the adverts lost, the node that yielded has to hear the new master's advert before it lets go. This is the scenario to improve first (question 3).
10. **A node is seen as dead only after three missed adverts.** On both, so the takeover floor on a silent failure is about 2.6 to 3.4 s. Going lower needs shorter adverts (the spec allows 100 ms to 5 s) and costs false takeovers under loss: the torture on the rigs is where that trade is measured.

## Open design questions the lab raised

1. **A master with every heartbeat path down at its own end** (decided 2026-12-03, the owner asked for the work to proceed: FAULT unless another heartbeat path is up, R-ELECT-16). keepalived: FAULT. The core had stayed master. Choose one; FAULT closes `ha-down` but turns "the HA cable is unplugged and the peer is fine" into an outage unless the LAN heartbeat or the witness says the peer is alive. The data (6 above) favours FAULT-unless-another-path-hears-the-peer, which is the union rule applied to the master's own view.
2. **Heartbeat on the LAN segment by default** (R-ELECT-17): it removes the HA-link split brain at no cost to takeover time, and it is the one thing keepalived with only an HA-link VRRP instance cannot do.
3. **Dual time under heavy loss** (9): after a takeover the old master should be told to yield by something that does not depend on the lossy path, or the new master should wait for confirmation; to be designed and put back through this lab.
4. **The takeover floor** (10): do we want a shorter default advert than keepalived's 1 s, given 2.7 s measured?

## Results, 2026-12-10 and 11: starvation, disk, attackers, congestion

Scenarios added for the torture phase (the node cgroups are delegated: run under `systemd-run --user --scope -p Delegate=yes`). keepalive-dmzd
is now the netlink host (`--impl dmzd`: the VIPs over rtnetlink, carrier from link events); `--impl dmzd-exec` is the earlier host that execs
`ip` per action. 2 or 3 runs each; gap / takeover / dual (median, max) in ms.

| Scenario | keepalived | keepalive-dmzd (netlink) | keepalive-dmzd (exec) |
|---|---|---|---|
| `cpu-cap`: the master's HA unit at 0.1 % of a CPU, 20 s | nothing moves | nothing moves, or a clean move; **0 dual** in 5 runs | 1.0 s dual (1.3) |
| `cpu-hog`: weight 1 against busy loops on every CPU, 20 s | 100 gap, nothing moves | 200 gap, takeover, 0 dual | 120 gap, 0 dual |
| `freeze-2s` / `freeze-2.5s` | nothing / nothing | nothing / takeover 2.2 s, 0 dual | the same |
| `loss50` | 381 dual | 338 dual (414) | 2120 dual (4024) |
| `disk-hang`: the epoch write never returns | n/a | **no takeover: nobody holds the VIPs** (Q-HA-52) | |
| `disk-ro`: the epoch write fails | n/a | takeover 2.3 s, the failure unreported (Q-HA-52) | |
| `flood` (424800 forged frames) / `replay` | n/a | nothing moves / normal takeover | |
| `ha-congest`: a sync storm on a slow HA link, deep FIFO / fq_codel | 2.4 s dual / nothing | needless failover, 0 dual / nothing | |
| `key-mismatch`: the standby restarted with another key | n/a | **26 s dual, unresolved** (Q-HA-54) | |

What it showed: a starved master's late refresh outlived the takeover until the refresh deadline counted from the last advert sent and
the host drained its sockets before each tick (ELECTOR-TORTURE.md layer 1, finding 6); an exec host still lapses under a CPU cap, the in-process
host does not, which is Q-HA-43's rule measured; the steady CPU of the host is 5 ms a second (keepalived 0.1). keepalived itself has a
disk dependency through syslog (tests/keepalived6/journal.sh, Q-HA-53).

## Not covered yet

A stateful firewall and conntrackd behind the VIPs, load on the stream and on the nodes (the torture phase), more than two nodes, the virtual MAC, IPv6 VIPs, a real switch's MAC aging, and the guard. The scenario table is in `tests/elector/lab.py`; a new case is one function.
