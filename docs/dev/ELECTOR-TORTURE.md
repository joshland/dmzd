# Torturing keepalive-dmzd

How the native elector ([../spec/ha-elector.md](../spec/ha-elector.md), R-ELECT) is tested hard enough to replace keepalived, which has years of field use behind it. We cannot reproduce those years. We can make the first ones count: attack every assumption, record every edge case found, and keep each one as a test for good.

The rule behind all of it: **a safety property is stated as a number or a boolean, a fault is replayable from a seed, and a test that cannot fail does not count** (layer 1 proves its own sensitivity with mutations).

## The properties

Safety, always:

- **S1** A VIP is held only by a node that is MASTER. (No drift.)
- **S2** Every epoch a node uses is above its earlier ones, across restarts, whether its epoch file kept up, lagged or was lost: the clock floor carries it (Q-HA-52 B; the simulator writes the file in the background, up to 30 s late on a slow disk, and a crash loses what was in flight). (Crash-safe epochs without the disk.)
- **S3** A killed, hung or paused master loses its VIPs by itself before the peers take over: **zero time with two holders** after a crash, a hang, a pause, a clean stop.
- **S4** A stale master (lower epoch) yields to the node that took over, whatever its priority.
- **S5** Nothing outside the group, nothing replayed and nothing absurd (an epoch jump above 2^48) changes the election.
- **S6** A frame, advert or input never makes a node take MASTER while the role limiter holds.

Liveness, once the faults stop:

- **L1** Exactly one MASTER and one VIP holder within a bounded time, stable.
- **L2** With preemption, the best-ranked healthy node is that holder.
- **L3** After a crash: a blackout of about one dead interval; after a clean stop: a few network delays.

A full partition of every path between two nodes is split brain by design without a witness (R-ELECT-10); S1 to S6 still hold, L1 holds after the heal, and the dual time during it is reported, not asserted.

## Layer 1: the simulator (built: `internal/ha/elector/sim_test.go`)

A virtual clock steps 10 ms. N machines (2 to 4) with 1 to 3 paths between every pair. Per direction and path: loss, duplication, delay (jitter that reorders), a link that is down. Per node: a local clock that runs 2% fast or slow, crashes (also between two actions of one transition: after the epoch is persisted and before the VIPs go up, between the VIPs and the announcement), pauses of 1 to 15 s (datagrams held, or lost, while frozen), clean stops, restarts with the epoch file intact or wiped, input flaps (maintenance, WAN down, carrier, limiter). Replayed adverts (up to 20 s late), frames from a node outside the group, adverts with an absurd epoch. The VIPs are kernel address lifetimes that the host refreshes, so a dead process loses them on its own; the referee samples every 10 ms how many nodes hold them.

- **Directed scenarios**: simultaneous start, a late higher-ranked node with and without preemption, kill and clean stop, a paused master, one-way loss both ways, maintenance, carrier fault and return, a group of four down to one survivor, hostile adverts, replay of a dead master's last advert, partition and heal.
- **Random runs**: 150 s of random faults and then a calm of 90 s, S1 and S2 checked at every step, L1 and L2 at the end. `go test ./internal/ha/elector` runs 60 seeds; `ELECTOR_SEEDS=20000 go test ./internal/ha/elector -run RandomFaults` runs more. A failing seed prints its parameters and replays exactly.
- **Mutations**: eight deliberately broken variants (no epoch persist, a peer never dead, no yield, no stall check, no startup grace, contention that ignores the epoch, no sequence check, no stop advert). The suite fails unless every one is caught; a variant that passes means the torture does not look where that bug lives, and a scenario is added.

What layer 1 found before any network was involved (each is now a test):

1. A VIP lifetime of one dead interval outlives a killed master's takeover by up to one advert interval; the lifetime is now `dead - advert interval` (`VIPLifetime`).
2. A permanent dual MASTER under a one-way loss: the lower-ranked node cannot hear the higher one. Adverts now carry the peers the sender hears; a master that does not hear us does not get preempted, and a master whose rival cannot hear it gives way after one dead interval.
3. A stale master that heard the new epoch recorded it as its own and then won the tie on priority, taking the VIPs back from the node that had taken over. A MASTER now defends the epoch it became MASTER with, not the highest it has seen.
4. A replayed copy of a dead master's last advert, taken as "the same advert on another path", kept it alive. A copy counts only if it arrives with the original.
5. A master frozen longer than the dead interval comes back believing it still is master. It now yields before it acts and listens for a new startup grace.
6. (2026-12-10, from the lab's `cpu-cap`, then reproduced here with a starvation fault: the node runs once every 0.2 to 4 s, by exec, one action a
   run, or in-process, a batch a run) A starved master's refresh, applied late, gave the VIPs a full lifetime from that moment, after its last
   advert: two holders for 5 to 8 s. A refresh now carries a deadline counted from the last advert sent, and a step's advert goes out before
   its refresh. Starvation is in the random faults, and the old rule is the ninth mutation (`refresh counts from now`).

## Layer 2: a no-root lab with real packets (to build)

`unshare -Urnm` namespaces like `tests/ipsec/bed.sh`: veth pairs, the real guard binary, real netlink VIPs, real ARP and neighbour advertisements, a referee namespace that samples every 10 ms who answers for the VIP and counts the milliseconds of two answers and of none.

- netem per path: loss, delay, duplication, reordering, rate.
- **Failpoints** named in the guard's transition code, set through an environment variable, where the harness kills the process (`SIGKILL`) or freezes it (`SIGSTOP`, resumed 1 to 30 s later): after the epoch persists, after the VIPs are added, before the announcement, before the notify script, during the refresh.
- `cpu.max` throttling and a memory limit on the guard's cgroup; a clock step (the guard uses the monotonic clock, so a wall-clock step must change nothing, and the test proves it).
- The host as an adversary: removing a VIP from the master, adding one to a backup, `ip link set` down and up, `networkctl reload` and a networkd restart during an election, an apply during a transition, a firewall reload, an interface rename, a duplicate address on the segment (an ARP probe from a third host), DAD on an IPv6 VIP.
- Announcement: a neighbour cache in the referee namespace that holds a stale entry; the takeover must correct it within the GARP schedule even when the first announcement is lost.
- The virtual MAC (R-ELECT-25): the macvlan comes and goes with the MASTER, the neighbour's cache sees one MAC throughout.

## Layer 3: the KVM bed and the rigs

Real carrier events, real drivers, a real switch's MAC learning, a real upstream. The local bed first (a VIP pair on two guests), then rig 1b (the takeover proof nodes), then rig-1. The chaos scheduler extends phase S's `tests/rig/torture.py`: a seeded random schedule of the layer 2 faults, the seed in the job log, a replay switch, and minimization of a failing schedule by removing events until it still fails.

The **referee on the rigs is irtt** ([../ci/TESTING.md](../ci/TESTING.md) "irtt probes"): fixed-rate voice and game streams between the clients through both pairs while they fail over, so a takeover is measured in packets, not in iperf3 seconds. Phases F and G already carry it; every run records the longest outage, the loss by direction, duplicates and late packets.

Rig stages as in [../ci/RIG-CAMPAIGN-2026-11.md](../ci/RIG-CAMPAIGN-2026-11.md): suite B redone with every VIP block, failover under traffic (F and G with six iperf3 flows), the mesh, performance, then **torture, then the soak** (owner's order, no soak before the core stages pass).

## Layer 4: differential, against keepalived

- **The baseline first.** The layer 2 and 3 faults run against keepalived on the same nodes before keepalive-dmzd is on them: the dual time, the blackout, the takeover latency and the number of flaps it produces are the budget. keepalive-dmzd matches or beats each number or the difference is explained and accepted by the owner.
- **The keepalived baseline so far** (no root, `tests/keepalived6/`, keepalived 2.4.3, VRRPv3 over IPv6 link-local, advert 1 s, 2026-12-10):

  | Fault on the MASTER | Moves | Dual hold | Gap | Test |
  |---|---|---|---|---|
  | keepalived capped at 0.1 % of a CPU for 20 s | nothing | 0 | 0 | starve.sh A |
  | keepalived at weight 1 against 16 busy loops at weight 10000, 20 s | nothing | 0 | 0 | starve.sh B (judged only with `KA_STRICT=1`: on a busy development machine the scheduler moves the VIP for seconds, issue dmzd#7) |
  | keepalived frozen 2 s (under the master-down interval) | nothing | 0 | 0 | starve.sh C |
  | frozen 5 s | the peer takes over | 1.4 s | 0 | starve.sh C |
  | frozen 10 s | the peer takes over | 6.4 s | 0 | starve.sh C |
  | SIGKILL of keepalived | the peer takes over in 3.5 s | until keepalived restarts | 0 | bed.sh |
  | clean stop / carrier loss | the peer takes over in 0.6 s / 3.6 s | 0 | under 1 s / 3.6 s | bed.sh |
  | forged adverts from a LAN host (Q-HA-51) | the VIP is held by no one | 0 | as long as the forgery | bed.sh |
  | the journal stuck (journald on a hung disk), the distro's `-D`, 20 s | **the peer takes over beside the master** | **14.4 s** | 0 | journal.sh A |
  | the BACKUP's journal stuck, the MASTER killed | **no takeover** until the journal reads | 0 | **as long as the stall** | journal.sh B |
  | the journal stuck, clean stop | **the VIP is never released** | from 3.5 s | 0 | journal.sh C |
  | the same three with syslog off (`-G -l`) | nothing / takeover 3.6 s / released in 58 ms | 0 | 0 | journal.sh, test_journal |

  A frozen or killed MASTER keeps its addresses, so every takeover from a hung node is a dual hold of (freeze - about 3.4 s): the case S3
  (address lifetime, R-ELECT-13) is for. CPU starvation alone does not move keepalived: it needs a few milliseconds a second. syslog(3) blocks once journald stops reading (Q-HA-53): every log call is on keepalived's failover path, and keepalive-dmzd's host
  must not log that way. Still to measure:
  a softirq flood (the kernel's own packet work, not a cgroup, starves the node), memory pressure with keepalived not locked (`vrrp_no_swap`
  is not rendered), and the disk: writes blocked (`fsfreeze`) and the disk gone (the KVM bed's QMP: `drive_del`, I/O errors, or an I/O
  throttle of one operation a second for a hang), then on the rigs.
- **Shadow mode** (R-ELECT phase 0): the elector runs beside keepalived and changes nothing; `dmzctl ha elector compare` prints each disagreement with the time difference. Every disagreement is an edge case: a bug in the elector, or something keepalived knows that we do not.

## The catalogue of things to try

Kept as the list to extend whenever the field or a run shows something new. A row is crossed off only by a named test.

| Area | Cases | Where |
|---|---|---|
| Start | both together; one alone; peer dark; late higher-ranked node; epoch file missing, corrupt, ahead of the peer's, unwritable | L1 (missing, ahead), L2 (corrupt, unwritable) |
| Timing | wall-clock step both ways; NTP slew; a VM paused for minutes; clock rate skew of 2%; a stalled process | L1 (skew, pause, stall), L2 (steps) |
| Network | one-way loss; one path of three down; loss of 10 to 90%; reordering; duplication; replay of old adverts; a path that flaps at the damping rate; MTU black hole on the LAN segment | L1 (all but MTU), L2 |
| Process | `kill -9` at each failpoint; hang and resume; restart loop; OOM kill; a core limit that stalls the guard | L1 (crash points), L2 |
| Interference | VIP removed or added by hand; networkd reload; apply during a transition; firewall reload; interface bounce; duplicate address | L2 |
| Inputs | maintenance, WAN check, carrier and the limiter toggling at once and rapidly | L1, L3 |
| Group | equal priorities; duplicate node ids; a cold standby that outranks the state pair; mismatched advert intervals; a node leaving and rejoining | L1 (equal priorities, groups of 3 and 4), L2 |
| Hostile | unsigned, wrong-source, replayed, oversized and malformed frames; a hello flood; an epoch near 2^64; a frame with a future timestamp | L1 (epoch, replay, outsiders), the frame layer's own fuzz tests, L2 |
| Announcement | first GARP lost; a stale upstream cache; a switch that blocks MAC flapping; IPv6 NA with and without override | L2, L3 |
| Upgrade | one node on keepalived and the other on keepalive-dmzd (must be refused, never two MASTERs); switching a running pair; a rollback | L2, L3 |
| Resources | file descriptors exhausted; disk full; a read-only epoch directory | L2 |
| Real hardware | carrier flap; a bond or a bridge as the VIP device; VLANs; a NIC that resets | L3 |

## Pass criteria

Numbers, not impressions, in each run's report: seconds with two VIP holders, seconds with none, takeover latency (median, 99th percentile, worst), flaps per hour, and for every fault class the number of runs. The keepalived baseline sets the budget (layer 4); until it is measured the layer 1 and 2 bounds above stand: **zero dual time after any crash, hang, pause or clean stop; blackout at most one dead interval plus a tick; a clean stop at most a few network delays; one MASTER after every calm**.
