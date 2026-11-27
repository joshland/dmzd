# Performance test: the three-way client load

The standard performance test for dmzd. It loads the integration mesh (rig-1 vip-ha, rig-2 single, rig-sa shared-ha, joined by WireGuard site-to-site
tunnels) with TCP traffic between all three client LANs, in both directions, and measures what the firewalls and tunnels carry. It runs in two variants
that differ in one switch: the tunnels' traffic accounting (`performance.tunnel_counters`). The workflow is `rig-perf-suite.yml`: phase **P** (accounting on),
then phase **Q** (accounting off). Phase code: `tests/rig/suite_perf.py`, `suite_p.py`, `suite_q.py`.

## What it proves

- The mesh carries full-rate traffic in all six client-to-client directions at once, through both HA pairs and the rig-2 single firewall.
- How much the per-tunnel accounting costs: P and Q carry the same load, so the difference in throughput, retransmits and CPU is the accounting.
- How the NIC queues are used: the test sets one combined NIC queue per vCPU (`performance.queues`, at most 8), so each node's flows spread over its queues.

It does not test failover (phases F and G do that) or ICMP reachability (phase M does that).

## Topology and settings

| Item | Setting |
|---|---|
| Sites | rig-1 (hosta, hostb, cli1; vip-ha), rig-2 (hostc, cli2), rig-sa (sa-a, sa-b, sa-cli; shared-ha) |
| Flows | six TCP flows: each client to each of the other two, both directions |
| Streams per flow | 4 (`-P 4`), so the load spreads across the NIC queues |
| Duration | 420 s (seven minutes), one JSON report per flow every 10 s |
| Accounting | P: `performance.tunnel_counters: true`; Q: `false` |
| NIC queues | `performance.queues` = the node's vCPU count, capped at 8 (`ethtool -L` on the LAN NICs) |
| Tunnel policy | open between each LAN and its peer's LAN (any protocol), default deny |
| Setup | the mesh phase's setup blocks (`m-*`): the configs apply, the sites peer, the clients get their addresses |

## Method

1. **Setup.** The mesh comes up as in phase M: applies, HA states, the site peers, the client addresses, the LAN checks, the IPv6 checks and the doctor.
2. **Servers.** iperf3 servers run on each client, one port per source (5201 cli1, 5202 cli2, 5203 sa-cli), so two clients never share a server.
3. **CPU window opens.** Every node reads `/proc/stat`.
4. **Load.** Six flows start together. They run in the background for 420 s.
5. **Reports.** Each client reads its flows' JSON reports when they finish.
6. **CPU window closes.** Every node reads `/proc/stat` again and reports its busy share over the window.
7. **Doctor.** `dmzctl doctor` runs on the five DUTs; 0 or 1 is fine.
8. **Cleanup.** The DUTs roll back to their state before the test (`rollback.sh`), and the iperf servers stop.

## Pass and fail

A run **passes** when every check passes:

- the mesh setup checks (phase M's checks, all pass);
- each of the six flows carries data and reports no iperf error;
- each node's doctor exits 0 or 1.

The throughput and retransmit numbers are **measurements**, not pass/fail, until a baseline exists. The first two runs (P and Q) set the baseline. After that,
a run is judged against the baseline:

| Verdict | Meaning |
|---|---|
| good | every flow within 10% of the baseline, retransmits no higher than the baseline, CPU no higher |
| bad | a flow more than 10% below the baseline, or retransmits clearly higher, or a flow stalled |

The floor for any flow is 100 Mbit/s, below which the run fails regardless of the baseline.

## Metrics

Per run, taken from the job logs (`TEST <P|Q>.`):

- **Per flow:** average throughput (Mbit/s), bytes moved (GB), retransmits. Lines `P.flow.<src>-<dst>` and `Q.flow.<src>-<dst>`.
- **Aggregate:** the sum of the six flows' throughput, the total retransmits. Computed from the per-flow lines.
- **CPU:** busy percent per node over the window, `P.cpu.<node>` and `Q.cpu.<node>`. The vCPU count is in the line.
- **Accounting cost:** the difference between P and Q for each metric above.
- **Queues:** the `queues` value each node was configured with (see the node's `gateway.yml`; it is the vCPU count, at most 8).
- **Shape and per-CPU** (since 2026-11-27, [PROXMOX-TUNING.md](PROXMOX-TUNING.md)): `P.shape.<node>` (vCPUs, irqbalance, NIC queues, each queue interrupt's affinity) and `P.percpu.<node>` (per CPU busy/softirq/steal and NET_RX over the window, the softirq imbalance, softnet drops and squeezes, each queue interrupt's CPU). Measurements, never a failure.

## Reading the numbers

- A flow's throughput is the receiving side's count over the whole run (`sum_received`). Retransmits are the sending side's (`sum_sent`).
- The aggregate is limited by the busiest firewall. The tunnel through hostc carries the rig-2 traffic; the rig-1 and rig-sa pairs carry theirs through their masters.
- CPU busy near 100% on a firewall means it is the limit. If the CPU is low and the throughput is low, look at the NIC queues and the MTU first.
- A large retransmit count with normal throughput points at the tunnel path (MTU, loss at the perimeter), not at the firewall's CPU.

## How to run it

    python3 tests/rig/genwf.py --perf          # the workflow, from tests/rig/suite_perf.py (check: --perf --check)
    git push origin master                      # the workflow must be on master
    DMZ_CI_REPO=Firewallers/dmzd python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml

The run takes about an hour and a half (two phases of setup, seven minutes of load, checks, cleanup). Watch it with the Haiku procedure in
docs/ci/RIG-ACCESS.md. The rig group is shared: nothing else may run while it does. Expect 40 jobs; a run with no reboots completes on its own.

## Results

Fill in after each run (the baseline is the first P and Q pair).

| Run | Phase | Accounting | Aggregate Mbit/s | Retransmits | CPU busy (hostc, sa-a, cli1) | Verdict |
|---|---|---|---|---|---|---|
| 90 | P | on | 4620 | not recorded here | hostc 88.0, sa-a 61.9, cli1 23.8 | earlier reference (see below) |
| 90 | Q | off | 4717 | not recorded here | hostc 88.0, sa-a 62.0, cli1 23.6 | earlier reference |
| 114 | P | on | 6162 | 218874 | hostc 77.7, sa-a 69.4, cli1 35.2 | baseline |
| 114 | Q | off | 6197 | 227937 | hostc 78.1, sa-a 69.1, cli1 35.7 | baseline |
| 115 | P | on | 6271 | 222463 | hostc 78.5, sa-a 69.5, cli1 35.8 | baseline repeat |
| 115 | Q | off | 6265 | 224903 | hostc 77.4, sa-a 68.7, cli1 35.7 | baseline repeat |

Runs 90 and 114 are not the same rig state: the aggregate is 33% higher in 114 (4620 to 6162) and the CPU on hosta and hostc is lower (91 to 78%), with the same
`host` CPU type and no change to the apply path that carries traffic. The cause is not established (other tenants of the hypervisor, the host's own state, a kernel or
driver update on the rig are all possible). Runs 114 and 115 agree to 1.8% on the aggregate, so they set the baseline; run 90 stays as the earlier reference and is not
used for the gates. Re-measure after any rig change.

### Proposed gates (not yet in force: the owner decides)

Baseline = mean of runs 114 and 115, phases P and Q (aggregate 6224 Mbit/s, retransmits 223544, slowest flow 1007 Mbit/s, hosta/hostc about 78% busy,
sa-a about 69%, cli1 about 36%). Run-to-run spread seen: aggregate 1.8%, retransmits 4%, CPU under 1 point.

| Metric | good | warn | bad (the run fails) |
|---|---|---|---|
| Aggregate of six flows | within 5% of 6224 (5913 or more) | 5 to 10% below | more than 10% below (under 5602) |
| Slowest single flow | 900 Mbit/s or more | 800 to 900 | under 800 (the standing floor of 100 Mbit/s stays: a stalled flow fails first) |
| Retransmits (sum) | up to 15% above 223544 | 15 to 30% above | more than 30% above |
| CPU busy on hosta, hostc, sa-a | within 5 points of baseline | 5 to 10 points above | more than 10 points above |
| Accounting P against Q | aggregate within 5% of each other | | |

Reasons: the 5% and 10% steps are the campaign's noise floor and the standing gate of this file. Retransmits move more than throughput (the 1-queue run was +7%), so
the bands are wider. CPU is gated upward only: a lower value is not a failure. A `warn` is reported and does not fail the run; a `bad` fails it. These gates are
for one rig (the `host` CPU type, six flows, `phases: P Q`) and must be re-set from a fresh pair of runs when the rig, the CPU type or the flow set changes.

## Tuning campaign

Q-CFG-4 (owner, 2026-11-03): a progressive series of load and performance tests with the tunables, ending in recommended values
(docs/dev/design/sysctl-schema.md step 7). The catalogue defaults change only on that evidence. Each run is the owner's call (shared rig).

**Option.** The suite line `sysctl: <family>[-hi] ...` (tests/rig/perftune.py) makes every DUT's `gateway.yml` (schema v2) carry `sysctl.tuning`
with that family's candidate values; the plain name is level 1, `-hi` level 2, several families combine. `base` or no line: no change. Block
`p-sysctl`/`q-sysctl` reads every candidate key back with `sysctl -n` on the five DUTs and records `P.sysctl.<node>` / `Q.sysctl.<node>`
with `family=... key=value ...`; it fails if a value differs from what was asked. Copy that line into the results file's `## Tuning` section.
`tools/perf_compare.py` compares two results files.

| Family | Key | Default | Level 1 | Level 2 | Rationale |
|---|---|---|---|---|---|
| backlog | net.core.netdev_max_backlog | 5000 | 16000 | 64000 | per-CPU input queue: drops at 90% CPU show as retransmits |
| backlog | net.core.netdev_budget | 600 | 1200 | 2400 | packets per NAPI poll: fewer softirq restarts under load |
| backlog | net.core.netdev_budget_usecs | 8000 | 16000 | 32000 | time cap that goes with the budget |
| conntrack | net.netfilter.nf_conntrack_max | 262144 | 524288 | 1048576 | table size: the three-way load is few flows, so expect no gain; shows the memory cost |
| conntrack | ..._tcp_timeout_established | 432000 | 86400 | 43200 | shorter idle keep: smaller table at the same traffic |
| conntrack | ..._udp_timeout | 30 | 15 | 10 | unreplied UDP kept shorter |
| conntrack | ..._udp_timeout_stream | 120 | 60 | 30 | bidirectional UDP kept shorter |
| buffers | net.core.rmem_max | 212992 | 4194304 | 16777216 | socket receive ceiling for the iperf3 streams and the VPN sockets |
| buffers | net.core.wmem_max | 212992 | 4194304 | 16777216 | send ceiling, same reason |
| nic-queues | performance.queues (not a sysctl) | one per vCPU, at most 8 | default | 1 | sensitivity probe: how much the queue count matters |

Not in the campaign: `ipv4-fwd` (`net.ipv4.ip_forward` is critical, R-NET-7, not tunable). TCP autotuning keys are not in the catalogue yet.

**Order.** T0 baseline (no change). T1 the same again: the spread between T0 and T1 per metric is the noise floor (never below 5%). Then one family per
run, level 1 first, level 2 only when level 1 beat the noise. A change counts when it is outside the noise floor on the aggregate of the six flows
without a worse retransmit count or CPU. The last run combines the winners (T9 is an example). Compare each run with T0 and T1:

    tools/perf_compare.py docs/ci/perf-results/run-<T0>.md docs/ci/perf-results/run-<Tn>.md --repeat docs/ci/perf-results/run-<T1>.md

Dispatch lines (checked in; the workflow must be on master, `DMZ_CI_REPO=Firewallers/dmzd`):

    # T0: baseline
    python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q"
    # T1: baseline repeat (noise)
    python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q"
    # T2: backlog
    python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q; sysctl: backlog"
    # T3: backlog level 2
    python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q; sysctl: backlog-hi"
    # T4: conntrack
    python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q; sysctl: conntrack"
    # T5: conntrack level 2
    python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q; sysctl: conntrack-hi"
    # T6: buffers
    python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q; sysctl: buffers"
    # T7: buffers level 2
    python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q; sysctl: buffers-hi"
    # T8: nic-queues (one queue)
    python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q; sysctl: nic-queues-hi"
    # T9: combination of the winners (example)
    python3 -u tests/rig/ci_run.py dispatch rig-perf-suite.yml --suite "phases: P Q; sysctl: backlog conntrack buffers"

## Changes to the test

Any change to the method (duration, streams, flows, the gates) is recorded here with the date and the reason, so the baseline stays comparable.

- 2026-11-27: phases P and Q also record the node shape and a per-CPU window (`tests/rig/nodeshape.py`). It reads `/proc` twice and does not touch the load; the flows, the duration and the gates are unchanged.
