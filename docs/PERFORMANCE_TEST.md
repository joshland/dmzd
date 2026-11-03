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
docs/RIG-ACCESS.md. The rig group is shared: nothing else may run while it does. Expect 40 jobs; a run with no reboots completes on its own.

## Results

Fill in after each run (the baseline is the first P and Q pair).

| Run | Phase | Accounting | Aggregate Mbit/s | Retransmits | CPU busy (hostc, sa-a, cli1) | Verdict |
|---|---|---|---|---|---|---|
| _ | P | on | _ | _ | _ | baseline |
| _ | Q | off | _ | _ | _ | baseline |

## Changes to the test

Any change to the method (duration, streams, flows, the gates) is recorded here with the date and the reason, so the baseline stays comparable.
