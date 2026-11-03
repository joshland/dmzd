# Run 89: performance test, phases P and Q (first results, CPU type default)

- Date: 2026-11-03, run duration 1031 s, commit 1d0fedac5c, workflow `rig-perf-suite.yml`, `phases: P Q`, impl dmzd.
- VM CPU type: before the owner changed it to `host` (the owner saw CPU throttling in this run; hosta and hostc ran at 92 to 93% on 2 vCPUs). This is the **before** run for that change:
  test and compare against this file.
- Result: 40 jobs success, 2 failure (`P.M.ipv6.route.cli1` and `P.M.ipv6.route.sa-cli`: "has an IPv6 default route via ens19"; not yet analysed). No throughput gate failed.

## Raw check lines (flows and CPU)

TEST P.P.cpu.cli1 PASS [cli1] cli1: CPU busy 20.6% over the window (2 vCPUs)
TEST P.P.cpu.cli2 PASS [cli2] cli2: CPU busy 21.3% over the window (2 vCPUs)
TEST P.P.cpu.hosta PASS [hosta] hosta: CPU busy 92.4% over the window (2 vCPUs)
TEST P.P.cpu.hostb PASS [hostb] hostb: CPU busy 1.0% over the window (2 vCPUs)
TEST P.P.cpu.hostc PASS [hostc] hostc: CPU busy 91.9% over the window (2 vCPUs)
TEST P.P.cpu.sa-a PASS [sa-a] sa-a: CPU busy 55.9% over the window (4 vCPUs)
TEST P.P.cpu.sa-b PASS [sa-b] sa-b: CPU busy 9.0% over the window (4 vCPUs)
TEST P.P.cpu.sa-cli PASS [sa-cli] sa-cli: CPU busy 7.1% over the window (8 vCPUs)
TEST P.P.flow.cli1-cli2 PASS [cli1] cli1 -> cli2: 530 Mbit/s, 27.8 GB, 8992 retransmits (4 streams, tunnel accounting ON)
TEST P.P.flow.cli1-sa-cli PASS [cli1] cli1 -> sa-cli: 768 Mbit/s, 40.3 GB, 24276 retransmits (4 streams, tunnel accounting ON)
TEST P.P.flow.cli2-cli1 PASS [cli2] cli2 -> cli1: 531 Mbit/s, 27.9 GB, 8645 retransmits (4 streams, tunnel accounting ON)
TEST P.P.flow.cli2-sa-cli PASS [cli2] cli2 -> sa-cli: 782 Mbit/s, 41.1 GB, 25083 retransmits (4 streams, tunnel accounting ON)
TEST P.P.flow.sa-cli-cli1 PASS [sa-cli] sa-cli -> cli1: 709 Mbit/s, 37.2 GB, 14223 retransmits (4 streams, tunnel accounting ON)
TEST P.P.flow.sa-cli-cli2 PASS [sa-cli] sa-cli -> cli2: 724 Mbit/s, 38.1 GB, 14343 retransmits (4 streams, tunnel accounting ON)
TEST Q.Q.cpu.cli1 PASS [cli1] cli1: CPU busy 21.3% over the window (2 vCPUs)
TEST Q.Q.cpu.cli2 PASS [cli2] cli2: CPU busy 20.6% over the window (2 vCPUs)
TEST Q.Q.cpu.hosta PASS [hosta] hosta: CPU busy 93.3% over the window (2 vCPUs)
TEST Q.Q.cpu.hostb PASS [hostb] hostb: CPU busy 0.9% over the window (2 vCPUs)
TEST Q.Q.cpu.hostc PASS [hostc] hostc: CPU busy 93.0% over the window (2 vCPUs)
TEST Q.Q.cpu.sa-a PASS [sa-a] sa-a: CPU busy 57.2% over the window (4 vCPUs)
TEST Q.Q.cpu.sa-b PASS [sa-b] sa-b: CPU busy 8.8% over the window (4 vCPUs)
TEST Q.Q.cpu.sa-cli PASS [sa-cli] sa-cli: CPU busy 7.0% over the window (8 vCPUs)
TEST Q.Q.flow.cli1-cli2 PASS [cli1] cli1 -> cli2: 548 Mbit/s, 28.8 GB, 10077 retransmits (4 streams, tunnel accounting OFF)
TEST Q.Q.flow.cli1-sa-cli PASS [cli1] cli1 -> sa-cli: 776 Mbit/s, 40.8 GB, 22526 retransmits (4 streams, tunnel accounting OFF)
TEST Q.Q.flow.cli2-cli1 PASS [cli2] cli2 -> cli1: 547 Mbit/s, 28.7 GB, 9505 retransmits (4 streams, tunnel accounting OFF)
TEST Q.Q.flow.cli2-sa-cli PASS [cli2] cli2 -> sa-cli: 788 Mbit/s, 41.4 GB, 24042 retransmits (4 streams, tunnel accounting OFF)
TEST Q.Q.flow.sa-cli-cli1 PASS [sa-cli] sa-cli -> cli1: 724 Mbit/s, 38.0 GB, 13236 retransmits (4 streams, tunnel accounting OFF)
TEST Q.Q.flow.sa-cli-cli2 PASS [sa-cli] sa-cli -> cli2: 740 Mbit/s, 38.8 GB, 13377 retransmits (4 streams, tunnel accounting OFF)

## Failed checks

TEST P.M.ipv6.route.cli1 FAIL [cli1] cli1 has an IPv6 default route via ens19:
TEST P.M.ipv6.route.sa-cli FAIL [sa-cli] sa-cli has an IPv6 default route via ens19:
