# Tuning campaign 1 (Q-CFG-4): verdicts

Baseline T0 = run 114, repeat T1 = run 115. Each row compares the run with T0 (changes in %, mean of phases P and Q; Mbit/s and retransmits are the sum of the
six flows, CPU is the mean of hosta, hostc and sa-a; the noise floor is the larger of 5% and the T0/T1 spread). Compared with `tools/perf_compare.py`.

| run | family | Mbit/s % | retransmits % | CPU % | verdict |
|---|---|---|---|---|---|
| 114 | base (T0) | - | - | - | baseline |
| 115 | base repeat (T1) | +1.4 (noise 5.0) | +0.2 (noise 5.0) | +0.1 (noise 5.0) | noise |
| 116 | backlog (level 1) | +1.4 (noise 5.0) | +1.3 (noise 5.0) | -0.2 (noise 5.0) | noise |
| 117 | conntrack (level 1) | +2.4 (noise 5.0) | +2.7 (noise 5.0) | +0.2 (noise 5.0) | noise |
| 118 | buffers (level 1) | +3.6 (noise 5.0) | +3.7 (noise 5.0) | +0.0 (noise 5.0) | noise |
| 119 | nic-queues-hi (1 queue) | -16.5 (noise 5.0) | +7.1 (noise 5.0) | -10.6 (noise 5.0) | worse |
