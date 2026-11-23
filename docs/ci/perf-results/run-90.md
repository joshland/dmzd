# Run 90: performance test, phases P and Q, VM CPU type `host`

Same test as [run 89](run-89.md) (commit 1d0fedac5c, `phases: P Q`, impl dmzd); only the VM CPU type changed (default before, `host` now).
Result: 41 jobs success, 1 failure: `P.M.ipv6.route.cli1` (the same check as in run 89; it passed for cli1 in phase Q, and sa-cli passed this time). No throughput gate failed.

## Flows (Mbit/s, run 89 -> run 90)

| Phase | Flow | Run 89 | Run 90 | Change | Retransmits 89 -> 90 |
|---|---|---|---|---|---|
| P | cli1-cli2 | 530 | 650 | +22.6% | 8992 -> 10273 |
| P | cli1-sa-cli | 768 | 799 | +4.0% | 24276 -> 24804 |
| P | cli2-cli1 | 531 | 649 | +22.2% | 8645 -> 10450 |
| P | cli2-sa-cli | 782 | 910 | +16.4% | 25083 -> 27638 |
| P | sa-cli-cli1 | 709 | 751 | +5.9% | 14223 -> 15383 |
| P | sa-cli-cli2 | 724 | 861 | +18.9% | 14343 -> 18687 |
| Q | cli1-cli2 | 548 | 667 | +21.7% | 10077 -> 11195 |
| Q | cli1-sa-cli | 776 | 818 | +5.4% | 22526 -> 24593 |
| Q | cli2-cli1 | 547 | 667 | +21.9% | 9505 -> 10596 |
| Q | cli2-sa-cli | 788 | 918 | +16.5% | 24042 -> 28610 |
| Q | sa-cli-cli1 | 724 | 771 | +6.5% | 13236 -> 16383 |
| Q | sa-cli-cli2 | 740 | 876 | +18.4% | 13377 -> 19935 |
| P | **sum of six flows** | 4044 | 4620 | +14.2% | |
| Q | **sum of six flows** | 4123 | 4717 | +14.4% | |

## CPU busy (%, run 89 -> run 90)

| Phase | Node | Run 89 | Run 90 |
|---|---|---|---|
| P | cli1 | 20.6 | 23.8 |
| P | cli2 | 21.3 | 25.0 |
| P | hosta | 92.4 | 91.3 |
| P | hostb | 1.0 | 1.0 |
| P | hostc | 91.9 | 88.0 |
| P | sa-a | 55.9 | 61.9 |
| P | sa-b | 9.0 | 9.8 |
| P | sa-cli | 7.1 | 7.4 |
| Q | cli1 | 21.3 | 23.6 |
| Q | cli2 | 20.6 | 25.3 |
| Q | hosta | 93.3 | 90.9 |
| Q | hostb | 0.9 | 1.0 |
| Q | hostc | 93.0 | 88.0 |
| Q | sa-a | 57.2 | 62.0 |
| Q | sa-b | 8.8 | 10.0 |
| Q | sa-cli | 7.0 | 7.7 |
