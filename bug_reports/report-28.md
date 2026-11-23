# report-28: S.rss-fd fails on conntrackd's RSS on the standby (a bounded cache read as a leak)

- **Status:** fixed in 1.40.49 (harness only; rig proof pending)
- **Found:** 2026-11-20, rig-1 torture runs 647 (+9.58 %, 76492 to 83820 kB) and 656 (+23.36 %, 76676 to 94588 kB; dmz-ha-guard +12.02 %, 16904 to 18936 kB, 2032 kB so under the 2048 kB allowance), both on hostb. Run 648 and hosta passed.
- **Area:** rig harness (tests/rig/stress.py judge)
- **Requirements:** R-HA-12 (HashLimit 131072), docs/ci/TESTING.md
- **Severity:** low: a false failure; not a product leak.

## What happens

The 60 min torture samples every 30 s. conntrackd RSS on hostb is a step function, not a ramp: about 52 MB after the first bulk sync, 58 MB with a 100k-flow table, 75 MB after the 160k-flow peak (both caches are capped by HashLimit 131072 and glibc keeps the high-water mark), then flat between failovers. The last step lands at the last STOP to BACKUP transition (a bulk sync of about 100k flows into the external cache), so it falls on the final sample, while the baseline (the first sample after 30 min) is on a plateau. Nothing grows linearly; fds stay at 17; dmz-ha-guard dips and rises with its restarts (13.9 to 18.9 MB) and the last sample caught a high one.

## Fix and test

`stress.judge` bounds conntrackd by a ceiling (160 MB: 52 MB base plus two caches of 131072 entries at about 0.4 kB) instead of a percentage against a warm-up sample. Tests: `test_conntrackd_cache_fill_is_bounded_not_a_leak_runs_647_656` (red on the old judge), `test_conntrackd_over_its_bound_is_a_problem`. Not proven either way: a leak slower than the ceiling would show only in the soak (stage 8); a run with several more failover cycles would show whether the plateaus keep rising.
