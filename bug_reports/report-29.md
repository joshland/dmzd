# report-29: S.holders fails after a hard failover that kept the state (the silence limit is shorter than TCP's retransmit backoff)

- **Status:** fixed (harness only; rig proof pending)
- **Found:** 2026-11-20, rig-1 torture run 657 (1.40.48): S.S.holders on cli1, 50000 opened, 33095 lost (allowed 5000), all at 08:22:55, 21 s after the hard failover of hostb (event 1, 08:22:34).
- **Area:** rig harness (tests/rig/stress.py Holders, suite_s.py)
- **Requirements:** R-HA-14 area (conntrackd state sync), docs/ci/TESTING.md test 4 ("established connections survive")
- **Severity:** low: a false failure; the product replicated and committed the state.

## What happens

The product side held. Loki and the sampler: hosta (standby) had 856 kernel entries at 08:22:37; keepalived went MASTER at 08:22:42; conntrackd logged `committing all external caches` and `commit has taken 0.76 s`; the kernel table was 93913 entries at 08:23:09 against hostb's 93891 before. The 17k holders not declared lost also survived hard event 3 without a loss. The probe's longest outage was 10.5 s (limit 30).

The judge declared a holder lost after 4 periods (20 s) without an answer. A held byte in flight at the failover is resent by TCP at about +0.2, +0.6, +1.4, +3, +6, +12.6 s, then +25.4 s. A byte sent 2 to 5 s before the event has its +12.6 s resend at 08:22:41 to 08:22:44, before or at the recovery (10.5 s outage); its next resend is at +25.4 s, after the judge's 20 s limit. About two thirds of the holders fall in that window: 33095 of 50000. The connections were alive; the harness closed them.

## Fix and test

`Holders` takes a `silence` limit (default 4 periods, unchanged); with `failovers: on` suite_s passes `--silence 60` (twice HARD_LIMIT, covering the +25.4 s and +51 s resends). A reset or close by the peer still counts at once. Test: `test_holders_silence_limit_RHA14_failover_outage` (a server quiet for 1.5 s: lost with the default, kept with a longer limit). Not proven: that all holders survive on the next run (rig proof pending). Noted, not changed: hostb logged `netlink event socket buffer size cannot be doubled further ... losing events` at 08:22:34 (NetlinkBufferSizeMaxGrowth 8 MiB under 15000 connects/s); the commit still gave a complete table.
