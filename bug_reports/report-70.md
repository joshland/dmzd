# report-70: the lease-names daemon waits on the journal, so a DHCP storm delays the names by the journal's lag

- **Status:** fixed in 2.0.18, proved on both pairs: rig-1 K run 916 (K2.lag p50 5.7 s, p95 10.2 s, 347/0) and rig-sa K run 928 (p50 7.4 s, p95 11.9 s against the 12 s limit, 149/0; the relayed storm K9, 277 failures in run 903, 2000/2000)
- **Found:** 2026-11-27, rig-sa run 903 (2.0.17), phase K, K2.lag
- **Area:** DNS (lease names)
- **Requirements:** R-DNSN-4
- **Severity:** medium. On a busy network the names come seconds to tens of seconds late; the leases and DNS service itself are not affected.

## What happens

`Engine.Event` logs every hook event (`hook event ...`) while it holds the engine's lock. The daemon's stderr is a journald stream. In K2 (2000 leases in
10 s), Kea's own INFO lines (one per packet) kept journald behind: Kea's lines stamped 07:06:37 arrived at 15:06:58 UTC, 21 s late. Every write of the
daemon blocked on the full stream, the lock with it, and so did intake and the rebuild timer. The names were answered 21 s (p50) and 25.5 s (p95) after their
ACK (limits 12 s and 15 s). hosta made one dnsdist reload for the whole burst.

## Expected

The daemon never waits on its log. Names follow R-DNSN-4's debounce: 1.5 s after the last change, at most 10 s after the first.

## Fix

`dnsnames.AsyncLogf`: a 4096-line queue to one writer goroutine. A line that finds the queue full is dropped and counted, and the writer reports
`log: N line(s) dropped` once it catches up. `dmzd dns-names` uses it for all of its logging.
Tests: `TestAsyncLogf_RDNSN4_ABlockedJournalNeverBlocksTheEngine`, with a writer that blocks until released, and `TestAsyncLogf_RDNSN4_LogAfterStopIsIgnored`.

## Not changed

Kea's per-packet INFO logging, which is what fills the journal. Whether to lower it is a separate question: the leases logger is part of the evidence the rig reads.

## After the fix

rig-sa's p95 (11.9 s) is close to the 12 s limit. The remaining lag is the debounce itself: the trailing window plus MaxWait (10 s) during a 10 s storm.
No product change is planned for it. If the limit is hit, the question is the limit or MaxWait (R-DNSN-4, Q-DNS-6), not the logging.
