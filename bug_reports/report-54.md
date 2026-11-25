# report-54: a lone replicated lease waits up to 10 s on the standby (spacing meant for bursts)

- **Status:** fixed in 1.40.95 (1.40.94 was not enough: rig run 793; rig proof pending: phase N, N2.watch)
- **Found:** 2026-11-25, rig run 789 (rig-1) and 788 (rig-sa), phase N, `N.N2.watch`: the standby learned the replicated lease after 8 s and 9 s (limit 6 s)
- **Area:** DNS names (dnsnames)
- **Requirements:** R-DNSN-4, Q-DNS-6
- **Severity:** low: a new client's name answers on the standby a few seconds late; it matters only right after a failover

## What happens

Since 1.40.49 (report-27) a count-mismatch reconcile on a node that learns leases by replication arms a *spaced* rebuild: at least `MaxWait` (10 s) after the
previous build. That was meant for a burst (the K storm: one mismatch every 2 s). It also applied to a single replicated lease that arrived a few seconds after
any unrelated build, so the rebuild waited until 10 s after that build instead of the 1.5 s debounce.

## Expected

Q-DNS-6: the standby learns a replicated lease in about the debounce (the lease-file watch, one count check, one push). Only a burst is spaced (R-DNSN-4).

## Fix and test

`scheduleSpacedRebuild` spaces only when the previous count-mismatch reconcile was within 3 x Debounce (a burst); a lone one is rebuilt after Debounce.
`TestEngine_QDNS6_LoneReplicatedLeaseIsPrompt` (fails on the old code: no reload 4 s after the lone mismatch) and the burst test
`TestEngine_RDNSN4_CountMismatchBurstCoalescesReloads` (still 1 to 3 reloads for a 20 s burst).

### Second fix (1.40.95)

Rig run 793 (rig-1, 1.40.94) still measured 8 s: the N test's cleanup removed a lease, its removal reconcile came 1.9 s before n2host's, and a pair of reconciles
already counted as a burst. A burst is now the third count-mismatch reconcile within 3 x Debounce (the K storm has many; the N tests have one or two).
`TestEngine_QDNS6_RemovalThenLeaseIsPrompt` replays the sequence (fails on 1.40.94). A 20 s storm now costs up to 4 rebuilds (two prompt ones, then one per
MaxWait), against the rig's K3.reloads limit of 6; the burst test's range is 1 to 4.

## Related decisions

Q-DNS-6; report-27.
