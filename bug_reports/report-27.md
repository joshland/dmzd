# report-27: a standby rebuilds and reloads dnsdist once per count-mismatch reconcile during a lease burst

- **Status:** fixed in 1.40.49 (rig proof pending: K3.reloads)
- **Found:** 2026-11-20, rig run 651 (rig-1, phase K): `K.K3.reloads` on hostb: "the burst of 19 s cost hostb 7 dnsdist reloads (limit 6), failed 0". hosta, the master, cost 5.
- **Area:** dns-names (internal/dnsnames)
- **Requirements:** R-DNSN-4
- **Severity:** low: extra delta pushes to dnsdist on a standby; no wrong answer.

## What happens

A standby learns leases only by Kea HA replication, so its names daemon sees them through the lease-file watch: a count check about 1.5 s after each file change, a full reconcile on the mismatch. `reconcile` ended in an immediate `build`, which pushed the table. Loki (rig1-hostb, 20:47:21 to 20:47:40 UTC): a count-mismatch reconcile every 1.5 to 2 s (13 in 19 s, each adding 300 names). The reconciles come a little more than `Debounce` (1.5 s) apart, so the trailing window never held two, and the master's coalescing (hook events arrive many per second) did not apply. Seven pushes were counted.

## Expected

R-DNSN-4: a burst is one rebuild, at most one per MaxWait (10 s) while it lasts, on every node.

## Fix and test

A count-mismatch reconcile no longer builds at once: `scheduleSpacedRebuild` arms the rebuild (first after a quiet period: Debounce; later: at least MaxWait after the previous build). Start, VRRP, HA-state and operator reconciles still build at once. Tests: `TestEngine_RDNSN4_CountMismatchBurstCoalescesReloads` (red with 10 reloads on the old code), `TestEngine_RDNSN4_CountCheckEscalatesOnlyOnMismatch` (adjusted for the debounce).
Cost: a name learned by replication after a busy period shows in dnsdist up to MaxWait later (N2.watch of one lease after a quiet time stays prompt); K_STANDBY_LIMIT is 60 s.

## Related decisions

None.
