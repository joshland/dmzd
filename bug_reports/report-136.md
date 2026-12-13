# report-136: without conntrackd's external cache the standby echoes the active node's flows back; about 0.7 % of new connections lose their NAT entry

**Status:** fixed in 2.1.91 (Q-HA-59 A: the external cache again; TestConntrackd_QHA59_ExternalCacheOnAVIPOrSharedPair, TestNotify_RHA49_CommitRunsBesideThePivot); proved on rig-1 run 1696 (0 of 240008 requests failed, no invalid packet on the active node, the standby's external cache holds the flows) and the failover suite run 1697 (F and G on rig-1 and rig-sa, every check passed)
**Found:** 2026-12-12, rig-1 phase S (vip-ha, 2.1.87 to 2.1.90), runs 1662 to 1691; investigated as INV-8
**Area:** HA state replication (conntrackd.conf, Q-HA-47 1B)
**Requirements:** R-HA-12, R-HA-49
**Severity:** high: on any HA pair under load, a steady share of new connections (0.7 to 0.9 % at about 200 a second) hangs until the client's
timeout, with no failover, no alert and nothing in `dmz-drop`

## What happens

1. Since 2.1.43 (Q-HA-47 1B) conntrackd runs with `DisableExternalCache on`: the standby writes the active node's entries into its own kernel table.
2. The standby's conntrackd counts those entries in its internal cache and syncs them back. In run 1690 the active node received 110243 creates,
   221065 updates and 5350 destroys through `external inject`, against 110253 entries it inserted itself.
3. An echoed destroy or stale update removes or rewrites the active node's live entry. The server's reply then matches no NAT mapping and never
   reaches the client; the client's FIN cannot open an entry and is dropped by `ct state invalid drop` (no counter, no log): about 21 invalid
   packets per failed request, every one a client FIN in the 60 s samples of runs 1686 and 1687.
4. Tuple reuse makes it worse: a wider client port range (run 1687) cut the loss from 0.72 % to 0.44 %.

| Run | Setting | Requests | Failed |
|---|---|---|---|
| 1686 | 1B | 136194 | 990 (0.722 %) |
| 1687 | 1B, client ports 1024-65535 | 164506 | 728 (0.441 %) |
| 1690 | 1B | 124989 | 1103 (0.875 %) |
| 1691 | conntrackd stopped on both nodes | 240008 | 0 |

## Expected

No connection through an HA pair loses its entry while the pair is steady (R-HA-12: replication keeps the standby ready, it never changes the
active node's table outside a takeover).

## Reproduction

`python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: S; stress: vip; minutes: 20; he: off"`: `S.http` FAIL with about 0.7 %
`timeout@4s`; `S.ctsync` on the active node shows `external inject` creates about equal to its own inserts. Add `ctsync: off`: 0 failed.

## Where in the code

`internal/render/conntrackd.go` (the `DisableExternalCache on` line), `usr/lib/dmz/ha/notify.sh` (no commit on MASTER), R-HA-12 and R-HA-49.

## Fix and test

Q-HA-59 A (owner, 2026-12-13): conntrackd.conf of a VIP or shared-WAN pair keeps the external cache again, and notify.sh commits it beside the WAN
pivot and waits for it before the heal (R-HA-12, R-HA-49). Tests: TestConntrackd_QHA59_ExternalCacheOnAVIPOrSharedPair (fails on 2.1.90),
TestNotify_RHA49_CommitRunsBesideThePivot, TestNotify_RNAT9_MasterHealsFirst. Goldens: conntrackd.conf and notify.sh of the 8 VIP and shared-WAN
examples. Split-ha keeps no external cache (R-SPLIT-7). The rig proof is rig-1 phase S with `S.http` at 0 failed and the failover suite on rig-1
and rig-sa with irtt.

## Related decisions

Q-HA-47 (1B, its condition "assuming that doesn't create the failed NAT problem"), Q-HA-59.
