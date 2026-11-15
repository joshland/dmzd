# report-16: lease names stay in the table minutes after their lease expired (the first ~230 names of a storm)

- **Status:** open
- **Found:** 2026-11-15, rig phase K, K8 (runs 399, 402, 413: rig-sa hosta and hostb 231 names, rig-1 hosta 109 names)
- **Area:** dnsnames (daemon), K8
- **Requirements:** R-DNSN-2 (rule 2: a dynamic record lives until its expiry has passed, on this node's clock), R-DNSN-4
- **Severity:** medium: stale names answer DNS for clients that no longer hold the address.

## What happens

After a storm of 2000 leases (lease time 180 s) and the release of 60 %, K8 waits until the last lease has expired and then asks every storm name. On rig-sa 231 names still answered 20.5 s after the last lease expired, and the daemon's table still held them 40 s later
(`K.K8.table FAIL: hosta's table is back to 231 names (baseline 0)`, same on hostb). The new failure diagnostics (`[k8.left.<node>]` in Loki, run 413) list them: **`storm00001`, `storm00002`, `storm00003`, ... consecutive, the first ~230 clients of the storm**, source `fw-a` / `fw-b`.
Kea's own lease file at the time (`[k8.kea.<node>]`, `/var/lib/kea/kea-leases4.csv`) holds the leases with an expiry of `1794750994` while the node clock read `1794751250`: they expired **256 s earlier**. So the table keeps names about four minutes past their lease expiry, not a few seconds.

## Expected

R-DNSN-2 rule 2: a record is gone once its expiry has passed on the node's clock.

## Reproduction

`phases: K` on either rig (or `only K: ... k8-expire k8-pair`), with the storm of K2 first. The names are the first ones the daemon saw.

## Where in the code

Not found yet. Candidates: `internal/dnsnames/engine.go` `recordOf` (`Expires` = cltt + lifetime + grace) when the first events of a burst are ingested while the table is not yet running its expiry clock, and the expiry sweep at engine.go:541 (`expired records leave the ledger on their own clock`) not covering records whose expiry is re-armed by a later event for the same address.

## Fix and test

Not written. A unit test would feed the engine 300 commit events, advance the fake clock past the expiry and assert the table is empty.

## Related decisions

Q-DNS-5 (the ledger and the table). K8's 20 s slack (`K_EXPIRE_SLACK`) is a separate, smaller question: 20.2 to 20.5 s were measured on runs with no tail.
