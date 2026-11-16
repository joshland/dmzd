# report-18: the second apply recreates the HE tunnel on a shared-WAN node that holds the lease

- **Status:** fixed on feature/next-release (planDrops: an unset local accepts the live local); rig proof pending (phase P)
- **Found:** 2026-11-15, rig phase P (run 420, rig-sa): `P.M.C2 FAIL second apply on sa-a changes nothing`
- **Area:** apply (links), shared WAN
- **Requirements:** R-APPLY idempotence (a second apply of an unchanged document changes nothing), R-SW-35 (the shared-WAN tunnel), R-LINK
- **Severity:** low to medium: with an HE tunnel on a shared-WAN pair, every apply on the node that holds the WAN lease deletes and recreates `he-wan0` (the tunnel drops for the time of the apply, and its dependent services are try-restarted).

## What happens

The second apply on sa-a reports `deleted he-wan0 (tunnel 10.77.9.170 -> 66.220.7.82 ttl 255, the plan wants any -> 66.220.7.82 ttl 255)` and `try-restart of the services that hold sockets on a recreated link`. The live tunnel's local address is the WAN lease (10.77.9.170);
the plan says `any`. `internal/apply/links.go:134` compares `cur.Local != orAny(p.Local)` for a `sit` tunnel, so the lease address counts as drift. Phase F/G's `M.C2` on the same pair (no HE tunnel in that run) is clean; the drift appears when a tunnel exists and the node has the lease.

## Expected

An unchanged document changes nothing. A tunnel whose plan says `local any` on a DHCP WAN is not drift when the live local is the address the WAN holds (networkd or the pivot fills it in).

## Where in the code

`internal/apply/links.go:134` (the comparison). Unknown yet: who sets the live local to the lease (networkd for `Local=any`, or the shared-WAN pivot, `wan.sh`).

## Fix and test

Written (req_apply_test.go, the report-18 rows). Test: a live `sit` link with local = the WAN lease and a plan with local `any` must not be listed for recreation; a different remote or ttl still is.
