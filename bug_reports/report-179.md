# report-179: the migrated BGP neighbours were believed for nothing the cores announced, without a word in the report

**Status:** fixed in 2.5.28 (TestMigrate_Report179_NeighborIsBelievedOnlyInsideTheZone)
**Found:** 2026-12-22, the held takeover of a field node replacing an OPNsense secondary
**Issue:** -
**Area:** the migrator (`internal/migrate/opnsense/bgp.go`); the cap itself is as designed (Q-RTG-7, Q-RTG-8)
**Requirements:** R-MIG-5, R-RTG-15, R-RTG-16
**Severity:** high for a cutover: the sessions were Established and the table held one route; the networks behind the cores had no route

## What happens

FRR imported whatever the neighbours' `accept_all` route map passed. dmzd believes a neighbour only for prefixes inside its zone's
`remote_networks`, and the migrator writes there only the networks that outbound NAT rules name. The cores announced about thirty prefixes
outside them; all were filtered, and the report said nothing about it.

## Fix

Every migrated neighbour gets a review row: dmzd believes it only inside the zone's `remote_networks`; list what the peer announces, or an
envelope with `learn: bgp` (for example the RFC 1918 ranges).

The field node now has an RFC 1918 envelope in `lan.remote_networks` and learns the cores' routes.
