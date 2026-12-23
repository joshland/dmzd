# report-177: a BGP neighbour reached directly was given a loopback source, and the sessions stayed in Connect

**Status:** fixed in 2.5.26 (TestMigrate_Report177_LoopbackSourceNeedsMultihop)
**Found:** 2026-12-22, the held takeover of a field node replacing an OPNsense secondary
**Issue:** -
**Area:** the migrator (`internal/migrate/opnsense/bgp.go`)
**Requirements:** R-MIG-5, R-RTG-9
**Severity:** high for a cutover: no BGP session, so no routes to or from the cores

## What happens

The export's two core neighbours are on the LAN (reached directly, multihop 0) with `updatesource` set to the loopback `lo1` (a /32). The
migrator wrote `source: lo1` (report-166). BIRD sent its SYNs from the loopback address; the cores have no route to it except through BGP,
so nothing came back and both sessions stayed in Connect. A ping from the LAN address reached the cores, a ping from `lo1` did not. The
owner's reading: the loopback source was a mistake on the OPNsense side.

## Fix

A loopback update source becomes the neighbour's `source` only when the neighbour is multihop. A directly reached neighbour gets no
`source` (BIRD uses the zone's address) and a review row that says why and when to set it (a static route to the loopback on the peer).

Field step for a node already converted: delete the `source: lo1` lines from the neighbours and apply.
