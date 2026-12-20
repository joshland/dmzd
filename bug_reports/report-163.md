# report-163: The Overview samples only the WAN: an uplink's traffic is missing

**Status:** fixed in 2.5.13 (rig proof pending: a multi-WAN run with the pick on the uplink)
**Found:** 2026-12-19, the UI developer's session reading the code (issue dmzd #4)
**Issue:** dmzd#4
**Area:** API (`internal/api/overview.go`)
**Requirements:** R-API-27, R-MWAN-1
**Severity:** low: nothing is lost and nothing alerts wrongly, but the Overview's numbers are wrong on a multi-WAN box

## What happens

`OverviewZones` lists the WAN and the LAN zones; the sampler reads only those interfaces. An uplink (R-MWAN-1) is never sampled. When the pick
moves to an uplink, the "Internet now" tile shows the WAN's near-zero rate while traffic flows over the uplink, and "Traffic by zone" has no row
for it.

## Expected

Each uplink is sampled beside the WAN, and the page can tell the internet side from a zone without knowing the names.

## Reproduction

A document with `uplinks:`; `GET /v1/overview` lists `wan` and the zones only.

## Where in the code

`internal/api/overview.go`, `OverviewZones`; `internal/overview` carries no internet flag.

## Fix and test

Each uplink is a row after the WAN, named by its interface; the WAN and the uplinks carry `internet: true` in `GET /v1/overview`. Test:
TestOverview_RAPI27_UplinksAreTheInternetSide. The page still treats only `zone == "wan"` as the internet side: the page's side (counting
`internet` rows as the WAN is counted, the "Internet now" tile over all of them) is the UI branch's (issue #4).

## Related decisions

Q-RT-3, Q-WEB-15.
