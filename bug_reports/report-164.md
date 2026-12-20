# report-164: GET /v1/interfaces gives an uplink no role

**Status:** fixed in 2.5.13
**Found:** 2026-12-19, the UI developer's session reading the code (issue dmzd #5)
**Issue:** dmzd#5
**Area:** API (`internal/api/interfaces.go`)
**Requirements:** R-API-29, R-MWAN-1, R-NET-17
**Severity:** low: the Node tab shows the second ISP's NIC (and a plain interface's) as "not used"

## What happens

`interfaceRoles` names the WAN, each LAN zone and the HA link. An uplink's NIC and a plain interface (`interfaces:`, R-NET-17) get no role, so
`GET /v1/interfaces` and the Node tab show them as unused. A zone's role says `network NAME`, where the page now says zone (Q-WEB-20 point 1).

## Expected

Every interface the document uses has a role: `WAN`, `zone NAME`, `uplink, tier N`, `interface`, `HA link`.

## Reproduction

A document with `uplinks:`; `GET /v1/interfaces` gives the uplink's NIC an empty role.

## Where in the code

`internal/api/interfaces.go`, `interfaceRoles`.

## Fix and test

The roles above. Tests: TestInterfaces_RAPI29_UplinkAndZoneRoles, TestInterfaces_RAPI29_RolesAndOrder (the `zone ` prefix). `dmzctl ifconfig`
already lists uplinks and plain interfaces (R-CLI-117); the stale clause in R-MWAN-3's gap is removed.

## Related decisions

Q-RT-3, Q-WEB-16, Q-WEB-20.
