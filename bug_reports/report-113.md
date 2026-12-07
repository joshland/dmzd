# report-113: a static route to 10.0.0.0/8 is refused when the LAN is inside it

- **Status:** fixed in 2.1.57 (Q-RT-2); field proof: the owner confirmed 2.1.57 on the field units (2026-12-07)
- **Found:** 2026-12-07, a field unit being converted to a VIP pair (`dmzctl apply --check`, 2.1.54)
- **Area:** `internal/validate/routes.go` (R-RT-1, R-RT-6)
- **Requirements:** R-RT-1, R-RT-6, Q-RT-1
- **Severity:** medium: a unit whose LAN is inside a larger private network cannot route the rest of it through a LAN router

## What happens

    dmzctl: /etc/dmz/dmzd.yml is invalid:
      - routes[0].to: 10.0.0.0/8 overlaps the LAN zone lan0

The LAN is 10.76.2.0/24, inside 10/8, and the unit has routes to networks inside 10/8 as well; the validator refused every overlap.

## Expected

The route is valid: the connected LAN is more specific, so its own addresses stay on the LAN and the rest of 10/8 goes through the gateway.

## Fix and test

Q-RT-2: a destination that contains the zone's network, or nests with another route, is valid when the next hop is behind that same zone; equal or more specific than the zone, the WAN network and a nesting across two zones stay errors. Tests: `TestRoutes_RRT1`, `TestRoutes_RRT5_6_IPv6`, `TestRoutes_QRT2_SupernetOverTheLAN` (the zone network file, the antispoof and masquerade sets).
Field proof: owner, 2026-12-07: "2.1.57 now works properly, so that is confirmed.  The routing fix is correct." Not covered: a rig run with a supernet route; the routes that dmzd renders are the kernel's own and the nested forms are checked only by rendering.
