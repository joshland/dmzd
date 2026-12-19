# report-161: The Overview shows no network on a box whose `lan` is one mapping, so "Networks on 00" and "Fixed addresses 0" while DHCP is served

**Status:** fixed in 2.5.11
**Found:** 2026-12-18, the owner on a field pair node running 2.5.9 (two files, one network)
**Area:** API and web page (`internal/api/home.go`, `Home`, `valueAt`, `spliceAt`; `internal/api/ui/index.html`, `style.css`)
**Requirements:** R-API-26, R-API-35, R-CFG-12, R-CFG-62
**Severity:** medium: the Overview misreports the box (no network, no fixed address) and the DHCP tab has no network to edit; nothing the box does is wrong

## What happens

`GET /v1/home` lists the networks from `lan` only when it is a list whose entries have a `name`. R-CFG-12 allows `lan` to be one mapping (the
v1 form, the form a one-network box is written in), and R-CFG-62 names a zone by its name, else its link, else `lan0`. The field node's
node.yml has `lan:` as one mapping with `link: lan0` and no name; its DHCP is in dmzd.yml's `zones: {lan0: {dhcp: ...}}`. The page got
`networks: []`, so:

- the node tile said "Networks on 00";
- the Networks tile had its header row and no network, so only the port-forward sentence under the table showed;
- Fixed addresses said 0 and "No network hands out addresses." while Kea served the zone's pool and reservations;
- the Traffic tile, which names zones by another path, showed the zone as LAN0;
- the DHCP tab had no network, and a save of `lan[lan0].dhcp` would have been refused (`not a list`).

The owner also asked for the networks and their traffic to come before the alerts.

## Expected

Every zone of `lan`, in either form, is a network of the page, named as the model names it, with its dhcp section; a save of
`lan[<zone>].dhcp` changes that zone's dhcp.

## Reproduction

A node.yml with `lan: {link: lan0, address: 10.9.0.1/24}` and a dmzd.yml with `links:` naming `lan0` and `zones: {lan0: {dhcp: ...}}`;
`GET /v1/home` answers `"networks": []`.

## Fix and test

`Home` reads `lan` in either form and names each zone by name, link or `lan0`; `valueAt` and `spliceAt` find `lan[<zone>]` the same way
in a mapping or a list (other lists still match by `name`). `TestHome_RAPI26_EveryFormOfLanIsANetwork` (internal/api/home_test.go) covers
the mapping named by its link, the mapping with neither, and the named list: the view has the network, its dhcp has both reservations, a
splice replaces the zone's dhcp and an unknown zone is refused. It fails on the old code with `networks [], want one named lan0`.

The Overview's tiles are reordered (Networks 01, Traffic 02, Alerts 03, CPU 04), the grid placed in style.css at the three widths with
the design system's sheet unchanged; `TestUI_RAPI35_DesignSystemAndBento` checks the new reading order. R-API-35 names the order.

## Follow-up: relayed subnets (same day, on 2.5.10-0.1868)

With the network listed, the table had one row: lan0, its own range and all 13 reservations. The node also serves a subnet behind a
router through a relay (`dhcp.relay_subnets`, R-DHCP-10), where most of the port forwards point, and that subnet had no row. Each relay
subnet is now a row of its own (`lan0 relay via <relay>`, the subnet, its range) and each reservation counts in the subnet that holds its
address (R-DHCP-13). `TestUI_RAPI35_RelaySubnetsAreRowsOfTheNetworks` runs the overview's row builder under node on that shape (one row per
subnet, 1 and 3 fixed of 4) and checks the source where node is missing; it fails on the old code.

## Related decisions

Q-CFG-12 (dhcp in dmzd.yml's zones), Q-WEB-14 (the bento).
