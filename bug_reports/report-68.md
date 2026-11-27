# report-68: `ha plan` / `ha add` / `ha convert` leave `api.listen` on the address that becomes the shared VIP

- **Status:** fixed in 2.0.16
- **Found:** 2026-11-26, field unit, `sudo dmzctl ha plan`
- **Area:** HA (conversion), API
- **Requirements:** R-CLI-82 (new), R-API-8, R-API-14, R-CLI-66
- **Severity:** medium (the plan of a box with `api.listen` stops at a blocker; `ha add` and `ha convert` refuse)

## What happens

The conversion makes the LAN address the shared VIP and gives each node an own address. `api.listen` keeps the old address, which is now the VIP, and the
converted document fails validation: `api.listen: <addr> is not an address of a LAN in this document; the API listens on a LAN address only (R-API-8)`.
`ha plan` shows it as its only blocker.

## Expected

The API listens on each node's own LAN address (a VIP moves between nodes, R-API-8): the primary's document gets its own address, the secondary's its
own, with the same port; the notes say where each API now is, so Prometheus and dmz-mcp are pointed at both.

## Reproduction

A schema 2 standalone document with `api: {listen: '<lan address>:8443'}`; `sudo dmzctl ha plan`.

## Where in the code

`internal/ctl/ha/convert.go`, `Convert`, the per-node `build`.

## Fix and test

`build` maps every address that becomes shared (the LAN's, the LAN IPv6 gateway, each further zone's) to the node's own address and rewrites
`api.listen` when it names one; a note gives both listeners. Test: TestConvert_RCLI82_APIListenMovesToTheOwnAddress.

## Related decisions

Q-API-3, Q-HA-32, Q-HA-33.
