# report-76: `ha add` (the pair conversion) does not handle `routing.bgp`: no reminder for its peers, and router id and neighbor source stay on the address that becomes the VIP

- **Status:** fixed in 2.0.33
- **Found:** 2026-11-29, field planning of the first unit's conversion to a pair (`routing.bgp` with neighbors on the LAN)
- **Area:** HA (conversion, `ha plan` / `ha add` / `ha convert`), routing (BGP)
- **Requirements:** R-CLI-83 (new), R-CLI-78, R-CLI-81, R-RTG-5, R-RTG-8
- **Severity:** medium. The converted pair validates, but both nodes carry the same BGP router id and the same session source (the shared VIP), so
  the standby's sessions cannot work and a peer sees two speakers with one router id; and nothing tells the admin that the peers must change.

## What happens

1. The to-do that `ha add` and `ha plan` print about routing peers ("on your BGP/OSPF peers: add the second node's own address ... as a neighbor")
   comes only from the old `bird:` block. A box whose BGP is `routing.bgp` (schema 2, no `bird:` block) gets no to-do at all, although under HA both
   nodes speak BGP (R-RTG-8) and each peer must now have both nodes' own addresses as neighbors. Where the to-do is printed, it names only the second
   node's address and does not say that the old address, the one the peers have today, is now the shared VIP.
2. `routing.router_id` (and `bird.router_id`, which must equal it) and a neighbor's `source` given as an address are copied into both nodes'
   documents unchanged. When they name the standalone address that becomes shared (the first LAN's address, a further zone's address, the static WAN
   address of a VIP pair), both nodes get the VIP as router id and as session source.

## Expected

As report-68 did for `api.listen`: an address that becomes shared is not a node's own, so each node's document gets its own address in the same
place (router id; neighbor `source`). The pair documentation already shows this form (docs/admin/FIELD-OPERATIONS.md 4b: `router_id: 10.30.0.2   #
this node's own address`, "the router peers with both nodes' own addresses (not the VIP)"). A note says what moved. The to-do fires for
`routing.bgp` as well as for `bird:`, names both nodes' own addresses toward each peer and says that the old address is now the VIP.

## Reproduction

A schema 2 standalone document with `routing: {router_id: <lan address>, bgp: {enabled: true, asn: 65001, neighbors: [{name: core, address: <a LAN
host>, asn: 65100, source: <lan address>}]}}`; `sudo dmzctl ha plan`: section 4 says "Nothing found", and both documents keep `<lan address>`.

## Where in the code

`internal/ctl/haadd/add.go`, `todoLines` (only `m.Bird`); `internal/ctl/ha/convert.go`, `Convert`, the per-node `build` (R-CLI-82's map of shared
addresses is used for `api.listen` only).

## Fix and test

`build` adds the static WAN address of a VIP pair to R-CLI-82's map of shared addresses and moves `routing.router_id`, `bird.router_id` and every
neighbor `source` given as an address that is in the map to the node's own address, with a note per key (a moved `bird.router_id` also says to
change the operator's own BIRD file). `todoLines` prints a to-do per `routing.bgp` neighbor with both nodes' session addresses toward it (its
`source`, else the address of the zone or WAN it arrives on) and the old address that is now the VIP; the `bird:` block's to-do names both own LAN
addresses and the VIP. Spec: R-CLI-83 (new), R-CLI-78's to-do sentence. Tests: TestConvert_RCLI83_RouterIDAndSourceMoveToTheOwnAddress,
TestPlan_RCLI83_BGPPeersTodo (both fail on 2.0.32).

## Related decisions

Q-HA-32, Q-HA-33, Q-RTG-1 (H2: both nodes speak BGP); report-68 (the precedent).
