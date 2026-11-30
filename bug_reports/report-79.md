# report-79: the `ha` path of the admin overlay is given the peer's `lan` public key

- **Status:** open (fix decided: Q-OVL-1, one overlay key per node)
- **Found:** 2026-11-29, while building `dmzctl ha peer setup` (2.0.36), on the local bed
- **Area:** admin overlay (`admin:`, `internal/render/admin.go`), `dmzctl ha peer setup` (`internal/ctl/hapeer`)
- **Requirements:** R-OVL-1, R-OVL-2, R-CLI-84
- **Severity:** low today (nothing builds the `ha` path; `ha peer setup` refuses it), medium once a pair uses it: the `ha` path never completes a handshake and nothing says why.

## What happens

Each path of the admin overlay has its own WireGuard private key (`/etc/dmz/admin/<iface>.key`, R-OVL-2: `wgadm-lan`, `wgadm-ha`), so each has its own
public key. `admin.peer` has one `public_key` (R-OVL-1), and the renderer writes that one key into the `[WireGuardPeer]` of every path. With
`paths: [lan, ha]` and `admin.peer.public_key` set to the peer's `wgadm-lan` key, `wgadm-ha` is configured with the wrong peer key: its handshake
never completes, and `validate`, the apply and the doctor say nothing.

`dmzctl ha peer setup` (2.0.36) therefore refuses `--paths lan,ha` with "only lan for now: admin.peer.public_key is one key, but each path has its
own key, so the ha path would get the wrong peer key". A hand-written document can still ask for both paths.

## Expected

Each path's `[WireGuardPeer]` carries the peer's public key for that same path, and `ha peer setup` can set up `--paths lan,ha`.

## Reproduction

A paired schema 2 document with

    admin:
      enabled: true
      paths: [lan, ha]
      peer:
        public_key: <the peer's wgadm-lan public key>
        endpoints: {lan: <peer LAN address>, ha: <peer ha0 address>}

Render: `06-dmz-wgadm-ha.netdev` has `PublicKey=` the `lan` key. On a pair, `wg show wgadm-ha` shows no handshake. `sudo dmzctl ha peer setup
--paths lan,ha` refuses.

## Where in the code

`internal/render/admin.go` (the loop over `m.Admin.Paths`, about line 107) passes `m.Admin.PeerKey` to `adminNetdev` for every path;
`internal/model/admin.go` reads a single `peer.public_key` (line 64). `internal/ctl/hapeer/link.go` `decide` (about line 367) holds the refusal,
and `sectionPlan` (about line 451) writes only `WGKeys[paths[0]]`.

## Fix and test

Decided by Q-OVL-1 (owner, 2026-11-30): one overlay key per node for all paths, the second way below. The two ways considered:

- **One key per path in `admin.peer`** (a schema addition: e.g. `public_keys: {lan: ..., ha: ...}`, `public_key` kept as the `lan` key), R-OVL-1
  and R-OVL-2 changed, the renderer picks the key of each path, `ha peer setup` writes both from the `WGKeys` the peer already sends.
- **One overlay key per node for all paths** (both interfaces read the same private key file; WireGuard allows it on different ports), no schema
  change; R-OVL-2 changed.

Either way: a test that renders `paths: [lan, ha]` and checks each netdev's peer key (`TestAdminOverlay_ROVL2_EachPathHasItsPeersKey`), the
refusal in `decide` removed, and `ha peer setup --paths lan,ha` on the local bed (V20).

## Related decisions

Q-FEAT-4 (the overlay design), Q-HA-38 (sync over the overlay).
