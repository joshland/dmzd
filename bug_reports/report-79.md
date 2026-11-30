# report-79: the `ha` path of the admin overlay is given the peer's `lan` public key

- **Status:** fixed on branch (Q-OVL-1, one overlay key per node; the local bed with `--paths lan,ha` pending, see below)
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

Decided by Q-OVL-1 (owner, 2026-11-30): one overlay key per node for every path. Fixed on the branch:

- **The key** (R-OVL-2): every path's interface reads `/etc/dmz/admin/overlay.key` (public key `overlay.pub`), the node's overlay identity
  (`model.AdminKeyFile`); `admin.peer.public_key` stays one value and goes into every path's peer section, as before. The apply makes the one key
  (`apply.EnsureAdminKeys`, which no longer takes a list), R-APPLY-61 corrects its access, and the doctor checks it in one line `admin.key` naming
  every interface that reads it (R-DOC-10).
- **Existing nodes:** a node that has `/etc/dmz/admin/wgadm-lan.key` and no `overlay.key` adopts it: the apply (or `ha peer setup`'s prepare)
  copies its bytes to `overlay.key` and reports "adopted the lan path's key ...". No key is generated, so the pair linked with `--paths lan` keeps
  its identity and nothing is exchanged again. The old file stays (a rollback to an older rendering still finds it); it can be removed by hand once
  both nodes run the new version (FIELD-OPERATIONS section 11). A networkd that already runs `wgadm-lan` keeps the same key bytes, so nothing changes
  on the wire.
- **`dmzctl ha peer setup`** (R-CLI-84): `--paths lan,ha` is accepted. Each node's prepare sends its one key for every path (the wire's
  `wg_keys` map is kept, one entry per path, the same value); a peer that sends a different key per path (a dmzd from before Q-OVL-1) is refused
  rather than half-linked. The `ha` endpoint is the other node's address on the HA link (each node's `ha.peer`), which must be IPv4, else the run
  is refused naming the node (it was the LAN address for every path before, which would never have worked for `ha`: the overlay's UDP is accepted on
  the HA link only, R-OVL-4).

Tests: TestAdminOverlay_ROVL2_EveryPathUsesTheNodeKey (both netdevs read the node key and carry the peer's key), TestAdminKeys_ROVL2_AdoptsTheLanKey
(the migration: no genkey, the lan key's bytes, the old file kept, a second apply quiet), TestDecide_RCLI84_AcceptsLanAndHa (lan,ha accepted, a
link-local or missing `ha.peer` refused, per-path keys of an older peer refused), TestSection_RCLI84_PrefixPortPathsEndpoints (the section with both
paths validates, the `ha` endpoint is the HA address), TestExchange_RCLI84_SealedToThePinnedPeerOnly (one genkey, the same key for lan and ha),
TestDoctor_RDOC10_NetworkdMustReadTheOverlayKeys. No golden changes: no example has an `admin` section.

Not yet run: `ha peer setup --paths lan,ha` on the local bed (V20 sets up `lan` only) and the migration on the field pair (the first apply after the
upgrade must say "adopted ..." and `wg show wgadm-lan` keep its handshake).

## Related decisions

Q-FEAT-4 (the overlay design), Q-HA-38 (sync over the overlay).
