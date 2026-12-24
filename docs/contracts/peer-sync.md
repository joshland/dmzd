# Contract: configuration and key sync between the HA nodes

**Status:** built (the configuration sync, the key digests and, since 1.28.0, the tunnel-key sync of Q-HA-8; its rig phase is open). Component spec: [../spec/ha.md](../spec/ha.md) R-HA-18, R-HA-21.

## 1. Parties and direction

The two nodes of an HA pair, through each other's API (`dmzd serve`), over the admin overlay. A node reaches its peer with the address, certificate pin and token file of its `admin.peer` section, at `https://[peer overlay address of the first path]:8443`, where the peer's daemon listens on its own overlay address (R-OVL-7). Both sections are written from the HA pairing by `dmzctl ha add` and `dmzctl ha peer setup` (R-OVL-5), never by hand.

| Call (on the peer) | Scope | Purpose |
|---|---|---|
| `GET /v1/sync/shared` | read | the peer's shared sections and their digest |
| `GET /v1/sync/status` | read | compare the shared sections of both nodes: `in_sync`, both digests, `zone_diff`; and (R-API-17, optional fields) `sections` (each shared section's `local` and `peer` digest and `equal`), `pair_protocol`, `peer_pair_protocol`, `dmzd_version`, `peer_dmzd_version`, `skew` (the R-HA-31 refusal, outside the window only). An unreachable or unconfigured peer is an error, as before. Callers: `dmzctl ha peer status`, dmz-mcp's `dmz_sync_status` (R-AI-10) |
| `POST /v1/sync/plan` | plan | plan the shared sections of the caller on the peer's document |
| `POST /v1/sync/apply` | apply | apply them on the peer under the rollback timer and save them at the confirm |
| `POST /v1/sync/push` | apply | on the caller: do the four steps below against its peer; `dmzctl ha sync push` (R-CLI-87) calls it on its own node's root socket |
| `GET /v1/keys/public` | read | SHA-256 of each tunnel's public key, by tunnel name |
| `GET /v1/ha/pair-facts` | read | the salted machine-id hash and the HA interface name (R-SW-40); the doctor compares them with its own; the pair protocol version and dmzd build (R-HA-31); `time`, the node's clock when it answered, epoch seconds with a fraction, omitted by a node of the previous release (R-HA-34: `dmzctl doctor` reads the peer's clock offset from it against the midpoint of its request; an optional field, no version change); `conntrack`, the node's conntrackd counts `{"internal": N, "external": M, "kernel": K}`, omitted when conntrackd does not answer (R-HA-36: `dmzctl ha status` and `dmzctl doctor` compare the flows the standby holds, its external cache or, without one (Q-HA-47 1B), its kernel table less its internal cache, with the active node's internal cache; `kernel` is absent from a release before it; optional, no version change) |
| `GET /v1/keys/tunnels` | peer | **the primary serves the key pairs (private and public) of its site-to-site and road-warrior tunnels**: `{"tunnels": [{name, namespace, private, public}]}`; only an HA node answers; `Cache-Control: no-store` |
| `GET /v1/keys/tokens` | peer | **the primary serves its API tokens of the scopes read, plan, apply and admin** (R-API-23): `{"tokens": [{id, name, scope, hash, created}]}`, sealed to the paired backup like the tunnel keys (context `dmzd/keys/tokens/v1`); hashes only, never a secret; `Cache-Control: no-store`; only an HA node answers |
| `POST /v1/keys/sync` | peer | the receiver (the backup) pulls the primary's keys now; the primary calls this after a confirmed change |
| `POST /v1/node/vip/plan` | peer | **the VIPs from the page** (R-API-30, Q-WEB-16): `{"vip": {...}}`, the caller's new `ha.vip`; the receiver puts it into its own document (its node.yml) and answers its plan |
| `POST /v1/node/vip/apply` | peer | the same, applied under the rollback window `{"vip": {...}, "window_minutes": N}` and saved to node.yml at the confirm; answers `{"pending", "report"}` |

## 2. Transport and authority

HTTPS from node to node with TLS 1.3. The peer's certificate is accepted when it is **issued by the pair CA** (R-API-18, Q-SEC-6: `/etc/dmz/ha/api-ca.crt` on the caller), valid now and names the address dialled (the peer's overlay address of `admin.peer`; R-API-19 puts it in every node certificate), so a renewal on the peer (R-API-20) changes nothing on the caller; **else** when it is the **pinned** leaf (the SHA-256 of `admin.peer.api_cert_sha256`): the fallback for a pair without the CA and for a peer that still serves its self-signed certificate during the upgrade window (R-HA-31). Anything else is refused, naming both reasons; there is no trust on first use (R-API-21). The pin is still written by `ha peer setup`; with the CA it may be stale after a renewal and is not refreshed. The TLS wire is unchanged, so this is not a pair protocol change: a node of the previous build pins, and the new node's certificate (issued by the CA at the next `ha peer setup`) is the pin it is sent then. The caller authenticates with a bearer
token (the file `admin.peer.api_token_file`) of scope `peer` (R-SEC-40), made on the peer that checks it; `peer` can do what `apply` can, and it alone (with `admin`) may fetch key pairs. The file is per node (R-SEC-47). The unix socket needs no token (it is root-only).

## 3. Messages

The **shared sections** are `firewall`, `vpn`, `dns`, `monitor`, `performance` and `time` (`time` from 2.1.80, report-131); no other top-level section is synced. **Versions (report-131):** `GET /v1/sync/shared` and every sync request carry `known`, the sender's list of shared sections; a node without it (before 2.1.80) knows the first five. Only the sections both nodes know are sent, replaced (a section the sender does not know is kept, never removed) and compared; the push result and the status name the others as `peer_unknown`. No other top-level section is synced, so every node-own key (`hostname`, addresses, `ha.role`, `vrid`, the secret, `preempt`, the VIPs) stays as it is. A sync request names the sections to take over
and the call refuses a section that is not shared. `POST /v1/sync/push` takes `{"window_minutes": N}`. The status answer carries `zone_diff`: the zone keys that differ (`dhcp`, `domain`, `dns`, `to_local`, `to_wan`, `ipv6.ra`), each with the zone and the key.

## 4. Semantics

**Push (the caller's side):** started by `dmzctl ha sync push [--window MIN]` on the node that is right, normally the primary (R-CLI-87: it refuses before calling when HA is off, sync is switched off or `admin.peer` is missing, and warns on the BACKUP node, Q-HA-38), or by an API client with an `apply` token. (1) plan the caller's shared sections on the peer; (2) apply them there under the rollback timer; (3) check that the peer's API still answers; (4) confirm. A failure at (2) or (3) rolls the peer back to what it had. The result says what was done and where it stopped.
Applying the same sections twice changes nothing. There is no merge: the pushed sections replace the peer's.

**Compare:** `dmzctl doctor` and the status call compare digests of the shared sections and the zone keys; a difference raises AL-HA-14 (defect) naming the zone and the key. A differing `address` of a zone is not a difference (it is a node-own key).

**Key digests:** each node serves the digests of its tunnels' public keys; the peer compares and raises AL-HA-11 on a difference.

**Sealed to the paired node (Q-HA-13 option B).** When both nodes are paired (this node has `/var/lib/dmz/ha/pair.key` and a pin: `/var/lib/dmz/ha/peer.json` or `ha.peer_key`), `GET /v1/keys/tunnels` answers `{"tunnels": [], "sealed": "<base64>"}`: the key pairs are in the blob, sealed with `internal/ha/seal` (context
`dmzd/keys/tunnels/v1`) from this node's pair key to the pinned peer's public key, whoever asks; the payload is `{"issued": <unix>, "tunnels": [...]}`. The pulling node opens it with its own pair key, requires the sender to be its pinned primary, and refuses a blob older (or newer) than 10 minutes. A paired node that receives the keys in the clear
**refuses them** (a downgrade); a node with no pair key that receives a sealed answer says so (`dmzctl ha pair` first). A pair without node keys uses the plaintext form inside the pinned TLS channel.

**Tunnel keys (Q-HA-8 option C):** the direction is fixed: the **backup** (`ha.role: secondary`) pulls the **primary**'s keys; the primary never pulls (the call is refused). For each tunnel the peer serves: the tunnel must be in this node's own document (the tunnel name, never a path from the peer,
picks `/etc/dmz/wg/<name>/`), both keys must have the WireGuard form (43 base64 characters and `=`); a tunnel with no key here is **written** (private 0600, public 0644, atomic, root) and its namespace is reloaded (`systemctl reload-or-restart dmz-vpn@<ns>`); an equal key is unchanged; a **different** private key
is a **conflict**: nothing is written, the call answers 409 naming the tunnels, and AL-HA-11 raises from the digests. The overlay's own node keys are not part of it. The pull runs when the backup's API starts, on `POST /v1/keys/sync`, and the primary sends that after every confirmed change; while the last pull on record failed, the backup retries after 30 s, doubling up to 10 minutes, until one succeeds (Q-HA-45).

**API tokens (R-API-23, Q-HA-38):** the backup's pull of the tunnel keys also pulls the primary's tokens (`GET /v1/keys/tokens`, sealed and refused like the keys) and makes its replicated tokens (`replicated: true` in the token file) exactly that set; tokens made on the backup and every token of the `peer` and `events` scopes are never touched or sent. `dmzd token create|revoke` on the primary asks its daemon (`POST /v1/keys/notify`, root socket) to tell the backup to pull. A peer that answers 404 on the route (the previous build) is skipped without error.

**The sync switch (Q-HA-12).** A node can be switched off (`dmzctl ha sync off [--reason TEXT]`; the file `/var/lib/dmz/ha-sync-hold.json`: `off`, `reason`, `by`, `since`). A node that is off: answers `POST /v1/sync/plan` and `POST /v1/sync/apply` with **409** `{"error": "sync is switched off on this node since ... by ... (reason); ...", "sync_off": true}`;
refuses its own push and key pull with the same message (not recorded as a failed attempt: the switch is the state); and a push to an off peer fails with the peer's 409. `POST /v1/keys/sync` is also a 409 on an off node. Serving the keys (`GET /v1/keys/tunnels`) is outgoing and stays allowed.

**The sync block (R-HA-57, Q-HA-56).** `sync: {block: [...], reason: TEXT}` in dmzd.yml (schema 2) names categories: a top-level section of
dmzd.yml, `tokens`, `keys`, `zones`, or `all`. The `sync` section is never part of the shared sections. `GET /v1/sync/shared` carries the node's
block as `blocked` and `block_reason` (absent from a node that predates it: no block). A block on either node wins:
- **Push.** `all` on either node stops the push before any plan (an error naming the block; not recorded as a failed attempt). Otherwise a section
  either node blocks is sent **as the receiver has it** (its text from `GET /v1/sync/shared`; blocked `zones` likewise), and the request lists them
  in `skip`. Only unblocked sections are compared; if they are equal nothing is planned. `PushResult.skipped` names what was left out.
- **Receive.** `POST /v1/sync/plan` and `/apply` on a node whose block holds a section (or `zones`) that the request would change answer **409**
  `{"error": "<cats>: blocked by sync.block on this node (reason); ...", "sync_blocked": [cats]}`. A request that carries the receiver's own text
  for it passes, so an older sender that sends everything is refused only when it would change a blocked category.
- **Keys and tokens.** A node that blocks `keys` (or `tokens`) answers `GET /v1/keys/tunnels` (or `/v1/keys/tokens`) with that 409, and does not
  pull them; the other of the two still follows. A pull refused by the peer's block is not a failed attempt.
- **Status and alarms.** `GET /v1/sync/status` gives `blocked` and `peer_blocked`, and per section `blocked`: `here`, `peer` or `both`;
  `in_sync` ignores blocked sections. AL-HA-14 and AL-HA-15 are not raised for a blocked category; AL-HA-32 (info) is raised for a block that has
  stood more than 7 days (first seen: `/var/lib/dmz/ha-sync-block.json`).

**The sync result.** Every push and key sync stores its last result in `/var/lib/dmz/ha-sync.json`, by kind (`push`, `keys`): `at`, `ok`, and on a failure `cause` (`unreachable`, `pin`, `token`, `off`, `version-skew`, `refused`, `rolled-back`, `unknown`), `error` (the clear message: "This node could not ..., ...; nothing was changed; what to do") and the raw `detail`. `dmzctl ha status` and the doctor show it; AL-HA-16 raises on a failure. `GET /v1/status` (read scope) carries the switch and the last results of an HA node in its `ha` block with the role, the VRRP state and the persistent hold (R-API-17, R-HA-59), which dmz-mcp's `dmz_sync_status` reads.

**The VIPs from the page (R-API-30).** `ha.vip` is in each node's own node.yml, which the sync does not carry. When the page changes it, the node the page talks to asks its peer to plan the same `ha.vip` at the review (a peer that cannot be reached, or whose plan fails, refuses the change before anything is applied); at the apply it applies its own document, then calls `/v1/node/vip/apply` with the same window (a failure there rolls this node back at once); at the confirm it confirms the peer first (`POST /v1/confirm` with the peer's pending id) and then itself (a failed peer confirm leaves both to their timers); a rollback rolls the peer back too. The receiver checks the pair protocol window as `/v1/sync/plan` does, and accepts from the peer scope no node key but `ha.vip`.

## 5. Failure behaviour

An unreachable peer is an error naming it; nothing is applied locally by a failed push or a failed key pull (the keys already written stay: each tunnel is atomic). The primary's notice after a change is best effort and silent: the backup also pulls at its start and on request. A certificate that neither the pair CA issued for the peer's address nor matches the pin is a hard error (R-API-21). The rollback timer on the peer covers a push that cuts the peer off. When the peer cannot be reached or no peer is configured, `dmzctl doctor` reports a warning that the zone keys were not compared; it raises no AL-HA-14.

## 6. Versioning

`/v1/`; new shared sections would be added to the list on both nodes together (a node that does not know a section refuses it). The key-digest call returns a map and ignores tunnels it does not know. The two VIP routes are new and optional: a peer that predates them answers 404, and the page's VIP change is refused with that answer (upgrade the peer); nothing else changes, so the pair protocol version stays.

**The pair protocol version and the N/N-1 window (R-HA-31, Q-HA-19).** Each node has a pair protocol version (`pairing.ProtocolVersion`; 1 in 1.34.5). It is sent as the `X-DMZ-Pair` request header on every call a node makes to its peer and as `pair_protocol` (integer) and `dmzd_version` (the build) in the answers of `GET /v1/sync/shared` and `GET /v1/ha/pair-facts`. A node that predates this sends none of them, which reads as protocol 0 and an unknown build.

- **The window:** two nodes may run pair protocol versions that are the same or one apart (the newer node is N, the older N-1). Anything further apart is outside it. A change to this contract that an older node could not follow bumps the version; one that it can follow (a new optional field) does not.
- **Outside the window sync is refused on both sides.** The caller of `POST /v1/sync/push` reads the peer's `pair_protocol` from `GET /v1/sync/shared` and stops before any plan, with an error that begins "pair protocol skew" (recorded as the cause `version-skew`, AL-HA-16). The receiver of `POST /v1/sync/plan` and `/apply` compares the header with its own version and answers **409** `{"error": "pair protocol skew: ...", "pair_skew": true, "pair_protocol": N}`. Coordinated apply (F-10) must use the same check. Serving keys is outgoing and not gated.
- **The drift alarm is held back while the builds differ.** AL-HA-15 is not raised, and the doctor says it is held back, while `dmzd_version` or `pair_protocol` differs between the nodes (the plan hash includes the dmzd version, so a rolling upgrade would raise it at once). It is raised again when the builds agree. AL-HA-16 with the subject `version` is raised as soon as the pair is outside the window.
- **Upgrade order:** the backup first, in maintenance (R-HA-26); then a failover; then the old primary; never both at once. [../HA-SETUP.md](../install/HA-SETUP.md), Upgrading a pair.
- The link-local hello frame (ha-guard contract) does not carry the version: it is signed over its own bytes, and a node of the previous version would reject a frame with an added field.

## 7. Tests

TestTokens_RAPI23_ReplaceKeepsLocalAndFollowsThePeer, TestTokens_RAPI23_BackupPullsThePrimarysTokensSealed, TestTokens_RAPI23_OlderPeerWithoutTheRouteIsNotAnError, TestPushSharedSections, TestPeerClient_RAPI21_PairCAAndNameElseThePin, TestVerifyPeer_RAPI21_CAAndNameElseThePin, TestSyncPush_RCLI87, TestSyncStatus_RAPI17_SectionsAndVersions, TestSyncStatus_RAPI17_UnreachablePeerIsAnError, TestStatus_RAPI17_HABlock, TestSyncStatus_RAI10, TestPushRefusedWithoutThePinnedCertificate, TestSyncRefusesAnUnsharedSection, TestPublicKeyDigests, TestDiagnose_QHA11_ZoneMismatch, TestTunnelKeys_RHA21_BackupAdoptsAndNeverOverwrites, TestTunnelKeys_RHA21_PrivateKeysNeedPeerScope, TestTunnelKeys_RHA21_SyncEndpointReportsAConflict, TestTunnelKeys_QHA13_ServedSealedToThePairedNode, TestTunnelKeys_QHA13_PairedBackupTakesOnlySealedKeysFromThePinnedPrimary, TestTunnelKeys_QHA13_UnpairedBackupExplains, TestSeal_QHA13_RoundTrip, TestCheckWindow_RHA31, TestPush_RHA31_WindowN_NMinus1, TestReceiver_RHA31_RefusesASenderOutsideTheWindow, TestVIP_RAPI30_BothNodesOfThePair; rig N1 (the zone sync and AL-HA-14, skipped until the rig has the admin overlay and a peer token). The listener on the overlay (R-OVL-7): TestOverlayListener_ROVL7_FollowsTheAdminSection, TestOverlayListener_ROVL7_SameCertTokensAudit, TestOverlayListener_ROVL7_FollowsTheAppliedDocument, TestOverlayListener_ROVL7_NoneWithoutAdmin.
