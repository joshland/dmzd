# Contract: the link-local heartbeat, the pair pin, and the lease (planned)

**Status:** the link-local hello and heartbeat and the pin are **built** (Q-HA-9, Q-HA-10; R-SW-36, R-SW-38). The lease renewals and grants and the witness protocol are **planned, not built**
(Q-LEASE-1 to Q-LEASE-6; R-SW-23 to R-SW-33): `internal/lease` and `internal/witness` are empty packages and `cmd/dmzd-witness` is a stub that exits 2. Component spec:
[../spec/shared-wan-lease.md](../spec/shared-wan-lease.md). Code: `internal/ha/ll` (frames, paths, sockets, discovery), `internal/ha/pairing` (keys, pin, code), `internal/haguardd/ll.go` (the
guard's paths), `internal/ctl/ha/pair.go` (`dmzctl ha pair`).

## 1. Parties and direction

| Message | From | To |
|---|---|---|
| hello (`kind: hello`) | a node's guard, or `dmzctl ha pair` | the all-nodes group `ff02::1` of one interface while the peer is unknown; the peer's link-local address every fifth tick, and every tick while a pinned peer's key is not seen; and as the reply-trigger of discovery |
| heartbeat (`kind: hb`) | a node's guard | the peer's link-local address on the same interface, once a valid frame told the sender that address; also at once in answer to a valid hello |
| (planned) lease renewal | the active node | the grantor: the standby, or the witness when one is configured; on every heartbeat path |
| (planned) lease grant | the grantor | the active node, on the path the renewal came on |

Both nodes send and receive on every path: the heartbeat is symmetric, and each node keeps its own verdict per path.

## 2. Transport and authority

- **UDP over IPv6 link-local**, port **7946**, per interface (the HA interface and each `ha.link.heartbeat_interfaces` entry). Each path has two sockets: one bound to the interface's own
  `fe80::` address (sends, receives unicast) and one bound to `ff02::1%<if>` (receives hellos); both with `SO_REUSEADDR`. Before binding, the node waits until its link-local address is no
  longer tentative (DAD; bounded at 10 s, then retried every 2 s). The firewall accepts the port on those interfaces only from `fe80::/10` to `fe80::/10` or `ff02::1`, plus ND.
- **Authority:** every frame carries an HMAC with the pair's **sync key** (`ha.sync_key_file`, the guard's channel key, at least 32 bytes); a frame without a valid MAC is dropped and its source is
  never remembered, so the multicast hello is discovery, not authentication. The hello also advertises the sender's **pair public key**; only a peer whose key equals the **pin** may carry
  key-bearing state (the overlay).
- **The pin** is local: `/var/lib/dmz/ha/peer.json` (0600), written by `dmzctl ha pair` after the admin confirmed the code on both consoles, or pre-seeded by `ha.peer_key` in gateway.yml, which wins.
  This node's key: `/var/lib/dmz/ha/pair.key` (0600, base64 X25519 private key).
- **Planned lease:** signed UDP datagrams with the same key and the replay rules of the sync channel ([ha-guard](ha-guard.md) 3.1), on every heartbeat path (Q-LEASE-3); HTTP stays for the lease
  copy and takeback. The witness speaks the same protocol whether it runs as `dmzd-witness` or inside a dmzd (Q-LEASE-2). Nothing of this exists yet.

## 3. Messages

**Frame** (one JSON object per datagram; the field order is the signing order):

```json
{"v": 1, "kind": "hello", "node": "gw-a", "pair": "10", "if": "ens20", "boot": 1234567890123, "seq": 7, "ts": 1794000000, "pub": "<base64 X25519 public key>", "sig": "<hex>"}
```

| Field | Type | Meaning |
|---|---|---|
| `v` | int | frame version, `1`; any other is dropped |
| `kind` | string | `hello` or `hb`; any other is dropped |
| `node` | string | the sender's hostname |
| `pair` | string | the pair's `ha.vrid` (decimal) |
| `if` | string | the interface name the frame was sent on (the pair uses the same names on both nodes) |
| `boot` | uint64 | random per guard start (in `dmzctl ha pair`: the start time in nanoseconds; `Announce` uses `boot + 1`) |
| `seq` | uint64 | strictly increasing per sender and boot, from 1 |
| `ts` | int64 | epoch seconds at sending |
| `pub` | string, hello only, omitted when empty | the sender's pair public key (base64, 32 bytes); a heartbeat never carries it |
| `sig` | string | lower-case hex HMAC-SHA256 |

**Signature:** `sig = HMAC-SHA256(sync key, "LL1" "\n" "/ll/<pair>/<if>" "\n" <ts> "\n" hex(SHA-256(<the frame's JSON with "sig": "">)))`, i.e. the sync channel's request signature with method
`LL1` and path `/ll/<pair>/<if>`. The JSON is the frame as Go's `encoding/json` emits the struct (field order above, no spaces).

**The pin file** (`peer.json`, JSON, indented): `{"peer": "<key>", "at": <epoch>, "source": "confirmed" | "config", "code": "123 456", "prev": "<replaced key>", "local": "<this node's key>", "ll":
"fe80::..."}` (`code`, `prev`, `local`, `ll` omitted when empty). A file that does not parse or whose `peer` is not a 32-byte base64 key counts as no pin.

**The code** shown by `dmzctl ha pair`: the two public keys in sorted order, `SHA-256("dmzd-ha-pair-code\n" + k1 + "\n" + k2)`, the first four bytes big-endian modulo 1000000, printed `"%03d %03d"`.
A **fingerprint** is `SHA256:` and the unpadded base64 of the key's SHA-256.

**Planned lease messages** (R-SW-24, R-SW-25, R-SW-29; not designed in detail): a renewal names the holder and is sent every `R` (200 ms); a grant answers it with the duration `L` (1 s) and,
from a witness, a monotonically increasing epoch; shaped so that a majority of several witnesses could be added later (Q-LEASE-5), though one witness per pair is the decision. No field names
exist yet; this file gets them with the code.

## 4. Semantics

**Receiving a frame on a path** (in this order): decode and verify (malformed, other version, unknown kind or bad MAC: dropped and counted, reason kept); `pair` or `if` different from the
path's: dropped (`pair or interface mismatch`, a miswired path); `node` equal to this node: ignored, not counted (the own hello looped back); a hello on a pinned path whose `pub` differs
from the pin (or is missing): dropped, the path is marked `mismatch` and the `SECURITY:` line is logged ([ha-guard](ha-guard.md) 3.8); `|now - ts| > 10 s`: dropped (`stale timestamp`); from the
known peer node with the same `boot` and `seq` not greater than the last: dropped (`replayed sequence`); with a new `boot` but a `ts` older than the last accepted: dropped (`replayed boot`).
Otherwise accepted: the sender's address becomes the peer's address, a hello records the advertised key (and clears `mismatch`), a heartbeat records the time it was heard, and a hello is
answered at once with a heartbeat.

**Verdict of a path:** `up` while the last accepted heartbeat is at most 3 intervals (3 s) old and the path is not `mismatch`; otherwise down with a reason (`no heartbeat yet (last drop: ...)`,
`no heartbeat for <duration>`, `peer key does not match the pin`, or the socket's error). The guard takes the verdicts each tick; any path up counts the peer as alive (spec 11.4 class
`link_down` at least). A path is a liveness signal only: nothing in a frame changes the guard's phase directly.

**Key states:** `unpinned` (no pin), `silent` (pinned, no key seen yet), `pinned` (the advertised key equals the pin), `mismatch`. Only `pinned` allows key-bearing state; the heartbeat works in every
state but `mismatch`.

**Idempotency and loss:** frames are not acknowledged and not retried; a lost frame is the next second's frame. Duplicates are refused by `seq`.

## 5. Failure behaviour

| Failure | What happens |
|---|---|
| no link-local address yet, or still tentative | the path reports the reason and is down; the open is retried every 2 s |
| a send fails (the peer's address gone, link down) | ignored; the verdict goes down by itself after 3 s |
| the receive queue is full (a flood) | further datagrams are dropped, not queued |
| the peer restarts (new `boot`) | accepted when its `ts` is newer than the last accepted; it relearns this node's key from the unicast hello within 5 ticks |
| the peer's key changes (new NIC, re-install) | every hello is refused and logged with `SECURITY:`; the path is `mismatch` and not up; repair is a re-pair (`dmzctl ha pair`) or `ha.peer_key`, an admin decision |
| two nodes with the same machine-id | their stable-privacy link-local addresses collide and DAD fails; `dmzctl bootstrap --join` refuses such a pair (R-SW-40) |
| `dmzctl ha pair` while the guard runs | the pair socket is the heartbeat's port: stop the guard while pairing (`dmzctl bootstrap` does) |

## 6. Versioning

The frame has a version (`v`, now 1); a receiver drops any other version, so a change of the frame is a new version that both nodes must speak (upgrade both, or carry both versions for a release).
New optional fields would be covered by the MAC and ignored by an older reader only if the version stays; the rule here is: a new field is a new version. The pin file is read leniently (unknown
fields ignored). The lease messages will be added as new `kind` values or a new version when they are built.

## 7. Tests

TestFrame_QHA9_RoundTripAndMAC, TestHandle_RSW24_UnsignedNeverDiscovers, TestHandle_QHA9_Replay, TestVerdict_RSW24_Transitions, TestDiscovery_QHA9_HelloThenHeartbeats, TestSockets_QHA9_VethPair,
TestLinkLocalFrom_QHA9_Tentative, TestHello_QHA10_AdvertisesPairKeyUnderTheMAC, TestPath_QHA10_PinGatesKeyBearingState, TestPath_QHA10_MismatchPathIsNotUp, TestPath_QHA10_RestartedPeerRelearnsTheKey,
TestDiscover_QHA10_FindsThePeerKey, TestCode_QHA10_BothSidesDeriveTheSameCode, TestKeys_QHA10_PublicDerivationAndFingerprint, TestCheck_QHA10_PinStates, TestStore_QHA10_KeyAndPinFiles0600,
TestLL_QHA9_RSW24_PathsReportedSeparatelyAndCountAsAlive, TestLLPaths_QHA9_ReloadAddsAndRemovesPaths, TestLLHeartbeatPort_QHA9_EqualsLibraryDefault; rig L1 to L6. The lease and the witness have no
tests (R-SW-32).
