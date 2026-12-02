# Contract: the link-local heartbeat, the pair pin, and the lease (planned)

**Status:** the link-local hello and heartbeat and the pin are **built** (Q-HA-9, Q-HA-10; R-SW-36, R-SW-38). The witness protocol (section 8) is **built** as a server and a client library (`internal/witness`, `cmd/dmzd-witness`; R-SW-29, built, gap: the guard does not use it yet). The node-to-node lease renewals and grants
are **planned, not built** (Q-LEASE-1 to Q-LEASE-6, Q-LEASE-8; R-SW-24, R-SW-27). Component spec:
[../spec/shared-wan-lease.md](../spec/shared-wan-lease.md). Code: `internal/ha/ll` (frames, paths, sockets, discovery), `internal/ha/pairing` (keys, pin, code), `internal/haguardd/ll.go` (the
guard's paths), `internal/ctl/ha/pair.go` (`dmzctl ha pair`).

## 1. Parties and direction

| Message | From | To |
|---|---|---|
| hello (`kind: hello`) | a node's guard, or `dmzctl ha pair` | the all-nodes group `ff02::1` of one interface while the peer is unknown; the peer's link-local address every fifth tick, and every tick while a pinned peer's key is not seen; and as the reply-trigger of discovery |
| pair commit (`kind: pc`) | `dmzctl ha pair` | the peer's link-local address once known, else `ff02::1`; every tick of the exchange, and while the node waits for its admin to confirm |
| pair reveal (`kind: pr`) | `dmzctl ha pair`, **only after** the peer's commit was received | as the commit |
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
  key-bearing state (the overlay). A pair commit and reveal are signed the same way and add the commitment and the reveal of the pairing exchange (section 3.1).
- **The pin** is local: `/var/lib/dmz/ha/peer.json` (0600), written by `dmzctl ha pair` after the admin confirmed the code on both consoles, or pre-seeded by `ha.peer_key` in gateway.yml, which wins.
  This node's key: `/var/lib/dmz/ha/pair.key` (0600, base64 X25519 private key).
- **Planned lease:** signed UDP datagrams with the same key and the replay rules of the sync channel ([ha-guard](ha-guard.md) 3.1), on every heartbeat path (Q-LEASE-3); HTTP stays for the lease
  copy and takeback. The witness speaks the same protocol whether it runs as `dmzd-witness` or inside a dmzd (Q-LEASE-2); it is section 8. The node-to-node lease does not exist yet.

## 3. Messages

**Frame** (one JSON object per datagram; the field order is the signing order):

```json
{"v": 1, "kind": "hello", "node": "gw-a", "pair": "10", "if": "ens20", "boot": 1234567890123, "seq": 7, "ts": 1794000000, "pub": "<base64 X25519 public key>", "sig": "<hex>"}
```

| Field | Type | Meaning |
|---|---|---|
| `v` | int | frame version, `1`; any other is dropped |
| `kind` | string | `hello`, `hb`, `pc` or `pr`; any other is dropped |
| `node` | string | the sender's hostname |
| `pair` | string | the pair's `ha.vrid` (decimal) |
| `if` | string | the interface name the frame was sent on (the pair uses the same names on both nodes) |
| `boot` | uint64 | random per guard start (in `dmzctl ha pair`: the start time in nanoseconds; `Announce` uses `boot + 1`) |
| `seq` | uint64 | strictly increasing per sender and boot, from 1 |
| `ts` | int64 | epoch seconds at sending |
| `pub` | string, hello only, omitted when empty | the sender's pair public key (base64, 32 bytes); a heartbeat never carries it |
| `pv` | int, `pc` and `pr` only, omitted when 0 | the pairing protocol version, `2`; a `pc` or `pr` with any other value is dropped (`unsupported pairing version <n>`) |
| `com` | string, `pc` only, omitted when empty | the commitment: 64 lower-case hex digits |
| `nonce` | string, `pr` only, omitted when empty | the nonce: 64 lower-case hex digits (32 bytes) |
| `sig` | string | lower-case hex HMAC-SHA256 |

A `pr` carries the sender's public key in `pub` (base64) and the nonce in `nonce`. The new fields come after `pub` and before `sig`; they are omitted when empty, so a hello and a heartbeat are byte for
byte what a node of the earlier release signs, and the heartbeat keeps working while one node of a pair is upgraded. An older node drops `pc` and `pr` as an unknown kind.

**Signature:** `sig = HMAC-SHA256(sync key, "LL1" "\n" "/ll/<pair>/<if>" "\n" <ts> "\n" hex(SHA-256(<the frame's JSON with "sig": "">)))`, i.e. the sync channel's request signature with method
`LL1` and path `/ll/<pair>/<if>`. The JSON is the frame as Go's `encoding/json` emits the struct (field order above, no spaces).

**The pin file** (`peer.json`, JSON, indented): `{"peer": "<key>", "at": <epoch>, "source": "confirmed" | "config", "code": "123 456", "prev": "<replaced key>", "local": "<this node's key>", "ll":
"fe80::..."}` (`code`, `prev`, `local`, `ll` omitted when empty). A file that does not parse or whose `peer` is not a 32-byte base64 key counts as no pin.

**The pairing exchange** (pairing protocol version **2**; Q-HA-20, R-SW-38; version 1 was a key in the hello and a code over the two keys alone). `dmzctl ha pair` on each node:

1. makes a fresh random **nonce** (32 bytes, `crypto/rand`, never stored) and the **commitment** `C = hex(SHA-256("dmzd-ha-pair-commit\n" + pub + "\n" + hex(nonce)))`, `pub` being the node's
   base64 public key and `hex` lower case;
2. sends hellos and `pc` frames carrying `C`, every tick, until the end;
3. holds the first commitment it receives from the peer, and **only then** starts sending `pr` frames (its `pub` and `nonce`); it never sends a reveal before it holds the peer's commitment;
4. accepts the peer's `pr` only if `SHA-256(...)` of the revealed `pub` and `nonce` equals the held commitment (constant-time compare); the exchange then ends with the peer's share;
5. computes the **code** over both shares: the two `pub + "\n" + hex(nonce)` strings in sorted (byte) order, `SHA-256("dmzd-ha-pair-code-2\n" + s1 + "\n" + s2)`, the first four bytes
   big-endian modulo 1000000, printed `"%03d %03d"`;
6. keeps sending hellos, `pc` and `pr` while the admin compares, so the peer can finish, and stores the peer's revealed key as the pin on a yes.

Why it holds: an attacker between the two nodes must send its commitment before it sees an honest nonce (the honest node reveals only after it holds the attacker's commitment, and its own
commitment hides the nonce), so the attacker's key and nonce are fixed before the code is determined; the code then equals the one on the other console with probability 10^-6 per attempt,
instead of 1 after about 2^20 offline guesses (version 1).

**Test vector** (verified with an independent computation, Python `hashlib`; the code reproduces it in `TestCommit_RSW38_ContractVectors`). Node A: `pub` = base64 of bytes `00 01 ... 1f`
(`AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=`), nonce byte *i* = `0xa0 + (i mod 16)` (`a0a1...afa0a1...af`). Node B: `pub` = base64 of bytes `20 21 ... 3f`
(`ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=`), nonce byte *i* = `0xb0 + (i mod 16)`.

| | value |
|---|---|
| commitment A | `86bae5259e5568d23f885d257f9afda77cd1361532481789ea00c5126e089014` |
| commitment B | `de401ebf09a7d9c229b16bbce87521dbf20dc0a7f9c5217939659913abe48e73` |
| code (both sides) | `497 419` |

A **fingerprint** is `SHA256:` and the unpadded base64 of the key's SHA-256.

**Planned lease messages** (R-SW-24, R-SW-25, R-SW-29; not designed in detail): a renewal names the holder and is sent every `R` (200 ms); a grant answers it with the duration `L` (1 s) and,
from a witness, a monotonically increasing epoch; shaped so that a majority of several witnesses could be added later (Q-LEASE-5), though one witness per pair is the decision. No field names
exist yet; this file gets them with the code.

## 4. Semantics

**Receiving a frame on a path** (in this order): decode and verify (malformed, other version, unknown kind or bad MAC: dropped and counted, reason kept); `pair` or `if` different from the
path's: dropped (`pair or interface mismatch`, a miswired path); `node` equal to this node: ignored, not counted (the own hello looped back); a hello on a pinned path whose `pub` differs
from the pin (or is missing): dropped, the path is marked `mismatch` and the `SECURITY:` line is logged ([ha-guard](ha-guard.md) 3.8); `|now - ts| > 10 s`: dropped (`stale timestamp`); from the
known peer node with the same `boot` and `seq` not greater than the last: dropped (`replayed sequence`); with a new `boot` but a `ts` older than the last accepted: dropped (`replayed boot`).
**Clock reading** (R-HA-34): after the MAC, pair/interface, own-node and pin checks, every frame also yields an offset sample `ts + 0.5 - now` (the peer's clock minus this node's, seconds; the half second is the truncation bias of a whole-second `ts`) if its `seq` is newer than the last sample of that `boot` (or it has a new `boot` and a `ts` not older than the last sample's): this holds also for a frame dropped as `stale timestamp`, so a peer beyond the window is measured. The reading has its own replay memory and never changes `peerSeq`, `peerTS`, `lastSeen` or the verdict; it is smoothed per path and judged by `internal/ha/drift` (2 s raises AL-HA-31, below 1 s clears; the guard keeps the alarm, [ha-guard](ha-guard.md) 3.3). Otherwise accepted: the sender's address becomes the peer's address, a hello records the advertised key (and clears `mismatch`), a heartbeat records the time it was heard, and a hello is
answered at once with a heartbeat.

**Verdict of a path:** `up` while the last accepted heartbeat is at most 3 intervals (3 s) old and the path is not `mismatch`; otherwise down with a reason (`no heartbeat yet (last drop: ...)`,
`no heartbeat for <duration>`, `peer key does not match the pin`, or the socket's error). The guard takes the verdicts each tick; any path up counts the peer as alive (spec 11.4 class
`link_down` at least). A path is a liveness signal only: nothing in a frame changes the guard's phase directly.

**Key states:** `unpinned` (no pin), `silent` (pinned, no key seen yet), `pinned` (the advertised key equals the pin), `mismatch`. Only `pinned` allows key-bearing state; the heartbeat works in every
state but `mismatch`.

**The pairing frames** pass the same checks as any frame (the `pair`/`if` match, own-node ignore, the timestamp window, the sequence and boot rules, so a replayed `pc` or `pr` is dropped). Then: a `pc`
whose `com` is not 64 lower-case hex digits is dropped (`malformed commitment`); the first valid `pc` is held, an equal repeat is accepted, a different one ends the exchange with an error
(`a second, different commitment`); a `pr` before any `pc`, or one that does not open the held commitment, is dropped and ends the exchange with an error (`before it committed`, `do not match its
commitment`); a `pr` whose `pub` differs from the key in the peer's hello ends it too. None of the pairing frames changes the heartbeat verdict.

**Idempotency and loss:** frames are not acknowledged and not retried; a lost frame is the next second's frame. Duplicates are refused by `seq`.

## 5. Failure behaviour

| Failure | What happens |
|---|---|
| no link-local address yet, or still tentative | the path reports the reason and is down; the open is retried every 2 s |
| a send fails (the peer's address gone, link down) | ignored; the verdict goes down by itself after 3 s |
| the receive queue is full (a flood) | further datagrams are dropped, not queued |
| the peer restarts (new `boot`) | accepted when its `ts` is newer than the last accepted; it relearns this node's key from the unicast hello within 5 ticks |
| the peer's key changes (new NIC, re-install) | every hello is refused and logged with `SECURITY:`; the path is `mismatch` and not up; repair is a re-pair (`dmzctl ha pair`) or `ha.peer_key`, an admin decision |
| the peer's reveal does not open its commitment, it changes its commitment, or it reveals first | `dmzctl ha pair` fails at once with the reason; nothing is pinned; the attempt is the evidence of a party choosing keys on the link |
| the peer runs pairing protocol 1 (a key in the hello, no commitment) | after `--timeout`: `the peer advertises a key but does not commit to it: it runs pairing protocol 1 ... the two cannot pair`; there is no fallback, upgrade the peer (Q-HA-20) |
| the peer commits and never reveals (its `ha pair` ended) | after `--timeout`: `the peer committed but never revealed its key` |
| a node restarts `dmzctl ha pair` while the other waits | the other sees a second, different commitment and fails; run both again |
| two nodes with the same machine-id | their stable-privacy link-local addresses collide and DAD fails; `dmzctl bootstrap --join` refuses such a pair (R-SW-40) |
| `dmzctl ha pair` while the guard runs | the pair socket is the heartbeat's port: stop the guard while pairing (`dmzctl bootstrap` does) |

## 6. Versioning

**Pairing protocol: version 2** (Q-HA-20). Version 1 sent the key in the hello only and derived the code from the two keys; it is gone, and a version 1 node cannot pair with a version 2 node (pairing is
rare and an admin step; no compatibility fallback). A pin made by version 1 stays valid: the pin file is unchanged, only a new pairing or re-pairing needs both nodes at version 2. Q-HA-19's window
for the sync and heartbeat protocols does not cover pairing: both nodes must be on a release with version 2 to pair.

The frame has a version (`v`, now 1); a receiver drops any other version, so a change of the frame is a new version that both nodes must speak (upgrade both, or carry both versions for a release).
As built, optional fields (`pub`, `pv`, `nonce` and the kinds that came with the pairing) were added without changing `v`: they come after `pub` and before `sig`, are omitted when empty and so leave a hello and a heartbeat byte for byte as before, and a frame kind or field an older reader does not know is dropped by it. The rule for a change that alters what existing frames mean or how they are signed: it is a new `v`. The pin file is read leniently (unknown
fields ignored). **Clock drift (R-HA-34) changes no frame:** the offset is read from the `ts` every frame already carries. A new optional field would sit inside the signed JSON, which an N-1 node re-marshals without it, so every new heartbeat would fail its MAC there; the pair of N and N-1 therefore measures the same way from both sides with `v` 1 and the pairing protocol unchanged. The lease messages will be added as new `kind` values or a new version when they are built.

## 7. Tests

TestFrame_QHA9_RoundTripAndMAC, TestHandle_RSW24_UnsignedNeverDiscovers, TestHandle_QHA9_Replay, TestVerdict_RSW24_Transitions, TestDiscovery_QHA9_HelloThenHeartbeats, TestSockets_QHA9_VethPair,
TestLinkLocalFrom_QHA9_Tentative, TestHello_QHA10_AdvertisesPairKeyUnderTheMAC, TestPath_QHA10_PinGatesKeyBearingState, TestPath_QHA10_MismatchPathIsNotUp, TestPath_QHA10_RestartedPeerRelearnsTheKey,
TestDiscover_RSW38_CommitThenRevealFindsThePeerKey, TestDiscover_RSW38_RefusalsAndTheCommitmentBinds, TestHandle_RSW38_RevealBeforeCommitIsRefused, TestDecode_RSW38_PairingVersion,
TestHandle_RSW38_ReplayedPairingFramesAreDropped, TestCommit_RSW38_ContractVectors, TestCode_RSW38_BothSidesDeriveTheSameCode, TestCode_RSW38_LabelsAreDomainSeparated,
TestVerifyReveal_RSW38_TheCommitmentBinds, TestCode_RSW38_GrindingCannotChooseTheCode, TestPair_RSW38_AttackerAndOldPeerAreRefused, TestKeys_QHA10_PublicDerivationAndFingerprint, TestCheck_QHA10_PinStates, TestStore_QHA10_KeyAndPinFiles0600,
TestLL_QHA9_RSW24_PathsReportedSeparatelyAndCountAsAlive, TestPath_RHA34_FramesMeasureThePeersClock, TestPath_RHA34_PeerBeyondTheReplayWindowIsStillMeasured, TestPath_RHA34_ReplayedFramesAreNoReading, TestLLPaths_QHA9_ReloadAddsAndRemovesPaths, TestLLHeartbeatPort_QHA9_EqualsLibraryDefault; rig L1 to L6. The lease and the witness have no
tests (R-SW-32).

## 8. The witness protocol (R-SW-29)

Built in `internal/witness` (frames, server, client) and `internal/lease` (the grant table, `Witness`; the node's verdicts, `Node`). Plan and reasons: [WITNESS-PLAN](../dev/WITNESS-PLAN.md).

| Message | From | To |
|---|---|---|
| request (`kind: req`, `op` acquire, renew, release or probe) | a node's guard | the witness, UDP port **7947** (IPv4 or IPv6; a path that does not use the WAN) |
| answer (`kind` grant, refuse or info) | the witness | the requester's source address |

**Authority.** HMAC-SHA256 with the pair's sync key, `ha.SignFrame(key, "WL1", "/wl/<pair>", body, ts)`: the method and path differ from the link-local heartbeat (`LL1`), so a frame of one family never verifies as the other. The
witness serves one pair (Q-LEASE-5) and drops a frame of another `pair`. A frame with a bad MAC gets no answer.

**Frame** (one JSON object per datagram, at most 1024 bytes; the field order is the signing order; empty optional fields are left out):
`v`, `kind`, `op` (request), `node` (the sender of a request; the requester in an answer; 1 to 64 characters), `wit` (the witness's name), `pair`, `boot`, `seq`, `rboot`, `rseq` (an answer echoes the request's), `ts` (epoch seconds),
`epoch` (a request: the epoch the node believes it holds; an answer: the current epoch), `holder`, `l_ms`, `left_ms` (the promise remaining), `reason`, `sig`.

**Replay.** The witness drops a request whose `ts` is more than 10 s (`ha.ReplayWindow`) from its clock, whose `seq` does not exceed the last of the same `boot` and node, or whose `boot` is new with a `ts` not newer than the last
accepted of that node; it remembers at most 8 node names. A client accepts an answer only when it echoes the `boot` and `seq` of a request it sent and names it as the requester, so a captured answer cannot be replayed
against a later request. The lease a grant gives ends at the client's `t_send + L`, `t_send` being the monotonic time before the request was written (R-SW-25).

**Grant rules** (`lease.Witness`, on the witness's monotonic clock): acquire is granted when nobody holds the lease, the promise (`t_grant + L + G`) has ended or the requester holds it; a change of holder increments the epoch;
otherwise it is refused with `held by <node>`. Renew is granted to the holder at the current epoch; a wrong epoch or another holder is refused (`stale epoch`, `held by`). Release by the holder at the current epoch ends the promise at
once. Probe answers `info` and changes nothing. After a restart the witness keeps the epoch and holder from its state file (`/var/lib/dmzd-witness/state.json`, 0600, written when the holder changes) and treats the holder's
promise as running for `L + G` from the start.

**Failure behaviour.** A forged, replayed, foreign-pair or oversized datagram is dropped and counted; nothing is answered. A corrupt state file stops the witness at start (the epoch must never go back). A state file that cannot be
written is counted (`SaveErrors`) and logged; the grant stands. A client treats any error or a missing answer as "the witness did not answer" (`ErrNoAnswer`); what the node does then is Q-LEASE-6, `lease.Node`.

Tests: TestFrame_RSW29_RoundTripAndMAC, TestFrame_RSW29_NotALinkLocalFrame, TestServer_RSW29_GrantsOneHolderAtATimeAndAdvancesTheEpoch, TestServer_RSW29_DropsForgedReplayedAndForeignRequests, TestServer_RSW29_BoundedReplayTable,
TestServer_RSW29_RestartKeepsTheEpochOnDisk, TestClient_RSW29_OverUDPLoopback, TestWitness_RSW29_GrantTable, TestWitness_RSW32_NoOverlapUnderClockRateSkew.
