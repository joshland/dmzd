# Contract: the link-local heartbeat, the pair pin, and the lease (witness built; lease contract decided, section 9, not built)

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
| `kind` | string | `hello`, `hb`, `pc`, `pr`, `bye` or `el`; any other is dropped |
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
| `el`, `st`, `pri`, `eep`, `pre`, `hears` | `el` only, each omitted when empty | keepalive-dmzd's advert (R-ELECT-7): the election's name (a split-ha slice), the sender's state (0 INIT, 1 BACKUP, 2 MASTER, 3 FAULT, 4 STOP, as `internal/ha/elector`), effective priority, election epoch (not the witness `epoch` of `bye`), preempt flag, and the ids of the peers it hears. `boot` and `seq` are the election's own, so the elector host keeps its replay memory per path and election, and a heartbeat path ignores an `el` frame (it never touches that path's replay memory). Sent unicast to the peer's pinned link-local address on each path; one from another source is dropped (R-ELECT-21) |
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

**Note (Q-LEASE-8):** the key this section names is the witness's own key (9.7, built, slice k1: `ha.witness_lease.key_file`), not the sync key; the answer carries `mode`, `cause`, `state_lost`, `start_left_ms` and the witness's boot id (9.1, 9.15, built, slice w1, w3); the faulted notice and the hello of 9.13 are built (slice w4). The guard's side of all of it is not built (slice c2).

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

## 9. The lease contract: states, failures, shutdown, force-up, keys, alerts (decided, Q-LEASE-8; not built)

**Status of this section.** It is the contract the guard will implement (slice c2 and the slices of WITNESS-PLAN section 5). **The witness's side is built** (slices k1, w1 to w4: its modes, its key, `seize`, adoption, the notice and the hello, `stop --maintenance`, `watch`); the **guard's side is not** (c2, c3, l1, b1, f1, g1, m1) and no requirement moves to built because of the guard's side. Owner's decisions, quoted in [Q-LEASE-8](../decision/Q-LEASE-8.md): without a witness the pair keeps today's behaviour; a node that loses the
witness and the peer fences; there must be a force-up mode; AL-WIT-2 is critical and AL-WIT-1 a warning; the witness has its own key, shared like the other cluster keys; the witness is absent,
operational or faulted ("a [faulted] witness is a witness which is up but cannot operate"), with a startup mode before established; a link failure of the lease holder must fail over; a stopping dmzd tells the other node.

### 9.1 The states: what the witness is, and what a node makes of it

Two views, kept apart. The **witness's own mode** is what the witness says about itself in every signed answer (`mode`); the **node's view** is what a node concludes from the answers and the silences.

**Witness mode** (the witness's lifecycle; `dmzd-witness status` and every answer carry it, with a reason when it is `faulted`):

| Mode | Meaning | What it grants |
|---|---|---|
| **startup** | every process start begins here. It lasts until **S** = 30 s have passed **and** at least **X** = 2 confirmed signed probes (any valid signed request) have arrived from each node it has heard from, and (a Pi has no RTC) the clock is accepted (no frame was dropped for its timestamp in the last 10 s). Flags `--startup 30s` and `--confirmations 2`. | It answers every valid request. It **grants nothing new**: `acquire` is refused (`reason: starting, <n> s left`). The one exception is continuity: a `renew` from the holder recorded in the state file, at the recorded epoch, is granted (the promise `t_grant + L + G` is honoured from the start, so a witness restart does not fence a healthy holder). In startup with **no** recorded holder (a fresh witness, or lost state) a `renew` that presents an epoch the witness has not seen is **adopted** (holder and epoch taken from the signed claim) so the witness recovers its state from the holder instead of the holder seeing the epoch go back. (Adoption is the rule, 9.8: the witness never answers with an epoch lower than any node has seen.) |
| **established** | startup finished | The rules of section 8 (acquire, renew, release, probe), plus `seize` (9.6) when it exists. |
| **faulted** | up and answering, **but unable to operate**: it cannot write its state file, its clock jumped or is not accepted, its state file was corrupt, or it has been stuck in startup for 2 x S. It says so itself (`mode: faulted`, `reason`) | It refuses every request that would change the holder or epoch and answers probes. It does not grant. |

**Node's view of the witness** (derived by `lease.Node`):

| State | Meaning | What the pair does |
|---|---|---|
| **absent** | `ha.witness_lease` is not configured | Today's behaviour, unchanged (owner: "if we do not have the witness configured, we keep current behavior"): the guard of 11.4 alone (R-SW-7, R-SW-9, R-SW-28 as the spec words it). No lease, no fence; the status says `witness: absent`. |
| **operational** | a valid answer within the last 3 s with `mode: established` | The lease rules of this section. Automatic failover is possible with a witness grant. |
| **starting** | answers arrive with `mode: startup` | **Blocked, not faulted** (the witness is healthy, only young): the holder's renewals are honoured; the standby cannot acquire; failover is blocked (`witness starting, <n> s left`). **No alert** (neither AL-WIT-1 nor AL-WIT-2) while the witness is in startup; a witness stuck in startup for 2 x S is `faulted`. |
| **unreachable** | configured, and no valid answer for more than 3 s | **Q-LEASE-6, as the owner wants it ("With the unreachable witness, we block automatic failover"): automatic failover is blocked.** The holder keeps its lease while it runs and while the peer is heard (9.2); the standby stays standby. AL-WIT-2 on the standby after 15 s; AL-WIT-1 is **not** raised for plain silence. **Configurable (owner):** `ha.witness_lease.on_unreachable: block` (the default; stay blocked for as long as the witness is silent) or `revert` (after `revert_after`, default 10 min, the node goes *faulted* with cause `unreachable-timeout`: AL-WIT-1, today's failover). |
| **faulted** | the witness says `mode: faulted` with a `cause`, in an answer **or in its own death-knell notice (9.13)**, **or** it flaps, **or** its epoch went back (see below) | **Revert to today's behaviour** (owner: "we alert and revert to current shared-ha failover behavior"): the guard of 11.4 alone, no fence by lease, failover as without a witness. The node keeps probing. **AL-WIT-1** is raised with the cause in its text (warning; info when the cause is a planned shutdown, 9.9). |

**"Faulted" is a witness that is up but cannot operate** (owner: "flapping, failed write, crashing, whatever"); it is **not** a witness that does not answer. Silence is *unreachable*, and unreachable blocks failover (owner, question 1).
How a node detects faulted, all from signed answers and none from a timer:

1. **The witness says so**, with a `cause`, in a signed answer (`mode: faulted`) or in its **notice** when it stops (9.13). The causes: `state-write` (a failed or refused write), `state-corrupt`, `clock`, `startup-stuck`, `crash-loop`, `flapping`, `shutdown` (it is stopping), `shutdown-planned` (the operator said maintenance); the node itself adds `unreachable-timeout` (the `revert` setting above). **One code path:** an answer and a notice carry the same `mode` and `cause`; a node that reads either one is faulted at once, with that cause. This is the main path.
2. **Crash loop:** the witness's `boot` (a new random id per process start, in every answer) changed 3 or more times within 10 minutes: it restarts over and over; reason `restarting`.
3. **Flapping:** the answers changed between "answered" and "no answer" 6 or more times within 2 minutes, or `mode` changed between startup, established and faulted 3 or more times in 10 minutes: reason `flapping`.
4. **Epoch regression:** an answer carries a lower epoch than the node has seen (state loss that the witness did not notice, 9.8): reason `epoch went back`; it stays until an admin's reset.

Faulted ends when none of 2 and 3 has happened for 5 minutes and the witness answers `established` three times in a row, at least 3 s apart; 4 ends when the witness is restarted and adopts the nodes' epoch (9.8, 9.15).

**A witness that never answers** (down for good, unplugged) is settled by **one** setting (owner, 2026-12-01: "Configurable. A witness that disappears can either revert us to 'no witness' after a sustained wait, or just block."): `ha.witness_lease.on_unreachable: block | revert` (default `block`) and `ha.witness_lease.revert_after` (a duration such as `10m`, default `10m`, allowed only with `revert`). With `block` the state stays *unreachable* for ever: failover stays blocked and AL-WIT-2 stays critical until the admin acts (`dmzctl ha takeover --force`, or removing `ha.witness_lease` to go to *absent*). With `revert` the node, silent for `revert_after`, takes **the same path as faulted** (AL-WIT-1, cause `unreachable-timeout`, today's failover); the first valid answer afterwards returns it to *starting* and then *operational* (no hold-down: the cause is silence, not instability). Nothing else is configurable here; the earlier `faulted_after` idea is dropped.

**What "unreachable" means for the owner's other rule** (answer 2, "if we lose the witness and the peer, we assume we're dead and fence"): it applies in *operational*, *starting* and *unreachable*: a holder whose lease has ended, with the witness silent and no peer heard on any path, fences. It does not apply in *faulted* and *absent*, where today's rule (a lone survivor keeps the WAN, R-SW-7) is what the owner asked for. The consequence is stated: a holder cut off from everything stays fenced until it hears the peer, gets a grant, the witness becomes faulted, or it is forced up (9.6).

### 9.2 What "holds the lease" and "keeps the WAN" mean

The **holder** is the active node (VRRP MASTER with the shared WAN device). It keeps the WAN while *all* of these hold, evaluated every `R` = 200 ms:

1. **Lease:** operational and a witness grant covers now (`t_send + L`), or unreachable/lapsed and the peer is heard on a native path (the interim stand-in for the standby's grant; Q-LEASE-8 option B, owner: "open to suggestions"), or absent/faulted (no lease rule).
2. **Link fitness** (9.14): the holder keeps the role unless a single link of its own failed and the peer is fit; the lease never overrides a link failure, and a link failure never overrides the lease rules above.

**Giving up the role** (link failover, rule in 9.14): the holder (a) sets the hold (reason `link`), keepalived goes BACKUP and the shared device is removed (the existing pivot), (b) with a witness, sends `release` (the witness clears its promise at once), (c) sends the guard's death knell with `why: link` (9.5), (d) raises AL-HA-19. The peer acquires (granted at once after the release) and becomes active.

### 9.3 Decision table: failure by failure

"Holder" is the active node, "standby" the other one. "Failover allowed" means the standby may become active by itself. "Today" is the guard of 11.4 (R-SW-7, R-SW-9, R-SW-28 as worded in the spec). A witness in state *faulted* behaves like *absent* in every row, plus AL-WIT-1.

| # | Failure | With a witness (operational or unreachable) | Without a witness (absent, or faulted) | Alert |
|---|---|---|---|---|
| 1 | **Holder loses one link: its WAN** (carrier lost, or the gateway not answering past `wan_check.fall`) | Link failover (9.14), **identical with and without a witness**: one link down on the holder and the peer fit (all three links up, ready): the holder gives up the role (hold `link`, witness `release` when there is one, knell `why: link`); the standby takes over at once (a witness grants it after the release). Failover allowed: **yes**. Peer not fit: the holder stays (do not move), AL-HA-24. | Same action and rule, no witness release, the knell tells the peer. **This changes today's shared-WAN behaviour** (9.14). | AL-WAN-1 (critical), AL-HA-19 (warning) |
| 2 | **Holder loses one link: its LAN** (LAN carrier lost) | As row 1. | As row 1. | AL-HA-19, the NIC's AL-LINK-* |
| 3 | **HA link (sync, VRRP, heartbeat path 1) down**, LAN, WAN and witness fine | The HA link is shared: it is down on **both** nodes, so the peer is not fit and the holder does not move (9.14); the holder keeps its lease; the standby hears the peer on the other paths (class `link_down`), stays held (R-SW-9) and cannot acquire. Failover allowed: **no, and none is needed**. A second link down on the holder is row 22. | Today: holder keeps, standby held (R-SW-9). | AL-HA-2 (doctor) |
| 4 | **Every heartbeat path between the nodes down** (HA link and LAN), both still reach the witness: the LAN-split case | **Exactly one node holds the WAN:** the holder keeps renewing; the standby's `acquire` is refused (`held by <holder>`) until the holder stops renewing; it never does while healthy. Failover allowed: **no** (the holder is alive and healthy). This is what the witness is for. | Today's known weakness (R-SW-28): both may use the WAN; documented. | AL-HA-2, AL-WIT-2 not raised (the witness is reachable) |
| 5 | **Peer dead** (power loss, kernel panic, SIGKILL of everything), standby alive | If the *holder* dies: the standby's `acquire` is granted after the promise ends (`L + G` after the last renewal, at most 1.5 s), then it goes active. Failover allowed: **yes**. If the *standby* dies: nothing changes for the holder; it keeps its lease from the witness. | Today: the standby (lone survivor) becomes active after the wait of R-SW-7; the holder keeps. | AL-HA-* peer down (existing), none from the witness |
| 6 | **Witness unreachable (no answer), peer alive** | Holder keeps the WAN (peer heard). The standby stays standby: **failover blocked** (`blocked (witness unreachable)`). | n/a (not configured). | AL-WIT-2 (critical, on the standby, 15 s) |
| 7 | **Witness and peer both unreachable** | *Holder:* its lease ends within `L` of the last grant; with the witness silent and no peer on any path it **fences** (owner Q2: "we assume we're dead and fence"): hold `fenced`, BACKUP pivot, shared device removed. *Standby:* stays standby (no grant possible): failover blocked. A witness that stays silent stays *unreachable* (open point of 9.1): the fence holds until the peer is heard, the witness answers, or the admin forces the node up. | Today: the holder keeps (lone survivor, R-SW-7); the standby, hearing nobody, becomes active after the wait (it believes the holder is dead): two actives if the cause was a partition. | AL-WIT-5 (critical) on a fenced holder, AL-WIT-2 |
| 8 | **Node isolated from everyone** (LAN carrier up, nothing answers: peer, witness, gateway) | Holder: fences as row 7 (the LAN-life fallback of R-SW-28 is **not** used with a witness: owner Q2). Standby: blocked, stays standby. | Today: the holder keeps (a lone survivor, R-SW-7); the standby stays held (R-SW-9). | AL-WIT-5 (holder), AL-WIT-1/2 |
| 9 | **Witness restarts, state kept** | Its answers resume at once in mode *startup* (S = 30 s, X = 2 confirmations; 9.1); the holder's `renew` at its epoch is granted throughout. The witness honours the old holder's promise for `L + G` from its start. The standby cannot acquire until *established* (about 30 s). No change of role. | n/a | none: the answers say `mode: startup`; holder's renewals are honoured, failover blocked meanwhile, no alert (9.1) |
| 10 | **Witness loses its state** (state file gone, corrupt or restored from an old copy) | The witness restarts in *startup* and **stays there**; the nodes' `renew`s present their epochs, and the witness **adopts the highest epoch (and its holder) any authenticated node presents**, never lower than any node has seen (9.15). The holder keeps its lease, no node sees an epoch go back. It flags `state_lost` in its answers and the nodes raise **AL-WIT-4** (the node's epoch was higher than the witness's); established only after the adoption. If it nevertheless answers *established* with a lower epoch than a node has seen, that node is *faulted* (cause `epoch went back`, 9.8). | n/a | AL-WIT-4, AL-WIT-1 only if faulted |
| 11 | **Witness writes its state file badly** (disk full, read-only) | The witness **refuses** the request that would change holder or epoch (owner did not object to the recommendation) and answers `mode: faulted` with the reason: a holder renewing an existing grant is unaffected (no change to persist), a new holder is refused. Nodes treat `mode: faulted` as *faulted* (row 12). | n/a | AL-WIT-1 (reason: the witness's) |
| 12 | **Witness faulted: up but cannot operate** (failed write, flapping, crash loop, clock rejected, corrupt state, stuck in startup) | Nodes go *faulted* at once on the witness's own `mode: faulted`, or after the flapping and crash-loop windows of 9.1: today's rules, alert. | n/a | AL-WIT-1 |
| 13 | **Clock problems.** Wall clock stepped on a node or the witness beyond the 10 s replay window | The lease itself uses only monotonic time (R-SW-25). Frames fail the timestamp window: every answer or request is dropped, so the witness looks unreachable; the reason `clock offset <n> s` is kept and shown. The witness itself reports `mode: faulted` when it is the witness's clock that is not accepted. R-HA-34 (clock drift) already reports the offset between the nodes. | n/a | AL-WIT-2 on the standby (blocked), AL-WIT-1 if the witness reports it, existing clock-drift alert |
| 14 | **Stale-epoch node** (it was fenced or restarted; the witness moved on) | Its `renew` is refused `stale epoch`; it fences at once and stays fenced until it acquires again as a normal standby that wants to take over (9.4) or is forced up. | n/a | AL-WIT-5 |
| 15 | **dmzd (the API) crashes** | No effect: the guard (`dmz-ha-guard`) is its own process and keeps renewing. | same | the service alert (AL-SVC-1) |
| 16 | **Guard stopped by SIGTERM, reboot or shutdown** | **Death knell** (9.5): the holder fences first, then releases at the witness and tells the peer; the standby goes active without waiting out the promise, **even when the witness is unreachable** (the holder attested it stopped using the WAN). A stopping standby only tells the peer (no role change). | Death knell to the peer only: the standby goes active at once (R-SW-7's wait is skipped). | AL-HA-18 (info) on the survivor |
| 17 | **Guard killed (SIGKILL, OOM) or hung** | The guard cannot fence itself or send a knell. systemd restarts it in 1 s (`Restart=always`); a dead-man check (slice g1, built as R-HA-43: keepalived `track_script` that fails when the guard's status file is older than 10 s, not `L + 2G`: a restart by systemd must not fail a holder over) puts a holder with a dead guard into FAULT so it stops being MASTER. Until then the standby's acquire is granted after `L + G`: **a window of up to `L + G` plus keepalived's fall time in which both may be active**; this is the one case a software fence cannot close (the hardware watchdog of the spec's "later" tier does). | Today: nothing fences a hung guard; keepalived's own tracking applies. | AL-SVC-1 |
| 18 | **Power loss of the holder** | As row 5: no knell; the standby's acquire is granted after `L + G`. | Today. | peer-down alerts |
| 19 | **Standby cannot take the WAN** (its underlay down, not synced) | The standby reports `ready: false` or `wan_ok: false`; the holder will not give up the role for a link failure (9.2 rule 3); a dead holder is not replaced (the standby's `acquire` is not even sent: not fit). Failover allowed: **no** (blocked: this node not fit). | Today: held until ready (R-SW-9). | AL-HA-* readiness (existing), AL-WIT-2 not raised |
| 20 | **Witness stopped on purpose** (SIGTERM, `systemctl stop`, a reboot of the Pi, `dmzd-witness stop --maintenance`) | The witness refuses new grants, **flushes its state**, then sends a signed **faulted notice** with `cause: shutdown` (or `shutdown-planned`) to both nodes (9.13). Both nodes go *faulted* **at once**: AL-WIT-1 with the cause, **revert to today's shared-ha failover** (no block: the witness said it cannot operate, owner: "[Faulted] reverts nodes to non-witness behavior"). **The pair is on the weaker behaviour (the LAN-split case unprotected) until the witness returns**; the alert says so. On return its **hello** clears the state; the nodes see its mode *startup* (9.1), then *operational*. | n/a | AL-WIT-1 (info if planned, else warning) |
| 21 | **Witness killed, crashed, powered off or the Pi unplugged** (no announcement possible) | As row 6, by timeouts only: *unreachable* after 3 s (failover blocked), AL-WIT-2 after 15 s. A crash loop is *faulted* (9.1). The notice cannot be sent after SIGKILL, a kernel panic or a power cut; the contract does not pretend otherwise. **Silence without a notice still blocks** (owner, question 1). | n/a | AL-WIT-2 |
| 22 | **Holder loses two or more links** (WAN and LAN, WAN and HA, ...) | No failover can help (owner: "If we lose more than 1 link, we're off the map"): the holder **stays**, does not flap, and raises AL-HA-24 (critical). The lease rules of 9.2 still apply (a lease that runs out with the witness and peer silent still fences). | The same: stay, alert. | AL-HA-24 (critical), AL-WAN-1 and the NICs' alerts |
| 23 | **A link flaps** (down and up repeatedly) | The damping of 9.14 (a link counts as down only after its hold-down and as up only after its hold-up) and the role-change limiter (R-HA-30) bound the changes: no ping-pong; when the limiter stops it the node stays and alerts. | Same. | AL-HA-24 while stopped, the limiter's alert |

### 9.4 The status line: failover allowed or blocked

`dmzctl ha status`, the login message (9.12), the guard's status JSON (`witness` object; the existing `lease` key is the dhcp lease) and a metric carry, on both nodes:

```
witness:  absent | operational | starting (18 s left) | unreachable (since 17 s) | faulted (<cause>)
lease:    holder sa-a, epoch 7, 840 ms left | none
failover: allowed | blocked (<reason>)
```

`failover:` is the answer to "would this node become active by itself now, if the other one died?" on the standby, and "would the other node?" on the holder. The reasons are a closed list:
`witness unreachable`, `witness starting (<n> s left)`, `witness has not granted this node the lease`, `peer is heard on <path>`, `this node is not fit (<readiness, WAN, underlay>)`, `fenced`, `held by the guard (R-SW-9: <reason>)`, `maintenance`.
`allowed` carries no reason. Without a witness the line reads `witness: absent` and `failover: allowed` or `blocked (<today's reason>)`, from the same machine. JSON: `{"witness": {"state": "operational", "mode": "established", "since": 12.5, "reason": "", "holder": "sa-a", "epoch": 7, "remaining_ms": 840, "renewals": 1204, "failures": 2, "fence": 0, "failover": {"allowed": false, "reason": "witness unreachable"}}}`.

### 9.5 The death knell

A guard that is stopped on purpose (SIGTERM, `systemctl stop|restart`, the reboot or shutdown that stops units) says so before it goes. SIGKILL, a crash, a hang and a power loss say nothing: the survivor falls back to the timeouts (rows 5, 17, 18).

**Order of a graceful stop** (the guard's SIGTERM handler, bounded at 3 s, then it exits regardless):

1. *Holder:* set the hold (reason `stopping`), wait for the BACKUP pivot (shared device removed, keepalived BACKUP), at most 2 s. **The knell is sent only after the node has stopped using the WAN**: a holder that could not fence in 2 s sends no knell (the survivor then waits the promise out).
2. *Holder with a witness:* send `release` (witness key, 9.7), one try and one retry. The witness clears its promise only for the holder at the current epoch.
3. Send the **bye** frame on every heartbeat path, three times 100 ms apart (UDP: a lost datagram must not decide), and as a signed request on the sync channel (`POST /bye`) for the v4 HA link.
4. Exit.

**Frame** (a new `kind` of the link-local frame, same signing and replay rules as the heartbeat, section 3; method `LL1`, the sync key): `kind: "bye"`, the usual `node`, `pair`, `if`, `boot`, `seq`, `ts`, plus
`role` (`active` or `standby`: whether the sender held the WAN when it stopped), `epoch` (the witness epoch it held, 0 none) and `why` (`stop`, `restart`, `reboot`, `link` for a link-health handover). The
field `kind` is new, so an N-1 guard drops it as an unknown kind (it keeps today's timeout behaviour): no version bump of the frame, and no flag day.

**Receiving a bye** (in the order of the receive rules of section 4: MAC, pair, replay, then):

1. `boot` must be the boot of the last accepted heartbeat of that peer (a knell of another incarnation is ignored and counted), and the pin state of the path must be `pinned` (R-SW-38).
2. **A bye never moves the lease and never makes the receiver do anything on its own authority. It only changes what the receiver may conclude about the sender**, and only when the sender says it held the WAN (`role: active`): the sender's class is `dead` for `ByeHold` = 120 s or until a heartbeat of a *new* boot arrives; a heartbeat of the same boot after the bye is ignored (the sender is still shutting down).
3. A bye from a **standby** changes nothing on the receiver except the status line (`peer stopping`) and AL-HA-18; the holder does not react.
4. The receiver becomes active only if it is otherwise fit (ready, synced, WAN ok) and, with a witness: `acquire` is granted (it is at once if the release arrived; if the release was lost it is granted after `L + G`); **with the witness unreachable, the knell alone lets it go active** (the one exception to "blocked", row 16), because the sender attested that it stopped using the WAN before it spoke. In *faulted* and *absent* the knell skips R-SW-7's wait.
5. The witness side of the same rule: a `release` is honoured only when the sender is the holder and its epoch is the current one (built, `lease.Witness`); a `release` from anyone else is refused and changes nothing.

**Trust.** The knell is signed with the pair's sync key like every other frame; a holder of the key can already do worse (it can speak as either node). Replay is the heartbeat's: strictly increasing `seq` per boot, the timestamp window, no counter reset by an old boot.

### 9.6 Force-up mode

Two situations need an admin's last word: a standby that must go active while the witness blocks it (the witness is unreachable and the active node is known dead), and a node that fenced itself and must serve anyway.

- **`dmzctl ha takeover --force [--yes]`** (built for the first case, R-SW-33): releases a held standby when the peer is silent on every path. Refused while the peer is heard. It asks for confirmation, logs who, raises AL-HA-12.
- **The same command on a fenced node** (slice f1): `--force` clears the fence (hold reason `fenced`), the node becomes active, and the guard **ignores lease verdicts** on this node while the force is on: it does not fence on a refusal, a silent witness or a missing peer. This is the "documented way to bring a fenced node up deliberately". The refusal rule is the same: not while the peer is heard (use a planned handover).
- **Seizing the lease** (slice w2, only with an *operational* witness): `--force --seize` makes the node send the witness op `seize`, which grants the lease to the sender at once with a **higher epoch**, whatever the promise, so a still-living old holder is stale and fences itself on its next renewal. Without `--seize` the forced node does not touch the witness (a faulted or unreachable witness cannot be asked).
- **How long it lasts:** force-up is a flag in `/var/lib/dmz/ha/force.json` (0600: node, who, when, expiry). It survives a guard restart, **expires after 24 h** or on `dmzctl ha takeover --release` (which puts the node back under the lease rules), and is cleared by a reboot of the node. While it is on, AL-HA-12 is raised (warning) and the status line shows `failover: allowed (forced by <who> since <time>)`. A forced node that then sees the peer return does not give up the WAN by itself: the admin chooses (planned handover, or `--release`).
- **Interaction with fencing:** fence → stays fenced until (a) a witness grant, (b) the peer is heard, (c) the witness is *faulted* and today's rules return it to service, or (d) force-up. Force-up never runs by itself.

### 9.7 The witness key (owner: "Separate witness key - treated like other cluster keys - shared between both nodes")

The witness has **its own key**, independent of the sync key, not derived from it (HKDF was considered and not chosen: a derived key rotates silently with the sync key, and the witness host, a lower-trust box that
may not run dmzd at all, would hold a value tied to the sync key; an independent random key limits what a stolen witness host gives away to the lease alone).

| | |
|---|---|
| Key | 32 bytes or more of random, text form as the sync key (`head -c 48 /dev/urandom \| base64 -w0`), mode 0600 root, in the HA key directory (R-SEC-41: `/etc/dmz/ha`, 0750 root:systemd-network, the file 0600 root) |
| Setting | `ha.witness_lease.key_file`, default `/etc/dmz/ha/witness.key`; a `*_file` key of `internal/secretfiles` (pattern `ha.witness_lease.key_file`, kind hex-or-base64 like `ha.sync_key_file`) so the secret-write API, the doctor and the confinement checks cover it |
| Kind | a **common** secret of the pair (R-SEC-47): the same on both nodes, never per node |
| Generation | on the primary by `dmzctl bootstrap` and `dmzctl ha add` when `ha.witness_lease` is set, beside the sync key; `ha peer setup` seals it to the secondary like the other common secrets |
| Distribution | to the secondary with the other common secrets (`ha add`, `bootstrap --join`; the bundle field `witness_key`, compared by sha256, a different key refused unless `--replace-keys`); **to the witness host by the admin** (`scp`, 0600): the witness host never receives the sync key, the pair CA or any node key |
| Witness side | `dmzd-witness serve --key-file /etc/dmz/ha/witness.key` (default); the unit's condition names that file; **`--key-file` may be given twice** (current and next) so a rotation needs no outage |
| Rotation | witness first (add the new key as a second `--key-file`, restart), then both nodes (new `witness.key`, reload the guard), then the witness drops the old key. A step done in the wrong order only makes the witness unreachable for a moment (blocked failover, no WAN outage); `dmzctl ha rotate` (R-HA-26, planned) will carry it. KEY-ROTATION.md gets a row |
| Leak | a stolen key lets its holder speak to the witness as either node: it can seize the lease or release it. The witness cannot move the WAN by itself, and a node that sees an unexpected `refuse` fences (rows 14, 10). Rotate after a suspected leak |

### 9.8 Epoch and state-loss rules (node side)

A node remembers the highest epoch it has seen in `/var/lib/dmz/ha/witness-epoch` (0600). **The witness never lowers an epoch**: after lost state it stays in *startup* and adopts the maximum epoch that authenticated nodes present (9.15), and a `renew` that presents an epoch above the witness's own marks the witness's answers `state_lost` until the next restart; nodes raise AL-WIT-4 (defect, warning: recovered, but the witness lost its disk). If a witness in *established* mode answers with a lower epoch than the node has seen, that is an epoch regression: the node marks it *faulted* (cause `epoch went back`), raises AL-WIT-1 and AL-WIT-4, and does not use the answer; it recovers when the witness is restarted (it then adopts the node's epoch in startup, so there is **no admin reset op**: the earlier `reset` is dropped). The witness persists `{pair, holder, epoch}` before it answers a request that changes them (9.3, row 11).

In *startup* a node ignores the epoch of an answer for the regression check (the witness has not recovered yet); it sends its `renew` with its own epoch, which is what the witness adopts.

### 9.9 Complete alert list

Existing catalogue rows are marked built; the rest are **planned** and have no catalogue row until their code exists (the catalogue test lists only what code raises).

| Id | Class, severity | Raised when | Clears when | State |
|---|---|---|---|---|
| AL-WIT-1 | problem, warning | the witness is **faulted** as seen by this node: it says `mode: faulted` with a `cause` in an answer or in its death-knell notice (state-write, state-corrupt, clock, startup-stuck, crash-loop, flapping, shutdown), it flaps or restarts in a loop, or its epoch went back; the pair has reverted to today's failover and **is on the weaker behaviour while the witness is away** (the text says so). **Severity: warning; info when the cause is `shutdown-planned`** (an operator's maintenance is not an incident), the text still naming the weaker state | the witness's hello or three `established` answers (9.1, 9.13) | condition built for the first design (silence); **changes to faulted** with slice c2 |
| AL-WIT-2 | problem, critical | on the standby, the witness is *unreachable* for 15 s: automatic failover is impossible (not raised while the witness is *starting*) | the witness answers, or becomes *faulted* (failover reverts) | condition built, not fed |
| AL-WIT-4 | defect, warning (critical when the witness is *faulted* with `epoch went back`) | a node's epoch is higher than the witness's: the witness lost its state (adopted) or went back | acknowledged (`dmzctl alerts ack`), once the witness answers *established* with an epoch at least the node's | planned (slice c2, w3) |
| AL-WIT-5 | problem, critical | this node fenced itself by lease (refused, stale epoch, or witness and peer lost); the reason is the verdict's | the node uses the WAN again, or is a standby that is not fenced | planned (slice c2) |
| AL-HA-12 | problem, warning | a forced takeover or force-up is on (`force.json`) | `--release`, expiry or reboot | planned (R-SW-33) |
| AL-HA-13 | problem, warning, standing | a witness is configured and no alert push channel works (R-ALERT-7) | a channel works | planned |
| AL-HA-18 | problem, info | the peer announced its stop (a bye was accepted); the reason is its `why` | a heartbeat of a new boot from the peer, or 120 s after the last bye with none | built (R-HA-42) |
| AL-HA-19 | problem, warning | this node gave up the active role because one of its links failed (row 1, 2) | the link has been up for its hold-up (9.14) | planned |
| AL-HA-24 | problem, critical | a link failed and **no failover can help**: two or more links down on the holder, or one link down and the peer not fit, or the role-change limiter stopped a flapping link; the text lists this node's and the peer's links | every link of the holder is up, or the peer is fit and the move happened | planned |
| AL-WAN-1, AL-SVC-1, AL-HA-2 | as in the catalogue | the link, service and link-down rows of 9.3 | | built |

### 9.10 Code this contract needs (slices; none done)

The plan's section 5 carries the status. In short: **k1** the separate witness key (setting, secretfiles pattern, schema fragment, validation `needs ha.sync_key_file` becomes `needs a witness key`, bootstrap and `ha add` generation and carriage, `dmzd-witness` default key path and double `--key-file`, the unit's condition, the rig's use of it, KEY-ROTATION.md; the built code takes the key as bytes, so the server and client need only the flag and default); **w1** the witness mode machine (startup, established, faulted: S, X, adoption, the answer carries `mode` and `reason`, the `status.json` in `/run`), the witness refuses to change holder or epoch when it cannot persist; **w2** the op `seize`; **w3** startup adoption of the highest presented epoch, `state_lost` in the answers, the node-side epoch floor file and AL-WIT-4 (no `reset` op); **c2** the guard runs the `Runner`, states absent, operational, starting, unreachable, faulted, the fence by hold, the `witness` status object, `failover:` line, alert feed (AL-WIT-1 to 5); **c3** the two settings `ha.witness_lease.on_unreachable` (block|revert) and `revert_after` (schema fragment, validation: `revert_after` only with `revert`, default 10m, the guard's `unreachable-timeout`); the crash-loop and flapping windows are constants; **l1** link fitness (9.14): the three link inputs for a shared-WAN pair (WAN carrier and gateway, LAN carrier, HA link), `wan_ok`, `lan_ok`, `ha_ok` and `ready` in `/state`, the single-link failover with hold-down and hold-up, AL-HA-19 and AL-HA-24; **b1** the bye frame, the SIGTERM sequence, the receiver rules (and the `POST /bye`); **f1** force-up flag and `--release`; **g1** the guard dead-man `track_script`. Changing `lease.Node`: the LAN-life fallback is dropped when a witness is configured; the states *starting* and *faulted* (witness-reported, crash loop, flapping, epoch regression) are added. **w4** the witness's faulted notice and hello (9.13), `dmzd-witness stop --maintenance`, the node-side handling; **m1** the login message (9.12). **p1** the Raspberry Pi package (9.11).

### 9.11 Placement, the Raspberry Pi, and the startup numbers

**Placement requirements** (the production design; owner: "Ideally, we'll be publishing the witness to raspberry pi or something like that"). The witness is a **third failure domain**:

1. It runs on neither node, and not on anything that sits behind either node (no VM on a node, no host reachable only through a node's WAN or through the other node's LAN port).
2. **Each node reaches it by a path that does not depend on the other node** and does not use the shared WAN: the LAN switch, or a routed path behind the LAN. A witness reachable only through the standby is worth nothing when the standby is the one that died.
3. Separate power from both nodes where the site allows it (a Pi on its own supply, not on a node's USB port).
4. One witness per pair (Q-LEASE-5); it is configured by one address. The LAN switch is a shared failure domain of the nodes' LAN side and cannot be avoided; if it dies the nodes lose the LAN anyway (row 2).
5. The rig's placement, **sa-cli** (WITNESS-PLAN section 3), is a test placement: sa-cli is behind the LAN like any client. It satisfies 1 and 2, not 3.

**The target box** is a small ARM machine (Raspberry Pi 3 or later, arm64 first; armv7/armhf for older ones; armv6 only if asked), running Debian, Raspberry Pi OS or Arch Linux ARM, **with no dmzd daemon and no dependency but systemd**. Consequences:

- **No RTC.** A Pi has no battery clock: after power loss it starts with a stale time until NTP answers, and the signed frames carry a timestamp with a 10 s window. The unit is ordered `After=time-sync.target` (`Wants=`), and the witness stays in **startup** until its clock is accepted (9.1), so a witness with a wrong clock never grants. A node sees *starting* (blocked, no alert), not a fault.
- **SD-card wear.** The state file is written **only when the holder or the epoch changes** (a failover or an acquire; renewals, probes and status never write), by write to a temp file, `fsync`, rename: a few writes per failover, none in steady state. The status for `dmzd-witness status` is `/run/dmzd-witness/status.json` on tmpfs (rewritten every 5 s and on a mode change, never on the card). The journal should be volatile on such a box (`Storage=volatile`); the witness logs one line per holder change and per mode change, not per request. The trade-off: **state on tmpfs** costs nothing in wear but is lost at every reboot (the restart then behaves as lost state: startup with adoption, 9.1); **state on the card** survives reboots and costs a handful of writes a year. Recommended: the card (or a USB stick), mounted `noatime`.
- **Package and release** (slice p1, Q-LEASE-7's "package separately"): a small `dmzd-witness` package that does not require `dmzd`: the static binary (`CGO_ENABLED=0`, `GOOS=linux GOARCH=arm64` and `GOARCH=arm GOARM=7`, also amd64), the hardened unit of the dmzd package (9.7 key, `StateDirectory=dmzd-witness`, `RuntimeDirectory=dmzd-witness`), the bash completion; as `.deb` (arm64, armhf, amd64), an Arch package (`arch=(x86_64 aarch64 armv7h)`, so Arch Linux ARM builds it) and a plain tarball with the binary and unit for anything else. CI cross-compiles it with the other binaries and publishes the files with the release; the existing `dmzd` package keeps shipping the binary and unit for a witness inside a dmzd (Q-LEASE-2). docs/admin/WITNESS.md gets a "Raspberry Pi" section (flash, NTP, key copy, `witness.env`, enable, probe from each node).

**The startup numbers** (witness flags, defaults): `--startup 30s` (S), `--confirmations 2` (X). Established needs S elapsed **and** X valid signed requests from each node name heard during startup (at least one node: a witness restarted while the peer is dead must not wait for a node that never comes) **and** an accepted clock. The 30 s covers a node's renewal period many times over, so a live holder has certainly shown itself; the 2 confirmations stop a single replayed or stray datagram from ending startup. A state file recorded at the last run means the holder is known and its renewals are honoured from the first second. **Adoption** (a `renew` in startup that presents an epoch above the witness's, with the witness's own state missing or lower) lets a witness that lost its disk recover from the holder; the rule is in 9.15. It is the simplest safe rule; the numbers are the owner's ("startup numbers seem good to me").

### 9.12 The login message in shared-ha mode (R-CLI-97, built: `helpcmd.HABlock`)

In shared-ha mode, **with or without a witness**, the console message (`dmzctl motd`, R-CLI-60) adds a short block (five lines, 80 columns): this node's role, the failover state, and the emergency commands. Example:

```
  HA: sa-a is ACTIVE (holds the WAN)    witness: operational, epoch 7
  failover: allowed    (blocked (witness unreachable) when it is not)
  Emergency  take the WAN here (other node down):  dmzctl ha takeover --force
             give the WAN up (maintenance, peer takes over):  dmzctl ha maintenance on
             back to normal:  dmzctl ha maintenance off     status:  dmzctl ha status
```

The commands are existing commands (`ha takeover --force`, R-SW-33; `ha maintenance on|off`, R-CLI-39, which demotes this node so that the peer takes the WAN and holds this node out of the role until `off`). A test checks that every
command named is registered (R-CLI-59). The block reads the guard's status file and never fails a login (a guard that does not answer gives `HA: status unavailable (dmzctl ha status)`). It appears only on a node whose model has `ha.wan.shared`; a VIP pair and a standalone box are unchanged (a VIP pair's block is a later request).

### 9.13 The witness's death knell and its hello (owner: "Witness needs a way to notify the ha-group of its natural death. e.g. an intentional shutdown, if possible." and "Since [Faulted] reverts nodes to non-witness behavior, this could be an acceptable message with a cause.")

The witness's death knell **is a faulted notice with a cause**. There is one state and one code path in the node: *faulted*, with a `cause`, whether the witness found itself broken (it says so in its answers, 9.1) or is stopping on purpose (it says so once, in a notice, before it goes). A faulted witness means the nodes **revert to today's shared-ha failover** (owner), so an announced stop never blocks the pair; silence **without** a notice (a kill, a crash, a power cut, an unplugged Pi) is *unreachable* and still blocks failover (owner, question 1).

**Sequence of an intentional stop** (SIGTERM, `systemctl stop|restart`, the stop of a reboot; bounded at 3 s):

1. Enter mode `stopping`: requests that would change the holder or epoch are refused (`reason: stopping`); probes are answered; a renewal by the holder is granted (it must not lose its lease because the witness is leaving).
2. **Flush the state** (`{pair, holder, epoch}`: write, `fsync`, rename) so the restart honours it: the holder's promise is re-created as `L + G` from the next start (section 8). Nothing else is persisted.
3. Send the signed **notice** to every node address it knows, three times 100 ms apart.
4. Exit.

**Notice frame** (witness to node; the witness key, 9.7; **distinct method and path** so a notice can never be taken for an answer: HMAC with the construction of `ha.SignFrame`, method `WB1`, path `/wb/<pair>`): `kind: "notice"`, `mode: "faulted"`, `cause`, `wit`, `pair`, `boot` (the witness's), `seq` (continuing its answer sequence), `ts`, `back_ms` (for `shutdown-planned`: how long the operator said, 0 unknown), `holder`, `epoch` (what it flushed, for the status line), `sig`. The same `mode` and `cause` fields ride in every ordinary answer, so a self-detected fault needs no second frame type. The **hello** (`kind: "hello"`, method `WH1`, path `/wh/<pair>`) carries `wit`, `pair`, `boot` (new), `seq`, `ts`, `mode: startup` and the startup seconds left.

**Causes** (a closed list; the text of AL-WIT-1 names the cause): `shutdown`, `shutdown-planned`, `state-write`, `state-corrupt`, `clock`, `startup-stuck`, `crash-loop`, `flapping`, and, judged by the node, `unreachable-timeout`. (`crash-loop`, `flapping` and `epoch went back` are also judged by the node, 9.1; a witness cannot be trusted to announce its own crash loop.)

**Where the witness learns the node addresses.** From authenticated requests: the source address of every valid signed request is remembered per node name (at most 8). **It is kept in memory and also saved to `/var/lib/dmzd-witness/peers.json` (0600) only when a node's address *changes*** (static addresses: a handful of writes in the life of the box, so no SD wear in steady state). The write happens beside the answers, never before one (report-145). Saving lets a freshly started witness send its hello at once; without it the hello waits for the nodes' next probe, within a second. A witness that never heard from a node has nobody to tell.

**Freshness and replay (a captured notice must not push the group onto the weaker behaviour).**

1. MAC with the witness key, `pair` equal, `ts` inside the 10 s window.
2. `boot` must equal the `boot` of the last accepted answer from that witness (a notice of any other incarnation is dropped and counted), and `seq` must exceed the last `seq` seen from it: a replay repeats a seen `seq`. A captured notice therefore works at most once, only inside 10 s, only for the boot that sent it. (An attacker with the witness key could forge a fresh one: the same trust as the witness's answers; the effect is the weaker behaviour plus an alert, never a WAN outage.)
3. After a notice, answers of the **same** boot are ignored (the witness is leaving).

**The node's reaction**: at once *faulted* with the cause; AL-WIT-1 with the cause in its text; the guard of 11.4 alone decides failover, no lease fence; the node probes every 5 s (the witness is known to be away) and every second otherwise. Faulted-with-cause ends on the witness's **hello** (or the first valid answer of a new `boot`): the node's view becomes *starting* (blocked, no alert, 9.1) and then *operational* when the witness is established. If the witness never returns, the pair stays on today's behaviour and AL-WIT-1 stays; no timer turns that into a block.

**The risk, stated.** A witness that is stopped (even on purpose) leaves the pair on today's weaker behaviour: the LAN-split case is unprotected and a node that dies while the witness is away is replaced by today's rules, which is the pre-witness risk and no worse. A witness stopped *shortly before* a real failure therefore gives no more protection than no witness. The alert says `witness faulted (cause shutdown-planned): the pair is on today's failover until it returns`. For planned maintenance the operator should do it in a quiet window and watch AL-WIT-1 clear.

**`dmzd-witness stop --maintenance [--back 30m]`** (slice w4): writes `/run/dmzd-witness/intent.json` (`why: maintenance`, `back_ms`) and runs `systemctl stop dmzd-witness`; the witness reads it at shutdown and sends `cause: shutdown-planned` with `back_ms` (shown in the status line as "back in about 30 min"); without the intent file a stop is `cause: shutdown`.

**Limits.** SIGKILL, an out-of-memory kill, a kernel panic, a power cut and an unplugged Pi cannot send a notice; the nodes find out by timeouts (row 21): *unreachable*, failover blocked, AL-WIT-2. A notice lost on the network (three UDP tries) falls back to the same timeouts.

### 9.14 Link fitness and the single-link failover (owner: "If we lose a single link, I think our first, best strategy will naturally be a failover.")

**The rule, with a witness or without one** (it is a rule of the guard, not of the lease; a holder with a witness lease whose WAN port dies must fail over, and so must one with no witness):

| Links down on the holder | Peer | What happens |
|---|---|---|
| none | any | nothing |
| **one** (WAN or LAN) | **fit** (all its links up and `ready`) | **fail over**: the holder gives up the role (9.2), the peer becomes active. |
| one (WAN or LAN) | not fit (a link down, not ready, or **unknown**) | **do not move**: moving to a node with a link down does not help. AL-HA-24 (critical). |
| one, the **HA link** | the HA link is shared, so it is down on the peer too: the peer is not fit | do not move (row 3). |
| **two or more** | any | **no failover can help** ("we're off the map"): the holder stays, does not flap, AL-HA-24 (critical). |

**Which links count** (per profile): the guard knows three.

| Link | Down when | Shared-WAN pair | VIP pair |
|---|---|---|---|
| **WAN** | the WAN carrier is lost, or the gateway does not answer past `ha.wan_check.fall` (the class `wan` of R-HA-25) | counts (the shared WAN device) | counts when `wan.mode: gateway` (already built, R-HA-33) |
| **LAN** | the LAN carrier is lost | counts | counts |
| **HA** | no heartbeat or sync on the HA link (the class `ha_link`) | counts, on both nodes | counts, on both nodes |
| the underlay of a shared-WAN pair | the WAN-side link under the shared device | part of the WAN link | n/a |

A standalone box has one node and no failover. **Unknown counts as down for the peer**: when the HA link is down the peer's `/state` cannot be read, so the peer is not known to be fit and the holder does not move; a peer's fitness otherwise comes from its `/state` (`wan_ok`, `lan_ok`, `ha_ok`, `ready`, slice l1) read within 3 s.

**An apply on the holder** (Q-HA-46 A, owner 2026-12-06; report-104): while this node's apply lock (`/run/dmz/apply.lock`, R-APPLY-54) is held, and for
the link's hold-up plus its hold-down (13 s) after the guard last saw it held, a link down does not give the role away: an apply interrupts the WAN on
purpose (a changed pin restarts `dhcpcd-wan`, R-SW-46; a networkd reload) and warns first. A link still down after that is a real failure and moves
the role as in the table. The guard looks at the lock in `/proc/locks` and never takes it, so it can never make an apply busy.

**Damping and hysteresis** (so a flapping link does not ping-pong the role): the guard's flap damping (R-HA-25) and role-change limiter (R-HA-30) are reused; no new setting.

1. A link counts as **down** only after its hold-down: the WAN after `wan_check.fall` missed gateway checks (default 3), the LAN and HA links after 3 s without carrier or heartbeat; and as **up** again only after its hold-up (the damping classes' defaults: `ha_link` 5 s, `wan` 10 s, `heartbeat` 3 s; the LAN class follows `ha_link`), so a link that flaps faster than that is held at "down" and counts once.
2. After a link failover the node that gave up the role does not take it back for **120 s** (the takeback delay's floor), and takes it back only by takeback (11.5) or because the peer has failed.
3. The limiter (R-HA-30, 3 role changes per period by default) stops the chain: when it stops a change the node stays, and AL-HA-24 says the limiter did it.

**It changes today's shared-WAN behaviour** (a shared-WAN holder whose WAN link fails does not fail over today; a VIP pair's `wan` class already does). No rendered output is expected to change (the guard's existing damping settings are reused), so no golden row and no DEVIATIONS row is made; if slice l1 adds a field to the rendered `ha-guard.json` the golden rules of CLAUDE.md apply (test first, GOLDEN-CHANGES row). The decision is Q-LEASE-8 and the requirement R-HA-41.

### 9.15 Epoch and boot id (owner: "Witness keys probably should be used to create a session [what I think you mean by epoch]. Is that useful? does it give us extra information? Does an epoch naturally change over time or only on restart?")

Two different numbers, carrying different information; neither is derived from a key (**keys are authentication only**: they sign frames, they name no session and no holder).

| | **epoch** | **boot id** |
|---|---|---|
| What it is | the **fencing token** of the lease | the witness's **session**: a random id chosen at each witness process start |
| When it changes | **only when the holder changes** (an `acquire` by a node that is not the holder); **never with time, never on a witness restart**; it only goes up | at **every start** of the witness process; never otherwise |
| Persisted | yes, with the holder (`state.json`) | no (a new one each start) |
| What a node learns | "the holder I knew was superseded": a node whose epoch is not the current one is **stale** and must fence (rows 14); the epoch orders holders | "the witness restarted": drives the **hello**, the *starting* view, the crash-loop count (9.1), and the replay rule of the notice (9.13) |
| Why both | a restart that keeps the holder must not look like a failover (epoch unchanged), and a failover must be visible even if the witness never restarted (epoch changed) | |

So the epoch is "extra information" the node cannot get from a session: who is current. A session would change on every restart and say nothing about who holds the WAN; it could not fence a stale holder.

**Lost-state rule, recommended and flagged as the simplest safe rule:** a witness that lost its state (9.3 row 10) **stays in startup**, **adopts the highest epoch presented by authenticated nodes** (and the holder that presented it), never answers with an epoch lower than any node has seen, and **raises AL-WIT-4** to the nodes when a node's epoch is higher than its own. No admin reset operation is needed. No point is open: the startup numbers (30 s, 2 confirmations per node) were confirmed by the owner ("startup numbers seem good to me. Long enough to measure, short enough to watch.").
