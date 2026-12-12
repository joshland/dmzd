# Contract: the HA guard of an HA pair

**Status:** built (11.10.1 to 11.10.8, carried over; R-SW-13, R-SW-15, R-SW-18, R-SW-22; dmzd's additions are named where they occur). Component spec:
[../spec/shared-wan.md](../spec/shared-wan.md); the link-local frames and the planned lease are [ha-lease](ha-lease.md). Code: `internal/ha` (protocol and decisions), `internal/haguardd`
(sockets, signals, files), `internal/ctl/ha` (the CLI side), the rendered `wan.sh` and `dhcpcd-hook.sh` (goldens `gateway-ha-shared-wan*`). Where the text and the code differ, this
file says what the code does.

## 1. Parties and direction

| Interface | From | To |
|---|---|---|
| 3.1 sync channel (HTTP + HMAC, version 2) | the guard of one node (client) | the guard of the peer (server, on its HA-link address) |
| 3.2 control socket `/run/dmz/ha-guard.sock` | `dmzctl ha takeback`, `dmzctl ha takeback --reset`, `dmzctl ha rate-reset`, any local root client | this node's guard |
| 3.3 status JSON `/run/dmz/ha.guard` | the guard, every tick | `dmzctl ha status`, `dmzctl doctor` (AL-HA-2 on phase `link_down`), the rig (phase W, L) |
| 3.4 takeback state file `/var/lib/dmz/ha-takeback.json` | the guard | the guard after a restart or a reboot |
| 3.5 lease env file `/var/lib/dmz/wan-lease.env` | `dhcpcd-hook.sh` on the active node; the standby's guard (copy from `/lease`) | `wan.sh` (reads it key by key, never sources it), the guard (`/state`, the status), `wan-check.sh`, the rig |
| 3.6 runtime files | `notify.sh`, `wan.sh`, the hook, the guard | keepalived (`ha.hold`, `ha.maint`), the guard, `dmzctl ha status` |
| 3.7 pivot record and journal line | `wan.sh` | `dmzctl ha status`, the rig |
| 3.8 guard log lines | the guard | the journal (unit `dmz-ha-guard`), the rig, the operator |
| `/etc/dmz/ha-guard.json` | the render | nobody reads it at run time: a change of it makes the apply reload the guard (R-SW-22), which reads `gateway.yml` itself |

## 2. Transport and authority

- **Sync channel:** HTTP/1.0 over TCP, the server bound to this node's HA-link address (`ha.interface.address` IP), port `ha.sync_port` (default 7307). The firewall accepts it only from
  `ha.peer` on the HA link and drops (and counts in `ha_leak`) any attempt to send it out on the WAN or the underlay. Authority is the HMAC key `ha.sync_key_file` (root, 0600 or 0400, at least
  32 bytes after stripping whitespace, the same on both nodes, not the VRRP secret): a request or an answer without a valid signature is not believed.
- **Control socket:** a unix stream socket, mode 0600 (root only); no further authentication.
- **Files:** root-owned; `/run/dmz` is tmpfs (cleared by a boot), `/var/lib/dmz` persists. Modes in 3.3 to 3.6.

## 3. Messages

### 3.1 The sync channel

HTTP/1.0 over TCP, server bound to the HA-link address, port `sync_port`; the client (`http://<ha.peer>:<sync_port>`) sends one request per
connection. Bodies are JSON (`Content-Type: application/json`, UTF-8, `json.dumps` separators `, ` `: `; only the signature over the **bytes as sent**
matters). Calls (method, path exactly as sent, no query string):

| Call | Request body | Answer 200 body |
|---|---|---|
| `GET /state` | none | `{"role": "primary", "vrrp": "MASTER", "ready": true, "hold": false, "reason": "...", "phase": "ready", "syncing": null, "wan_holder": true, "lease": {"address": "100.64.77.10", "gateway": "100.64.77.1", "expires": 1761400400} \| null, "time": 1761400000}` (`vrrp`: MASTER/BACKUP/FAULT/STOP or null; `wan_holder` = `wan.name` exists and vrrp is MASTER; `lease` from the env file: `expires = LEASE_OBTAINED + LEASE_TIME`) |
| `GET /lease` | none | `{"lease_b64": "<base64 of /var/lib/dhcpcd/<wan>.lease>", "mtime": 1761399990.5, "env": "<content of wan-lease.env or empty>"}`; 404 `{"error": "no lease"}` when the file is missing |
| `POST /release` | `{}` | `{"ok": true, "why": "released"}` / `{"ok": false, "why": "not active"}` (always HTTP 200; spec 11.5) |

Headers (version 2, R-SW-42; there is no version 1 on the wire, the two nodes of a pair are upgraded together): request `X-Dmz-Sync: 2`, `X-Dmz-Time: <int epoch seconds>`,
`X-Dmz-Nonce: <32 hex digits, 128 random bits, fresh for every request>`, `X-Dmz-From: <the sender's role, primary or secondary>`, `X-Dmz-To: <the receiver's role>`,
`X-Dmz-Sig: <hex>`; POST also `Content-Length`. Signature (HMAC-SHA256, key = the stripped key file bytes, lower-case hex digest), parts joined with `\n` (no trailing newline):
- request: `HMAC(key, method "\n" path "\n" time "\n" nonce "\n" from "\n" to "\n" hex(SHA-256(body)))`; an empty body hashes the empty string.
- answer: `X-Dmz-Time: <int>` and `X-Dmz-From: <the responder's role>` always; `X-Dmz-Sig = HMAC(key, "resp" "\n" status "\n" time "\n" <the request's X-Dmz-Sig> "\n" <the request's nonce> "\n" <the responder's role> "\n" hex(SHA-256(answer body)))`,
  present only when the request's signature was valid (so a 403 for a bad or replayed request, a 413 and a 403 for a missing timestamp are **unsigned**;
  the client treats an unsigned or wrongly signed answer, one whose `X-Dmz-From` is not the peer's role, or one whose time differs more than 10 s, as a failed call).

A node's id is its role (`ha.role`): the peer of `primary` is `secondary` and the other way round. A request the node signed itself and that an attacker bounces back to it, and
a request that claims to come from the node itself, therefore fail the identity check although their MAC is valid.

Server checks, in order: `Content-Length` > 131072 -> 413 `{"error": "too large"}`; `X-Dmz-Sync` not `2` -> 403 `{"error": "unsupported sync version"}`; `X-Dmz-Time` not an integer -> 403
`{"error": "no timestamp"}`; signature mismatch or a nonce that is not 32 characters (constant-time compare) -> 403 `{"error": "bad signature"}`; `From` is this node, or `To` is not this node,
or `From` is not the peer's role -> 403 `{"error": "wrong sender or receiver"}`; |now - time| > 10 s, or this nonce already seen within the last 20 s (2 x window) -> 403
`{"error": "stale or replayed"}` (the nonce is recorded when accepted); unknown (method, path) -> 404 `{"error": "unknown call"}` (signed); handler error -> 500
`{"error": "<text>"}` (signed). Two identical requests in one second carry two nonces and are both served. dmzd only: a method other than GET or POST is answered 501
`{"error": "unsupported method"}`, unsigned and without `X-Dmz-Time`; the server gives each connection 10 s.

The link-local heartbeat frames ([ha-lease](ha-lease.md)) are not on this channel: they carry node ids, a boot id and a sequence number in the frame, and keep their own construction
(`ha.SignFrame`). The planned lease messages of F-2 shall use the nonce, sender and receiver scheme of this section.

Worked example (key = the 32 ASCII bytes `0123456789abcdef0123456789abcdef`; the vectors were checked with an independent HMAC implementation):
```
GET /state, time 1761400000, from primary, to secondary, nonce 00112233445566778899aabbccddeeff, body empty
  string to sign : "GET\n/state\n1761400000\n00112233445566778899aabbccddeeff\nprimary\nsecondary\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  X-Dmz-Sig      : ba11c02913378bb02c1bfca0713d9803c134dfbebed6063751dd62f6eea3c126
POST /release, time 1761400001, from secondary, to primary, nonce ffeeddccbbaa99887766554433221100, body {}
  string to sign : "POST\n/release\n1761400001\nffeeddccbbaa99887766554433221100\nsecondary\nprimary\n44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
  request X-Dmz-Sig : e5014b3228217ad2a4232e8aed7fb6dc5897a8ae1df2ceb087acc8ed80b89fb1
  answer 200 body   : {"ok": true, "why": "released"}   X-Dmz-Time: 1761400001   X-Dmz-From: primary
  string to sign : "resp\n200\n1761400001\ne5014b32...9fb1\nffeeddccbbaa99887766554433221100\nprimary\n<hex SHA-256 of the answer body>"
  answer X-Dmz-Sig  : 980a334a01b578ef6f0f8ffdb25f887b934b30a8bf453f02b1d8e42ae4752062   (for the body above, 32 bytes `{"ok": true, "why": "released"}`)
```

### 3.2 Control socket (`/run/dmz/ha-guard.sock`)

Unix stream socket, mode 0600 (root), created when the guard is ready (an old one is unlinked first). One request per connection: one JSON object on one line, one JSON
object plus `\n` as the answer. Requests: `{"cmd": "takeback"}`, `{"cmd": "takeback", "reset": true}`, `{"cmd": "status"}`, `{"cmd": "ratelimit", "reset": true}` (clears the role-change limiter, R-HA-30; answer `{"ok": true, "message": str}`; without `reset` it is refused). Answers: `{"ok": bool, "message":
str}` for takeback (texts in spec 11.5); `{"ok": true, "status": {<the status object of 3.3 without the daemon fields>}}` for status; an unknown command
`{"ok": false, "message": "unknown command"}`; a malformed line `{"ok": false, "message": "<parse error>"}`. `reset` counts when it is truthy (a non-empty string or a non-zero number also counts).
Timeouts in dmzd: the client (`dmzctl`) waits 2 s for the answer, the guard gives a connection 5 s and reads at most 131072 bytes (earlier: server 2 s, client 5 s; Q-CLI-9).

### 3.3 Status JSON (`/run/dmz/ha.guard`, rewritten atomically every tick, mode 0644)

```json
{"role": "primary", "phase": "ready", "hold": false, "reason": "sync complete", "syncing": null, "ready": true, "ready_since": 1761399700.2,
 "mode": "delay", "delay": 300, "delay_base": 300, "window": null, "takebacks": 1, "max": 3, "period": 3600, "blocked": null, "failed": 0, "manual_pending": false,
 "time": 1761400000.4, "vrrp": "MASTER", "wan_present": true,
 "peer": {"state": {"role": "secondary", "vrrp": "BACKUP", "ready": true, "hold": false, "reason": "...", "phase": "ready", "syncing": null,
          "wan_holder": false, "lease": null, "time": 1761400000}, "ha_ping": true, "lan_ping": true, "witness_ping": null},
 "lease": {"address": "100.64.77.10", "gateway": "100.64.77.1", "expires": 1761400400}, "holder": "self"}
```
`phase` in `listen wait_primary wait_witness link_down sync ready takeback yield`; `reason` is why the hold is on, and while `hold` is false why the last hold
ended (it is not rewritten after the release, so "sync bound (60 s) reached, still waiting for kea" stays after Kea is up: `dmzctl ha status` prints it as
`off (ended: <reason>)`, R-SW-13); `delay` = the *effective* delay (with backoff), `delay_base` the configured one (`dmzctl ha status` compares
mode, window and `delay_base` with gateway.yml and prints a `STALE` line when the running guard has not been reloaded); `takebacks` = automatic takebacks of the last `period`; `holder` = `self`
(vrrp MASTER) / `peer` (peer reports MASTER) / `none`; `peer.state` is the last `/state` answer or null, echoed as the peer sent it (keys of a newer peer included); `witness_ping` null when no
witness; `ready_since` float or null; `lease` null without an env file. The key order is the one above ..

**dmzd addition** (schema 2, every pair is link-local; Q-HA-9, Q-HA-22): a last key `ll_paths`, a list with one object per heartbeat path, in this order:
`{"interface": "ens20", "up": true, "last_seen": 1761400000.1 | null, "peer_ll": "fe80::..." | null, "drops": 0, "reason": "", "pin": "pinned"}` (`pin` is one of `unpinned`, `pinned`, `mismatch`,
`silent`, [ha-lease](ha-lease.md); `reason` says why a path is down, empty when up). The key is absent while no path is open (a pair that has no guard channel yet).

**dmzd addition** (both modes; R-HA-25, R-HA-30, Q-HA-16): once the guard has ticked, a last key `damping`: `{"paths": [{"path": "ha_link" | "peer_lan" | "ll:<iface>", "class":
"ha_link" | "heartbeat", "raw": bool, "damped": bool, "flapping": bool, "penalty": float, "flaps": int, "time_to_reuse": float (s), "hold_up_left": float (s)}], "fail_safe": bool,
"rolerate": {"changes": int, "n": int, "window": float (s), "tripped": bool, "until": float (epoch, only while tripped)}, "alarms": [{"id": "AL-HA-25" | "AL-HA-30", "subject": str}]}`.
`raw` is the truth, `damped` is what the state machine read this tick. `ha_link` is the HA link (the peer's `/state` answers or its ping), `peer_lan` the peer's LAN address, `ll:<iface>` a link-local
heartbeat path. The machine sees only the damped values; `ll_paths` and `peer.ha_ping`/`lan_ping` stay raw. Before the first tick the key is absent.

**dmzd addition** (both modes; R-HA-34, Q-TIME-1): once a reading exists, a last key `clock`: `{"offset": float (s), "raise_at": 2, "clear_below": 1, "sources": [{"source": "channel" | "ll:<iface>", "offset": float (s, smoothed), "last": float (s, latest sample), "samples": int, "age": float (s), "fresh": bool, "raised": bool, "rtt": float (s, `channel` only)}], "alarms": [{"id": "AL-HA-31", "subject": str}]}`. Offsets are the peer's clock minus this node's, seconds, so positive means the peer is ahead; `offset` is the one of largest magnitude among the sources, `fresh` false is a raised source with no sample for 60 s (its `offset` is then 0). The `channel` reading is taken from every signed `GET /state` answer (3.1) as the peer's stamp plus half a second minus the midpoint of request and answer on this node's clock, so the one-way delay is corrected; the answer is bound to the request's nonce, so it is no replay, and an answer refused as too old still counts. In `ll_paths`, `clock_offset` and `clock_raised` follow `pin` once a frame was read. Absent before the first reading; the status is otherwise byte for byte as before.

### 3.4 Takeback state file (`/var/lib/dmz/ha-takeback.json`) and the role-change counter (`/var/lib/dmz/ha-rolerate.json`)

The role-change limiter's counter (R-HA-30) is `{"changes": ["<RFC 3339 time>", ...], "tripped_at": "<RFC 3339 time>" (absent when not tripped)}` (the encoding of `damp.LimiterState`), root 0600,
written atomically only when it changed and removed when there is nothing to remember (`dmzctl ha rate-reset` does that). An unreadable file is a fresh counter, with the line
`ignoring the unreadable role-change counter <file>: <why>`. A role change is this node's keepalived state (`/run/dmz/ha.state`) entering or leaving MASTER while the guard runs; a guard
start is not one. The damper's penalties are not saved (R-HA-25 rule 9).

JSON object, root 0600, written atomically (temp file + rename) only when the state changed, directory created on demand:
`{"tb_times": [1761399000.1, ...], "tb_failed": 0, "tb_blocked": null, "window_done": 739911}` (`tb_times`: epoch seconds of automatic takebacks; `tb_failed`: int;
`tb_blocked`: string or null; `window_done`: ordinal day of the last window instance tried, int or null). **The file is removed when all four are empty**
(`[]`, 0, null, null), which is also what `--reset` does. Load at guard start: entries of `tb_times` older than `period` (or in the future) are dropped, `tb_failed`
clamped at >= 0; a file that is not valid JSON or has a bad shape is ignored with the line `ignoring the corrupt takeback state <file>: <why>`. A save
failure logs `cannot save <file>: <errno text>` and is retried at the next change. Saved every tick it differs, and at exit.

### 3.5 Lease env file (`/var/lib/dmz/wan-lease.env`)

Shell-free `KEY=value` lines (no quoting), written by the dhcpcd hook, copied by the standby from `/lease`'s `env` through a typed record (R-SW-41: only these keys, each of its shape, in this order, else the whole lease is refused; the dhcpcd lease blob is capped at 16 KiB and must be a DHCP message) and rewritten when different, with a trailing newline, mode 0644:
`LEASE_IP`, `LEASE_PREFIX` (CIDR length, default 24), `LEASE_ROUTER` (first router), `LEASE_TIME` (seconds), `LEASE_SERVER` (the DHCP server identifier; the rig reads
it to check which server answered), `LEASE_OBTAINED` (epoch seconds when the hook ran), and, on the standby only, `LEASE_ROUTER_MAC` (the lease router's hardware address from the active node's neighbour table, R-SW-47; optional, written only when known). Read key by key by `wan.sh` (never sourced, R-SW-41), parsed by the guard (`LEASE_IP` empty -> no lease; an unparsable
`LEASE_OBTAINED` or `LEASE_TIME` gives `expires` 0).

### 3.6 Runtime files

All under `/run/dmz` (tmpfs) unless noted: `ha.state` (notify.sh: `MASTER|BACKUP|FAULT|STOP`, atomic; [ha-state](ha-state.md)), `ha.maint` (maintenance; [ha-state](ha-state.md)), `ha.hold`
(`1\n`|`0\n`, written in place), `ha.guard` (JSON, 3.3), `ha-guard.sock` (3.2), `ha.pivot` (key=value lines, one per line, rewritten atomically), `ha.garp` (integer), `ha.ack` (epoch seconds
with fraction of the first DHCP answer since the last pivot; removed at every pivot start and stop), `ha.burst.pid`, `wan.lock`. Persistent: `/var/lib/dmz/wan-lease.env`,
`/var/lib/dmz/ha-takeback.json`, `/var/lib/dhcpcd/<wan.name>.lease` (mode 0640, owner of the directory, mtime = the active node's). Config: `/etc/dmz/dhcpcd-wan.conf`,
`/etc/dmz/ha/sync.key` (operator-supplied path), `/etc/dmz/ha-guard.json`. Link-local mode: [ha-lease](ha-lease.md) 2.

The pinned failover files (R-HA-58): the renderer writes `/etc/dmz/ha-pin.list` (one absolute path or program name a line, `#` comments; a change reloads the guard), the
guard maps and locks what it names with the interpreters, loaders and libraries they need, and writes `/run/dmz/ha.pin` (JSON `{"at", "files", "bytes", "links", "warm",
"failed": [{"path", "error"}]}`, mode 0644, rewritten atomically at each pass: at start, every minute, at a reload). dmzd's alert engine and `dmzctl doctor` read it
(AL-HA-33). No list: nothing is held and no status is written.

### 3.7 Pivot record and journal line

The record is the line below with the spaces turned into newlines (`ha.pivot`: `key=value` per line), rewritten after each step. The journal line is written with `logger -t dmz-ha`
as `pivot <line>` (so `journalctl -t dmz-ha` shows `pivot dir=active ...`), once per pivot: for `active` after the last gratuitous ARP (30 s), for `standby` at the end of the stop.
Grammar (all values without spaces):
```
line   = "dir=" dir " notify=" epoch " ack=" (epoch | "-") " ms=" (int | "-") " addr=" (ipv4 | "") " gw=" (ipv4 | "") " lease=" kind " garp=" int
dir    = "active" | "standby"
epoch  = digits "." digits            ; seconds since 1970 from date +%s.%N
kind   = "copied" | "expired" | "none" | "-"      ; "-" for standby
```
`ms` = integer milliseconds from `notify` to `ack` (`-` while no ACK); `addr`/`gw` are the IPv4 global address and default-route gateway on `<wan>` at write time
(`-` for standby; empty while not yet known); `garp` the count in `ha.garp`. Example: `pivot dir=active notify=1761399990.123456789 ack=1761399991.9 ms=1776 addr=100.64.77.10 gw=100.64.77.1 lease=copied garp=4`.

### 3.8 Guard log lines

Written to stderr (journal, unit `dmz-ha-guard`) as `dmz-ha-guard: <text>`: every phase/reason change `<phase>: <reason>`, the takeback and sync messages of spec 11.4 and 11.5, `takeback counter
reset`, `reloaded: <k old -> new; ...|nothing changed>` (a rebind adds `sync listener rebound`), `reload refused, <why>`, and `tick failed: <error>` (a tick failure never kills the loop; a dead
guard leaves the hold as it was, and the unit restarts it after 2 s with a fresh hold of 1, or resumes if the node is the active one). dmzd adds, in the link-local mode:
`link-local path <if>: <error>` (a socket that cannot open or a path that stopped), `reloaded: link-local paths added [...], removed [...]`, and the `SECURITY:` line of a refused key
([ha-lease](ha-lease.md)).

## 4. Semantics

- **The peer's state is a snapshot.** `/state` is read every tick (1 s); the decision uses the last answer of that tick only; a failed call is "no answer" (none), never an old answer.
- **Lease copy is idempotent.** The standby writes the lease file only when its bytes differ, then always sets its mtime to the active node's (dhcpcd decides the lease's age from the mtime); the
  env file only when its content differs. Copying twice changes nothing.
- **`/release` is a request, not a command:** it is honoured only by a node whose own vrrp is MASTER, and its effect is bounded (yield bound 10 s). The caller logs whether it was accepted.
- **Control requests** are answered from the guard's current state; `takeback` on the primary only sets a request flag that the next tick acts on.
- **Replay:** a signature is accepted once within 20 s; a request older or newer than 10 s is refused. Ordering between calls is not guaranteed and not needed (each call is self-contained).
- **The hold file** is written only when its content differs from the decision (and at start), in place, so keepalived's inotify never sees it empty.
- **The status file** is the guard's view at the end of a tick; a reader that finds it older than 5 s treats the guard as possibly not running (`dmzctl ha status` says so).

## 5. Failure behaviour

| Failure | What happens |
|---|---|
| peer guard down, kernel up | `/state` fails, `ha_ping` answers: class `up`, never `dead` (no false takeover) |
| HA link down, LAN up | class `link_down`: held, no contest (R-SW-9) |
| a channel call fails (timeout, bad or missing signature, stale answer) | treated as no answer; the next tick tries again; a sync task retries `/lease` 5 times |
| a replayed request (the same nonce within 20 s) | refused 403 `stale or replayed`; two identical calls in one second carry two nonces and are both served (R-SW-42) |
| the HA address does not exist yet | the listener is retried every tick; the guard is already READY and held |
| the control socket cannot be bound | the guard logs it and exits 1; systemd restarts it after 2 s |
| a reload with a bad config or a short key | refused with a log line, the running settings stay |
| the takeback state file is corrupt | ignored with a log line; the guard starts with an empty flap state |
| a save of the state file fails | logged, retried at the next change |
| the guard dies | the hold file keeps its value; the unit restarts the guard (a fresh hold of 1, or a resume on the active node) |
| no lease file on the active node | `/lease` answers 404; the standby's next pivot starts dhcpcd with DISCOVER |
| a pinned file is missing or cannot be locked (R-HA-58) | the rest is held; the file is in `/run/dmz/ha.pin`'s `failed`, AL-HA-33 is raised and the guard logs the change once; the next pass (a minute, a reload) tries again |

## 6. Versioning

The formats are fixed by the goldens and the worked example: the peer of a dmzd node may be an older node during a migration. New keys are added only at the end of a JSON
object (`ll_paths`), only in a mode an older node cannot be in (schema 2); readers ignore unknown keys (the guard echoes the peer's answer as sent and parses only the keys it knows). A new sync
call would be a new path: an older peer answers 404 (signed), which the caller treats as a failed call. The channel carries a version, the request header `X-Dmz-Sync: 2` (3.1); there is no version 1 on the wire, and a change of the signing rule would be a new version.

## 7. Tests

TestChannel_RSW42_Vectors (the worked example), TestChannel_RSW42_TwoIdenticalCallsInOneSecond, TestChannel_RSW42_ReflectedAndSelfClaimedRequestsAreRefused, TestChannel_RSW18_GoodAndSignedErrors, TestChannel_RSW18_Refusals, TestChannel_RSW18_ReplayIsRefused, TestChannel_RSW18_ForgedOrBrokenAnswersAreNotBelieved,
TestSyncChannel_RSW18_LoopbackRoundTrip, TestGuard_StateDoc, TestGuard_RSW18_TheStandbyCopiesTheLeaseWithItsMtime, TestGuard_PullWithoutALeaseOrAPeer, TestGuard_StatusJSON_11_10_3,
TestPeerRaw_R11_10_3, TestControlSocket_11_10_2, TestGuard_ControlTakebackStatusAndReset, TestGuardSocket_RCLI36, TestGuardTimeout_RCLI36, TestGuard_RSW15_FlapStateSurvivesARestart,
TestGuard_RSW15_PrunedOnLoadAndResetRemovesTheFile, TestGuard_CorruptStateFileIsIgnored, TestGuard_SaveFailureIsLoggedAndRetried, TestGuard_RSW5_HoldFileIsWrittenInPlaceAndRepaired,
TestRun_RCLI36_SignalsReadyAndRebind, TestRun_RCLI36_StartupErrors, TestStatus_QHA9_RSW24_LLPathsOnlyInLinkLocalMode; goldens `gateway-ha-shared-wan*`
(`wan.sh`, `dhcpcd-hook.sh`); rig W (SW1.status-text, SW6, SW9, SW10), L1.

## 8. The guard in every pair (Q-HA-18, Q-HA-22; R-HA-33): what is built and what is planned

The guard is the single HA authority in both modes. Built (1.34.10 and 1.34.11): the guard's configuration comes from the model of any HA pair, not only
a shared-WAN one (`haguardd.BuildConfig`); a VIP pair names `ha.sync_key_file` and `ha.sync_port` (schema 2) and has the same sync channel, signed with
the same key (3.1); its machine runs in mode `manual` (no takeback: keepalived's preempt and the verdict decide), without a witness; the peer's LAN address is
pinged only when `ha.peer_lan` is set; `dmzctl ha pair` and the pairing hello use the key of any pair; `dmzctl bootstrap`, `--join` and the export carry it for
a VIP pair as for a shared one. The Kea takeover gate (Q-HA-14 option (a)) is a library: `ha.KeaGate` (`Hold(bool)`), the verdict `ha.KeaGateWanted`
(the standby holds Kea while a native path, the HA ping, a link-local path or the sync channel, hears the peer; the active node never holds; a dead peer releases in
the same tick) and `haguardd.KeaSocketGate` (two commands on `/run/kea/kea4-ctrl-socket`, `{"result": 0}` expected).

**Planned, not built:**
- **Output to keepalived in VIP mode.** The seam is the files of 3.6: the guard already writes `ha.hold` for a shared pair, and keepalived's `track_file`/priority
  would follow it in a VIP pair. It needs the keepalived render to read the file and the guard unit to be rendered for a VIP pair; both change the goldens of the six HA
  examples, which move to schema 2 first (owner), so neither is done. The notify script and `ha.state` stay the VIP interface until then.
- **A socket API in place of the flag files** (`ha.state`, `ha.maint`, `ha.hold`, `ha.guard`, `ha.garp`, `ha.pivot`, `ha.ack`; dnsnames reads them through inotify): not designed here.
- **The Kea command.** `DefaultKeaGateCommands` (`ha-maintenance-start`/`-cancel`) is the first candidate; whether it holds a hot-standby server out of partner-down
  in the needed direction is for rig phase L8 to show. The daemon sets `Guard.KeaGate` from `DMZ_KEA_GATE` (opt-in: `default` or a command pair; unset or `off` removes it); the guard acts on it only when `Config.KeaNative` is false, i.e. when the overlay is active and Kea HA rides it (R-SW-43, Q-HA-28).
- **Damping and the limiter.** The libraries of `internal/ha/damp` (R-HA-25, R-HA-30) are not called by the guard in either mode.

Failure behaviour added: the Kea control socket missing or refusing leaves the verdict unapplied and the guard repeats it every tick, logging `kea gate: cannot hold|release Kea`.

Tests added: TestBuildConfig_QHA18_VipPairHasAGuard, TestGuard_QHA18_VipPairRunsTheMachine, TestSyncKey_QHA18_VipPairV2, TestKeaGateWanted_RHA33,
TestKeaGate_RHA33_HoldsWhileTheNativePathLivesAndReleasesWhenItDies, TestKeaGate_RHA33_NilGateIsInert, TestKeaSocketGate_RHA33, TestKeaSocketGate_RHA33_RefusalAndListForm.
