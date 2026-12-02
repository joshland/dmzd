# The witness and the single-ip lease: plan and slice list

Owner request, 2026-12-01: "let's build the witness, and add a witness test phase to rig-sa. It was originally for shared-ha improvements."
Spec: [shared-wan-lease.md](../spec/shared-wan-lease.md) 11.14, R-SW-23 to R-SW-33 (planned; R-SW-25 built, gap). Contract: [ha-lease](../contracts/ha-lease.md).
Decisions: Q-CORE-6, Q-LEASE-1 to Q-LEASE-7; raised with this plan: [Q-LEASE-8](../decision/Q-LEASE-8.md).

## 1. What the spec and the decisions require

| Id | Requirement in short |
|---|---|
| Q-CORE-6, Q-LEASE-7 | The lease is core, the witness optional and built now as its own binary and package, `dmzd-witness`. A pair without a witness keeps today's behaviour. |
| R-SW-23 | The active node uses the WAN only while it holds a valid lease (except R-SW-28). When the lease ends it fences: BACKUP pivot (remove the shared device), `ha.fence` counted in the status JSON. |
| R-SW-24, Q-LEASE-3 | Lease `L` = 1 s, renewal every `R` = 200 ms, guard `G` = 0.5 s (starting values). Renewals and grants are signed UDP datagrams, HMAC with the sync key and the replay rules of the sync channel; HTTP stays for lease copy and takeback. |
| R-SW-25 | No clock comparison. Holder's lease ends at `t_send + L`, grantor's promise at `t_grant + L + G`, each on its own monotonic clock. Built: `lease.Holder`, `lease.Grantor`. |
| R-SW-26 | A standby never becomes active while a promise it gave is running. |
| R-SW-27 | Two nodes, no witness: the standby grants. With a witness: the witness grants, and its epoch replaces the standby's promise. |
| R-SW-28, Q-LEASE-1 | No witness and no grant: the active node keeps the WAN while its LAN shows life (carrier up and a LAN host other than the peer heard within `L`); otherwise it fences. A standby becomes active only when its own LAN shows life, both paths are silent for more than `L + G` and R-SW-26 holds. The LAN-split case is the known weakness a witness removes. |
| R-SW-29, Q-LEASE-2, Q-LEASE-5, Q-LEASE-6 | One witness per pair, never several. Both nodes reach it without the WAN. It grants the lease to one node at a time with a monotonically increasing epoch. (a) A witness failure never takes the WAN down: the active keeps the lease while the standby or the witness grants it, else R-SW-28. (b) Automatic failover needs a witness grant, with the peer silent on both paths and the standby's own promise ended; with the witness unreachable automatic failover is impossible and dmzd says so (status, AL-WIT-1, AL-WIT-2). (c) A planned handover needs no witness. (d) The admin can force a takeover (R-SW-33). (e) A witness without a working alert channel is a warning in the plan and a standing alert (AL-HA-13), not a refusal. One Go package (`internal/witness`), a standalone `dmzd-witness`, same protocol inside any dmzd. The link-local mode does not involve the witness (Q-HA-9). |
| R-SW-30 | Takeback and planned handover use the lease: the releasing node stops renewing, the receiver waits `L + G` after the last grant. |
| R-SW-31 | Status JSON and `dmzctl ha status` show holder, grantor, remaining, renewals and failures per path, `fence` count, the witness epoch and reachability, and `failover: possible\|impossible (<reason>)`. |
| R-SW-32 | Tests: injected-clock unit tests (no overlap in any interleaving), and phase scenarios for the partition cases. |
| R-SW-33, Q-LEASE-6 | `dmzctl ha takeover --force` on the standby, with its guards (refused while the peer is heard; waits `L + G`; asks for confirmation, `--yes`; logged; AL-HA-12). |
| R-SW-2, R-SW-3, R-SW-7 | No HA signalling towards the ISP; a lone survivor becomes active once the peer is silent and (with a witness) once the witness agrees or, witness unreachable, only by the admin override. |

What "the witness down" means, exactly as decided (Q-LEASE-6, owner: "Absolutely no failure on witness ... We should warn that Failover is impossible if the witness fails ... admin controls to force failover"):
the holder keeps its role and the WAN (never an outage), the standby stays standby (automatic failover impossible), both nodes say so, and recovery needs no operator: the first renewal that
the witness answers is applied again.

## 2. The protocol

**Transport.** UDP, IPv4 or IPv6, port **7947** (7946 is the link-local heartbeat), on a path that does not use the WAN (the LAN; the witness may be routed behind it). One datagram, one JSON
object. **Authority:** HMAC-SHA256 with the pair's sync key (`ha.sync_key_file`, contract ha-lease 2), the construction of `ha.SignFrame` with method `WL1` and path `/wl/<pair>`, so a
witness frame can never verify as a link-local frame (domain separation). The witness holds a copy of the pair's sync key (R-SEC-41 directory, mode 0600). It serves **one pair**
(Q-LEASE-5): a frame of another `pair` is dropped.

**Request** (node to witness; field order is the signing order):
`{"v":1,"kind":"req","op":"acquire|renew|release|probe","node":"<name>","pair":"<vrid>","boot":<u64>,"seq":<u64>,"ts":<epoch s>,"epoch":<u64 the node believes it holds, 0 none>,"sig":"<hex>"}`

**Answer** (witness to the requester's source address):
`{"v":1,"kind":"grant|refuse|info","node":"<requester>","pair":"<vrid>","wit":"<witness name>","boot":<witness boot>,"seq":<witness seq>,"rboot":<echo>,"rseq":<echo>,"ts":<epoch s>,"holder":"<name or empty>","epoch":<u64>,"l_ms":<u64>,"left_ms":<u64>,"reason":"<text>","sig":"<hex>"}`

The client keeps a table of its outstanding requests by `rseq` with the local monotonic send time; an answer is accepted only for a request it sent, so a captured answer cannot be replayed
against a later request, and `t_send` is the time of the **request** that was granted (R-SW-25). `ts` is checked inside the replay window (10 s) as for the sync channel; the witness keeps
per node the last `boot`/`seq` (strictly increasing within a boot; a new boot is accepted only with a newer `ts`, the rule of `internal/ha/ll`).

**Witness state machine** (`lease.Witness`, one holder at a time; `now` is the witness's monotonic clock). State: `holder`, `epoch`, `promise` (`lease.Grantor`: ends at `t_grant + L + G`).

| Request | Condition | Result |
|---|---|---|
| acquire from X | no holder, or promise ended, or holder is X | grant; if the holder changes, `epoch` is incremented and the holder is X; promise renewed |
| acquire from X | another node's promise is running | refuse `held by Y`, `left_ms` = the promise remaining |
| renew from X, epoch E | holder is X and E is the current epoch | grant, promise renewed, epoch unchanged |
| renew from X, epoch E | E is not the current epoch, or the holder is not X | refuse `stale epoch` or `held by Y` (the node fences, below) |
| release from X, epoch E | holder is X, E current | promise cleared at once (the holder has stopped using the WAN); grant `released` |
| probe | any | `info` with holder, epoch, remaining; no state change (reachability, status) |

**Persistence.** The witness writes `{pair, holder, epoch}` to `/var/lib/dmzd-witness/state.json` (0600, atomic rename) whenever the holder or epoch changes, so the epoch never goes back after a
restart (a stale node is fenced across a witness restart). A monotonic promise cannot be persisted: after a start with a recorded holder the witness behaves as if it had just granted that holder
(promise `L + G` from the start), so no other node is granted before the old holder's lease has certainly ended. A start with no state file begins at epoch 0 with no promise.

**Node side** (`lease.Node`, pure, injected clock; the guard feeds it; slice c):

- A node that is active and has a witness configured sends `acquire` (when it holds nothing) or `renew` every `R` (200 ms). A grant sets `Holder.Granted(t_send)`; the witness lease is valid until `t_send + L` (R-SW-25).
- A standby sends `probe` every second (reachability; `witness: up|down` in status) and `acquire` only when it wants to take over (peer silent on both paths for more than `L + G`).
- **Use of the WAN (active):** valid witness lease: yes. A *refuse* answer (stale epoch, or another node holds): fence now, no fallback (the witness is up and says no: R-SW-23, the stale-epoch case). No answer at all (witness unreachable) and the witness lease ended: Q-LEASE-6 rule 1: keep the WAN while the peer is heard on a native path (the interim stand-in for the standby's grant, Q-LEASE-8 option B) or while the LAN shows life (R-SW-28); fence only when none holds. Nothing is ever fenced because the witness is merely absent while either holds.
- **Failover (standby):** possible only with the witness reachable; the takeover needs a witness grant (epoch advanced) with the peer silent on both paths for more than `L + G`. Witness unreachable: `failover: impossible (witness unreachable)`; the standby stays dark and alerts; `dmzctl ha takeover --force` (R-SW-33) is the way out. Without a witness configured: R-SW-28's standby rule, unchanged.
- **Status:** `lease` object in the status JSON (holder, epoch, remaining_ms, renewals, failures, fence, witness reachability, failover possible or the reason).

## 3. Where the witness runs on the rigs

rig-sa has sa-a, sa-b (the pair), sa-cli (LAN client), sa-isp (the fake ISP and coordinator, on the WAN side). R-SW-29 requires a place both nodes reach **without the WAN**; sa-isp is the
WAN side, so a witness there would be unreachable when the lease matters and would test the wrong thing. **The witness runs on sa-cli** (on the LAN, so both nodes reach it through the LAN). It is a dedicated rig host (owner, 2026-11-13). The LAN-split block cuts only the a-b traffic on the LAN with nft on sa-a and sa-b and leaves sa-cli reachable from both.
The witness-down block stops `dmzd-witness.service` on sa-cli (and drops its port with nft on the nodes for a second variant); sa-cli's other roles are untouched.

## 4. Configuration, security, failure modes

**Witness process** (flags, no config file; the unit passes them): `dmzd-witness serve --pair <vrid> [--name N] [--listen [::]:7947] [--key-file /etc/dmz/ha/sync.key] [--state /var/lib/dmzd-witness/state.json] [--lease-ms 1000 --guard-ms 500]`;
`dmzd-witness status` prints the state; `dmzd-witness probe --addr host:port --pair <vrid>` sends one signed probe (it changes nothing; the rig and admins use it); `--version`, `completion bash` as today. `--pair` has no default: a witness never serves "any pair".

**Node side, schema 2 only** (slice d): `ha.witness_lease: {address: <IP>, port: 7947}`, only with `ha.wan.shared` and `ha.sync_key_file`; the existing `ha.witness` (IPv4, ping, startup table) is unchanged and
stays valid beside it. No new secret key: the sync key is the witness key (contract). Schema 1 documents keep `ha.witness` as the ping witness and get no new key, so
`reference/gateway.schema.json` (the owner's) is not touched and no patch is needed. A new key renders only into `/etc/dmz/ha-guard.json`, which is not a golden file of an example, so no golden changes are expected; slice d proves it by running the golden tests and says so.

**Security.** R-SEC-41: the key is a file in the HA key directory (0600), never in an argument or a log. Replay: MAC over the timestamp, the 10 s window, the
per-node boot/seq rule, and answers bound to the request (`rseq`). A forged or unsigned datagram is dropped and counted, never answered (no reflection, and an answer is of the same order of size as the
request, so it is no amplifier). The witness grants to any non-empty `node` name of at most 64 characters; it has no list of names (one pair, one key). TLS or pinning is not used: the
authority is the pair's HMAC key, as for the sync channel and the link-local heartbeat (Q-LEASE-3 decided signed UDP). A holder of the sync key can speak as either node to the witness: the same trust as the
sync channel (a common secret of the pair, R-SEC-47).

**Failure modes.** Witness down or unreachable: Q-LEASE-6 as in section 1. Witness restart: epoch kept, promise conservative. Witness reachable by one node only: that node holds or takes the lease; the other gets `refuse` or no
answer; never two grants. Both nodes cut from the witness and from each other, each with LAN life: both keep the WAN (R-SW-28's known weakness, accepted in Q-LEASE-6: "enough rope"); both alert. The active node cut from
the witness and the peer while the standby reaches the witness: the standby may take over (witness grant, peer silent) while the active keeps the WAN on LAN life: two active nodes. This is the residual hole of rule 1 and is
listed in the open questions of the report, not hidden. A lost datagram costs one `R`; `L` is five renewals. A stale-epoch node (it was fenced, the witness moved on) is refused on its next renew and stays fenced until it acquires again.

## 5. Slices

| Slice | Content | Status |
|---|---|---|
| plan | this document, Q-LEASE-8 | done |
| a | `internal/lease`: `Witness` (grant, epoch, persistence), `Node` (use of the WAN, fence, failover verdict), unit tests named after the ids | done |
| b | `internal/witness` (frames, replay, server, client) and `cmd/dmzd-witness` (serve, status), the systemd unit and its sandbox, packaging for Arch, deb and rpm (the unit is installed by the dmzd package, not enabled) | done |
| c1 | `witness.Runner` (the request loop feeding `lease.Node`, fake-tested), `alerts.WitnessConds` (AL-WIT-1, AL-WIT-2) with catalogue rows | done |
| c2 | the guard uses it: start the Runner from `haguardd`, the fence as a hold with reason `lease` (keepalived goes BACKUP through the hold file), a `witness` object in the status JSON (the `lease` key is the dhcp lease), `dmzctl ha status` and doctor lines, feeding `alerts.WitnessConds` in the engine, AL-HA-13 | **done**: node logic, the machine overlay and fence (`ha.LeaseView`, phase `fenced`), the hook in `haguardd` (request loop, notice listener, boot grace, cold start), the `witness` status object, `dmzctl ha status` lines, the notice firewall rule; the alert feed and doctor rows are not |
| d | `ha.witness_lease` config and validation, `dmzctl ha takeover --force`; the admin guide docs/admin/WITNESS.md exists (service only) and grows with the slice | done: `ha.witness_lease` (validation, schema_v2.json, model), `dmzctl ha takeover --force` (CLI, guard control, machine `ForceCmd`), guide; AL-HA-12 and the `L + G` wait wait for c2 |
| rig | phase **WT** (two letters: A to Z are all phases already; D is the rollback guard) for rig-sa, `tests/rig/suite_wt.py`: the witness on sa-cli, WT1 (running, both nodes reach it with the pair's key, unit verified) built, WT2..WT7 TODO skips naming section 6; wiring and judge tests in `tests/test_rig_suite.py` (PhaseWT); written, not run | scaffold done; WT2..WT7 wait for the owner's answers and slice c2 |
| later | the standby's own grant (R-SW-24, R-SW-27, Q-LEASE-8 option A), LAN-life detector (R-SW-28), handover through the lease (R-SW-30), a separate `dmzd-witness` package (Q-LEASE-7 action) | not started |

## 6. Rig blocks (named after the ids; each restores the baseline; safe to run twice)

WT1 witness installed and running on sa-cli (RSW29); WT2 both nodes obtain the lease, exactly one holds it (RSW23, RSW29); WT3 the epoch advances on failover (RSW29); WT4 LAN split with both nodes reaching the witness: exactly one node holds the WAN, checked on the wire and by addresses (RSW29, RSW28); WT5 witness down: no failover, the holder keeps its role, the alert fires, recovery (RSW29(a)(b), Q-LEASE-6); WT6 a stale epoch is fenced (RSW23); WT7 doctor, status and metrics lines (RSW31). A block the rig cannot do is a SKIP with the reason.

## 7. Decided 2026-12-01 (Q-LEASE-8): the contract grew

The owner answered the five questions of the first report ([Q-LEASE-8](../decision/Q-LEASE-8.md), verbatim) and widened the scope: the full failure contract is now
[contracts/ha-lease.md](../contracts/ha-lease.md) section 9 (states absent, operational, unreachable, faulted; the decision table of 19 failures with and without a witness; the status line `failover: allowed | blocked (reason)`;
the death knell; force-up; the separate witness key; epoch rules; the complete alert list). It replaces sections 2 and 4 of this plan where they differ: the witness key is its own key (not the sync key), a node that
loses witness and peer fences, a faulted witness reverts to today's behaviour. The built code (slices a, b, c1, d) is unchanged by this commit.

Later the same day the owner defined *faulted* as a witness that is up but cannot operate (not a silent one), added a *startup* mode to the witness, named the Raspberry Pi as the production placement, and asked for emergency commands in the shared-ha login message (R-CLI-97). The `F` = 60 s timer of the first draft is gone. The owner then asked that the witness announce its own stop: the death knell is a faulted notice with a cause (contract 9.13), so a stopping witness puts the pair on today's failover with AL-WIT-1, a risk the contract states. The owner then answered the three open points (Q-LEASE-8): `on_unreachable: block|revert` with `revert_after`; epoch is the fencing token and the boot id the session, with adoption after lost state; single-link failover with and without a witness (R-HA-41). The startup numbers (30 s, 2 confirmations per node) were confirmed ("startup numbers seem good to me. Long enough to measure, short enough to watch."). **Nothing is open;** the slices below are the work.

Slices to build (none started; the contract's 9.10 says what each does):

| Slice | Content | Status |
|---|---|---|
| k1 | the separate witness key: `ha.witness_lease.key_file`, secretfiles pattern, schema, validation, bootstrap generation and carriage as a common secret (the bundle carries the default file too), `dmzd-witness keygen`, default key and double `--key-file`, unit condition, rig use, KEY-ROTATION.md | **done** (witness side; `ha add` goes through the same bundle) |
| w1 | the witness mode machine (startup, established, faulted: `--startup 30s`, `--confirmations 2`, adoption, an accepted-clock gate), `mode` and `reason` in every signed answer, `/run/dmzd-witness/status.json` and `dmzd-witness status` showing them, refusal to change holder or epoch when it cannot save | **done** |
| w2 | witness op `seize` (force-up with `--seize`) | **done** on the witness (`lease.OpSeize`, tested); `dmzctl ha takeover --force --seize` is slice f1 |
| w3 | startup adoption of the highest presented epoch, `state_lost` in answers, the node's epoch floor file, AL-WIT-4 (no `reset` op) | **done** on the witness and as a library (`lease.EpochFloor`, `EpochRegressed`); the guard's use of the floor is c2 |
| c2 | the guard runs `witness.Runner`, the four states and the 60 s timer in `lease.Node` (LAN-life fallback dropped with a witness), fence by hold, `witness` status object, `failover:` line, `dmzctl ha status`, alert feed AL-WIT-1..5, doctor | not started |
| c3 | the two settings `ha.witness_lease.on_unreachable` (block, revert) and `revert_after`; schema fragment, validation, the guard's `unreachable-timeout` fault | **done**: keys, validation, schema, model, and `lease.Node.Configure` |
| l1 | R-HA-41, link fitness (contract 9.14): WAN, LAN and HA link inputs for a shared-WAN pair, `wan_ok`/`lan_ok`/`ha_ok`/`ready` in `/state`, the single-link failover with hold-down, hold-up and the 120 s no-takeback, AL-HA-19 and AL-HA-24; applies with and without a witness; changes today's shared-WAN behaviour | **done for a shared-WAN pair** (`ha.LinkState`, `Machine.applyLinks`, the guard's inputs, `alerts.LinkConds`; bed V24); a VIP pair does not use it; the alerts are fed (below) |
| b1 | bye frame, SIGTERM sequence, receiver rules, `POST /bye`, AL-HA-18 | **partly done**: the stop sequence (fence, release, `POST /bye` over the sync channel, the peer treats it as gone); the link-local `bye` frame (R-HA-42) and the no-witness standby knell are built and unit-tested (no linklocal bed scenario exists); AL-HA-18 is fed |
| f1 | force-up on a fenced node, `force.json`, `--release`, AL-HA-12 | **partly done**: `takeover --force` lifts the overlay and the fence in memory; `force.json`, `--release`, 24 h expiry and `--seize` are not built |
| w4 | the witness's death knell and hello: mode `stopping`, state flush, the signed faulted notice (`cause`, method `WB1`) to the learned node addresses (`peers.json`, written only when an address changes), the hello (`WH1`), `dmzd-witness stop --maintenance [--back]` with `/run/dmzd-witness/intent.json`; node side: one faulted path for notice and answer, the replay rule (boot, seq, 10 s), AL-WIT-1 with the cause | **done** on the witness (`witness.CheckNotice` and `dmzd-witness watch` are the node's side as a library and a command); the guard listening is c2 |
| m1 | R-CLI-97: the shared-ha login block (role, witness state, failover line, emergency commands) in `dmzctl motd`, its test (every command registered) | **done** (`helpcmd.HABlock`, R-CLI-97; not seen on a real console) |
| p1 | the Raspberry Pi package: separate `dmzd-witness` package and release files (deb arm64/armhf/amd64, Arch with aarch64 and armv7h, tarball), static cross-compile in CI, unit with `After=time-sync.target` and `RuntimeDirectory`, SD-wear note, the install section of docs/admin/WITNESS.md | **done**: `packaging/ci/build-witness-pkgs.sh` (deb amd64, arm64, armhf; tarballs amd64, arm64, armv7, armv6; ran here, the armhf binary is a static ARM ELF), `packaging/arch/witness/PKGBUILD` (x86_64, aarch64, armv7h; not built here, no makepkg run), CI step in `testing.yml` (not run), `witness.env.example`, WITNESS.md and INSTALL-OTHER.md; the unit already had the time-sync and RuntimeDirectory lines; not installed on a real Pi |
| g1 | guard dead-man `track_script` for keepalived | **done** (R-HA-43: `guard-alive.sh`, status file age 10 s, witness pairs only; unit-tested, bed check `deadman` in V23 (see the bed result below)) |
| rig | phase WT blocks WT2..WT7 get their judges from the table of contract 9.3 (rows 4, 5, 6, 7, 14, 16) once c2 exists | scaffold done |

## 8. Witness platforms (owner, 2026-12-01: "the witness may be on a VM, or a physical machine, but I am planning on some kind of embedded style device")

The witness is **one static binary, no cgo, no dependency on systemd, on dmzd, on the /etc/dmz layout or on an RTC**. Built here and honoured by the code: every path a flag with an environment fallback and an
empty value switching the file off; durations on the monotonic clock, the wall clock only for a frame's timestamp (a step makes frames fall outside the 10 s window: `faulted (clock)` and startup waits for an accepted clock);
SIGTERM, also as PID 1, sends the notice (the process registers its own handlers; `stop --pidfile` for a box without systemd); writes only when the holder or an address changes, status and intent on tmpfs, state
on tmpfs costs nothing but means adoption at every power cycle. Cross-compile checked for linux/amd64, arm64, arm v6 and v7, mips, mipsle and riscv64 (`CGO_ENABLED=0`, about 4 MB stripped). Slice p1 names them as the targets and
adds the separate package (deb arm64, armhf and amd64; Arch with aarch64 and armv7h; a tarball of binary and unit for anything else) and the CI cross-build. Not measured: resident memory on a device.
The rig's placement on sa-cli stays a test placement.

## 9. Guard integration (slices c2 machine part, b1, f1 as built; for the owner's review)

**For owner review: what changed for a pair that has `ha.witness_lease`.** A pair without it is unchanged: `Obs.Lease` is nil, the machine, the hold file, the status and every golden are byte for byte what they were.

1. **The standby is held by an overlay while it has no lease grant.** Its phase stays `ready` (so `Ready`, takeback and handover work as before); only the hold file keepalived tracks is 1, and the status says
   `hold: true, reason: failover blocked: <why>`. It lifts when the standby holds a grant: the witness operational and granted it, or the peer has stopped using the WAN (its VRRP state is not MASTER, it is
   yielding or fenced, or its guard announced its stop), and the witness then grants the lease at once because the leaving holder released it. A witness that is faulted or absent leaves the standby as before.
2. **The holder** asks the witness every 200 ms. With the witness silent and the peer heard it keeps the WAN; with the witness **and** the peer silent it is fenced (phase `fenced`, hold true, the shared device
   goes through the existing pivot) once the lease has lapsed; a faulted witness never fences it.
3. **Two additions to the contract, for you to confirm or refuse:** (a) a **boot grace** of 60 s: a holder is not fenced for lack of a lease in the first minute after its guard starts, and (b) a **cold start**
   with the witness down or young and both nodes up with nobody MASTER: after the grace the **primary** goes active without a grant (there is no failover to block, only a pair with no WAN); the lease follows when
   the witness answers. Without (b) a pair that boots while the witness is down has no WAN until the witness is back.
4. **Planned handover and takeback** need no witness: `ha failover`, maintenance and takeback make the peer's VRRP state non-MASTER, the standby sees it, asks for the lease and gets it after the leaving node's promise
   (at most L + G, 1.5 s) or at once if it released.
5. **The guard's stop (SIGTERM)** fences the holder first, then releases the lease at the witness and tells the peer (`POST /bye` on the sync channel, the death knell over the channel that exists; the link-local `bye`
   frame of contract 9.5 is not built). SIGKILL and power loss fall back to timeouts.
6. **The override** is `dmzctl ha takeover --force`: it lifts the overlay or the fence on this node and ignores the lease until the guard restarts (the `force.json` persistence, `--release` and `--seize` are not
   built). It is refused while the peer is heard on any path (class other than dead).
7. **What it costs:** while the witness is unreachable a standby is held and an active node that dies is not replaced until the witness is back or an admin forces it (Q-LEASE-6, owner's answer 1).

Status: c2 machine part, b1 over the sync channel and f1 in memory are built and unit-tested; the bed scenario is `tests/vm/flow.py V23` (results in the report). Link fitness (l1) is built (below); the login block (m1) is built.

**Bed result (`python3 tests/vm/flow.py V23`, local KVM, shared-WAN pair with a witness on the LAN client, this checkout's guard and witness): 35 checks, all passed on the last run**, after the runs found and
fixed these in the guard (each has a named unit test): a holder fenced because its peer is a BACKUP (the peer's VRRP state means "peer not holding the WAN" only for a standby's view); a standby the lease holds
in FAULT was no longer "ready" for takeback; a node in maintenance or in phase yield or fenced kept (re)acquiring its own lease and refused the peer for 80 s; the lease was released while the shared device was
still up (the pivot waits up to 5 s for its rate limit); the death knell was cleared by the stopping guard's last answer. What V23 covers: the pair comes up with one active node and the lease held; the witness stops
politely (a faulted notice, today's failover, the holder keeps the WAN) and its hello brings both nodes back; SIGKILL of the witness (unreachable, the standby held with its reason, the holder keeps the WAN, the
client works); the HA link, the LAN heartbeat and the link-local heartbeat cut with both nodes reaching the witness (exactly one holder, in 25 samples); a planned handover (`ha failover`) and a takeback
(`ha takeback`, from the secondary) with the witness; SIGTERM of the active guard (fence, release after the device is gone, the peer told, the standby takes over, 16 s here, most of it the pivot and VRRP timers);
the witness down and the active node dead (the standby stays dark) and `dmzctl ha takeover --force`. **Not run on the bed:** the witness restarted with a stopped holder (row 9 as a timing case), clock
steps, state loss and adoption with real nodes, a witness on IPv6, a VIP pair, a real power cut. Several earlier runs of V23 also hit unrelated load: the host was shared with another session's guests (load
average 15) and one run lost a guest agent.

### Link fitness (l1, R-HA-41), as built

A shared-WAN guard reads three links of its node: WAN (the carrier of the shared device and, on the holder, the ISP gateway answering on it; on a standby the carrier of the underlay NIC), LAN (carrier) and HA (the peer is
heard on either path). Each is debounced (down after 3 s, up after 10 s), published in the state document, and read from the peer. The holder gives up the role (phase `yield`, reason `link failover: ...`) when exactly one of WAN
or LAN is down and the peer is fit; with two or more down, or the peer unfit or unknown, it stays and sets `link_alarm`. A node that gave the role up does not take it back for 120 s nor while a link of its own is down (manual
takeback is refused with the reason). Without `Obs.Links` (any other pair) nothing changes. Not built: a VIP pair, the limiter of R-HA-30 for this path.

**To confirm (owner):** the 60 s boot grace and the cold-start rule of item 3 above are still two additions that you have not confirmed; the code has them, and either can be removed.

**Bed result (`python3 tests/vm/flow.py V24`, the V23 bring-up without a witness): 21 checks, all passed on the last run.** It covers: a 1.5 s unanswered gateway ping on the holder's WAN is damped (nothing moves); the holder's WAN carrier down: the peer takes the WAN in 3 to 7 s, the client works, the guard logs `link failover`, never two holders; the link back for 40 s: the role does not go back, and `dmzctl ha takeback` is refused with the 120 s reason; WAN down and the HA paths cut on the holder: `link_alarm` set, no failover; WAN down on the holder with the peer's underlay down: stays, the alarm says the peer is not fit. Findings of the runs: the bed's LAN device carries the VRRP instance, so a LAN link loss is already today's VRRP failover (the LAN case of the guard is for a carrier loss keepalived does not see); `ip link set wan0 down` is a real outage (networkd drops the DHCP address), so the flap case uses an unanswered ping. Not run on the bed: a VIP pair, a real WAN link flap storm, the combination with a witness.

### Alert feed and doctor rows (c2, l1), as built

`alerts.GuardConds` reads the guard's status file and returns AL-WIT-1 (witness unreachable 15 s, or faulted with its cause), AL-WIT-2 (unreachable, on the standby), AL-WIT-5 (phase `fenced`), AL-HA-19 and AL-HA-24 (links). The engine rule
`Service.guardRule` and `dmzctl doctor` (checks `ha.witness` and `ha.links`) both call it, so they cannot disagree. **The link-critical alert is AL-HA-24, not AL-HA-20**: AL-HA-20 was already the VRRP FAULT alert in the catalogue
(the contract and R-HA-41 are corrected). AL-HA-18 (the peer's knell, from the guard's `peer_bye`) is fed too. Not fed: AL-WIT-4 (it needs the acknowledge flow), AL-HA-12 (force.json), AL-HA-13 (alert push channel check).

**For owner review (g1, R-HA-43): two changes to a witness pair.** (a) A dead-man check of the guard: keepalived fails the node when `/run/dmz/ha.guard` is older than 10 s (the contract said `L + 2G`; 10 s so that a restart by systemd does not fail a holder over). (b) For the lease the peer is "heard" through its guard only (its state or a link-local heartbeat), not by a ping: the first bed run of the dead-man check showed a hung guard on a host that still answers pings kept the standby blocked ("peer heard"), so the holder went FAULT and nobody took the WAN. Without (b) the dead-man check would cause an outage. A holder with a lapsed lease and a witness down now fences when only pings reach the peer.
