# SW (lease). The single-ip lease, the witness and the link-local transport of a shared-WAN pair (R-SW-23 to R-SW-33, R-SW-36 to R-SW-40)

The second half of the shared-WAN area; the first half (config, pivots, the guard, takeback) is [shared-wan.md](shared-wan.md). R-SW-23 to R-SW-33 keep their numbers and their text), plus what dmzd built for the pair's transport on IPv6 link-local and the pairing of the nodes (R-SW-36 to R-SW-40, new in
dmzd; decisions Q-HA-9 and Q-HA-10, plan in [docs/dev/design/ha-linklocal.md](../dev/design/ha-linklocal.md)).

Contracts: [ha-lease](../contracts/ha-lease.md) (the link-local frames, the pin, and the lease and witness messages as far as they are designed), [ha-guard](../contracts/ha-guard.md) (the
guard's status JSON, which carries the link-local paths).

**What is built and what is not.** The lease itself (R-SW-23 to R-SW-33) is **not wired into dmzd's guard**: `internal/lease` and `internal/witness` hold the witness service and the node's lease logic (R-SW-29, built, gap), and `dmzd-witness serve` runs; no node uses it yet. What is built is the transport layer the lease is meant to ride on: a signed UDP heartbeat per link-local path,
each path seen separately (R-SW-36), the pairing step that pins the peer's key (R-SW-38), and the WireGuard overlay between the pinned nodes (R-SW-39). Without the lease the pair's protection
against two active nodes is the guard of [shared-wan.md](shared-wan.md) (11.4: every start held, R-SW-9), which does not fence a partitioned active node.

## 11.14 The single-ip lease

Decided 2026-10-26: for a shared WAN the lease is **core** in dmzd; the witness is **core-optional** (dmzd runs without one; with one it gives more certainty); the hardware watchdog is
**later**. dmzd keeps the 11.4 state machine and adds this section on top. Decisions: Q-LEASE-1 to Q-LEASE-6 (decided 2026-10-27); the values `L`, `R` and `G` are starting values to be
measured in phase W (Q-LEASE-3).

**What it adds to 11.4.** The guard prevents two active nodes *by construction of the hold and the notify*: every start is held, and a non-holder never becomes active beside a live
peer (R-SW-9). It does not fence a partitioned active node: the holder keeps the WAN when the HA link breaks. The lease closes that gap: a node uses the WAN only while it holds
a valid lease, and a standby takes over only after the lease it granted has expired.

**R-SW-23** (planned; Q-LEASE-3) The active node shall use the WAN (shared device present, address configured, dhcpcd running) only while it holds a valid lease, except as R-SW-28 allows. When
the lease ends it shall fence itself: run the BACKUP pivot of 11.6 (remove the shared device), and count `ha.fence` in the status JSON. Not built: no lease, no fence counter.

**R-SW-24** (planned; Q-LEASE-3, Q-HA-9) The lease is granted for a duration `L` and renewed every `R` (starting values `L` = 1 s, `R` = 200 ms; Q-LEASE-3). A renewal and its grant are signed
UDP datagrams using the HMAC key and the replay rules of the sync channel ([ha-guard](../contracts/ha-guard.md) 3.1); they are sent on every heartbeat path (the HA link and the LAN, 11.4), and one
grant on any path renews. HTTP (the sync channel, or its dmzd API replacement) stays for the lease copy and takeback. **What exists:** the signed per-path heartbeat these datagrams are to travel
with (R-SW-36: the same HMAC construction, its own replay rule, one verdict per path, at one frame a second); renewals and grants do not exist, and a LAN path without a heartbeat interface is still the ICMP `peer_lan` ping of 11.4.

**R-SW-25** (built, gap; TestLease_RSW25_HolderEndsAtSendPlusL, TestLease_RSW25_GrantorPromiseEndsAtGrantPlusLPlusG, TestLease_RSW25_HolderStopsBeforeGrantor; Q-LEASE-3) No clock comparison. The holder's lease ends at `t_send + L`, measured on its own monotonic clock from the moment it *sent* the request that was granted. The
grantor's promise ends at `t_grant + L + G`, measured on its monotonic clock from the moment it granted (`G` = guard interval, starting value 0.5 s, which covers clock-rate drift and
scheduling). Because `t_send` is before `t_grant`, the holder always stops first. (Today's guard and heartbeat use wall-clock epoch seconds: [ha-guard](../contracts/ha-guard.md).) **Gap:** only the arithmetic is built (`internal/lease`: `Holder`, `Grantor`, injected monotonic offsets, unit-tested); nothing sends a request, applies a grant or reads it in the daemon.

**R-SW-26** (planned) A standby shall not become active (MASTER pivot) while a promise it gave is running. This adds to the 11.4 conditions; R-SW-7 (a lone survivor becomes active) still
holds once the promise has ended.

**R-SW-27** (planned; Q-LEASE-6) Grantors, two nodes and no witness: the standby grants the active node's lease. With a witness configured (R-SW-29), the witness grants it, and the standby's
promise is replaced by the witness epoch.

**R-SW-28** (planned; Q-LEASE-1) Two nodes, no witness (Q-LEASE-1, option b): the case of a dead standby. A standby that dies stops granting, and plain R-SW-23 would fence a healthy active
node. So when renewals stop, the active node keeps the WAN past the end of its lease while its LAN shows life: the LAN carrier is up and a LAN host other than the peer was heard (ARP, ND or a
DHCP request) within the last `L`. When its LAN shows no life it fences (R-SW-23). The standby becomes active only when its own LAN shows life, both heartbeat paths have been silent for longer
than `L + G`, and R-SW-26 holds. The case this rule gets wrong is a LAN split in which each node still hears clients but neither hears the other on either path: both then use the WAN. The user
documentation shall state this weaker guarantee and name a witness (R-SW-29) as the way to remove it. With a witness configured, R-SW-29 decides instead; its active side falls back to this rule
when neither the standby nor the witness grants. Not built: no LAN-life detector (Q-LEASE-1's actions are open).

**R-SW-29** (built, gap; TestWitness_RSW29_GrantTable, TestWitness_RSW29_ChangedOnlyWhenTheHolderMoves, TestWitness_RSW29_RestartKeepsEpochAndIsConservative, TestState_RSW29_SaveLoadMode0600, TestNode_RSW29_WitnessDownNeverTakesTheWANDown, TestNode_RSW29_FailoverNeedsAReachableWitnessAndAGrant, TestFrame_RSW29_RoundTripAndMAC, TestFrame_RSW29_NotALinkLocalFrame, TestServer_RSW29_GrantsOneHolderAtATimeAndAdvancesTheEpoch, TestServer_RSW29_DropsForgedReplayedAndForeignRequests, TestServer_RSW29_BoundedReplayTable, TestServer_RSW29_RestartKeepsTheEpochOnDisk, TestClient_RSW29_OverUDPLoopback, TestClient_RSW29_NoServerIsNoAnswer, TestUnit_RSW29_WitnessUnitIsShippedAndSandboxed, TestRun_RSW29_CommandLine, TestWitnessLease_RSW29_Validate, TestSchemaV2_RSW29_WitnessLease, TestWitnessMode_RSW29_StartupGrantsNothingNewUntilEstablished, TestWitnessMode_RSW29_StartupHonoursTheRecordedHolderAndAdoptsAHigherEpoch, TestWitnessMode_RSW29_FaultedAndStoppingRefuseAsTheContractSays, TestWitnessMode_RSW29_SeizeMovesTheLeaseAtOnceWithAHigherEpoch, TestEpochFloor_RSW29_FileOnlyWrittenWhenItRises, TestEpochRegressed_RSW29_OnlyAnEstablishedWitnessCanRegress, TestServer_RSW29_StartupModeInEveryAnswer, TestServer_RSW29_FaultedOnAFailedStateWriteRecoversWhenItWritesAgain, TestServer_RSW29_CorruptStateFileStartsFaultedNotDead, TestServer_RSW29_ClockJumpFaultsAnEstablishedWitnessAndRecovers, TestServer_RSW29_PeersFileWrittenOnlyWhenAnAddressChanges, TestServer_RSW29_TwoAcceptedKeysForARotation, TestAnnounce_RSW29_NoticeIsAFaultedNoticeWithACauseAfterTheFlush, TestCheckNotice_RSW29_FreshnessAndReplay, TestHello_RSW29_SentToTheKnownNodesAtStartInStartupMode, TestServe_RSW29_HelloAtStartNoticeOnContextEndStateFlushed, TestIntent_RSW29_ReadAndWrite, TestStatus_RSW29_ShowsTheLiveModeFromTheStatusFile, TestKeygen_RSW29_MakesAnIndependentKey0600AndNeverOverwrites, TestStop_RSW29_MaintenanceLeavesTheIntentThenStopsTheUnit, TestWatch_RSW29_VerifiesTheNoticeAndTheHello, TestCommonRefs_RSW29_WitnessKeyIsACommonSecret, TestEnsurePrimarySecrets_RSW29_MakesTheWitnessKeyBesideTheSyncKey, TestView_RSW29_AbsentIsTodaysBehaviour, TestView_RSW29_OperationalStartingUnreachable, TestView_RSW29_FaultedRevertsToTodaysFailoverAndTheHolderIsNotFenced, TestView_RSW29_NoticeAndHello, TestView_RSW29_OnUnreachableBlockOrRevert, TestView_RSW29_HolderFencesWhenWitnessAndPeerAreLostButNotWhenFaultedOrAbsent, TestView_RSW29_CrashLoopAndFlappingAreFaulted, TestView_RSW29_EpochRegressionIsFaultedUntilTheWitnessRestarts, TestStatusDoc_RSW29_ContractLines, TestWitnessLease_RSW29_Validate, TestWitnessConds_RSW29_WitnessDownIsAWarningAndFailoverIsImpossibleOnTheStandby, TestRunner_RSW29_ActiveAcquiresThenRenewsAndAFailedWitnessKeepsTheWAN, TestRunner_RSW29_StandbyProbesAndAcquiresOnlyToTakeOver, TestRunner_RSW29_RefusalFencesAndTheNodeAcquiresAgain; Q-LEASE-2, Q-LEASE-5, Q-LEASE-6, Q-CORE-6) Witness (optional, **one** per pair, Q-LEASE-5): a third party that both nodes reach without the WAN (on the LAN, or routed
behind it) and that grants the lease to one node at a time, with a monotonically increasing epoch. With a witness configured (Q-LEASE-6): (a) **a witness failure never takes the WAN down**:
the active node keeps its lease while the standby *or* the witness grants it, and when neither does the active side of R-SW-28 applies; (b) **automatic failover needs the witness**: the
standby becomes active by itself only with a witness grant, while the peer is silent on both paths and its own promise has ended (R-SW-26); while the witness is unreachable, automatic failover
is impossible and dmzd shall say so (status, and the alerts AL-WIT-1 and AL-WIT-2, which are not built); (c) a planned handover between nodes that hear each other needs no witness (R-SW-30); (d) the admin can
force a takeover (R-SW-33); (e) a configuration with a witness and no working alert channel shall be warned about in the plan and raise a standing alert (AL-HA-13, not built), not refused (
D-4; the admin has the last word). What runs it (Q-LEASE-2): one Go package in the dmzd module (`internal/witness`), built as a small standalone `dmzd-witness` for several platforms (Linux
amd64 and arm64 first), and also runnable inside any dmzd, with the same protocol. It replaces the ping-only `ha.witness` of 11.4 when configured as a lease witness; the ping witness stays
for the startup table. **Built on the witness side (slices a, b, c1, d, k1, w1 to w4, docs/dev/WITNESS-PLAN.md):** `lease.Witness` (one holder, a monotonic epoch, the promise to `t_grant + L + G`, a restart that keeps the epoch, the state file) with the modes startup, established, faulted and stopping of the contract (30 s and 2 confirmations per node, an accepted clock, causes, `seize`, adoption of the highest epoch after lost state), and `lease.Node`; the signed UDP protocol with `mode`, `cause`, `state_lost` and the boot id in every answer, the faulted notice and the hello (own methods and paths, the node-side freshness check `witness.CheckNotice`), two accepted keys for a rotation, the peers file written only when an address changes; `dmzd-witness serve|status|stop --maintenance|probe|watch|keygen` and `dmzd-witness.service` (sandboxed, `RuntimeDirectory`, ordered after time-sync); the witness's own key `ha.witness_lease.key_file` (schema, validation, secretfiles, made by `dmzctl bootstrap`, carried as a common secret); the node's epoch-floor file; the node's pure logic of the contract (`lease.Node`: the five-state view of the witness, the faulted judgements, `on_unreachable` block or revert, the holder's fence with the witness and peer lost, the failover verdict, the three status lines). All unit-tested on injected clocks; sockets on loopback. **Gap:** nothing in the guard sends a request, listens for a notice or applies a grant (the machine integration, slice c2, is the contract's design question 9 of WITNESS-PLAN.md), so no node fences and failover does not use the witness; the status JSON and `dmzctl ha status` show nothing of it; AL-WIT-1 and AL-WIT-2 conditions exist (`alerts.WitnessConds`) but nothing feeds them, and AL-HA-13 does not exist; `ha.witness_lease` is validated and resolved into the model but nothing reads it; the nodes' firewall has no rule for the notice port; the witness is in the `dmzd` package, not a package of its own (Q-LEASE-7, slice p1); no rig has run it. The link-local mode does not involve
the witness (Q-HA-9).

**R-SW-30** (planned) Takeback (11.5) and the planned handover shall use the lease: the releasing node stops renewing, and the receiving node becomes active only after the old lease has ended
(`L + G` after the last grant). The measured outage of a handover shall include this.

**R-SW-31** (planned) Status: the status JSON ([ha-guard](../contracts/ha-guard.md) 3.3) and `dmzctl ha status` shall show the lease state: holder, grantor, remaining time, renewals and failures
per path, `fence` count, the witness epoch and its reachability, and whether automatic failover is possible now (`failover: possible|impossible (<reason>)`). Today the status shows the
link-local paths only (R-SW-36).

**R-SW-32** (planned) Tests: the injected-clock unit tests of 11.4 extended with the lease (no overlap in any interleaving of kill, partition of each path, hang, clock-rate skew within `G`),
and phase W scenarios for the partition cases (an HA link cut with the LAN alive; both paths cut; the standby killed; the witness off: no WAN change and the alerts on both nodes; the witness
off and the active node killed: the standby stays dark and alerts, and a forced takeover (R-SW-33) works). The injected-clock machine tests of 11.4 exist (`internal/ha`, R-SW-6 to R-SW-10);
their lease extension does not.

**R-SW-33** (built, gap; TestTakeover_RSW33_Cli, TestTakeover_RSW33_NeedsASharedWanPair, TestForceCmd_RSW33_RefusedWhilePeerIsHeardReleasedWhenSilent, TestGuard_RSW33_ControlTakeover; Q-LEASE-6) Admin override: `dmzctl ha takeover --force` on the standby (and its API call) makes it active without a witness grant. It shall be refused while the peer is
heard on any path (use a planned handover, R-SW-30); it shall wait until any promise this node gave has ended (`L + G`); it shall ask the admin to confirm that the other node is down or cut
off from the WAN, because two active nodes are possible otherwise (`--yes` for scripts); it is logged with who and when, and raises AL-HA-12. Without a witness the same command overrides
R-SW-28's wait. **Built:** the command, its confirmation and `--yes`, the guard's `takeover` control command (refused while the peer is heard on any path; the release is logged with who asked). **Gap:** there is no promise to wait out until the standby's own grant exists (`L + G` wait not built); AL-HA-12 is not raised; no API call; without a witness it does not yet override R-SW-28's wait (not built either).

**Later (not core):** hardware watchdog. dmzd feeds `/dev/watchdog` only while the HA state machine is healthy, so a hung kernel or a wedged dmzd reboots the node instead of keeping the
WAN. Fencing hardware (a switch port or a smart plug) is in the same tier. A replacement of keepalived by dmzd itself, which would carry the lease in the same
state machine, is a direction only ([Q-HA-18](../decision/Q-HA-18.md)).

## 11.16 The link-local transport (dmzd)

An opt-in mode of a shared-WAN pair in schema 2 (Q-HA-9, option B): the nodes find and hear each other over IPv6 link-local addresses on the HA link and on any listed interface, with no
configured address and no route, so a heartbeat runs on every path regardless of its configuration and nothing changes in v4 or v6 routing. Three layers: (1) the native hello and heartbeat
per interface (R-SW-36); (2) WireGuard over link-local between the pinned nodes (R-SW-39); (3) fixed inner ULA addresses by role inside that tunnel (R-SW-39). VRRP stays on keepalived with a
v4 transport on the HA link (keepalived refuses an IPv4 VIP over a link-local transport; spike: [ha-linklocal-spike.md](../dev/design/ha-linklocal-spike.md)), so `ha.interface.address` and
`ha.peer` stay required. Off for every schema 1 document and every reference example: no golden changes (DEVIATIONS row Q-HA-9).

**R-SW-36** (built, gap; TestLL_QHA9_RSW24_PathsReportedSeparatelyAndCountAsAlive, TestObs_QHA9_RSW24_LLPathCountsAsAlivePeer, TestRuntime_QHA9_RSW24_AStandbyNeverBecomesActiveBesideALiveLLPath,
TestStatus_QHA9_RSW24_LLPathsOnlyInLinkLocalMode, TestVerdict_RSW24_Transitions, TestHandle_RSW24_UnsignedNeverDiscovers, TestHandle_QHA9_Replay, TestFrame_QHA9_RoundTripAndMAC,
TestDiscovery_QHA9_HelloThenHeartbeats, TestLinkLocalFrom_QHA9_Tentative, TestSockets_QHA9_VethPair, TestLLInterfaces_QHA9_OnlyInLinkLocalMode, TestHaLinkLocalFirewall_QHA9,
TestHaLinkLocalFirewall_QHA9_OffByDefault, TestLLHeartbeatPort_QHA9_EqualsLibraryDefault; rig L1, L4, L5, L6; Q-HA-9) **The link-local heartbeat.** With `ha.link.mode: linklocal` the guard
shall run one heartbeat path per interface (the HA interface, then each `ha.link.heartbeat_interfaces` entry, without duplicates): it waits until the interface's `fe80::` address is no longer
tentative (bounded at 10 s, then retried every 2 s), binds UDP port **7946** on that address and on `ff02::1` of the interface, sends a signed **hello** to `ff02::1` while the peer is unknown
and, once a valid frame told it the peer's address, a signed **heartbeat** to that address every second (with a unicast hello every fifth tick, and every tick while a pinned peer's key is not
seen). Frames, signing and replay rules: [ha-lease](../contracts/ha-lease.md). A path is **up** while a valid heartbeat arrived within the last 3 s (three intervals); each path has its own verdict
(up, last heard, the peer's link-local address, dropped frames, the reason when down, the key state of R-SW-38), reported separately in the status JSON (`ll_paths`, only in this mode) and by
`dmzctl ha status` (one `ll path` line each). Any path up makes the peer alive for the guard: class `link_down` at least (11.4), so a node that hears the peer only on link-local is held and
never becomes active beside it (R-SW-9). A path whose socket cannot open reports why (for example the DAD wait) and is down. SIGHUP adds and removes paths to match the config; a changed key or pin
restarts them all. The rulesets accept, on each of those interfaces, ND (`nd-neighbor-solicit`, `nd-neighbor-advert`) and `udp dport 7946` from `fe80::/10` to `fe80::/10` or `ff02::1`
(comments `HA link-local (Q-HA-9) <if>: ...`), in the main and the hold ruleset. **Gaps:** this is a liveness signal, not the lease (R-SW-24 to R-SW-28 are not built); nothing refuses a
heartbeat interface that is `wan.name` or the underlay (a hello there would be HA signalling towards the ISP, which R-SW-2 forbids; the output rules of 11.3.3 drop only IPv4 multicast; read from
the code, not tested); the rig phase L ran on one Proxmox host (docs/ci/TESTING.md).

**R-SW-37** (built, gap; TestHALink_QHA9, TestHALink_QHA9_Overlay, TestHAPeerKey_QHA10, TestSysctlSection_QHA9_LinkLocalGolden, TestSysctlSection_QHA9_HeartbeatInterfaceOnlyEnablesIPv6,
TestHaLinkLocalNetworkd_QHA9; rig L7; Q-HA-9, Q-HA-10, Q-CFG-4) **Config** (schema 2 only): `ha.link: {kind: dedicated | vlan, vlan, heartbeat_interfaces: [...]}`
and `ha.peer_key`. Errors: `ha.link: needs schema_version: 2 (Q-HA-9)`, `ha.link: must be a mapping`, `ha.link.<k>: unknown key`, `ha.link.mode: this key is gone: ... (Q-HA-26)`,
`ha.link.kind: must be 'dedicated' or 'vlan' (Q-HA-9)`, `ha.link.vlan: required when kind is 'vlan' (Q-HA-9)`, `ha.link.vlan: only
with kind 'vlan' (Q-HA-9)`, `ha.link.vlan: must be an integer 1-4094 (Q-HA-9)`, `ha.link.overlay: this key is gone (Q-HA-14)`,
`ha.link.heartbeat_interfaces: must be a list of interface names`, `ha.link.heartbeat_interfaces[i]: unknown interface
'<n>' (Q-HA-9)`; `ha.peer_key: needs schema_version: 2 (Q-HA-10)`, `ha.peer_key: must be the peer's pair public key: 44 characters
of base64 (32 bytes); ...`. Every pair is link-local (R-SW-44): the mode is the default and the key may be left out. The model adds the HA interface's IPv6 sysctls (`disable_ipv6` 0, `accept_ra` 0, `forwarding` 0,
`addr_gen_mode` 0; admin values of the `sysctl` section win), and IPv6 on for each heartbeat interface. **Gap:** a pair with no `ha.sync_key_file` (allowed in a VIP pair, Q-HA-26) renders the sysctls and the
firewall rules and has no heartbeat and no pairing (`dmzctl ha pair` refuses: `pairing needs ha.sync_key_file ...`).

**R-SW-38** (built; TestPair_QHA10_ConfirmStoresThePinAndBothSidesShowTheSameCode, TestPair_QHA10_DeclineStoresNothing, TestPair_QHA10_RePairReplacesAndIsLogged,
TestPair_QHA10_ConfigPeerKeyIsThePreSeed, TestPair_QHA10_ShowKeyAndRefusals, TestCode_RSW38_BothSidesDeriveTheSameCode, TestCommit_RSW38_ContractVectors, TestCode_RSW38_LabelsAreDomainSeparated, TestVerifyReveal_RSW38_TheCommitmentBinds,
TestCode_RSW38_GrindingCannotChooseTheCode, TestPair_RSW38_AttackerAndOldPeerAreRefused, TestKeys_QHA10_PublicDerivationAndFingerprint, TestCheck_QHA10_PinStates,
TestStore_QHA10_KeyAndPinFiles0600, TestHello_QHA10_AdvertisesPairKeyUnderTheMAC, TestPath_QHA10_PinGatesKeyBearingState, TestPath_QHA10_MismatchPathIsNotUp,
TestPath_QHA10_RestartedPeerRelearnsTheKey, TestDiscover_RSW38_CommitThenRevealFindsThePeerKey, TestDiscover_RSW38_RefusalsAndTheCommitmentBinds, TestHandle_RSW38_RevealBeforeCommitIsRefused, TestDecode_RSW38_PairingVersion,
TestHandle_RSW38_ReplayedPairingFramesAreDropped, TestBootstrap_QHA10_RunsHaPairAroundTheGuardAndSecondRunSaysOk,
TestBootstrap_QHA10_DeclinedCodeRefusesAndStillRestartsTheGuard, TestPair_RSW38_YesKeepsRevealingOverALossyLink; rig L2, L3; Q-HA-10, Q-HA-20) **Pairing: compare and confirm.** Each node has a pair key (X25519, the WireGuard text form,
`/var/lib/dmz/ha/pair.key`, 0600, made on first use). `dmzctl ha pair` (on both nodes at about the same time; link-local mode with a shared WAN and a sync key of at least 32 bytes) finds
the peer by a signed hello on the HA interface that advertises the peer's public key (waits up to `--timeout`, default 120 s) and runs the **commit-then-reveal exchange** (pairing protocol 2, Q-HA-20,
[../contracts/ha-lease.md](../contracts/ha-lease.md) 3): each node sends `H(pub, nonce)` first and reveals `pub` and `nonce` only after it holds the peer's commitment; a reveal that does not open its
commitment, a changed commitment or a reveal first fails the command at once with nothing pinned, and a peer that sends a key but no commitment (pairing protocol 1) is refused after the timeout, with no
fallback (old and new nodes cannot pair; a pin made earlier stays valid). A node sends its reveal as soon as it holds the peer's commitment, also when that
completes its own exchange, and then keeps sending its commitment and reveal every interval for at least `3 × interval + 2 s` however fast the confirm comes
(`--yes` answers in milliseconds), so a peer that started first and is still waiting gets the reveal over a link that loses a datagram (report-73). It then prints the peer's name and link-local address, both key
fingerprints (`SHA256:` and the unpadded base64 of the key's SHA-256) and a six-digit code derived from **both public keys and both nonces** (`"123 456"`), which an attacker who can choose its key cannot
steer to match the other console's code (one guess in 10^6 per attempt, where the version 1 code over the keys alone could be ground in about 2^20 tries), keeps announcing itself meanwhile, and asks `Does the
other node show the same code (<code>)? Pin this peer? [y/N]`. Only a yes stores the peer's key as the pin (`/var/lib/dmz/ha/peer.json`, 0600, with the time, the code, the source
`confirmed`, this node's key, the replaced key on a re-pair, and the peer's link-local address); a no stores nothing and fails. A re-pair that replaces a different pinned key warns first;
an equal key is "already pinned"; an equal key at a new link-local address refreshes only the address. `ha.peer_key` in gateway.yml is the pre-seed and wins: an equal advertised key is pinned
with source `config` without the question, a different one is refused (`REFUSED: ...`). Every pin, re-pair, refusal and decline is a line in `/var/lib/dmz/ha/pair.log`. `--yes` skips the
question (automation only); `--show-key` prints this node's public key for `ha.peer_key` on the peer. Afterwards the guard is reloaded to use the pin. `dmzctl bootstrap` runs this step itself
(`linkpair`), stopping the guard around it and starting it again even when the code is declined. **In the heartbeat:** a pinned path refuses a hello with any other key (or none), marks the
path `mismatch` (not up, even if heartbeats still verify) and logs `SECURITY: link-local path <if>: the peer advertises <fingerprint|no key> but <fingerprint> is pinned; hello refused (a
re-pair is `dmzctl ha pair`, an admin decision)` for every refused hello. Key states per path: `unpinned` (no pin: the heartbeat works, no key-bearing state is accepted), `pinned`, `mismatch`,
`silent` (pinned, no key seen yet). Only `pinned` allows key-bearing state (the overlay, R-SW-39).
**Rig proof pending** for pairing protocol 2: block L2 (`dmzctl ha pair --yes` on both nodes, the same code) has not run on the new build.

**R-SW-39** (built, gap; TestLinkOverlay_QHA9_Golden, TestLinkOverlay_QHA9_InnerULAByRole, TestLinkOverlay_QHA9_NotCreatedUnpinned, TestAttach_QHA10_OnlyAPinnedPeerWithAnLLAddressActivates;
rig L8; Q-HA-9, Q-HA-10) **The overlay over link-local.** In the link-local mode, and only when this node has its pair key and a stored pin that carries the
peer's link-local address and matches the effective pin (`ha.peer_key` when set, else the stored one), the render shall add the WireGuard interface `wgha0` (networkd
`07-dmz-wgha.netdev`, `27-dmz-wgha.network`): this node's pair key as the WireGuard key (copied by the apply to `/etc/dmz/ha/wgha0.key`, 0640, group systemd-network), the pin as the peer,
UDP port **51910**, keepalive 5 s, `AllowedIPs` = the peer's inner address /128. The endpoint `[<peer fe80::>%<ha link>]:51910` is not in the netdev (networkd cannot resolve a scoped
link-local endpoint, rig run 110): the apply sets it with `wg set` when `wg show wgha0 endpoints` differs, and `dmz-ha-overlay-endpoint.service` sets it again at boot. Inner addresses: `fd` and
the first 5 bytes of SHA-256(`dmz-ha-overlay/<vrid>`) is a /48, its first /126 is the overlay subnet, the primary is `::1` and the secondary `::2` (nothing is exchanged). Firewall: `iifname <ha
link> udp dport 51910 accept` and `iifname wgha0 ip6 saddr <peer inner> accept` in the main and hold rulesets. Without all of the above nothing is rendered, no file and no rule: the overlay is
never created unpinned. VRRP, the heartbeat and conntrackd stay native. **Gap** (docs/dev/design/ha-linklocal.md step 6; what depends on the overlay and how each piece fails: [overlay-dependencies](../dev/design/overlay-dependencies.md), Q-HA-14): the daemons that cannot use a zoned link-local address (Kea's HA peer URL,
the API's peer address) are not moved onto the inner addresses yet, and there is no network-namespace smoke test of the rendered overlay.

**R-SW-40** (built, gap; TestBootstrap_QHA9_JoinRefusesSameMachineID, TestCheckPair_QHA9, TestMachineIDHash_QHA9, TestDiagnose_RSW40_PairFacts; Q-HA-9) **Two machines, one interface name.** `dmzctl bootstrap --join` shall
refuse a pair whose nodes share a machine-id (cloned images give the same stable-privacy link-local address and fail DAD), comparing only a salted hash (`SHA-256` of `dmzd-ha-pair:<vrid>` and
the id), with the fix in the message (`rm /etc/machine-id && systemd-machine-id-setup`, or an explicit EUI-64 address); in the link-local mode it also refuses two different HA interface names
(Kea's zoned peer URL needs the same name on both nodes). The token fields are `mid` and `iface`, both optional (an unknown value skips its check). `dmzctl doctor` on a running pair does the same comparison against the peer's `GET /v1/ha/pair-facts` (read scope; the answer holds the salted hash and the HA interface name, never the machine-id): a cloned id or, in the link-local mode, two interface names is a defect (`ha.pair machine-id`, `ha.pair ha-interface-name`); an unreachable or older peer is a warning. **Gap:** `dmzctl host
check` (the pre-adoption host check) does not look at it.

**R-SW-43** (built, gap; TestOverlay_RSW43_InnerAddressesOnceActive, TestHold_RSW43_UnpairedStandbyKeaIsStopped, TestKeaGate_RSW43_NativeKeaIsNeverGated, TestBuildConfig_RSW43_KeaNativeUntilPaired, TestAttach_QHA28_MarksTheModelAsConsulted, TestLinkOverlay_QHA9_Golden, TestUnitEsc_RSW43_Report13, TestOverlayUnits_RSW43_Report13, TestOverlayUnits_RSW43_Report80_WaitSaysWhy, TestOverlayAddress_RSW43_Report13, TestOverlayAddress_RSW43_Report59_ReconfiguresALostAddress, TestStatus_RHA27_NotPaired, TestGateFromEnv_RHA33; Q-HA-17, Q-HA-14, Q-HA-18, Q-HA-28; remediation S-7) **The overlay in every HA pair.** Every HA pair shall be paired (R-SW-38) and shall run the overlay `wgha0` (R-SW-39); every pair is link-local (R-SW-44, Q-HA-22: no `v4` mode and so no pairing exchange over `ha.peer` and no overlay endpoint on the HA address); the `ha.link.overlay` key is gone (Q-HA-14, 2026-11-12) and a config that sets it is refused (TestHALink_QHA9_Overlay). **Before and after pairing (Q-HA-28, owner 2026-11-13, option Z).** Until the overlay is active (no pin yet) Kea's HA peer URL (`kea-dhcp4` hot standby) and conntrackd's state sync use the HA address and the native tcp 8000 and udp 3780 rules on the HA link are open; from the first apply after the pair is paired they use the inner addresses of R-SW-39 (`http://[<inner>]:8000/`, conntrackd's `IPv6_address` and `IPv6_Destination_Address` on `wgha0`) and those two native rules are removed (they were the unauthenticated channels of SR-008; ssh on the HA link stays). Until the pair is paired the standby's Kea is held out of service: its configuration is rendered, but the service is stopped and no handler restarts it (`Overlay.Consulted`: the model was resolved on a host, so the goldens, which are not, still render a running Kea), so a new pair answers DHCP from the primary only; the apply after pairing starts it. The primary is never held. Failure handling (Q-HA-14 option (a), decided 2026-11-10): the overlay down is "peer unreachable", never "peer dead"; the guard (Q-HA-18) holds the standby's Kea out of partner-down while it hears the peer on any native path (`ha.KeaGate`, R-HA-33), wired by the daemon (`DMZ_KEA_GATE`, opt-in: unset or `off` removes it) and acting only in a paired pair that serves DHCP (`Config.KeaNative`: before pairing Kea HA is native and an overlay outage cannot cut it), so cutting only UDP 51910 leaves exactly one DHCP server answering and no role change; sync-class pieces retry and raise AL-HA-16. `dmzctl ha status` says `pairing      not paired: Kea HA and state sync are on the HA address` until paired (R-HA-27) and shows `overlay: down, since <time>`. An upgrade step pairs existing classic pairs (the mixed-version rule of Q-HA-19 applies). **Gap:** none of it is proved on a rig: block N13 (cut only UDP 51910 on a paired VIP pair, assert that exactly one DHCP server answers, then fail over inside the cut) failed on the previous build with no server answering, and which Kea command holds a standby out of partner-down (`DefaultKeaGateCommands`) is still the rig's to show; conntrackd on an IPv6 inner address and the start order are unproved (built, report-13: Kea and conntrackd get a drop-in that orders them after `dmz-ha-overlay-endpoint.service`, waits up to 60 s for the inner address and restarts on failure; the apply waits for the address before the dhcp and ha components and restarts both after a recreated `wgha0`; every `%` in a unit file is written `%%`; rig proof pending, phase K run 317); the upgrade step for running classic pairs is not built (bootstrap's `linkpair` pairs a pair that has the key); the alarm and retry of each dependent piece (AL-HA-16) are R-OVL work. The link-local transport itself is built: R-SW-44. Rig: N13 and the L8 phase.

**R-SW-44** (built, gap; TestHALink_RSW44_V4IsGone, TestHALink_RSW44_EveryPairIsLinkLocal, TestHALink_QHA9, TestHAPeerKey_QHA10; golden gateway-ha-vpn, gateway-ha-6in4, gateway-bird-ha, gateway-ha-shared-wan, gateway-ha-shared-wan-lab, gateway-ha-shared-wan-secondary; Q-HA-22, Q-HA-17) **Every pair is link-local.** The `v4` link mode is gone: a schema 2 HA pair, a VIP pair and a shared-WAN pair alike, runs the IPv6 link-local transport of R-SW-36 and R-SW-37 without naming it. The `ha.link.mode` key is gone (Q-HA-26, owner 2026-11-13, option B): any value, `v4` or `linklocal`, is refused (`ha.link.mode: this key is gone: every HA pair uses the IPv6 link-local transport (Q-HA-22, Q-HA-26, R-SW-44); remove it`), and `ha.link` and `ha.peer_key` need no mode. The HA interface's network file therefore has `LinkLocalAddressing=ipv6` (it was `no`), its IPv6 sysctls are set (the whole sysctl section of R-CFG, Q-CFG-4, is written with its catalogue defaults, as for any schema 2 document that has one), and both rulesets accept ND and the heartbeat on it, in every HA reference example. VRRP stays on the IPv4 HA address (`ha.interface.address`, `ha.peer` stay required). **Gap:** the overlay, Kea and conntrackd parts are R-SW-43.

### Constants of the link-local transport

| Name | Value | Where |
|---|---|---|
| heartbeat port | UDP 7946 (`ll.DefaultPort`; the renderer's copy is held equal by a test) | `internal/ha/ll`, firewall |
| interval | 1 s | path |
| path timeout | 3 intervals (3 s) | path |
| unicast hello to a known peer | every 5th tick, and every tick while a pinned peer's key is not seen | path |
| timestamp window | 10 s (the sync channel's `REPLAY_WINDOW`) | path |
| DAD wait | up to 10 s per open, then a retry every 2 s | guard |
| frame version | 1 | path |
| overlay | interface `wgha0`, UDP 51910, keepalive 5 s, inner /126 by role | render |
| pair files | `/var/lib/dmz/ha/pair.key` (0600), `/var/lib/dmz/ha/peer.json` (0600), `/var/lib/dmz/ha/pair.log` (0600) | `dmzctl ha pair` |
| pairing protocol | version 2: commitment `SHA-256("dmzd-ha-pair-commit\n" + pub + "\n" + hex(nonce))`, nonce 32 bytes | `internal/ha/pairing`, `internal/ha/ll` |
| pair code | six digits, `SHA-256("dmzd-ha-pair-code-2\n" + s1 + "\n" + s2)` over the two sorted `pub + "\n" + hex(nonce)` strings, first 4 bytes big-endian mod 1000000 | `internal/ha/pairing` |

Requirement ids R-SW-34 and R-SW-35 are in [shared-wan.md](shared-wan.md) (11.15).
