# DNSN. Lease names for dnsdist (R-DNSN)

The names daemon (`dmzd dns-names`, unit `dmz-dnsnames.service`) turns DHCP leases into DNS names in dnsdist: `printer.office.example.net` answers with the address Kea leased. It exists only in a
schema v2 document, and only when a served zone has `dns.register_leases` and a domain. Both nodes of an HA pair compute the same table from the same inputs, so the firewalls stay in step
without a protocol between the daemons beyond forwarded lease events ([lease-event](../contracts/lease-event.md)).

Origin: leaselinkd's `dmz-leased` (oracle for the rules: `../leaselinkd/docs/LEASED-SPEC.md`), ported to Go by [Q-DNS-5](../decision/Q-DNS-5.md); zone settings shared on an HA pair by
[Q-HA-11](../decision/Q-HA-11.md); events, the live table and the small footprint by [Q-DNS-6](../decision/Q-DNS-6.md). Design history: [../design/dns-names.md](../dev/design/dns-names.md).

Contracts: [lease-event](../contracts/lease-event.md) (the message), [names-socket](../contracts/names-socket.md) (the daemon's control socket), [dnsdist-console](../contracts/dnsdist-console.md)
(how names reach dnsdist), [dns-events-api](../contracts/dns-events-api.md) (HTTP, for an external DHCP server and the peer).

## State

**R-DNSN-1** (built; TestLedger_RDNSN1_Recovery, TestLedger_Compacts, TestLedger_QDNS6_OneFsyncPerWindow; Q-DNS-5, Q-DNS-6) The daemon shall keep a durable ledger of the leases it knows, `/var/lib/dmz/dns-names.jsonl`: JSON lines, one `put` or `del` per line, keyed by
address. A record is: host name (as Kea gave it, the zone rules run when the table is built), address, MAC, source (`fw-a` or `fw-b`: the node whose Kea granted the lease; the daemon produces no `static` records: static names are dnsdist's own data),
`seen` (unix seconds: the lease's `cltt`, so both nodes agree) and `expires` (lease expiry plus a grace window, default none). An append shall be written at once and fsynced **once per debounce window** (when the table is built; and once more at shutdown), not once per event: the ledger is a cache of Kea, so a crash may lose the
events of the last window and the start-up reconcile repairs them (Q-DNS-6: low disk I/O). A build with nothing appended since the last fsync syncs nothing. Torn or garbage lines shall be skipped and the file
rewritten on open; it shall be compacted when it grows.

## Precedence and names

**R-DNSN-2** (built; TestResolve_RDNSN2_Precedence, TestResolve_RDNSN2_LoserIsReported, TestEngine_RDNSN2_ExpiryOnItsOwnClock, TestEngine_RDNSN2_ExpiryTimerRemovesWithoutAnEvent, TestEngine_RDNSN2_RemovalByAddressOnly; Q-DNS-5) The table shall be built by these rules:
(1) a static name (the shared `dns` overrides and the DHCP reservations of the zone config) is answered by dnsdist's own data and is never in the daemon's table; a dynamic record cannot take a static name
or a static address. (2) A dynamic record lives until its expiry has passed, on this node's clock, **with no Kea event needed**: the engine arms a one-shot timer for the earliest expiry in the ledger and the debounced rebuild takes the name out (it is not periodic work and reads nothing from Kea, Q-DNS-6); a node that is down does not freeze its records. (3) On a name collision between dynamic records the later `seen`
wins, a tie breaks on the lower MAC, then the lower address, so both nodes choose the same winner; the loser is logged once, kept as superseded, and stays a candidate until its lease expires, is released, or Kea no
longer has it (it is not purged by age: Kea still holds the lease as active). (4) The name rules are `leasezones.Classify`: a single DNS label under a zone that registers, sanitised, never over a fixed name.
A removal event deletes by address only, so a stale release is harmless.

**R-DNSN-3** (built; TestResolve_RDNSN3_SameInputsSameHash; Q-DNS-5) The table shall have a canonical form, one `name TAB address NEWLINE` line per name sorted by name, and a hash, the SHA-256 of that text in hex.
The source is not part of it, so both nodes publish the same value for the same names. `dmzctl dns status` and the HA status show it; `dmzctl doctor` compares the two nodes' hashes.

## When the table is rebuilt

**R-DNSN-4** (built; TestEngine_RDNSN4_BurstIsOneReload, TestEngine_RDNSN4_CountMismatchBurstCoalescesReloads, TestEngine_QDNS6_LoneReplicatedLeaseIsPrompt, TestEngine_QDNS6_RemovalThenLeaseIsPrompt, TestEngine_RDNSN4_RenewalChangesNoReload, TestEngine_RDNSN4_EmptyKeaNeverWipes, TestEngine_RDNSN4_UnreachableKeaKeepsNames,
TestEngine_RDNSN4_CountCheckEscalatesOnlyOnMismatch, TestEngine_RDNSN4_HAStateChangeReconciles, TestEngine_RDNSN4_SafetyNetWithJitter, TestEngine_RDNSN4_ReconcileAddsAndRemoves,
TestEngine_RDNSN4_ReloadBackoff, TestKea_RDNSN4_AssignedParsesTheRealAnswer, TestGuard_RDNSN4, TestEngine_QDNS6_NoPeriodicWork, TestDiagnose_QDNS6_DoctorIsAReconcileTrigger, TestIntake_RDNSN4_AcceptsAnyRate, TestAsyncLogf_RDNSN4_ABlockedJournalNeverBlocksTheEngine, TestAsyncLogf_RDNSN4_LogAfterStopIsIgnored; rig N2 (N2.watch), N3, N4, N5; Q-DNS-5, Q-DNS-6; Q-DNS-7)
The daemon shall rebuild on events, and shall do **nothing on a clock** while nothing happens (Q-DNS-6).
- An event ([lease-event](../contracts/lease-event.md)) updates the ledger and schedules a rebuild after the **debounce**: a *trailing* window, 1.5 s after the **last** change of a burst, but never later than **10 s (`MaxWait`) after the first**, so a steady stream cannot starve the rebuild
  (TestEngine_RDNSN4_TrailingDebounceHasAMaximumWait). A burst is one rebuild. A renewal that changes no name changes nothing in dnsdist.
  A reconcile that fires by itself during a burst (the count-mismatch reconcile of a node that learns leases only by replication) rebuilds through the same window: the first one after a quiet period after the debounce, later ones at least `MaxWait` after the previous build, so a burst costs about one rebuild per `MaxWait` (TestEngine_RDNSN4_CountMismatchBurstCoalescesReloads; bug report 27).
- The daemon never waits on its log: its lines go through a bounded queue to the journal, and a line that finds the queue full is dropped and counted (`log: N line(s) dropped`), so a journal that is behind in a DHCP storm cannot hold back the rebuild (rig K run 903; bug report 70).
- A **full reconcile** (read Kea's lease list, make the ledger agree) shall run on: daemon start; a VRRP transition (the keepalived state file changed); `dmzctl dns reconcile` or the socket command;
  **`dmzctl doctor`** (running it asks the daemon to reconcile once); a count mismatch (below); a Kea or HA state change seen by the count check.
- The **count check** (the ledger's active leases against Kea's own `assigned-addresses` counter, one statistics read; a full read only on a mismatch) shall run when Kea's lease file changes (after the
  debounce), which is how a node learns a lease it only received by HA replication: the standby's hook does not fire for replicated leases (L-HA-1, answered by rig runs 148 and 150). The watch is proven on the
  rig on both topologies (`N2.watch`: the standby learned a replicated lease in 0 s, runs 160 and 162).
- There is **no periodic drift check and no safety-net reconcile** by default. They are the **fallback** (`Config.Poll`: the count check every 10 s, a jittered full reconcile every 15 minutes) that the daemon turns on only
  when the lease-file watch cannot start (it says so in the journal). A lost event on a node whose watch runs stays undetected until one of the triggers above (the accepted cost, Q-DNS-6).
- **Empty-Kea guard:** an empty reply, or an unreachable Kea, shall never wipe existing dynamic names; an empty reply is held until a second one, 60 s later, confirms it.
- A failed push to dnsdist keeps the table in dnsdist and is retried with a capped exponential backoff (1 s up to 60 s).
- **Intake accepts events at any rate** (Q-DNS-10): the socket server answers every connection in its own goroutine and an event costs O(1): one ledger append (the name-and-MAC index serves the
  binding lookup) and the debounce timer, with small per-connection buffers. `TestIntake_RDNSN4_AcceptsAnyRate` sends 20000 events from 32 parallel clients through the real socket server and fails if one is
  refused or lost, or if the rate is under 2000 events/s.

## High availability

**R-DNSN-5** (built; TestEngine_RDNSN4_HAStateChangeReconciles, TestEngine_QDNS6_FailedDeltaRetriesAsDelta; rig N4, N5, N6; Q-DNS-5, Q-HA-11) On an HA pair:
leases replicate by Kea hot-standby (R-DHCP-7) and each node derives its table from its own Kea and the shared zone config. After a failover (VRRP or Kea state change) the new master shall reconcile at once, so
the table is right within seconds; after a failback the returning node's start-up reconcile runs after Kea has synced, behind the empty-Kea guard. The names shall never vanish during a failover or failback
(rig N4 samples the resolver every 0.5 s). A mismatch of the two hashes is alerted only after it has lasted longer than the grace period, never merged automatically.

**R-DNSN-6** (built; TestAdvertisePeer_RDNSN6; rig N6; Q-DNS-5) Per zone, `dns.advertise_peer: true` (schema v2, default false) shall make DHCP option 6 list the VIP first and then both real LAN
addresses in address order (the same list on both nodes, never "master then backup": the roles swap). It needs `ha`, `lan.dns.enabled` and `ha.peer_lan`. With the master's dnsdist stopped a client
still resolves through the peer address.

## Interfaces

**R-DNSN-7** (built; TestLeased_RDNSN7, TestSocket_RDNSN7_EventStatusLeases, TestHookEvents; rig N.dnsup, N2; Q-DNS-5) The plan shall own, and render only when a served zone registers lease names (and remove
them otherwise): `/etc/dmz/leased.json` (the zone table: version 1, `ha`, `peer`, `node`, zones, fixed names), the Kea `libdhcp_run_script.so` entry (`sync: false`, `name` `/usr/share/kea/scripts/kea-leaselink`: the binary the package installs, started by Kea directly, R-DNSN-13), `dmz-dnsnames.service`, and dnsdist's drop-in `dmz-names.conf` (R-DNSN-8). The daemon runs as root (it reads Kea's socket and
`dns-client.lua`); the control socket `/run/dmz/dnsnames.sock` is `root:kea 0660` ([names-socket](../contracts/names-socket.md)). `dmzctl dns leases`, `status`, `reconcile`, `reload` use the socket; `dmzctl dns leases --sync`
asks the daemon to reconcile and push.

## Live table, other sources, footprint

**R-DNSN-8** (built; TestLeased_QDNS6_DnsdistTakesLivePushes, TestLeased_QDNS6_LiveLuaBehaviour, TestLeased_QDNS6_DnsdistKickDropin, TestEngine_QDNS6_LivePushWritesNoFile, TestEngine_QDNS6_FirstBuildPushes,
TestEngine_QDNS6_PushFailureRetries, TestEngine_QDNS6_KickPushesAgain, TestEngine_QDNS6_TrickleIsDeltas, TestEngine_QDNS6_WrongCountPushesWhole, TestEngine_QDNS6_FailedDeltaRetriesAsDelta,
TestEngine_QDNS6_KickAfterDeltasPushesWhole, TestDnsdistReloader_QDNS6_PushSequence, TestDnsdistReloader_QDNS6_PatchCommand; rig N2, N4; Q-DNS-6) The daemon shall push names to dnsdist over its console and write no
names file ([dnsdist-console](../contracts/dnsdist-console.md)): the whole table at the first build after a start, after a kick, after a doubtful delta, and when more than 600 names changed; otherwise only the
changed names in one call, followed by the entry-count check. dnsdist's `dnsdist.conf` shall carry the push functions only for a v2 document that registers lease names (every other document renders the
the plain file byte for byte), and shall read no names file (`/dev/null`). After every start of dnsdist, a crash restart included, `ExecStartPost=-/usr/bin/dmzd dns-kick` asks the daemon to push again; until it
does the registering zones answer NXDOMAIN for lease names. **Known behaviour:** there is no cold-start names file (Q-DNS-6 changed this from its first text).

**R-DNSN-9** (built; TestDNSEvents_QDNS6_AcceptedAndMarkedRemote, TestDNSEvents_QDNS6_BadEventsRefused, TestDNSEvents_QDNS6_DaemonDownIs502, TestDNSForward_QDNS6_GoesToThePeer,
TestScope_QDNS6_EventsTokenCanOnlyPostEvents, TestForwarder_QDNS6_BatchesEvents, TestForwarder_QDNS6_NoPeerNoCall, TestForwarder_QDNS6_QueueIsBounded, TestHandle_QDNS6_RemoteEventsAreNotForwarded;
rig N1, N8 (skipped until the rig has the admin overlay); Q-DNS-6) Lease events shall be accepted from an external DHCP server and from the HA peer over the API ([dns-events-api](../contracts/dns-events-api.md)), with a
token of the narrow scope `events`; the daemon shall forward its own hook events to the peer when `admin.peer` is configured, fire-and-forget, through a bounded queue (256), never forwarding an event that
came through the API.

**R-DNSN-10** (built, gap; TestLeased_QDNS6_UnitIsSmallAndLowPriority; Q-DNS-6) The unit shall run the daemon at low priority and small: `Nice=10`, `CPUWeight=20`, `IOWeight=10`, `MemoryHigh=24M`,
`MemoryMax=48M`, `GOMEMLIMIT=20MiB`, `GOGC=50` (starting values: to be tuned after the daemon's RSS is measured on the rig). **Gap (planned):** the whole-table push at the first build, after a kick and on a doubtful delta is the remaining cost to review against "reasonable CPU" once the daemon's RSS and CPU are measured.

**R-DNSN-11** (built; TestWatch_QDNS6_SeesWritesAndRenames, TestEngine_QDNS6_NextDueAndScheduledCountCheck; rig N2.watch; Q-DNS-6) The daemon's loop shall be driven by events: a timer armed for the earliest due time
(`Engine.NextDue`; re-armed through `Engine.Woken`), no fixed ticker, and inotify on the directories of `leased.json`, the keepalived state file and Kea's lease file (renames are seen). SIGHUP re-reads `leased.json`
and SIGUSR2 reconciles. If the watch cannot start, the daemon says so and turns the polling fallback on (R-DNSN-4).

## Names a client may not claim

**R-DNSN-12** (built; TestClassify_RDNSN2_RDNSN12, TestResolve_RDNSN12_DeniedNames, TestResolve_RDNSN12_FirstHolderKeeps, TestEngine_RDNSN12_BindingAndExpiry, TestClassify_RDNSN12_AdminDenyNames, TestDNS_RDNSN12_DenyNamesValidation; Q-DNS-8) A LAN client shall not choose any DNS name it likes through its DHCP hostname:
(1) the labels `wpad`, `isatap` and `localhost` (`leasezones.Denied`) are refused after the normalising of R-DNSN-2 rule 4 (lower case, trimmed, trailing dot removed, the zone domain suffix removed), so `WPAD`, `wpad.` and
`wpad.<zone domain>` are all refused with `that name may not be claimed through DHCP`; a name in `dns.overrides` or a reservation is already refused as a fixed name (R-DNSN-2 rule 1, 4).
(2) A dynamic name stays bound to the MAC that first held it until that MAC's lease for it expires or is released: among records for one name, the MAC with the earliest `since` (the record's `since`, the time the MAC
began to hold the name, carried across renewals and across addresses by the engine from the ledger; `seen` when absent) wins, and a record of another MAC is a loser, logged once as a conflict. Within one MAC the
later `seen` wins (R-DNSN-2 rule 3); two MACs bound in the same second fall back to the lower MAC, then the lower address. An expired record binds nothing, so the next MAC may take the name.
The stage 1 stand-in (R-DNS-23) applies only part (1); it has no ledger to bind with.
(3) `dns.deny_names` (a list of single lower-case DNS labels, validated, in `reference/gateway.schema.json`; owner, 2026-11-13: "6. ok") extends the denylist: the labels are appended to `leasezones.Denied`, carried to the daemon as the `deny` member of `leased.json` (absent when the key is absent, so no golden changes), and refused with the same reason. Minimal semantics: names only, no patterns, no per-zone lists.

## The Kea hook binary

**R-DNSN-13** (built; TestHook_RDNSN13_KeaRunsTheBinaryDirectly, TestHookZig_RDNSN13_MatchesGoChild, TestHookZig_RDNSN13_FailureBehaviour, TestDoctor_RDNSN13_HookBinary, `zig build test` in hook/kea-leaselink; Q-DNS-10) When lease names are on,
Kea's `run_script` entry shall name `/usr/share/kea/scripts/kea-leaselink` directly: no shell script, no fallback chain (the start-up time is the point: about 1.4 ms against 5 ms for the Go child on the test VM). The binary is the Zig program of
`hook/kea-leaselink/`, installed by the `dmzd` package (a build without Zig fails; `makedepends` zig); the plan neither renders nor owns it. It turns the hook point and Kea's `KEA_LEASE4_*` /
`KEA_LEASES4_AT<i>_*` environment (older `LEASE4_*` as fallback, up to 4096 batch entries) into the events of [lease-event](../contracts/lease-event.md) section 3 and sends them in one request line to
`/run/dmz/dnsnames.sock` ([names-socket](../contracts/names-socket.md)) under a single 2 s deadline, forwarding the hostname raw and removals without one; it behaves exactly as `dmzd dns-hook`
(`HookEvents`, `SendHook`), which stays in the tree as the oracle of the differential test and a diagnostic command, and as the basis of a future exception package for an operating system without Zig (its `script`
path would be chosen at packaging time, never a runtime chain; its limit is the K2 numbers of runs 319 and 321). `dmzctl doctor` reports a missing or non-executable binary as AL-DNSN-1 when lease names are on.
Unproven on the rig: Kea really starting the binary per lease, and phase K2's rate and lag with it.
