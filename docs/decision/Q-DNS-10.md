---
id: Q-DNS-10
title: "Lease throughput and lease-name lag under a DHCP storm: how Kea tells the names daemon"
status: decided
raised: 2026-11-14
decided: 2026-11-14
decider: owner
blocks: []
spec: [docs/spec/dns-names.md R-DNSN-4, R-DNSN-7, R-DNSN-11; docs/contracts/lease-event.md]
related: [Q-DNS-6, Q-DNS-5, Q-DNS-8]
superseded_by:
---

# Q-DNS-10: Lease throughput and lease-name lag under a DHCP storm: how Kea tells the names daemon

## Question

Phase K (docs/ci/TESTING.md, "Known limits"), build 3175b51: the rig-1 vip-ha pair served 200 DORA/s with at least 99.5 % acked, but the slower rig-sa shared-ha pair served 31.5 leases/s
(1214 of 2000 clients, 60.7 %; DORA p50 4.5 s, p99 12.9 s; offer latency p95 6.3 s). On both pairs the names daemon needed 7 to 17 dnsdist pushes in a 20-60 s burst (limit 6 to 10) and names
lagged 10 s or more. Do we change how lease events reach the names daemon (Kea's `run_script` hook), or document the limit?

## Context

Facts from the code (not assumed):

- Kea's hook is `libdhcp_run_script.so` with `{"name": "/usr/share/kea/scripts/kea-leaselink", "sync": false}` (internal/render/kea.go:181-182; spec R-DNSN-7 names `sync: false`). So
  the hook is already **asynchronous**: Kea does not wait for the script (sure: `sync` is a run_script parameter, default true, added in Kea 2.5/2.6 line; I am fairly but not fully certain
  of the exact first version and of how Kea's process launcher behaves under load).
  The "synchronous in the packet path" hypothesis is therefore **wrong as stated**. What remains is the cost of the fork itself: Kea spawns one child per callout (fork from a multi-threaded
  process with a large address space, then exec), and every child is `sh` (internal/render/leased.go:33-36: `exec /usr/bin/dmzd dns-hook "$@"`) then a **Go binary start**
  (cmd/dmzd/main.go:317-333 `cmdDNSHook`; internal/dnsnames/hook.go:11-63 builds events from the environment; hook.go:68-74 `SendHook` is one unix-socket call, 2 s deadline).
  Per lease that is two exec's, a Go runtime start and a socket round trip, on a VM that is also running Kea (4 worker threads, kea.go packet-queue-size 64), the HA hook
  (kea.go:46-60, hot-standby, each commit sent to the partner over HTTP) and the names daemon. The CPU of the spawns competes with Kea's own threads; this is the probable cause of the offer
  latency in whole 2 s retransmit steps, but it is **not measured**: no run separates the fork cost from the HA hook's cost, which is the other known limiter of an HA pair's lease rate.
- Hook points handled: lease4_committed, lease4_renew, lease4_release, lease4_expire, lease4_decline, lease4_recover and the batch leases4_committed (hook.go:19-22). The daemon-side event costs little:
  `Engine.Event` (internal/dnsnames/engine.go:322-358) appends one ledger line and moves the trailing debounce (1.5 s after the last change, never later than MaxWait 10 s after the first,
  engine.go:78-79); `Handle` (server.go:39-47) then forwards the event to the peer unless it is remote. One ledger fsync and one push per window (engine.go:539, 596).
- Why 7 to 17 pushes in 20-60 s: a window closes at most every 10 s (MaxWait) when events never pause 1.5 s, but when Kea stalls (retransmits, HA waits) events pause longer than 1.5 s, so the
  trailing debounce fires between stalls. That matches the TESTING.md note ("rebuilding between Kea stalls"). A push is a console call (R-DNSN-8, deltas), so each is cheap, but the
  counter in K3 counts them as reloads. The limit of 6 to 10 may simply be wrong for a burst of this shape; this too is unmeasured.
- Lag: with MaxWait 10 s a name appears up to 10 s after its ACK by design; K2.lag on rig-sa also had p50 26.7 s, which is Kea's stall plus the daemon, not the debounce alone.
- Safety net: a lost hook event stays undetected on a node whose lease-file watch runs until a trigger (VRRP change, count check on a lease-file change, `dmzctl doctor`, SIGUSR2),
  R-DNSN-4, Q-DNS-6. The count check (Kea's `assigned-addresses` against the ledger, one statistics read) already runs on every lease-file write after the debounce, so the daemon already
  *follows the lease file* as a second source. The hook is therefore the fast path, the file watch plus count check the repair path.

## Options

- **A. Keep `run_script`, make the child cheaper.** The script becomes a tiny non-Go sender (a shell one-liner with a unix-socket tool such as `socat`, or `nc -U`) that writes the raw event
  (hook name and the `KEA_*` environment) to the socket; the daemon parses the environment-shaped text. Saves the Go runtime start (roughly 5-20 ms, more on a slow VM) per event, still one fork+exec of `sh` and
  a second binary per event, so at best a constant factor of 2-4. Costs: a new runtime dependency (socat/nc on the router), a text protocol with no length framing, and R-SEC-38 (no shell strings):
  the lease hostname is client-controlled, so the script must not interpolate it into a command line; it would have to pass the environment through a fixed argv, which `socat` cannot do without
  `EXEC`/shell quoting. The only clean variant is a statically linked helper, which is again a binary exec.
- **B. Drop `run_script`; the daemon follows Kea.** The daemon already watches Kea's lease file (R-DNSN-11) and reads Kea over its control socket (`lease4-get-all`, `assigned-addresses`).
  Make that the primary source: on a lease-file change, after the debounce, read the changes (a full `lease4-get-all` is O(leases), so use `lease4-get-page` with a cursor, or read the new tail of the
  memfile CSV, which is append-only between LFC runs) and apply the difference to the ledger. No fork per lease, no hook in Kea, no `kea-leaselink` script, no `sync` question, no per-event cost
  for Kea at all; the cost moves to the daemon (one read per window, bounded). Costs: the CSV is Kea's internal format (Kea writes it with a delay and LFC rewrites it every 3600 s per kea.go lfc-interval,
  so the tail read must handle rotation; the supported interface is the control channel, whose per-window read is O(leases) unless paged and diffed); a release or expiry shows as a state change
  line, so deletions need care; the peer forward (R-DNSN-9) must then be fed from the diff instead of the event; the contract docs/contracts/lease-event.md loses its "local hook" source.
  The lag floor is the debounce, not Kea's stall, and the standby already works this way (L-HA-1: its hook never fires for replicated leases).
- **C. A Kea hook library of our own (in-process callout).** The only way to have zero fork cost and the full event data, but it is C++ against Kea's headers, built against one Kea ABI per release,
  and not packaged or available for the targets. Rejected on cost; listed for completeness.
- **D. Keep as is; document the limit with numbers.** 200/s sustained on vip-ha, about 30-60/s on the slow shared-ha VMs, names within 10 s (lag spread 0-10 s by design), pushes counted per window
  with the K3 limit corrected to what the debounce gives. No code change; the cheapest, and a real router sees nowhere near 30 new leases a second. Costs: the limit stays unexplained until the
  split below is measured, and a bigger site (a venue, a relay with thousands of clients waking at once) meets it.

## Recommendation

Measure first (cheap, rig only), then decide between D and B. Do not do A: the saving is a constant, it adds a dependency, and the client-controlled hostname makes any shell-string variant a
R-SEC-38 problem. C is not available.

If the split shows the hook children are a significant part of the stall (Kea CPU or `kea-leaselink` spawns in the top of `perf`/`ps` during the storm, and a run with the hook removed lifts rig-sa to
at least 60 leases/s), choose **B**: it removes the per-lease fork and makes the daemon's cost independent of Kea's rate. The trade-offs, per concern:

- Correctness: a lost hook event becomes a missing name until a trigger; B has no hook events to lose, but a missed lease-file notification does the same, and the existing count check
  (mismatch gives a full read) catches it within one debounce, which is stronger than today (the count check already covers it on the standby). Keep `dmzctl doctor` and the VRRP reconcile as the net.
- HA: both nodes behave the same (each follows its own Kea lease file, which includes HA-replicated leases); the peer forward of hook events (R-DNSN-9) becomes redundant and can stay as an
  optimisation or be removed. The standby no longer differs from the active node.
- Security (R-SEC-38): B removes an exec with client-controlled data in its environment, a net gain; A leaves it or worsens it.
- DHCP latency: B removes Kea's per-event fork, so any effect can only be a gain; the daemon's reads (nice 10, CPUWeight 20, R-DNSN-10) must stay below Kea's priority, and the read size is bounded
  by paging.

If the split shows the hook children are small (HA hook dominates), choose **D**, correct the K3 push limit to the debounce arithmetic, and keep the limit documented. Owner's call between B and D
only once the numbers exist.

What would settle it (additions to phase K, tests/rig/suite_k.py): (1) **K2.nohook**: the same 2000-client storm on rig-sa with `libdhcp_run_script.so` removed from the Kea config (a test-only
override), giving lease rate and DORA p99 without any fork; (2) **K2.nohook-ha**: the same with the HA hook in `passive-backup` or the standby stopped, to separate the HA hook's cost; (3) a
**fork census** during the storm: count `kea-leaselink` and `dmzd dns-hook` starts per second and the sum of their CPU (`/proc` or `execsnoop`-style `perf` or auditd), and Kea's own CPU, sent
to Loki; (4) **K3.pushes-per-window**: report the daemon's rebuild lines with gaps between them against Kea's stall gaps, so that "rebuild between stalls" is shown or refuted, and set the K3
limit from the debounce rule (about duration / MaxWait plus the number of stalls longer than 1.5 s); (5) a rate sweep at 50, 100, 200, 300 clients/s on rig-sa to place the limit between 31 and 200.

## Decision

Owner, 2026-11-14: "original leaselinkd code included a zig-based hook exactly because of this. if we're going to depend upon the hook, we need to integrate the zig hook into this. We could use C as well, but the zig hook is already written, and it just needs an update for API rather than novel development. Leaselinkd was originally designed for rapid acceptance of kea leases via the hook bin, and the leaselinkd itself was a highspeed service designed to accept any rate of input."

So the fork-per-event Go child (`sh` then `dmzd dns-hook`) is replaced by the Zig `kea-leaselink` hook binary of the leaselinkd repository (branch `dmz-leased`, `src/kea_hook/main.zig`), updated to dmzd's event API. The hook stays the fast path; the names daemon must accept events at any rate (its intake, ledger and debounce are measured against that, K2).

## Actions

- [x] Owner chose the Zig hook (a variant of A that changes the child, not the transport).
- [x] Get the source: the leaselinkd checkout is local (`~/src/leaselinkd`, branch `dmz-leased`, commit 37cd339); vendored under `hook/kea-leaselink/` (README: origin, what was kept and dropped, licence).
- [x] Update the hook to the current event API and vendor it (docs/dev/DEPS.md row: Zig as a build dependency; PKGBUILD `makedepends`; the Debian rules and the RPM spec build it; `tests/rig/dmzd_build.py` builds and installs it and fails the build when it does not build). Installed at `/usr/share/kea/scripts/kea-leaselink`.
- [x] Owner, 2026-11-14 (later): "due to the way the hook operates, we should directly invoke the zig binary, and should have no multi-part fallback. The startup is time sensitive." Kea's `run_script` entry names the binary directly; no script is rendered; no runtime fallback to `dmzd dns-hook`, which stays as the differential-test oracle and a diagnostic command (R-DNSN-13; goldens: 6 `plan.json`, docs/dev/GOLDEN-CHANGES.md). `dmzctl doctor` reports AL-DNSN-1 when the binary is missing.
- [x] Owner, 2026-11-14 (later): "The test oracle is good. It also means we can have exception packaging if we run on operating systems with no zig support." Written down in docs/dev/DEPS.md (a future exception package would invoke the Go `dmzd dns-hook` directly from `run_script`, chosen at packaging time, with the K2 numbers of runs 319 and 321 as its limit); not built.
- [x] The daemon-side intake rate is measured: `TestIntake_RDNSN4_AcceptsAnyRate` (20000 events, 32 clients); the quadratic ledger scan per event and the 1 MiB buffer per connection were fixed.
- [ ] Measure with phase K on the rig: K2 with the Zig hook alone (the Go child's numbers are runs 319 and 321); put the numbers in docs/ci/TESTING.md known limits. Rig proof pending.
- [ ] If measure first: K2.nohook, K2.nohook-ha, the fork census, K3 push timing and the rate sweep (suite_k.py, docs/ci/TESTING.md): no longer needed to choose the option; run only if K2 with the Zig hook still falls short.
- [ ] If B: not chosen.
