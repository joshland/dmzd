---
id: Q-DNS-6
title: "Lease names: event sources, an endpoint for an external DHCP server, a live dnsdist table, and small defaults"
status: decided
raised: 2026-11-08
decided: 2026-11-08
decider: owner
blocks: ["R-DNSN-4", "R-DNSN-5"]
spec: ["docs/dev/design/dns-names.md"]
related: ["Q-DNS-5", "Q-HA-11"]
superseded_by:
---

# Q-DNS-6: Lease names: event sources, an endpoint for an external DHCP server, a live dnsdist table, and small defaults

## Question

How does the names daemon learn leases, from which DHCP server, and what does it cost? Evidence: rig runs 148 and 150 (Loki): the standby's Kea hook never fires for
replicated leases, so a standby learned them only by a poll (60 s, then 10 s in 1.24.6). The owner also asked for a network whose DHCP server is another device while
the firewall manages DNS, and set the priorities: blazingly fast networking, smallest memory footprint, low disk I/O, low memory growth, reasonable CPU limits for
every non-networking task, and no scheduled task where an event will do (except a real security reason).

## Options

- A. Keep polling (10 s). Simple; not event-driven; periodic work on every node.
- B. Events only, the lease event as the stable interface, several sources, a live dnsdist table, small resource defaults (below).

## Recommendation

B.

## Decision

Owner (2026-11-08), verbatim: "Your suggestions are all good ... The systemd limits, the go limits, the event architecture - they're all good"

Option B:
1. **One lease event** (address, hostname, MAC, lifetime, cltt, type; put or delete by address, idempotent) is the interface. Sources: the local Kea hook (today);
   a watch (`inotify` on the lease directory, not the file: the hourly lease-file cleanup renames it) for leases a node only receives; an authenticated endpoint on the
   firewall that an external DHCP server's own hook posts to (`event`, behind a token); an RFC 2136 receiver only if someone needs it; passive DHCP snooping only as an option.
2. **The peer** gets the master's events over the same endpoint, fire-and-forget (no queue; events are idempotent).
3. **A live dnsdist table**: the daemon pushes entries through dnsdist's control socket instead of rewriting the names file and reloading; steady-state disk writes are zero.
   After a dnsdist restart the daemon repushes the table (itself an event). The names file stays as the cold-start copy.
4. **No periodic work on a node whose event source is proven.** Reconcile only on: daemon start, a VRRP or Kea state change, an `inotify` overflow or rotation,
   `dmzctl dns reconcile`, and `dmzctl doctor`. The 10 s drift check and the 15 minute safety net go once the watch is proven on the rig. Accepted cost: a lost event
   stays undetected until one of those triggers.
5. **Small defaults**: the daemon runs at low priority (`Nice`, `CPUWeight`, `IOWeight`), with `MemoryHigh`/`MemoryMax` and a Go memory limit (`GOMEMLIMIT`, `GOGC`).
   Starting values, to be tuned after measuring the daemon's real RSS on the rig: Nice=10, CPUWeight=20, IOWeight=10, MemoryHigh=24M, MemoryMax=48M, GOMEMLIMIT=20MiB, GOGC=50.

## Actions

- [x] Systemd limits and Go limits in the unit (a09ed90, 1.25.0); still to do: measure RSS on the rig and tune.
- [x] Live dnsdist table over the console, repush after every start of dnsdist (dnsdist's drop-in runs `dmzd dns-kick` as ExecStartPost, crashes included), `dmzctl dns leases --sync` asks the daemon (1.25.0). Changed from the decision text: there is NO cold-start names file (dnsdist reads /dev/null; a file left by an older version would resurrect stale names); for the moment between a dnsdist restart and the daemon's push the registering zones answer NXDOMAIN. Verify on the rig.
- [x] The `event` endpoint on the API (scope `events`) and the peer forward (1.26.0, docs/dev/design/dns-names.md). To verify on the rig: N1/N8 need the admin overlay and the peer token, which the rig does not have yet.
- [x] `inotify` watch of leased.json, the keepalived state file and Kea's lease file, a timer-driven loop instead of the 500 ms ticker (1.27.0); the rig check is `N2.watch` (the standby learns a replicated lease within 6 s). Changed from the decision text: the watch triggers the cheap count check, not a full reconcile, so a burst of renewals costs one statistics read.
- [ ] Drop the periodic drift check and safety net once the watch is proven; replace by the listed triggers.
- [x] Delta pushes (1.27.2, the owner's "yes, do 1" of 2026-11-09): `dmzLeasesPatch`, the entry-count check, full push at the start, after a kick or a doubtful delta.
- [ ] Trailing debounce with a maximum wait, and fewer spawns per event on the hook side (after the lease-file watch is proven on the rig).
- [x] The pilot of the spec model (2026-11-09): docs/spec/dns-names.md (R-DNSN-1 to 11), docs/contracts/ (lease-event, names-socket, dnsdist-console, dns-events-api), tools/specgate.py in `make check`.
- [x] The ledger fsync moved to the debounce window (1.27.3, the owner: "debounce window ok").
- [x] (1.29.1) The periodic checks are gone by default (a fallback only when the watch cannot start); `dmzctl doctor` is a reconcile trigger. The watch is proven by `N2.watch` in rig runs 160 (rig-1) and 162 (rig-sa).
- [ ] Still open (R-DNSN-10): the daemon's RSS and CPU measured on the rig, the limits tuned.

