# DNS names daemon (dmzd, from leaselinkd's dmz-leased)

> **Current behaviour is specified in [../spec/dns-names.md](../../spec/dns-names.md) and the contracts in [../contracts/](../../contracts/).** This file is the design history and the as-built notes of the steps that led there; where it differs from the spec, the spec is right (the gate `tools/specgate.py` keeps the spec honest, this file is not checked).

Status: built (2026-11-06, steps A to E of Q-DNS-5; the rig blocks N7, N8 and L-HA-1..5 and a real Kea are still open). Design decided by Q-DNS-5 (port to Go, part of dmzd) and Q-HA-11 (zone settings shared on an HA pair). Ids: R-DNSN-n (new area; the
formula's spec has no daemon). Oracle for behaviour: `../leaselinkd/docs/LEASED-SPEC.md` and its Zig tests.

## Goal

One central process per node owns the dynamic DNS overrides for dnsdist. Both nodes of an HA pair compute the same table from the same inputs, so the
firewalls stay in lock step without a sync protocol between the daemons.

## State (R-DNSN-1)

dmzd keeps its own durable ledger (as leaselinkd does), one record per name:

| Field | Meaning |
|---|---|
| name, address, mac | the override; mac may be empty for static records |
| source | `static`, `fw-a` or `fw-b` (the node whose Kea granted the lease) |
| seen | time the record was last confirmed (grant, renewal, reconcile) |
| expires | lease expiry plus a grace window; empty for `static` |

If Kea's lease metadata does not say which node granted a replicated lease, the source is `dynamic` with a `granted_by` field. Check against Kea first.

## Precedence (R-DNSN-2)

1. `static` (the shared `dns` overrides and the DHCP reservations of the shared zone config) is authoritative and never expires. A dynamic record cannot take
   its name or its address.
2. Dynamic records from either node live until their expiry window has passed.
3. A name collision between dynamic records is won by the later `seen` (a renewal, or a new lease with that hostname, supersedes the older record whichever
   node granted it). Ties break on the lower MAC, so both nodes choose the same winner. The loser is logged, kept as superseded, then removed.
4. Name rules are the existing `LeaseNames` (single label, zone domain, sanitising, fixed names). They are identical on both nodes.
5. A node that is down does not freeze its records: they expire on their own clocks.

Same inputs and the same rules give the same table on both nodes (R-DNSN-3). The table has a canonical form and a hash.

## Triggers (R-DNSN-4)

Event-driven. The hook and the ledger are trusted; a full reconcile is a repair step, not a timer.

- Hook: a lease commit, release or expiry appends to the ledger (fsync) and schedules a rebuild. Changes are debounced (1 to 2 s) and coalesced into one
  table build and one dnsdist reload. A renewal that changes no name triggers no reload.
- Full reconcile (read the lease list from the local Kea) only on: daemon start; a Kea/HA state change on this node (partner-down, takeover, sync complete,
  restart); a VRRP master transition; `dmzctl dns reconcile`; and a safety net of about 15 minutes with random jitter, so the nodes never run it together.
- Cheap drift check between events (every 10 s; it was 60 s until rig run 150 showed a lease granted just after a failover reaching the new master 40 s late): the ledger's active-lease count against Kea's own counter (`statistic-get`). Only a mismatch
  escalates to a full read.
- Empty-Kea guard: an empty or unreachable Kea never wipes the existing dynamic names.

## HA behaviour (R-DNSN-5)

- Leases replicate by Kea hot-standby (R-DHCP-7). The daemons never talk to each other.
- Each node derives its table from its own Kea and the shared config. The standby's hook does NOT fire for replicated leases (L-HA-1, answered by rig runs 148 and 150: no hook event on the standby, only
  count-check and state-change reconciles), so the count check is how a standby learns leases: a new lease reaches its table within about 10 s plus the debounce.
- Failover: VRRP and Kea state changes force an immediate full reconcile on the new master, so the table is right within seconds.
- Failback: the returning node syncs its leases from its partner first; its start-up reconcile runs afterwards, behind the empty-Kea guard.
- Each node publishes the table hash (`dmzctl dns status`, HA status). `dmzctl doctor` compares them; a mismatch is only alerted after it has lasted
  longer than the grace period (about two safety-net periods), never auto-merged.

## Standby as a backup resolver (R-DNSN-6)

Per zone, off by default: `dns.advertise_peer: true`. DHCP option 6 then lists the VIP first and the peer's real LAN address second (vip-ha and shared-ha both
have a LAN VIP, `ha.vip.lan`; the real addresses are each node's own `lan.address` and the peer's `ha.peer_lan`). Both real addresses are listed, never
"master then backup", since the roles swap. Requires the shared zone settings (Q-HA-11) so Kea is configured the same on both nodes. The skill suggests it
for every HA pair.

## Interface work first (R-DNSN-7)

`leased.json` renderer, the Kea `run_script` hook entry, the unit and permissions (`dns-client.lua` group), `dmzctl dns leases` using the daemon; see
LEASED-SPEC section 9 and 10. Then the daemon, with the Zig cases as the oracle. Rig blocks N7, N8 and L-HA-1..5 need the owner's go-ahead.

## As built (2026-11-06)

- `internal/leasezones`: the zone table (`/etc/dmz/leased.json`, version 1, plus `ha` and `node`) and the name rules of R-DNSN-2 rule 4. `dmzctl dns leases --sync` (stage 1) uses the
  same code, so its output is unchanged.
- `internal/render/leased.go` (schema v2 only, so every v1 golden stays byte for byte): `leased.json`, the Kea `libdhcp_run_script.so` entry
  (`sync: false`; since Q-DNS-10 it names the Zig binary `/usr/share/kea/scripts/kea-leaselink` directly, R-DNSN-13, and no script is rendered) and `dmz-dnsnames.service`, only when a served zone has
  `dns.register_leases`. The files are owned by the plan, so removing the setting removes them and stops the unit. The daemon is a mode of dmzd and runs as root: it reads
  Kea's socket and `dns-client.lua` itself, so `dns-client.lua` keeps root 0600 (the Zig design's group access is not needed). The hook runs as the `kea` user and needs only
  the daemon socket `/run/dmz/dnsnames.sock` (root:kea 0660).
- `internal/dnsnames`: `dmzd dns-names` (the daemon) and `dmzd dns-hook` (the hook). Ledger `/var/lib/dmz/dns-names.jsonl` (JSON lines, one `put` or `del` per line keyed by
  address, fsync per append, torn or garbage lines skipped and the file rewritten on open, compacted when it grows). The ledger holds the host name as Kea gave it; the zone
  rules run when the table is built, so a new `leased.json` (SIGHUP) applies without reading Kea again. The table hash is SHA-256 of `name TAB address` lines (the source is
  not part of it, so both nodes publish the same value). Control protocol: one JSON line in, one out, over the socket (not HTTP as in the Zig daemon).
- Superseded records: a collision loser is logged once and stays a candidate until its lease expires, is released or Kea no longer has it. It is not purged by age: Kea
  still holds the lease as active, and purging it would lose the name when the winner goes. This is the one place the daemon differs from the wording of rule 3.
- `dns.advertise_peer` (schema v2, per zone, default false): needs `ha`, `lan.dns.enabled` and `ha.peer_lan` (accepted in a v2 document without the shared WAN for this
  purpose). Option 6 is the VIP, then the two real LAN addresses in address order, the same list on both nodes.
- Unverified: a live Kea (the `statistic-get-all` key `subnet[N].assigned-addresses` and the `status-get` HA state path), whether the standby's hook fires (L-HA-1), the
  source of a replicated lease (every record of a node is its own `fw-a`/`fw-b` for now).

## Live table (Q-DNS-6, 1.25.0)

- The daemon does not write `dns-leases.lua` and does not make dnsdist re-read its data file. After a change it pushes the whole name table over dnsdist's
  console: `dmzLeasesBegin()`, `dmzLeasesAdd({...})` in chunks of 600 names, `dmzLeasesCommit()` (the Lua is `dnsdistLiveLua`, added to `dnsdist.conf` only for a
  v2 document that registers lease names; every other document renders the formula's file byte for byte). Only the commit swaps the names in.
- `dmzReload()` (an apply) keeps the pushed names. After a dnsdist (re)start there are none until the daemon pushes again: dnsdist's drop-in
  `dmz-names.conf` runs `dmzd dns-kick` as `ExecStartPost=` after EVERY start of dnsdist, a restart after a crash included (dnsdist is Type=notify, so its console
  is up). The kick returns at once and the daemon pushes after the debounce; with no daemon running yet (boot) it only says so, and the daemon's first build pushes.
  If the daemon crashes, systemd restarts it and its first build pushes.
- Deltas (1.27.2): after the first full push the daemon sends only what changed, in one console call (`dmzLeasesPatch(puts, dels)`, at most 600 changes; more is a full
  push). A renewal that changes no name sends nothing. dnsdist answers with how many entries it holds; if that is not the number the daemon expects (dnsdist lost the
  table and nobody kicked it), the whole table is pushed at once. A failed delta changes nothing the daemon believes about dnsdist, so the retry sends the delta again
  (it is idempotent). The first push, a kick and a doubtful delta are full pushes. Cost of a trickle: one console call per debounce window, sized by the changes.
- Steady-state disk writes of the daemon are the ledger appends only.

## Events from other places (Q-DNS-6, 1.26.0)

The lease event (`dnsnames.Event`: `event`, `address`, `hostname`, `mac`, `cltt`, `valid_lft`, `state`; a put or delete by address, so it is idempotent) is the one
interface. It reaches a node's table from:

| Source | How |
|---|---|
| this node's Kea | the `run_script` hook (`dmzd dns-hook`), as before |
| an external DHCP server | its own hook posts the event to `POST /v1/dns/events` on the firewall's API, with a token of scope `events` |
| the HA peer | the peer's names daemon forwards its hook events the same way (token of scope `apply` or higher: the admin.peer token) |

`POST /v1/dns/events` takes `{"events": [...]}` (at most 2048; an unknown event type, an address that is not an IP address or an oversized host name is a 400). The API
hands them to the local names daemon marked `remote`, so they are never forwarded again (no loops). The scope `events` is outside the read < plan < apply < admin
ladder: it posts lease events and nothing else (create it with the token commands, scope `events`).

Forwarding to the peer: with `admin.peer` configured the zone table carries `peer: true`; the daemon queues its own hook events (256 at most; more are dropped and
counted, logged at most once a minute) and posts batches of up to 64 to its own API's unix socket (`POST /v1/dns/forward`), which holds the peer's address, certificate
pin and token. Fire-and-forget: a lost event is repaired by the next reconcile. An external DHCP server that serves both firewalls posts to both (or to the VIP);
duplicates change nothing.

Example, in an external ISC Kea or dhcpd hook (any HTTP client works):

    curl -sS --cacert firewall.pem -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
      -d '{"events":[{"event":"lease4_committed","address":"192.168.17.50","hostname":"printer","mac":"02:00:00:aa:bb:cc","valid_lft":3600}]}' \
      https://firewall:PORT/v1/dns/events

The firewall must run `dmzd serve` with its token listener (admin overlay), and the zone that registers the names must have `register_leases: true`.

## The daemon's loop (Q-DNS-6, 1.27.0)

- There is no ticker. A single timer is armed for the earliest due time (`Engine.NextDue`: a debounced rebuild, a push retry, the confirming read of an empty Kea,
  the drift check, the safety net) and re-armed when an event moves a due time earlier (`Engine.Woken`). An idle daemon with nothing due wakes only for those.
- Files are watched with inotify (`Watch`, on the directories, so renames are seen): `leased.json` (re-read), the keepalived state file (a VRRP transition: full
  reconcile) and Kea's lease file `/var/lib/kea/kea-leases4.csv` (a change schedules one count check after the 1.5 s debounce: one statistics read, and a full read
  only when the counts differ). That last one is how a node learns a lease it only received by HA replication; the hook does not report those.
- The drift check every 10 s and the safety net every 15 minutes are gone by default (1.29.1): the watch is proven on the rig (`N2.watch`, runs 160 and 162), and they remain only as the fallback `Config.Poll`, turned on when the watch cannot start.
