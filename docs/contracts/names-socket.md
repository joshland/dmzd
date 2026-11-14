# Contract: the names daemon's control socket

**Status:** built (R-DNSN-7). Component spec: [../spec/dns-names.md](../spec/dns-names.md).

## 1. Parties and direction

Clients (the Kea hook binary `/usr/share/kea/scripts/kea-leaselink`, `dmzctl dns ...`, the API service, `dmzd dns-kick`) send one request each to the **names daemon**.

## 2. Transport and authority

Unix stream socket `/run/dmz/dnsnames.sock`, owner `root`, group `kea`, mode `0660`: root (the CLI, the API) and the `kea` user (the hook) may connect; nobody else. One request per connection: **one JSON line in, one JSON
line out**, then the connection closes. A request line is at most 1 MiB; the server drops a connection that takes more than 30 s.

## 3. Messages

Request: `{"cmd": ..., "events": [...], "reason": "...", "remote": false}` (fields other than `cmd` as the command needs).

| `cmd` | Needs | Does | Answer |
|---|---|---|---|
| `event` | `events` (see [lease-event](lease-event.md)); `remote` true when they came through the API | applies each event to the ledger and schedules a rebuild; unless `remote`, hands them to the peer forwarder | `{"ok": true}` or `{"ok": false, "error": ...}` at the first failing event |
| `status` | | the daemon's state | `{"ok": true, "status": {...}}`: `dnsnames.Status` (node, table hash, names, records, active, superseded, whether Kea is reachable, reconciles, last reason, empty replies held, reloads, reload failures, reload pending, ledger lines recovered) |
| `leases` | | the daemon's table | `{"ok": true, "rows": [{name, address, zone, source, expires}]}`: dynamic names only |
| `reconcile` | optional `reason` (default `operator`) | a full reconcile against Kea now | `{"ok": true}` |
| `reload` | | forces the next build to push the whole table to dnsdist | `{"ok": true}` after the push, or an error |
| `kick` | | dnsdist has just (re)started: push the whole table after the debounce | `{"ok": true}` at once |

An unknown `cmd` is `{"ok": false, "error": "unknown command ..."}`.

## 4. Semantics

`event` is answered once the line is appended to the ledger (written, not yet fsynced: the fsync comes at the end of the debounce window, R-DNSN-1). Commands are serialised by the engine's lock; none blocks on dnsdist except `reload` (and `reconcile`, which pushes). `event` is idempotent ([lease-event](lease-event.md)); `reconcile`, `reload`, `kick` are safe to repeat.

## 5. Failure behaviour

A client that cannot connect learns the daemon is not running ("the lease-names daemon is not reachable at ..."); the hook ignores it, `dns-kick` prints it and exits 1 (dnsdist ignores that with `ExecStartPost=-`), the CLI
falls back to reading Kea itself where it can (`dmzctl dns leases`). Client timeouts: the hook 2 s, `dns-kick` 2 s, the API 5 s, the CLI 5 to 10 s.

## 6. Versioning

New commands and new response fields are additions; a client ignores fields it does not know. The line protocol (not HTTP) is deliberate: one dependency-free exchange.

## 7. Tests

TestSocket_RDNSN7_EventStatusLeases, TestHookZig_RDNSN13_MatchesGoChild, TestHookZig_RDNSN13_FailureBehaviour, TestIntake_RDNSN4_AcceptsAnyRate, TestEngine_QDNS6_KickPushesAgain, TestHandle_QDNS6_RemoteEventsAreNotForwarded, TestDNSEvents_QDNS6_AcceptedAndMarkedRemote (the API side of the same protocol).
