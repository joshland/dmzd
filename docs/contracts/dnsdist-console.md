# Contract: how lease names reach dnsdist (the console)

**Status:** built (Q-DNS-6; R-DNSN-8). Component spec: [../spec/dns-names.md](../spec/dns-names.md).

## 1. Parties and direction

The **names daemon** tells **dnsdist** which lease names to answer. dnsdist never calls the daemon, except through its unit: after every start `ExecStartPost=-/usr/bin/dmzd dns-kick` asks the daemon to push again
([names-socket](names-socket.md), `kick`).

## 2. Transport and authority

`dnsdist -C /etc/dmz/dns-client.lua -c -e '<one Lua expression>'`: the daemon (root) runs dnsdist's console client with the client file (root, mode 0600, holds the console key), one process per call. dnsdist's console listens
on the control socket and `127.0.0.1` with that key. Each call has a 5 s timeout.

## 3. Messages (Lua functions, defined in `dnsdist.conf` only for a v2 document that registers lease names)

A name entry is `["host.zone.domain."] = {a = {"192.168.17.50"}}`.

| Call | Meaning | Answer (the console prints it) |
|---|---|---|
| `dmzLeasesBegin()` | start a new full table | `pending` |
| `dmzLeasesAdd({entries})` | add entries to the table being built (at most 600 per call) | `pending` |
| `dmzLeasesCommit()` | swap the built table in, in one step | `reloaded: N entries live, M lease names, K ignored` |
| `dmzLeasesPatch({puts}, {dels})` | change only those names: `puts` are entries (added, or replaced when the address differs), `dels` a list of names | `patched: N entries live, M lease names`, or `error: no table was pushed yet` before any full table |
| `dmzReload()` | an apply re-reads the data file; it keeps the pushed names | `reloaded: ...` (the formula's text) |

"Entries live" is what the daemon sent and dnsdist holds; "lease names" is what it serves: a name outside a registering domain, or equal to a static name, is held but ignored (never served, never replacing a static name).
`dmzReload` and the console functions run under dnsdist's one Lua lock, so a query never sees half a table.

## 4. Semantics

- **Full table:** Begin, Add (chunks), Commit. Only Commit changes what dnsdist answers; a failure between leaves the table in force.
- **Delta:** one atomic call. Idempotent: the same patch twice leaves the same table.
- **Integrity:** after a Patch the daemon compares "entries live" with the number of names in its own table; a different number means dnsdist lost the table (a restart nobody kicked), and the daemon pushes the whole table at once.
- **When a full table is pushed:** the first build after the daemon starts, after a kick, after a doubtful delta, when more than 600 names changed, and on `dmzctl dns reload`.
- **What dnsdist forgets:** its pushed names on a restart (nothing is read at start). Until the kick has been answered, the registering zones answer NXDOMAIN for lease names; other names are not affected.

## 5. Failure behaviour

A call that fails (non-zero exit, timeout, an answer that is not the expected one, or contains `error`) leaves the daemon believing dnsdist still holds the last table it pushed successfully: the retry (1 s, doubling, at most 60 s)
computes the delta again against that, so it sends the same change, which is safe. A console that cannot be reached (dnsdist down) is the same failure; dnsdist's start then kicks the daemon.

## 6. Versioning

The functions are part of `dnsdist.conf`, rendered by the same dmzd version as the daemon; an apply that changes them restarts dnsdist and the daemon together (the unit text changes with it). A daemon that finds `dmzLeasesPatch`
missing gets an error answer and falls back to the whole table. The formula's `dnsdist.conf` (every document without lease names) has none of these functions and is byte for byte unchanged.

## 7. Tests

TestLeased_QDNS6_LiveLuaBehaviour (the Lua against stubs of dnsdist's API), TestLeased_QDNS6_DnsdistTakesLivePushes, TestLeased_QDNS6_DnsdistKickDropin, TestDnsdistReloader_QDNS6_PushSequence, TestDnsdistReloader_QDNS6_PatchCommand,
TestEngine_QDNS6_TrickleIsDeltas, TestEngine_QDNS6_WrongCountPushesWhole, TestEngine_QDNS6_FailedDeltaRetriesAsDelta, TestEngine_QDNS6_KickAfterDeltasPushesWhole; rig N2, N4.
