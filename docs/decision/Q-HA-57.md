---
id: Q-HA-57
title: "With the operations journal on, the failover's dmzctl writes it to disk: may a hung disk stall the takeover there?"
status: decided
raised: 2026-12-11
decided: 2026-12-11
decider: owner
blocks: [R-HA-58]
spec: [ha.md R-HA-58, logging.md R-LOG-12]
related: [Q-HA-55, Q-LOG-3]
superseded_by:
kind:
---

# Q-HA-57: With the operations journal on, the failover's dmzctl writes it to disk: may a hung disk stall the takeover there?

Decision: B: the failover's journal lines go to a capped spool in /run (1 MiB), moved to the disk journal every minute and before each run.

## Question

The local bed's V27 (a disk that hangs during a takeover, Q-HA-55 C) now gets past every name the failover looks up: the guard keeps them in
memory (R-HA-58). The next stall is a write: `dmzctl conn nat-heal`, run by notify.sh on MASTER, records itself in the operations journal
(R-LOG-12) and waits in the open of `/var/log/dmz/journal` on the hung disk (V27 run of 2026-12-11, the stuck thread's openat). A write cannot
be pinned: a thread stuck in it keeps the process from exiting, so notify.sh waits for it whatever dmzctl does in its other threads.

## Context

The journal is off by default (`dmzctl journal on` switches it on; the bed switches it on in every guest for evidence). R-LOG-12 says a journal
that cannot be written "never fails or slows the operation beyond the write itself"; on a hung disk the write itself does not end. The takeover's
own steps are already in the HA log in /run (R-HA-56), which a hung disk does not touch.

## Options

- A. keepalived's drop-in sets `DMZ_JOURNAL=0` (as it sets PATH, LC_ALL and TZ, R-HA-7): no program the failover runs writes the journal. The HA
  log keeps the steps; the journal has no line for a takeover's nat-heal or tunnel update. One word in a rendered file.
- B. The failover's dmzctl writes its journal lines to /run, and the next dmzctl run (or the guard) moves them into `/var/log/dmz/journal`. Complete
  journal, more code, and a second writer to the journal.
- C. Leave it: with the journal on, a hung disk can stall the takeover's nat-heal; the spec says so. Nothing to build.

## Recommendation

A. The journal is a record for the admin, the takeover's steps are already in the HA log, and the failover is the one path that must not wait on
the disk. B only if a complete journal across takeovers matters.

## Decision

Owner (2026-12-11), verbatim: "q-ha-57: Option B.  Diagnostics and troubleshooting require the data. Just be sure it won't fill/overflow the space."

keepalived's drop-in sets `DMZ_JOURNAL_SPOOL=1` (R-HA-7). A run with it writes its journal lines to `/run/dmz/journal-spool.jsonl`, never to the
disk, and does not prune. The spool is capped at 1 MiB: a line that would take it past the cap is not written but counted in
`journal-spool.jsonl.dropped`, and the drain writes one `spool` line saying how many were dropped. The guard drains it every minute (in a goroutine of
its own, so a hung disk stalls only the move), and every ordinary run with the journal on drains it before its own first line. A drain renames the
spool before it reads it, and a writer checks under the lock that its file is still the spool, so no line is lost or moved twice. `dmzctl journal
show` reads the spool too. The disk side stays bounded by the 30 days of day files (R-LOG-12).

## Actions

- [x] The spool, its cap and the drain (internal/journal), the guard's drain, `DMZ_JOURNAL_SPOOL=1` in keepalived's drop-in; R-LOG-12 and R-HA-7 (2.1.77).
- [x] V27 with the journal on, as the bed runs it (2026-12-11, 2.1.77: notify.sh finished in 60 ms on the hung disk; V27.journal-kept: the nat-heal run is in the journal).
