---
id: Q-HA-57
title: "With the operations journal on, the failover's dmzctl writes it to disk: may a hung disk stall the takeover there?"
status: open
raised: 2026-12-11
decided:
decider: owner
blocks: [R-HA-58]
spec: [ha.md R-HA-58, logging.md R-LOG-12]
related: [Q-HA-55, Q-LOG-3]
superseded_by:
kind:
---

# Q-HA-57: With the operations journal on, the failover's dmzctl writes it to disk: may a hung disk stall the takeover there?

Decision: Not decided.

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

Not decided.

## Actions

- [ ] The chosen option in the spec (R-HA-7 or R-HA-58, R-LOG-12's gap) and the code.
- [ ] V27 with the journal on, as the bed runs it.
