---
id: Q-HA-53
title: "A stuck journal stops keepalived's failover: keepalived logs through syslog(3), which blocks. Take the failover path off the journal?"
status: decided
raised: 2026-12-11
decided: 2026-12-11
decider: owner
blocks: []
spec: [docs/spec/ha.md, docs/spec/ha-elector.md]
related: [Q-HA-52, Q-HA-43, Q-HA-50]
superseded_by:
kind:
---

# Q-HA-53: A stuck journal stops keepalived's failover: keepalived logs through syslog(3), which blocks. Take the failover path off the journal?

Decision: A: keepalived and its scripts log to a tmpfs file, never to the journal; dmzd copies it into the journal without waiting; Vector reads the file directly and skips the copies.

## Question

The owner asked (2026-12-10): "If we lose disk, can we still successfully failover?" keepalived itself touches no file on a takeover, but it
logs every step through syslog(3) to journald's socket, and journald on a hung disk stops reading. Should dmzd run keepalived (and its notify
script, and later keepalive-dmzd) so that no step of a failover waits on the journal?

## Context

- **The mechanism.** journald's syslog socket is a datagram socket with a queue of 512 messages (`net.unix.max_dgram_qlen`). When journald
  stops reading (it is one thread; a write to a journal file on a hung disk blocks it), the box's other loggers fill the queue and every
  further `syslog()` blocks. Measured: `logger` blocks for good at the 513th message to a socket nobody reads.
- **The bed** (tests/keepalived6/journal.sh, no root; a stand-in journal per firewall that stops reading with its queue full), keepalived
  2.4.3 as the distro starts it (`KEEPALIVED_OPTIONS="-D"`, Fedora and Arch; dmzd does not override it):

  | Case | Through syslog, `-D` (today) | Through syslog, no `-D` | Syslog off (`-G -l`, console to a file) |
  |---|---|---|---|
  | A. the MASTER's journal stuck 20 s, nothing else | **14.4 s of dual hold**: the master blocks in a log call, stops advertising, the peer takes over beside it | nothing moves | nothing moves |
  | B. the BACKUP's journal stuck, the MASTER killed | **no takeover** until the journal reads again | **no takeover** | takeover in 3.6 s |
  | C. the MASTER's journal stuck, clean stop (SIGTERM) | **the VIP is never released**; the peer takes over beside it after 3.5 s | **never released; no takeover** | released in 58 ms, the peer holds it after 0.7 s |

- **On real VMs** (tests/vm V26, 2026-12-11; a VIP pair as dmzd renders it, keepalived with the distro's `-D`, the referee the ISP's ARP
  view of the WAN VIP): the master's disk throttled to 1 I/O and 512 bytes a second, then to 1 byte a second (no write completes), for 60 s:
  **nothing moved**; the backup's disk hung and the master paused: **the backup took over** (about 4 s without a holder, the normal takeover);
  the master's disk removed (`drive_del`, every I/O fails): **nothing moved**. journald writes into the page cache and fsyncs every 5
  minutes, and on a removed disk it gets errors, not a hang; so the bed's stuck journal is the worst case (a journald that blocks: a hang
  longer than its sync interval, dirty-page throttling, a storage stack that never completes), not what a short or a clean disk failure does.
  A 6-minute hang (no write completes, past journald's 5-minute sync) also moved nothing (367 samples, one holder throughout). Not
  measured: whether journald itself blocked in those 6 minutes (keepalived logged nothing in steady state, so it would not have noticed);
  a transition during such a hang is the case the bed shows failing. Then that case: the backup's disk blocked for 330 s, then the master
  paused: **the backup took over** as without the hang (no dual hold, about 4.5 s without a holder). On these guests a blocked disk never
  blocked journald's socket for keepalived.
- **The notify script** (R-HA-9, `/usr/lib/dmz/ha/notify.sh`) calls `logger` before `dmzctl conn nat-heal` (R-NAT-9) and the conntrackd
  steps: with a stuck journal those never run. keepalived forks the script, so the VIPs still move; the NAT heal and the conntrack resync
  do not.
- **keepalive-dmzd** (R-ELECT): its host logs through stdout to journald's stream socket, which blocks once its buffer (some hundred KB)
  fills. The same rule applies to it.
- keepalived 2.4.3 as packaged has no `--log-file` (`-g`); `-G` (no syslog) with `-l` (console) and systemd's
  `StandardOutput=append:<file>` gives a log that never blocks on a disk when the file is on tmpfs.

## Options

- **A. Off the journal.** dmzd's keepalived drop-in (already rendered, R-HA-3) replaces `ExecStart` with `keepalived --dont-fork -G -l`
  (no `-D`) and `StandardOutput=append:/run/dmz/keepalived.log` (tmpfs, size-capped by a trim in the guard); a best-effort forwarder (the guard)
  copies new lines into the journal, so operators still find them there, and the forwarder blocking costs nothing. notify.sh does its work
  first and logs after, in the background. keepalive-dmzd's host gets the same rule: logging never blocks the loop (a bounded buffer that
  drops and counts). Cost: one more moving part (the forwarder); `journalctl -u keepalived` shows the lines a little later.
- **B. Only drop `-D`.** Closes A (the steady-state dual hold); B and C remain: a stuck journal on either node still stops a failover.
- **C. A without the forwarder.** The log is a file in `/run/dmz`, read by `dmzctl ha log` and the support bundle; nothing in the journal.
- **D. Leave it.**

## Recommendation

B now, and notify.sh's order (the work before the `logger` line, R-HA-9) with it; A only if a field unit or the rig shows journald
blocking. The bed proves the mechanism (a journald that stops reading stops keepalived), but on real guests a blocked or removed disk did
not stop journald for keepalived in 6 minutes, before or during a takeover. Dropping `-D` removes the one case that needs no transition
(the steady-state dual hold) at no cost.

## Decision

The owner, 2026-12-11, verbatim: "q-ha-53: option a seems better than the others. Is there an argument not to do it?  Our core mission is
reliable firewalling, good performance and idempotence.  Lost log messages have muktple means of mitigiation, and my intent is to push adopters
to use external logs and/or seims." Then, asked whether Vector would lose the messages too: "q-ha-53: Option A, put vector direcly on the
file.  Giving admins the best chance to diagnose real faiures. You also have the correct idea to skip log duplicates."

What it means (R-HA-56):

1. **keepalived** runs as `keepalived --dont-fork -G -l` (no `-D`) with `StandardOutput=append:/run/dmz/keepalived.log` (R-HA-7's drop-in).
2. **The scripts keepalived runs** (notify.sh, ipv6.sh, wan.sh, split-ha's notify.sh) write through a `log()` function that appends to the same
   file; none calls `logger`. With a log that cannot block, the order of the work and the log lines no longer matters.
3. **The forwarder** is in the daemon `dmzd` (it runs on every node; the guard does not run on every pair): new lines go to journald's native
   socket without waiting, as `keepalived` or `dmz-ha` with `OBJECT_SYSTEMD_UNIT=keepalived.service` and `DMZ_FORWARDED=1`; the file is trimmed
   in place once copied (4 MiB) or at 16 MiB regardless, and a loss is reported.
4. **Vector** reads the file itself (a `file` source) and drops the journal entries with `DMZ_FORWARDED`, so each line is shipped once and
   a journal that stops reading delays nothing from the file.

## Actions

- [x] The owner's choice: A, with Vector on the file and no duplicates.
- [x] R-HA-7, R-HA-9, R-HA-56 (new), R-LOG-14, R-ELECT-19; the drop-in and the scripts (goldens: 10 drop-ins, 10 notify.sh, 1 ipv6.sh,
  4 wan.sh, and 8 render testdata files); `internal/halog` and its start in `dmzd`; the Vector renderer and the contrib example; SELinux module
  1.5.0.
- [x] A Fedora enforcing pair run: run 1599 (module 1.5.0) was refused journald's native socket (`syslogd_var_run_t`); 1.5.1 (2.1.74): runs 1602
  and 1605 clean, 0 denials; 1605's FP.FO.log checks: the file, `journalctl -u keepalived`, `-t dmz-ha`, `DMZ_FORWARDED`.
- [x] `vector validate` on the rendered configuration (2026-12-11, bed V29 and a VM with Arch's Vector 0.57, plain and HA forms). It found
  three defects the unit tests could not: VRL refused a line starting with `||`, Vector 0.57 refused the event-derived label templates, and
  halog.Append created the HA log 0600, unreadable to the `vector` user; all fixed in 2.1.79 (R-LOG-14, R-LOG-15). `vector test` (unit tests in
  Vector's own format) is not added: the bed's push to a Loki stand-in covers the path.
- [ ] tests/keepalived6/journal.sh's checks moved to the rendered drop-in and scripts.
