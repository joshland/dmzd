---
id: Q-HA-55
title: "With a cold page cache and a hung disk the VIPs move but notify.sh does not run until the disk returns: what keeps the failover's work in memory?"
status: decided
raised: 2026-12-11
decided: 2026-12-11
decider: owner
blocks: []
spec: [docs/spec/ha.md, docs/spec/ha-elector.md]
related: [Q-HA-53, Q-HA-52, Q-HA-43, Q-HA-50]
superseded_by:
kind:
---

# Q-HA-55: With a cold page cache and a hung disk the VIPs move but notify.sh does not run until the disk returns: what keeps the failover's work in memory?

Decision: C: pin the failover's files in memory now; the in-process path (the guard does notify's work) with keepalive-dmzd.

## Question

The owner asked (2026-12-10): "If we lose disk, can we still successfully failover?", and (2026-12-11), on the page cache: "I was worried about
that." keepalived moves the VIPs from memory, but everything after that is a program started from disk. Should the failover's own work be kept in
memory, and how?

## Context

- **The test** (tests/vm V27, 2026-12-11, a VIP pair as dmzd renders it, 2.1.74). On the backup:
  - the page cache was emptied (`drop_caches`);
  - every program and library notify.sh runs was evicted (`dd iflag=nocache`);
  - its disk was hung (1 I/O and 1 byte a second);
  - the master was paused.

  The guest's files were read through the QEMU guest agent, which starts no process.
- **The result:**
  - **keepalived took over:** the VIPs moved, with no dual hold and about 1.5 s without a holder.
  - **notify.sh did not run for the whole 40 s:** `/run/dmz/ha.state` still said BACKUP and no `dmz-ha` line was written. It is stuck at the exec
    of `/bin/sh` or its first program.
  - **When the disk came back,** the MASTER chain ran in 280 ms.
- **With a warm cache** (V26 B, the same hang): notify.sh ran as usual.
- **What waits for the disk** (R-HA-9 and what it calls):
  - the state file and the role history, so `dmzctl ha status` and the guard see BACKUP;
  - the NAT heal (R-NAT-9);
  - conntrackd `-f -R -B`;
  - WAN shaping's role (R-HA-40);
  - `ipv6.sh` (the IPv6 gateway address, radvd);
  - the IPsec/WireGuard VPN start;
  - BIRD's gate (announcements).
- **What does not wait:** IPv4 forwarding through the VIPs and the flows already in the kernel's conntrack table (Q-HA-47 1B: the peer's
  entries are already there).
- **How likely it is:** this needs memory pressure (or a long idle) plus a disk that hangs rather than fails. A disk that errors out fails
  the exec at once (V26 C), and notify.sh would carry on past it.

## Options

- **A. Pin the failover's files in memory.** A small resident helper (the guard, already running on a guarded pair) mmaps and `mlock`s every file
  a transition runs: the scripts, `/bin/sh`, `dmzctl`, `conntrackd`, `ip`, `awk`, `systemctl` and their libraries. Some tens of MB, from a list
  the renderer writes. Cost: locked memory, and a list to keep complete (a missing file is the same stall). keepalived itself also gets
  `vrrp_no_swap` / `checker_no_swap` (mlockall) so its own pages stay.
- **B. Do the work in a resident process, not by starting programs.** keepalived's `notify_fifo` hands each transition to the guard (Go,
  mlockall), which does notify.sh's work in-process:
  - the state file and the history;
  - the NAT heal (dmzctl's code as a library);
  - conntrackd over its UNIX socket;
  - the IPv6 address over netlink;
  - unit starts over systemd's D-Bus (systemd is resident).

  This is Q-HA-43's direction ("no started tools on the critical path") and what keepalive-dmzd needs anyway. Cost: the largest change; notify.sh
  and its goldens are replaced, and every step needs its own tests.
- **C. A now, B with keepalive-dmzd.** Pinning closes the gap quickly; the in-process path replaces it when the native elector takes over.
- **D. Leave it:** IPv4 keeps forwarding through such a failover; the rest follows when the disk returns (or never, if it does not).

## Recommendation

C. A closes the gap that V27 shows at small cost and can be proved on the same test (V27 must then show notify.sh finishing while the disk
still hangs). B is where the failover path is going anyway (Q-HA-43, keepalive-dmzd), and building it twice for keepalived is not worth it.

## Decision

Owner (2026-12-11), verbatim: "q-ha-55: Option c is correct."

Option C: now, a resident helper (the guard) maps and locks every file a transition runs, from a list the renderer writes, and keepalived locks its own memory (`vrrp_no_swap`, `checker_no_swap`); V27 must show notify.sh finishing while the disk still hangs. Later, with keepalive-dmzd, the guard does notify's work in-process (B, Q-HA-43) and the pinning goes.

Owner (2026-12-11), on the time zone after V27 stalled in `date +%s` following `/etc/localtime` on the hung disk, verbatim: "I am ambivalent,
whether we set it to UTC0 or some other zone - I think that we should sefault to UTC0 but allow it to be overrideen in dmzd.yml.  Changes will mean a
reboot, but hopefully that won't be an issue." So keepalived and its scripts run with `TZ` from dmzd.yml (first `time.failover_tz`, renamed `time.tz` below), default `UTC0`
(R-HA-7, R-HA-58).

Owner (2026-12-11), verbatim: "Let's ensure that we set TZ in a fashion that causes all services and logins to get the variable, and we'll leave
/etc/localtime alone." Asked which nodes, the owner chose every node (standalone and HA). So the key is `time.tz` and it is the system's TZ: systemd's
DefaultEnvironment, profile.d, environment.d, and keepalived's drop-in (R-TIME-17).

Owner (2026-12-11), verbatim, on the files: "/etc/environment and /etc/systemd/system.conf.d/10-tz.conf -- TZ=America/Los_Angeles  /   #
/etc/systemd/system.conf.d/10-tz.conf [Manager] DefaultEnvironment=TZ=America/Los_Angeles". So the two files are `/etc/environment` (`TZ=<tz>`) and
`/etc/systemd/system.conf.d/10-tz.conf` in that form; no environment.d file. Then, verbatim: "Feel free to add a third file to profile.d"
(for a login whose pam stack has no pam_env): `/etc/profile.d/10-tz.sh`, `export TZ=<tz>`.

## Actions

- [x] Spec: R-HA-58 for the pinned failover files, and keepalived's `vrrp_no_swap` / `checker_no_swap` (R-HA-4), its PATH and locale (R-HA-7) (2.1.77).
- [x] The renderer writes the list of every file a transition runs (`/etc/dmz/ha-pin.list`: scripts, programs, files they read); the guard adds interpreters, loaders and libraries, maps and locks them, keeps the names a lookup misses warm, and raises AL-HA-33 on a file it cannot hold (2.1.77).
- [x] `time.tz` (default UTC0) for every service and login on every node, and in keepalived's drop-in (R-TIME-17, 2.1.77).
- [x] V27 as the check: notify.sh finishes while the disk still hangs (2026-12-11, 2.1.77: 59 ms with the journal off, 60 ms on; R-HA-58).
- [ ] Later (keepalive-dmzd): the guard does notify's work in-process; the pinning goes.
