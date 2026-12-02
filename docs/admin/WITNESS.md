# The lease witness (`dmzd-witness`)

Status: **the witness service is built and complete on its side; the HA guard does not use it yet.** Running it today proves the service, its modes and its notices; it changes nothing on the pair. Plan, wire
protocol and what remains: [dev/WITNESS-PLAN.md](../dev/WITNESS-PLAN.md), [contracts/ha-lease.md](../contracts/ha-lease.md) sections 8, 9.1, 9.7, 9.13 and 9.15, requirement R-SW-29.

## What it is for

A shared-WAN pair (two nodes, one WAN address) is kept from having two active nodes by the guard. A pair that loses the link between the nodes while both still have LAN clients cannot always tell which of the
two should keep the WAN (the LAN-split case of R-SW-28). A third party that both nodes reach **without the WAN** settles it: the witness grants a lease to one node at a time, with a number (the epoch) that
only goes up. Q-LEASE-6 sets the rules, in the owner's words: automatic failover needs the witness, an unreachable witness blocks it, a *faulted* witness (up but unable to operate) puts the pair back on today's
failover with an alert, and you can force a takeover yourself.

One witness serves one pair (Q-LEASE-5). It is optional (Q-LEASE-7): a pair without one behaves as before.

## Witness platforms

`dmzd-witness` is **one static binary** (no cgo, standard library only) for a server, a VM, or a small embedded device. It does not assume a Raspberry Pi, a full distribution, systemd, the dmzd packages, the `/etc/dmz` layout
or a real-time clock. Built and checked for `linux/amd64`, `arm64`, `arm` (v6 and v7), `mips`, `mipsle` and `riscv64` (about 4 MB stripped); the packages are below.

- **Paths** are all settings with a default: `--state` (`/var/lib/dmzd-witness/state.json`), `--peers` (`.../peers.json`), `--key-file` (`/etc/dmz/ha/witness.key`), `--status-file` (`/run/dmzd-witness/status.json`),
  `--intent-file` (`/run/dmzd-witness/intent.json`), `--pidfile`; each also by environment variable (`DMZD_WITNESS_STATE`, `_PEERS`, `_KEY`, `_STATUS`, `_INTENT`, `_PIDFILE`, `_LISTEN`, `_PAIR`). An empty path switches the
  file off.
- **Signals:** SIGTERM and SIGINT make it send its notice (below) and exit; it registers its own handlers, so it works as PID 1, under busybox init or an OpenWrt procd script. `dmzd-witness stop --pidfile F` signals
  the process on a box without systemd.
- **Storage.** The live status and the maintenance intent are on tmpfs. The state file (holder and epoch) and the peers file are written **only when the holder or an address changes**: a few writes a year. Put the state
  on read-mostly flash (mounted `noatime`) and it wears nothing. Put it on **tmpfs** and it costs nothing in wear but is lost at every power cycle: the witness then starts with no state and **adopts** the epoch the
  nodes present (the lost-state rule, contract 9.15), so a power cycle is survivable; that is why the rule exists. An empty `--state` does the same on purpose.
- **Clock.** Durations (the lease, the startup time) run on the monotonic clock. The wall clock is read only to check the timestamp of a frame (a 10 s window) and to stamp the witness's own. A box with no clock battery has
  a wrong time until NTP answers: the witness waits in *startup* for a clock the nodes' frames agree with (it stays in startup while it drops frames for their time) and then grants. A clock that jumps while it runs
  makes frames fall outside the window: after three of them the witness says `faulted` with cause `clock` until frames fit again. The lease itself is never confused by a clock step.
- **Memory:** a handful of small tables (at most 8 nodes); the resident size has not been measured on a device.

Cross-compile: `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w' ./cmd/dmzd-witness` (`GOARCH=arm GOARM=7` for armhf, `GOARM=6` for the first Pi).

## Where to run it

Production: a **third failure domain**: a small separate machine (a VM on another host, a physical box, an embedded device), on its own power if the site allows, plugged into the LAN, **not** on either node and not
behind either node. Each node must reach it **without the other node** and without the WAN (contract 9.11). A node cannot be its own witness.

## Set it up

1. Get the binary onto the witness host. The small box that runs only the witness takes the **`dmzd-witness` package** (a `.deb` for amd64, arm64 and armhf from the testing build of the Debian registry, `docs/install/INSTALL-OTHER.md`;
   `packaging/arch/witness/PKGBUILD` for Arch and Arch ARM: x86_64, aarch64, armv7h), which is the binary, its unit and these docs, enables nothing and conflicts with `dmzd`. A box that has `dmzd` already has the same binary and
   unit. Anything else (an armv6 Pi, busybox, OpenWrt) takes the **tarball** `dmzd-witness-<version>-linux-<amd64|arm64|armv7|armv6>.tar.gz`: copy `dmzd-witness` to `/usr/bin`, the unit to `/usr/lib/systemd/system` (or run it
   under your own init, Witness platforms above). Both come from `packaging/ci/build-witness-pkgs.sh`. A package never starts or enables the witness.
   An SD card: the unit keeps the live files on tmpfs and the state file changes a few times a year; for a card you do not trust, add `--state ''` to `DMZD_WITNESS_ARGS` (the example `/usr/share/doc/dmzd-witness/witness.env.example`
   shows it), at the price of adoption after a power cycle.
2. **The witness key.** The pair has its own witness key, independent of the sync key (contract 9.7). `dmzctl bootstrap` makes it on the primary when `ha.witness_lease` is set (`/etc/dmz/ha/witness.key`, mode 0600) and
   carries it to the second node like the other common secrets. Copy the **same file** to the witness host, mode 0600, over a channel you trust (the witness host never needs the sync key). To make one by hand:
   `dmzd-witness keygen --key-file /etc/dmz/ha/witness.key` (it never overwrites).
3. Tell the unit which pair it serves: `/etc/dmz/witness.env` with `DMZD_WITNESS_PAIR=<the pair's vrid>`. No secret goes in this file.
4. `systemctl enable --now dmzd-witness`. Its port is UDP 7947; allow it from the two nodes only. The nodes also listen on UDP 7947 for the witness's notice and hello (slice c2 renders that rule).
5. Check that a node reaches it with the pair's key: on a node, `dmzd-witness probe --addr <witness>:7947 --pair <vrid> --key-file /etc/dmz/ha/witness.key` prints the mode, holder and epoch (a probe changes nothing; a wrong
   key gets no answer).
6. See what it is doing: `dmzd-witness status` (mode, what is left of startup, the confirmations, holder, epoch, the nodes it knows); the journal says every change of holder and every mode change.

## Modes

- **startup:** every start begins here and lasts **30 s and 2 signed probes from each node it has heard from** (`--startup`, `--confirmations`). It answers, but grants nothing new; the holder it knows from its state
  file can still renew, so a restart never fences a healthy holder. The nodes see `witness starting`: failover blocked, no alert.
- **established:** the normal rules (acquire, renew, release, probe).
- **faulted:** up but unable to operate: it cannot write its state file (`state-write`), the state file is corrupt (`state-corrupt`: remove the file and restart; the nodes' epochs are adopted), its clock is not accepted
  (`clock`), or startup cannot finish (`startup-stuck`). It says so with the cause in every answer and grants nothing; the nodes alert (AL-WIT-1) and go back to today's failover.
- **stopping:** between the signal and the exit.

## Stopping it

`systemctl stop dmzd-witness` (or SIGTERM) makes the witness stop granting, **save its state**, and send every node it knows a signed **faulted notice with a cause**, three times, then exit. The nodes treat it as a
faulted witness (today's failover, AL-WIT-1 with the cause). For planned maintenance say so: `dmzd-witness stop --maintenance --back 30m` (the nodes hear `shutdown-planned`, back in about 30 minutes, an info-level alert).
When it starts again it sends a **hello** so the nodes return to *starting* and then *operational*. **While the witness is stopped the pair is on today's weaker failover** (the LAN-split case is unprotected): do
maintenance in a quiet window. A kill, a crash, a power cut or an unplugged cable cannot send a notice: the nodes find out by silence, which **blocks** failover (AL-WIT-2) rather than reverting.

`dmzd-witness watch --pair <vrid> --key-file F --probe <witness>:7947` is the node's side as a command: it listens on UDP 7947, verifies each notice and hello and prints a line per frame (for tests and diagnosis).

## What it does not do yet

The nodes do not ask it anything: the guard does not send lease requests, no node fences itself, `dmzctl ha status` and the metrics show no witness state, `ha.witness_lease` (`address`, `port`, `key_file`; schema 2,
shared WAN) is accepted and checked but nothing reads it yet, and the alerts AL-WIT-1 and AL-WIT-2 are not raised by the engine (their conditions exist). `dmzctl ha takeover --force` exists: on the standby it
releases the node when the peer is silent on every path (refused otherwise), after asking you to confirm that the other node is down (`--yes` for scripts). Each remaining piece is a slice of the plan with a status.

## Rotating the witness key

Witness first: start it with the new key as a second `--key-file` (it accepts either and answers each node with the key that node used), then put the new `witness.key` on both nodes, then drop the old key from the
witness. A step done in the wrong order only makes the witness unreachable for a moment (failover blocked, no WAN outage). See [KEY-ROTATION.md](KEY-ROTATION.md).
