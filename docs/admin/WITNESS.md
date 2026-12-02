# The lease witness (`dmzd-witness`)

Status: **the witness service is built; the HA guard does not use it yet.** Running it today proves the service and its protocol; it changes nothing on the pair. Plan, wire protocol and what remains:
[dev/WITNESS-PLAN.md](../dev/WITNESS-PLAN.md), [contracts/ha-lease.md](../contracts/ha-lease.md) section 8, requirement R-SW-29.

## What it is for

A shared-WAN pair (two nodes, one WAN address) is kept from having two active nodes by the guard. A pair that loses the link between the nodes while both still have LAN clients cannot always tell which of the
two should keep the WAN (the LAN-split case of R-SW-28). A third party that both nodes reach **without the WAN** settles it: the witness grants a lease to one node at a time, with a number (the epoch) that
only goes up. Q-LEASE-6 sets the rules, in the owner's words: a witness failure never takes the WAN down, automatic failover needs the witness, and you can force a takeover yourself.

One witness serves one pair (Q-LEASE-5). It is optional (Q-LEASE-7): a pair without one behaves as before.

## Where to run it

On a host both nodes reach through the LAN (or routed behind it), never through the WAN: a LAN server, a small VM, a Raspberry Pi. Not on either node of the pair, and not on the ISP side. It is a Go binary with no
dependency (`dmzd-witness`, in the `dmzd` package for now); any Linux with systemd will do.

## Set it up

1. Install the `dmzd` package on the witness host (or copy `/usr/bin/dmzd-witness` and `dmzd-witness.service`). The package installs the unit and does not enable it.
2. Put the pair's sync key on the witness host, mode 0600, owner root: `/etc/dmz/ha/sync.key` (the same file as `ha.sync_key_file` on the nodes; it is the key that signs the lease).
   Copy it over a channel you trust; the witness is as trusted as the nodes are to each other.
3. Tell the unit which pair it serves: `/etc/dmz/witness.env` with one line, `DMZD_WITNESS_PAIR=<the pair's vrid>`. Optional: `DMZD_WITNESS_ARGS="--listen [::]:7947 --name witness1"`.
   No secret goes in this file.
4. `systemctl enable --now dmzd-witness`. Its port is UDP 7947; allow it from the two nodes only.
5. Check that a node reaches it with the pair's key: on a node, `dmzd-witness probe --addr <witness>:7947 --pair <vrid> --node $(hostname)` prints the holder and the epoch (a probe changes nothing; a wrong key gets no answer).
6. See what it holds: `dmzd-witness status` (the pair, the last holder and the epoch, from `/var/lib/dmzd-witness/state.json`); the journal says every change of holder (`lease granted to <node>, epoch <n>`).

A witness started with a corrupt state file refuses to start, because the epoch must never go back. A witness with no state starts at epoch 0.

## What it does not do yet

The nodes do not ask it anything: the guard does not send lease requests, no node fences itself, `dmzctl ha status` and the metrics show no witness state, `ha.witness_lease` (address and port, schema 2, shared WAN, needs `ha.sync_key_file`) is accepted and checked but nothing reads it yet, and the alerts
AL-WIT-1 and AL-WIT-2 are not raised (their conditions exist). `dmzctl ha takeover --force` exists: on the standby it releases the node when the peer is silent on every path (refused otherwise), after asking you to confirm that the other node is down (`--yes` for scripts); it is logged with who ran it. Each is a slice of the plan with a status.

## If it is down

Nothing changes on a pair that uses it: the holder keeps the WAN (Q-LEASE-6), and a standby cannot take over by itself until the witness answers again (it says so, AL-WIT-2, once the guard is wired). The
first renewal the witness answers after it returns is applied; no one needs to do anything. After a restart the witness keeps its epoch and, for 1.5 s, still honours the last holder's lease before it grants another node.

## Raspberry Pi and other small boxes (planned, contract 9.11)

The production placement is a small separate machine, not a node and not anything behind a node: a Raspberry Pi 3 or later on its own power supply, plugged into the LAN switch. It runs only `dmzd-witness` and needs systemd and a network
time source (a Pi has no clock battery: until NTP answers, the witness stays in *startup* and grants nothing; the nodes show `witness starting` and fail over only by hand). The separate package and the arm64 and armhf builds are a
planned slice (p1); today the binary is in the `dmzd` package. To limit wear on the SD card the witness writes its state only when the holder changes, and its live status goes to `/run`; mount the card `noatime` and keep the journal volatile.
The witness mode (startup, established, faulted) will show in `dmzd-witness status` (slice w1).
