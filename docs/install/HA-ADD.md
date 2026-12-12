# Adding a second node: `dmzctl ha add`

Your single box becomes the primary of a shared-WAN pair, and a fresh Arch box becomes its secondary, with one command on the box you have. No MACs
to type, no files to copy, no tokens, no two consoles. Requirements: R-CLI-76 to R-CLI-80 ([cli](../spec/cli.md)); the interface between the boxes:
[ha-add.md](../contracts/ha-add.md). The manual way, and the VIP shape: [HA-CONVERT.md](HA-CONVERT.md).

**Status (2026-11-26):** built, unit-tested, and run end to end on the local VM bed (V15). Not yet run on a rig from a truly fresh box (the package
install step); try it there, or on a spare pair, before the field.

## First: the plan (changes nothing)

    sudo dmzctl ha plan                      # from this box's config alone
    sudo dmzctl ha plan admin@192.0.2.50     # plus the second box's facts (read only: no sudo, nothing installed)

It writes the planning document (`/var/lib/dmz/ha-add/plan-<time>.md`, or `--out FILE`): today's blockers, the addresses of both nodes and the VIP,
the NIC renames, the configuration diff, what to change on your relays and routers, and the way back. Read it, show it, keep it with the change.

## What you need

1. **This box**: a standalone dmzd box, in service, its WAN on DHCP from the ISP (the shared WAN is one DHCP lease that the active node holds; a static
   WAN can be switched with `--wan-dhcp` only if your ISP hands the address out by DHCP).
2. **The second box**: Arch Linux installed and up to date enough to reach its mirrors, sshd running, a login that can use sudo (a password is fine),
   three NICs, and nothing of dmzd on it.
3. **Cabling**: the second box's NICs on the same WAN segment (the ISP's modem or switch) and the same LAN switch as this box, and a **direct cable**
   between a free NIC of this box and a NIC of the second box (the HA link). Which NIC is which does not matter: `ha add` finds out.
4. **This box's console or a tmux session** for the run: the LAN address moves for a few seconds. If your ssh session drops anyway, both boxes undo
   the change by themselves.

**With dmzd already installed on the second box**, `sudo dmzctl bootstrap --for-pair` there checks and prepares all of item 2 (sshd, NTP, the
sudo login, three NICs, free space, no dmzd configuration; `--force` moves an old configuration to `/var/lib/dmz/backup`) and prints the exact
`dmzctl ha add` line to run on this box, with the second box's ssh host-key fingerprint to compare (R-CLI-115). It configures nothing of dmzd.

## The command

    sudo dmzctl ha add admin@192.0.2.50

`admin` is your login on the second box, `192.0.2.50` any address you reach it on now (its DHCP address is fine).

What it does, and asks:

1. Shows the second box's ssh host key fingerprint: compare it with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on that box, answer `y`.
2. Logs in with your key, agent or password; asks the sudo password once if sudo needs one.
3. Reads the second box and prints `pass`/`warn`/`FAIL` lines: Arch, the CPU type, no dmzd config yet, three NICs, free space, the clocks.
4. Asks to install dmzd there: it adds this box's dmzd repository and signing key, upgrades the box (`pacman -Syu`) and installs the same dmzd version.
5. Matches the NICs: this box sends a marked frame out of its WAN, LAN and HA NIC, and the second box reports where it saw each:

        pass WAN      this node wan0     <-> second box ens18    (52:54:00:aa:00:02)
        pass LAN      this node lan0     <-> second box ens19    (52:54:00:bb:00:02)
        pass HA link  this node ens20    <-> second box ens20    (52:54:00:cc:00:02)

6. Checks that the second box's planned LAN address is free and the HA cable carries traffic.
7. Shows the change to this box's `node.yml` and `dmzd.yml` and the second box's whole configuration, the notes, and **what you must change elsewhere**:
   - **DHCP relays**: point each relay at **both** nodes' own LAN addresses, not the shared one (Q-DHCP-4). Until you do, relayed clients get no lease.
   - **BGP/OSPF peers** (`routing.bgp` or a `bird:` block): add **both** nodes' own addresses as neighbors; the address they peer with today becomes
     the shared VIP. A router id or neighbor `source` on that address moves to each node's own address (the notes say so, R-CLI-83).
8. Asks `Go ahead?`. From here on it runs by itself, over the HA cable:
   - this box: secrets, a restore point, a timer that would undo everything, the pair config applied (the NICs are renamed; links drop briefly),
     then it must be active within 90 s;
   - the second box: its config and the secrets, its takeover;
   - both: the pairing (the two codes compared for you), a second apply for the HA overlay, the HA checks (this box MASTER, the other held);
   - this box's timer cancelled, then the second box confirms, and only then is it released to stand by (BACKUP);
   - both: the pair's API link, as `dmzctl ha peer setup` makes it (the admin overlay and `admin.peer`, the standby first, each under its rollback
     window): from then on the nodes sync their configuration and tunnel keys and the doctor compares them.

The second box is held in maintenance from the moment it receives its config until its confirm: it never takes the LAN address or the WAN before
then, even if this session drops. Both boxes get the command journal switched on (`dmzctl journal show`); `--no-journal` leaves it as it is.

At the end: `dmzctl ha status` on both shows one active node and the peer reachable, and `dmzctl ha peer status` a recent handshake on `wgadm-lan`.
If only the API link fails, the pair stays as it is and the run says so (exit 1): fix the cause and run `sudo dmzctl ha peer setup` on this box
([FIELD-OPERATIONS.md](../admin/FIELD-OPERATIONS.md), section 11).

## Options

| Option | When |
|---|---|
| `--ha-nic MAC` | this box has more than one free NIC (the command lists them) |
| `--wan-dhcp` | the WAN is static now and the ISP also hands that line a DHCP lease |
| `--witness IP` | a LAN host both nodes can ping, the tie-breaker of a split |
| `--takeback-delay S` | seconds before the primary takes the WAN back after it returns |
| `--secondary-hostname NAME` | default: this box's name with `-b` |
| `--window MIN` | how long an unfinished change may take before it undoes itself (5 to 120, default 20) |
| `--force` | the second box has `node.yml`, `dmzd.yml` or a `gateway.yml` from an earlier try: copy them to `/var/lib/dmz/backup` on that box (the paths are printed) and replace them. An HA secret, a peer pin or a seal there is never replaced: the run stops and names it (`dmzctl ha peer recover` on that box diagnoses it). `ha plan LOGIN@HOST` says whether it will be needed |
| `--no-journal` | leave dmzctl's command journal as it is on both boxes (by default it is switched on on both and stays on) |

## When it stops

- **Before `Go ahead?`**: nothing on this box changed. Fix what the `FAIL` lines say and run it again; the install is skipped once dmzd is there.
- **After `Go ahead?`**: if a step fails, the second box is stopped and rolled back first, then this box goes back to its standalone config at once
  (`dmzctl ha add --revert`). If the second box cannot be reached then, the run says so in capitals: run `dmzctl host rollback` at its console or power
  it off (held in maintenance, it should take nothing, and its window rolls it back in any case). If the run is killed, this box's timer (`dmz-ha-add-revert`) reverts it after window + 10 minutes.
- The log of the run is `/var/log/dmz/ha-add-<time>.log`; the standalone config is kept in `/var/lib/dmz/ha-add/standalone.yml`.
