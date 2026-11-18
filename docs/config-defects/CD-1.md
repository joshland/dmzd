# CD-1: IPv6 address generation is off

*A configuration defect (see [the index](README.md)). First seen 2026-11-18 on two fresh Arch machines, one of which had been given the install image's stock network configuration.*

## What it is

Every IPv6 interface normally gives itself a **link-local address**, one that starts with `fe80::` and works only on the cable or switch the machine is plugged into. The kernel makes it by itself when the link comes up, from the NIC's hardware address. It is how two machines on the same segment can talk before anything else is configured, which is why dmzd uses it for finding and pairing two nodes (`dmzd-webbs`) and for the heartbeat of an HA pair.

The kernel setting that decides how that address is made is `addr_gen_mode`, per interface:

| Value | Meaning |
|---|---|
| 0 | make it from the hardware address (EUI-64): the normal case |
| 1 | **make none** |
| 2 | make a stable, private-looking one |
| 3 | make a random one |

CD-1 is `addr_gen_mode = 1`. The interface then has no `fe80::` address at all, even though it is up, has a link and may have IPv4. Nothing breaks that you can see; only the things that need the link-local address do not work.

## Where it comes from

Nobody sets 1 by accident in the kernel. A network manager does it for you:

- `systemd-networkd` with `LinkLocalAddressing=no` (or `ipv4`) in a `.network` file. A stock "IPv4 only" file copied from an installer is the usual source.
- NetworkManager with IPv6 set to *disabled* or *ignore* on the connection.
- A sysctl file (`/etc/sysctl.d/*.conf`) setting `net.ipv6.conf.<if>.addr_gen_mode=1`.

## What it means

- `dmzd-webbs` cannot offer link-local pairing on that interface, and says so with this tag.
- An HA pair that uses link-local (the default for new pairs, Q-HA-26) cannot run its heartbeat on it.
- IPv4 is not affected.

## How to see it

    sysctl net.ipv6.conf.ens19.addr_gen_mode     # 1 means CD-1
    ip -6 addr show dev ens19                    # no fe80:: line

## Fix for now (until reboot or the next network restart)

    sudo sysctl -w net.ipv6.conf.ens19.addr_gen_mode=0
    sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=1
    sudo sysctl -w net.ipv6.conf.ens19.disable_ipv6=0

1. The first line tells the kernel to make addresses from the hardware address again. It does not create one by itself: the setting is only read when an address is generated.
2. The second line switches IPv6 off on that interface. That removes every IPv6 address it has.
3. The third switches it on again. The kernel now builds the link-local address, with the new setting. IPv4 is untouched throughout; any global IPv6 address is learned again from the router advertisement within seconds.

(`dmzd-webbs --fix` offers to run exactly these with `sudo`, after asking.)

## Fix for good

Change what set it, so that it is not undone:

- `systemd-networkd`: in the `.network` file of the interface, `LinkLocalAddressing=ipv6` (or `yes`), then `networkctl reload` and `networkctl reconfigure ens19`.
- NetworkManager: `nmcli connection modify <name> ipv6.method link-local` (or `auto`), then bring the connection up again.
- A sysctl file: remove the line or set the value to 0.

When dmzd takes the machine over (`dmzctl host takeover`) it writes the network configuration itself, and an HA pair's heartbeat interface gets `LinkLocalAddressing=ipv6` on purpose (Q-HA-9).
