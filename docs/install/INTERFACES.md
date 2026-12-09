# Which NIC does what: `dmzctl iface`

node.yml names a NIC by its MAC address, because a kernel name such as `enp3s0` can change between boots. You never type a MAC: every `iface` command takes
the interface name you see in `ip -br link` (`--mac` exists for admins who prefer it). Requirements: R-CLI-108 to R-CLI-111 ([cli](../spec/cli.md)); the
decision: [Q-CLI-22](../decision/Q-CLI-22.md). Nothing here is automatic: each change is an admin act, shown as a diff first, validated, and (with the daemon)
under the rollback window. `--dry-run` shows the diff and writes nothing; `--no-apply` writes without applying.

## Look: `iface list`

    sudo dmzctl iface list
    enp1s0       UP       aa:bb:cc:dd:ee:01  wan (renamed to wan0)
    enp2s0       UP       aa:bb:cc:dd:ee:02  lan (renamed to lan0)
    enp3s0       DOWN     aa:bb:cc:dd:ee:03  free
    lan1         MISSING  aa:bb:cc:dd:ee:09  guest: no NIC of this box has this MAC (dmzctl iface assign guest <NIC>)

One line per NIC: name, state, MAC, the role or `free`. `wan (renamed to wan0)` means node.yml names the NIC `wan0`: run `dmzctl iface rename` to rename it (or the config name is changed to the kernel name). A `MISSING` line is a role whose
card is gone or whose MAC changed (a replaced card, a cloned VM): the line names the command that fixes it.

## Move a role: `iface assign`

    sudo dmzctl iface assign lan enp3s0

The `lan` role (or a zone's name, `wan`, `ha`) now sits on `enp3s0`: the command reads that NIC's MAC and writes it into node.yml. It fixes a changed MAC and a
mistake made during first provisioning alike. A NIC another role holds is refused; an unknown name lists the free NIC names.

## Add a LAN zone: `iface add`

    sudo dmzctl iface add guest enp4s0 --address 10.30.0.1/24 [--domain D] [--no-dhcp] [--no-dns] [--range A-B]

A free NIC becomes a new LAN zone, exactly as `dmzctl change zone add guest --nic enp4s0 ...`. Not for a pair (the refusal says how a pair gets a zone), and
`iface add ha` is not built: `dmzctl ha add` makes the `ha` role.

## Release a NIC: `iface rm`

    sudo dmzctl iface rm guest

Removes the zone and frees its NIC. Refused, and nothing written, while the firewall zone rules, routes, forwards or `ha.vip.zones` still name the zone (each
place is listed: remove them first), for the only LAN zone, and for `wan` and `ha` (move those with `iface assign`).

## After a change: the rename

The configuration now says which NIC is which; the kernel names follow only when the links are renamed. From the console (each link drops briefly):

    sudo dmzctl iface rename            # every role; or: iface rename ha
    sudo dmzctl iface rename --dry-run  # the plan only

`iface rename` renames at runtime, prints the plan and the undo line (`ip link set ha0 name ens20`) and asks; it needs no apply and no HA secrets, so it works on a NIC added after the takeover. It refuses a name another NIC has, the NIC that carries your ssh session, and a role whose MAC is on no NIC. The .link files are written by the next apply; the name holds until then. The slower alternative is `sudo dmzctl apply -e dmz_rename_links=true`.
