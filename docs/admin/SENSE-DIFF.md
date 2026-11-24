# sense-diff: check a cutover from OPNsense or pfSense

`sense-diff` compares three things and lists every difference:

1. **the export**: the OPNsense or pfSense backup (`config.xml`) of the box being replaced;
2. **gateway.yml**: the configuration of the dmzd node;
3. **the running node**: addresses, routes, the nft ruleset, the Kea configuration, the resolver's answers, BGP sessions, services.

It is an admin utility, not a dmzd command. It is read-only: it writes nothing, restarts nothing and sends nothing anywhere. Use it before
the cutover (with `--no-live`, against the planned gateway.yml) and after it (on the node, as root).

## Build and run

On a workstation with the repository:

    go build -o sense-diff ./tools/sensediff
    scp sense-diff config.xml root@node:/root/

On the node:

    sudo ./sense-diff --sense config.xml                 # gateway.yml is /etc/dmz/gateway.yml
    sudo ./sense-diff --sense config.xml --verbose       # also list the rows that match
    ./sense-diff --sense config.xml -c planned.yml --no-live   # files only, no root needed

| Flag | Default | Meaning |
|---|---|---|
| `--sense FILE` | (required) | the OPNsense or pfSense export |
| `-c FILE` | `/etc/dmz/gateway.yml` (`DMZ_CONFIG`, `DMZ_ROOT`) | the node's configuration |
| `--no-live` | off | compare the two files only |
| `--verbose` | off | list the OK rows too |
| `--dns-server ADDR` | `127.0.0.1:53` | the resolver the DNS overrides are asked at |
| `--kea FILE` | `/etc/kea/kea-dhcp4.conf` | the rendered Kea configuration |

Exit status: **0** nothing to act on, **1** at least one row DIFFERS, is MISSING or is NOT LIVE, **2** an input could not be read (or the live
check was asked for without root).

## Reading the report

Rows are grouped by what needs action, the failing groups first:

| Group | Meaning | What to do |
|---|---|---|
| DIFFERS | the export and gateway.yml both have the item, with other values | decide which is right; fix gateway.yml, or accept the change |
| MISSING | the export has it (and the migrator could write it), gateway.yml does not | add it, or drop it on purpose |
| NOT LIVE | gateway.yml has it, the running node does not | `dmzctl plan`, `dmzctl apply`, look at the service named |
| BY HAND | the export has it and dmzd has no exact equivalent: one row per filter rule, plus the migrator's *not migrated* list | redo it in gateway.yml (`firewall.zones`, `inbound`, `port_forwards`, a VPN), or drop it on purpose |
| REVIEW | the migrator's notes that only the admin can settle | read and settle |
| EXTRA | gateway.yml has it, the export does not | nothing, if it is new on purpose |
| OK | the same everywhere | nothing |

Each row is `area  key  sense: ... | yml: ... | live: ...`, with a `->` line where there is a reason or a hint.

**How the two files are matched.** The export side is what `dmzctl migrate opnsense` would write for that export, so both sides are in
gateway.yml terms. LAN zones are matched by their **network**, not their name (the migrator names zones its own way, and you may have renamed
them); routes by destination; port forwards by protocol, port and WAN address; SNAT by source and destination; DHCP reservations by MAC;
DNS overrides by name; BGP neighbours by address.

**A changed LAN address** is a DIFFERS row: hosts that use the old box's address as their gateway or DNS server lose it at the cutover. It is
OK when gateway.yml keeps the old address as an HA virtual address or a secondary address (the row says where).

**HA virtual addresses** are checked on the node the tool runs on. A node that holds none of them is taken to be the standby and its rows
stay OK (they say so); run the tool on the active node to check them.

## What it checks live

| Area | Source on the node |
|---|---|
| zone, WAN and virtual addresses | `ip -j addr show` |
| static routes | `ip -j route show table all` (destination and next hop) |
| port forwards, SNAT | `nft list ruleset`: the `dnat ip to` / `snat ip to` rule, with its packet counter |
| DHCP pools and reservations | the rendered Kea configuration |
| DNS overrides | an A/AAAA query to `--dns-server` |
| BGP neighbours | `birdc show protocols all` (`BGP state: Established`) |
| services | `systemctl is-active`: dmzd, nftables, and kea-dhcp4, dnsdist, knot-resolver, bird, keepalived when gateway.yml uses them |

## Limits

- Filter rules are listed, not translated: dmzd's firewall is a zone matrix (R-MIG-6). Aliases are shown by name.
- A DNS override restricted with `only` is asked from the node itself, which may not be in the zones it is restricted to.
- The Kea check reads the rendered file, not the running Kea process; the `kea-dhcp4.service` row says whether it runs.
- It is not packaged; build it from the repository.
