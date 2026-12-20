# dmzctl migrate check: check a migration from OPNsense or pfSense

> `gateway.yml` below is the legacy one-file form, read for one more release; `dmzctl migrate split` splits it into `node.yml` and `dmzd.yml` ([TWO-FILES.md](../install/TWO-FILES.md)).

`dmzctl migrate check` (R-MIG-17) compares three things and lists every difference:

1. **the export**: the OPNsense or pfSense backup (`config.xml`) of the box being replaced;
2. **gateway.yml**: the configuration of the dmzd node (the legacy one-file form; the merged `node.yml` and `dmzd.yml` work too);
3. **the running node**: addresses, routes, the nft ruleset, the Kea configuration, the resolver's answers, BGP sessions, services.

It is read-only: it writes nothing, restarts nothing and sends nothing anywhere. Run it before the cutover (with `--no-live`, against the
planned gateway.yml), on the node while it runs beside the old box, and after the cutover.

## Run

    sudo dmzctl migrate check --sense config.xml                  # gateway.yml is /etc/dmz/gateway.yml
    sudo dmzctl migrate check --sense config.xml --verbose        # also list the rows that match
    dmzctl -c planned.yml migrate check --sense config.xml --no-live   # files only, no root needed

| Flag | Meaning |
|---|---|
| `--sense FILE` | the OPNsense or pfSense export (required) |
| `--no-live` | compare the two files only |
| `--verbose` | list the OK rows too |
| `-c FILE` (before `migrate`) | the node's configuration; default `/etc/dmz/gateway.yml` (`DMZ_CONFIG`, `DMZ_ROOT`) |

Exit status: **0** nothing to act on, **1** at least one row is a CONFLICT, DIFFERS, is MISSING or is NOT LIVE, **2** an input could not be
read (or the live check was asked for without root).

## Beside the old box or replacing it

There is no mode switch (Q-MIG-5): the addresses decide, and the report's `posture:` line says which it found. `dmzctl migrate opnsense`
writes both kinds of file: `gateway.yml` replaces the box, `gateway-parallel.yml` runs beside it with the parallel defaults below.

- **replaces the box in service (cutover):** every LAN zone the two files share holds one of the export's addresses in its network (as its
  own address, or carried as an HA or secondary address). A changed address is then a DIFFERS row.
- **beside the box in service (parallel):** at least one shared zone holds none of them. The line names those zones. The node is taken to be
  on the same networks as the old box while it is still in service, and the report adds what would disturb that box:

| CONFLICT row | What to do before the node goes live beside the box |
|---|---|
| an address both hold (zone, WAN, `ha.vip`) | give this node its own, or keep it on purpose (two hosts then answer for it) |
| `dhcp` *zone*: DHCP on | `dhcp.enabled: false` in that zone until the cutover; the range and reservations stay in the file |
| `wan ipv6.tunnel`: the HE tunnel on | `wan.ipv6.tunnel.enabled: false` until the cutover: the tunnel update would move the tunnel to this node's WAN address |

Each BGP neighbour of the old box says the peer must also accept this node's address; a session that is not up yet is a REVIEW row, not
NOT LIVE (after the cutover it is NOT LIVE again).

Beside the box, the differences that the parallel defaults explain are OK rows with the reason: an own zone or WAN address, DHCP off in a
zone, a CARP address of the export left out of `ha.vip`, a SNAT rule on the node's own WAN address. The reservations of a zone with DHCP off are not looked for in Kea.

## Reading the report

Rows are grouped by what needs action, the failing groups first:

| Group | Meaning | What to do |
|---|---|---|
| CONFLICT | beside the box in service, this disturbs it | see the table above |
| DIFFERS | the export and gateway.yml both have the item, with other values | decide which is right; fix gateway.yml, or accept the change |
| MISSING | the export has it (and the migrator could write it), gateway.yml does not | add it, or drop it on purpose |
| NOT LIVE | gateway.yml has it, the running node does not | `dmzctl plan`, `dmzctl apply`, look at the service named |
| BY HAND | the export has it and dmzd has no exact equivalent: a filter rule the migrator could not write (floating, out, an unmapped interface; the row says why), plus the migrator's *not migrated* list; and every filter rule when gateway.yml has no `firewall.rules` (a unit migrated before dmzd migrated rules: the row names the id `dmzctl migrate` would now give it) | redo it in gateway.yml (`firewall.rules`, `firewall.zones`, `port_forwards`, a VPN), or drop it on purpose |
| REVIEW | notes that only the admin can settle | read and settle |
| EXTRA | gateway.yml has it, the export does not | nothing, if it is new on purpose |
| OK | the same everywhere, or different for the reason given | nothing |

Each row is `area  key  sense: ... | yml: ... | live: ...`, with a `->` line where there is a reason or a hint.

**How the two files are matched.** The export side is what `dmzctl migrate opnsense` would write for that export, so both sides are in
gateway.yml terms. A filter rule is matched by the **id** the migrator gives it (R-FW-59): the row is OK when gateway.yml has a rule with that id
and the same interface, action, protocol, ends and ports (its comment, log and enabled are not compared), DIFFERS when they differ, MISSING when
no rule has the id, and REVIEW while a rule the migrator wrote with `enabled: false` is still disabled. Aliases and interface groups are matched by **name**
(an alias's type and items, a group's interfaces, each as a set: their order does not count); one gateway.yml adds is EXTRA. LAN zones are matched by their **network**, not their name (the migrator names zones its own way, and you may have renamed
them); routes by destination; port forwards by protocol, port and WAN address; SNAT by source and destination; DHCP reservations by MAC;
DNS overrides by name; BGP neighbours by address.

**A changed LAN address** at the cutover is a DIFFERS row: hosts that use the old box's address as their gateway or DNS server lose it. It is
OK when gateway.yml keeps the old address as an HA virtual address or a secondary address (the row says where).

**HA virtual addresses** are checked on the node the command runs on. A node that holds none of them is taken to be the standby and its rows
stay OK (they say so); run it on the active node to check them.

## What it checks live

| Area | Source on the node |
|---|---|
| zone, WAN and virtual addresses | `ip -j addr show` |
| static routes | `ip -j route show table all` (destination and next hop) |
| port forwards, SNAT | `nft list ruleset`: the `dnat ip to` / `snat ip to` rule, with its packet counter |
| DHCP pools and reservations | the rendered Kea configuration, `/etc/kea/kea-dhcp4.conf` |
| DNS overrides | an A/AAAA query to the node's resolver, `127.0.0.1:53` |
| BGP neighbours | `birdc show protocols all` (`BGP state: Established`) |
| services | `systemctl is-active`: dmzd, nftables, and kea-dhcp4, dnsdist, knot-resolver, bird, keepalived when gateway.yml uses them. `nftables.service` is inactive by design (dmzd enables it for the boot and loads the ruleset itself): OK while `table inet dmz` is loaded |

## Limits

- Floating and out rules are listed BY HAND, not translated (R-FW-59); a gateway.yml without `firewall.rules` keeps every filter rule BY HAND and
  lists no aliases or groups.
- A DNS override restricted with `only` is asked from the node itself, which may not be in the zones it is restricted to.
- The Kea check reads the rendered file, not the running Kea process; the `kea-dhcp4.service` row says whether it runs.
- The posture is judged from the files: the command does not ping the old box.
