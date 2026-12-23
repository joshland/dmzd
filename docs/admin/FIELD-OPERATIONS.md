# Field operations: the changes a running box needs, each one tested

What to change in `/etc/dmz/dmzd.yml` for the everyday operations of a field unit, and how. Every recipe here was run end to end on the local KVM
bed ([../tests/vm/README.md](../../tests/vm/README.md)); the scenario that proves it is named under each heading (`V8` = `python3 tests/vm/flow.py V8`).
Bring-up is [FIELD-RUNBOOK.md](../install/FIELD-RUNBOOK.md); the background and every option are in the guides linked from each section.

## 0. The way every change goes

    sudoedit /etc/dmz/dmzd.yml
    dmzctl validate                  # the file on its own
    sudo dmzctl apply --check        # what would change; changes nothing
    sudo dmzctl apply                # through dmzd: armed with a rollback timer (default 5 minutes)
    sudo dmzctl confirm              # within the window, from a session that still works; without it the change rolls back by itself

On an HA pair make the same change on both nodes (the shared parts must stay equal), primary first. `sudo dmzctl journal on` keeps a record of every
command for a later look (`dmzctl journal show --since 1h`).

## 1. Publish a LAN server: port forward (DNAT) — V8, V10

```yaml
firewall:
  port_forwards:
    - {proto: tcp, port: 8080, to: 192.168.10.20, to_port: 80}                  # every WAN address, tcp 8080 -> the server's port 80
    - {proto: tcp, port: 443, to: 192.168.10.21, wan_ip: 203.0.113.5}           # only on one WAN address (a secondary or an extra VIP)
```

`to` must be inside a LAN network; give the server a DHCP reservation (`lan.dhcp.reservations`, inside or outside the dynamic range, R-DHCP-14) or a static address.
Nothing else is needed: the forward opens its own path. Check from outside: `curl http://<wan address>:8080/`.

## 2. Pin a source address: SNAT — V8, V10

```yaml
firewall:
  snat:
    - {from: 192.168.10.20/32, wan_ip: 203.0.113.5}      # this host leaves with 203.0.113.5 instead of the box's own WAN address
```

`from` is a network inside a LAN (host bits zero); `wan_ip` is one of the box's WAN addresses (`wan.address`, a `wan.secondary`, on a pair the
WAN VIP or a `ha.vip.secondary`). The rule's counter shows it working: `sudo nft -a list ruleset | grep pinned`. Static source ports (for some VPN
peers) are not built (R-NAT-6). More: [HOWTO-ROUTED-NETWORKS.md](HOWTO-ROUTED-NETWORKS.md) section 4.

## 3. A second WAN address (single box) — V8

```yaml
wan:
  address: 203.0.113.2/29
  gateway: 203.0.113.1
  secondary: [203.0.113.5/29]          # same subnet: an alias on wan0
```

A static WAN only (a DHCP WAN refuses `secondary`). Use it as `wan_ip` of a port forward or an SNAT.

## 4. VIPs on an HA pair: add one, NAT and SNAT on it — V10

The pair's own VIPs are `ha.vip.wan` and `ha.vip.lan`. An extra address that moves with the master is `ha.vip.secondary`, on **both** nodes:

```yaml
ha:
  vip:
    wan: 203.0.113.3/29
    lan: 10.20.0.1/24
    secondary: [203.0.113.5/29]        # inside a configured WAN or LAN network
firewall:
  port_forwards:
    - {proto: tcp, port: 8080, to: 10.20.0.150, to_port: 80, wan_ip: 203.0.113.5}
  snat:
    - {from: 10.20.0.150/32, wan_ip: 203.0.113.5}
```

Proved on the bed: the extra VIP sits on the master only, the forward answers on it from the WAN side, the server's traffic leaves from it, and
when the master stops (`systemctl stop keepalived`) every VIP moves to the backup, the clients keep working, and the primary takes them back when it
returns (`ha.preempt: true`).

## 4b. Grow a pair: a second zone with its own VIP, a BGP router in it — V14

The pair starts with one LAN. To add a zone, cable its NIC on both nodes (leave it unconfigured), then on **both** nodes, primary first, turn `lan:`
into a list and give the new zone its VIP in `ha.vip.zones`:

```yaml
lan:
  - {match: {mac: "..."}, name: lan0, address: 10.20.0.2/24, ...}          # the first zone, as it was
  - match: {mac: "<the new NIC>"}
    name: core
    address: 10.30.0.2/24                     # this node's own address (the other node .3)
    remote_networks: [10.60.0.0/16]           # what lives behind the router
    dhcp: {enabled: false}                    # DHCP and DNS for zones after the first are not built yet
ha:
  vip:
    zones:
      core: [10.30.0.1/24]                    # the zone's VIP: the router's default route and BGP next hop
firewall:
  zones:
    - {from: lan0, to: core, action: allow}   # zones are deny to each other unless a rule says otherwise
routing:
  router_id: 10.30.0.2                        # this node's own address
  bgp:
    enabled: true
    asn: 65001
    neighbors:
      - {name: core, address: 10.30.0.4, asn: 65100, source: core, import: bgp-in, redistribute: [connected]}
  filters:
    - name: bgp-in
      rules:
        - {match: 10.60.0.0/16, ge: 16, le: 24, action: accept}
```

A plain `dmzctl apply` and `confirm` does it: the new NIC is down, so the apply names it without a console (since 1.40.84, report-50). The router
peers with **both** nodes' own addresses (not the VIP) and uses the zone's VIP as its default route. Proved on the bed: the zone's VIP sits on the
master only, both sessions are `Established`, both nodes install the nested routes, the standby announces with its AS path prepended twice
(`birdc show route all` on the router), a nested network reaches the WAN and the LAN client reaches the nested network; when the master stops, the
VIP moves, the traffic keeps flowing through the other node, and that node stops prepending. More: [HA-SETUP.md](../install/HA-SETUP.md) (`ha.vip.zones`),
[BGP.md](BGP.md) (under HA).

## 5. BGP with an internal router, nested networks behind it — V9

```yaml
lan:
  - name: lan0
    address: 192.168.177.1/24
    remote_networks: [10.60.0.0/16]          # what lives behind the router: served by DNS and time, masqueraded to the internet
routing:
  router_id: 192.168.177.1
  bgp:
    enabled: true
    asn: 65001
    neighbors:
      - {name: core, address: 192.168.177.2, asn: 65100, source: lan0, import: bgp-in, redistribute: [connected]}
  filters:
    - name: bgp-in
      rules:
        - {match: 10.60.0.0/16, ge: 16, le: 24, action: accept}   # the nested /24s (and the /16 itself); a filter ends in reject
```

dmzd renders BIRD, opens tcp 179 for the neighbor only, and installs what is learned. Check: `sudo birdc show protocols` (the neighbor
`Established`), `ip route | grep bird`. Proved: a router guest announcing 10.60.1.0/24 and 10.60.2.0/24; both installed, and both reach the internet
through the box. More: [BGP.md](BGP.md).

## 6. DHCP for the router's subnets (helper / relay) — V9

The router relays its clients' DHCP to the firewall (`ip helper-address <firewall's own LAN address>`, never a VIP). On the firewall:

```yaml
lan:
  - name: lan0
    dhcp:
      enabled: true                           # the zone itself must serve DHCP
      range: 192.168.177.100 - 192.168.177.150
      relay_subnets:
        - {subnet: 10.50.1.0/24, range: 10.50.1.100 - 10.50.1.150, via: 192.168.177.2, gateway: 10.50.1.1, options: {dns_servers: [192.168.177.1]}}
firewall:
  lan_to_local: [ssh, dhcp, dns, icmp]        # dhcp must be listed
```

`via` is the router's address on the firewall's LAN (the way back to the subnet); the relay subnet must not overlap a `remote_networks` entry.
Check: `dmzctl dhcp leases`. More: [HOWTO-ROUTED-NETWORKS.md](HOWTO-ROUTED-NETWORKS.md) section 5.

## 7. Register DHCP clients in DNS — V9

```yaml
lan:
  - name: lan0
    domain: lan.example.net
    dns: {enabled: true, register_leases: true}
```

Every lease with a host name answers as `<name>.<domain>` from the box's resolver, relayed clients included (proved: a client behind the relay was
found by name). Static names: `dns.overrides`, and the DHCP reservations' host names.

## 8. An assistant (MCP) — V7

First install `dmzd-tools` (it has `dmz-mcp` and `dmzctl`) on the workstation (Arch):

    # 1. the repository key, once (check the fingerprint before you sign it; do not answer "y" to pacman's key import prompt instead)
    curl -fsS https://git.ashbyte.com/api/packages/Firewallers/arch/repository.key | sudo pacman-key --add -
    sudo pacman-key --finger 22D333108EE6BE1EA7A4A4214480564A7CB251A9      # must print exactly this fingerprint
    sudo pacman-key --lsign-key 22D333108EE6BE1EA7A4A4214480564A7CB251A9
    # 2. the repository, once: two lines at the end of /etc/pacman.conf (keep the default SigLevel; safe to run again)
    grep -q '^\[dmzd-testing\]' /etc/pacman.conf || printf '\n[dmzd-testing]\nServer = https://git.ashbyte.com/api/packages/Firewallers/arch/dmzd-testing/x86_64\n' | sudo tee -a /etc/pacman.conf
    # 3. install; later updates come with the rest of the system (sudo pacman -Syu)
    sudo pacman -Sy dmzd-tools

From a workstation, as an ordinary user, over SSH with a key the firewall binds to a scope (no network listener, no token):

    # on the firewall, in /root/.ssh/authorized_keys (one line per key):
    command="dmzd proxy --scope apply --name mcp",restrict ssh-ed25519 AAAA... you@workstation
    # on the workstation, ~/.config/dmz/mcp.json (mode 0600):
    {"host": "root@fw.example", "identity": "~/.ssh/id_dmz", "allow_apply": true}
    claude mcp add dmz -- dmz-mcp

Proved: the tools list, status, validate, plan, apply by the plan's hash and confirm; the change is live and `/var/log/dmz/api-audit.log` names
`ssh:mcp`. `--scope plan` keeps the assistant to read and plan. More: [MCP.md](MCP.md), [REMOTE.md](REMOTE.md).

## 9. Cut over from OPNsense or pfSense

    dmzctl migrate opnsense --in config.xml --out ./cutover --nic ens18=wan --nic ens19=lan   # this box's NICs by role, no MAC typed
    less ./cutover/migration-report.md       # mapped / to review / not migrated, item by item

What is converted: interfaces and zones, the WAN, DHCP ranges and static maps, static routes, BGP neighbors and route maps, port forwards, Unbound
host overrides, the HE tunnel, and the filter rules that are in on an interface (`firewall.rules` in their order, with their aliases and interface
groups; a rule with a schedule, a gateway, a URL or GeoIP alias or another field dmzd has no exact meaning for is written with `enabled: false`
and the reason in the report: review those). What is **not**, and must be redone by hand: floating and outbound filter rules, outbound NAT with static ports, IPv6 pinholes, OpenVPN/IPsec/WireGuard, HAProxy, DNS-over-TLS, blocklists,
dynamic DNS and every plugin.

The command writes two files and prints their addresses side by side with the export's (R-MIG-19):

- the migrator's `gateway.yml` (the legacy one-file form, read for one more release; `dmzctl migrate split` splits it into `node.yml` and `dmzd.yml`) takes the *Sense addresses: it **replaces** the box (the cutover itself).
- `gateway-parallel.yml` runs **beside** the box while it is still in service (Q-MIG-5): each zone and a static WAN on a proposed free address
  of its own, DHCP off, the CARP addresses left out, the HE tunnel off (`wan.ipv6.tunnel.enabled: false`), SNAT on its own WAN address; BGP
  neighbours stay, and each peer must also accept the node's address. Check the proposed WAN address is really free before you use it.

Install the one you mean on the box after its takeover ([FIELD-RUNBOOK.md](../install/FIELD-RUNBOOK.md) step 5) with
`sudo dmzd-webbs install cutover/gateway.yml --replace` (or `gateway-parallel.yml`), and apply as in section 0. Then, on the node:

    sudo dmzctl migrate check --sense config.xml

lists what differs from the export, what is not live, what must be redone by hand, and, beside the box, what would disturb it
([MIGRATE-CHECK.md](MIGRATE-CHECK.md)). The browser import is the same converter with a review page ([WEBBS-IMPORT.md](../install/WEBBS-IMPORT.md)).

## 10. From a standalone box to a pair — V13

    dmzctl ha convert --shape shared --ha-nic <this node's HA NIC MAC> --secondary-wan-mac ... --secondary-lan-mac ... --secondary-ha-mac ...

It writes `gateway.primary.yml` and `gateway.secondary.yml` and prints the order of commands. Proved on the bed with a DHCP WAN (the shared shape):
the LAN client keeps working through the conversion, after pairing exactly one node holds the WAN lease, and when it stops the other takes the lease
and the client keeps working. Note step 8: the pair adds and renames NICs, so the primary applies with `-e dmz_rename_links=true` from the console.
The whole procedure: [HA-CONVERT.md](../install/HA-CONVERT.md) (static VIPs, or a shared WAN when there is only one WAN address). The pair's own setup and checks:
[HA-SETUP.md](../install/HA-SETUP.md). A pair from the start: give each node its own file (role, own addresses, the same VIPs, `vrid`, secrets) and take each
over with `sudo dmzctl host takeover --rename-links` (V10).

## 11. Link the pair's API: `dmzctl ha peer setup` — V20

A pair syncs its configuration and tunnel keys, and each node's doctor compares itself with the other, over the admin overlay (`wgadm-lan`) with
`admin.peer` (the peer's overlay key, its API certificate pin and a `peer` token made on it; [peer-sync.md](../contracts/peer-sync.md)). A pair made
by `dmzctl ha add` gets it at the end. A pair made before (or by hand) gets it with one command on the **primary** (edits are made on the primary,
Q-HA-38); nothing is written by hand:

    sudo dmzctl ha peer setup                  # the secondary is reached over the HA cable (ha.peer), as you ($SUDO_USER), sudo as needed
    sudo dmzctl ha peer setup admin@10.0.0.2   # another login or address of the secondary

It shows the secondary's ssh host key (compare with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` there), checks both nodes, shows the `admin`
section and the files that may change, asks once, then applies on the standby (BACKUP) first, then the active node, each under its daemon's rollback
window (`--window`, default 10 minutes), and confirms only after a WireGuard handshake on both nodes and both API calls over the overlay work. If a
check fails, what was applied is rolled back and the run says why. A second run changes nothing and only checks again. `--undo` removes it all again
(the overlay keys stay). Run it from the console or in tmux; the log is `/var/log/dmz/ha-peer-<time>.log`.

`--paths lan,ha` adds a second path over the HA cable (`wgadm-ha`, the overlay port + 1); it needs each node's `ha.peer` to be an IPv4 address.
Each node has one overlay key for every path, `/etc/dmz/admin/overlay.key` (R-OVL-2, Q-OVL-1). A node linked by an older dmzd has
`/etc/dmz/admin/wgadm-lan.key` instead: the first apply after the upgrade copies it to `overlay.key` and says "adopted the lan path's key ...", so
the link keeps working and nothing has to be exchanged again. The old file can be removed by hand once both nodes run the new version.

**Before** (on both nodes):

- the same dmzd version, with `ha peer setup` in it (`dmzctl --version`); upgrade the backup first;
- `dmzctl converged` exits 0 (it also says when an apply waits for its confirm);
- `dmzctl ha status`: one MASTER, one BACKUP, the peer reachable, maintenance off;
- `/var/lib/dmz/ha/peer.json` exists and pins the other node's `dmzctl ha pair --show-key` (else `dmzctl ha pair` on both consoles first);
- `pacman -Q wireguard-tools` (no package is installed during the change);
- `grep -n '^admin:' /etc/dmz/dmzd.yml`: a hand-written `admin` block is replaced; its prefix is kept when it has one, two different prefixes are refused;
- ssh from the primary to the secondary's HA address as your login works, with sudo.

**After** (on both nodes):

- `sudo dmzctl ha peer status`: the `admin` section, `wgadm-lan` with its address and a handshake seconds ago, `in_sync=true`;
- `sudo wg show wgadm-lan` shows a recent handshake; `sudo dmzd token list` shows one `peer-<the other node>` token;
- `/etc/dmz/peer/api.token` is mode 0600, root;
- on the secondary, `dmzctl ha status` shows the last key sync ok (AL-HA-16 clears);
- `dmzctl doctor`: the `ha.sync`, `ha.keys`, `ha.zones`, `ha.drift` and `ha.version` checks compare with the peer instead of "no peer client";
- `dmzctl ha status`: MASTER and BACKUP as before, the VIP up.

**The drift alarm fires right after linking if the nodes already differ.** Until the link exists nothing compares the nodes, so a pair that was
edited on one node only (a port forward added on one side, say) has drifted unseen. The run lists what differs and pushes nothing; AL-HA-14 and
AL-HA-15 fire on the next check. Decide which node is right, make the other one equal (normally: correct the primary, then run `sudo dmzctl ha sync push` on it, Q-HA-38; it says what it pushed, or where it stopped and what to do. Never fix the drift by editing the standby),
and the alarms clear. A tunnel key that only the primary has is pulled by the secondary at the confirm; a tunnel whose private key differs is a
conflict: nothing is written and AL-HA-11 names it.

## 11a. Hold part of the sync during an upgrade or migration: `sync.block` (R-HA-57)

`dmzctl ha sync push` copies only the shared sections it names in its output (today `firewall`, `vpn`, `dns`, `monitor`, `performance`):
"nothing to push" covers those and nothing else. To keep one category different on purpose while you upgrade or migrate, write the block in
dmzd.yml (schema 2) on the node that must keep its own, with `sudo dmzctl edit`:

```yaml
sync:
  block: [routing, tokens]     # sections of dmzd.yml, tokens, keys, zones; or [all]
  reason: "BGP migration, 2026-12-11"
```

- A block on **either** node wins: the push leaves the category out and says so ("not pushed, blocked by sync.block"); a push that would change
  it anyway is refused by the node that blocks it. The `sync:` section itself is never copied.
- `dmzctl ha sync status` and `dmzctl doctor` show the difference as intended, with the node that blocks it; no drift alarm is raised for it.
- After 7 days AL-HA-32 (info) reminds you. When the work is done, remove the category (or the whole `sync:` section), apply, and push from the
  node that is right.
- `dmzctl ha sync off --reason ...` is still the quick switch for everything at once, without an apply.

## 11b. Move a pair to the pair CA — V20

A pair has one certificate authority, the **pair CA** (Q-SEC-6, R-API-18 to R-API-22), that issues each node's API certificate for the node's own
key. Prometheus, dmz-mcp and Terraform then trust one CA file for both nodes, and the peer sync checks the peer by the CA and its overlay address,
so a renewal (dmzd renews 30 days before the end, R-API-20) changes nothing anywhere. The CA is `/etc/dmz/ha/api-ca.key` (0600, a common secret
of the pair, R-SEC-47) and `/etc/dmz/ha/api-ca.crt` (0644, public). A new pair (`dmzctl ha add`, `bootstrap --join`) gets it at once. A pair
made before (the field pair: each node with its own self-signed certificate, pinned) gets it with the next `ha peer setup`:

1. **Upgrade** both nodes to a dmzd with the pair CA, the backup first (section 0, HA-SETUP.md *Upgrading a pair*). Nothing changes yet: without
   the CA each node keeps its self-signed certificate, and the peer sync keeps the pin.
2. **On the primary:** `sudo dmzctl ha peer setup` (the same command as section 11, the same checks; a pair that was never linked is linked in the
   same run). It makes the CA on the primary, seals it to the secondary over the session (`dmzd/ha/pair-ca/v1`, from the primary's pair key to
   the pinned secondary; never on a screen or a command line), and each node has its certificate issued by the CA, naming its overlay addresses;
   the run prints `pair CA sha256 ... (made on <primary>, carried to <secondary>); the API certificates: ... issued (not signed by the pair CA)`.
   The daemons serve the new certificates at the next connection (no restart). The `admin` sections change only by the pin, which renders no
   file, so the run may say "nothing to apply"; the overlay checks still run, now through the CA.
3. **Check** on both nodes: `sudo dmzctl ha ca status` shows the same CA SHA-256 and `issued by the pair CA`; `sudo dmzctl ha peer status`
   shows `in_sync=true` (the peer reached through the CA); `dmzctl doctor` as before.
4. **Prometheus:** `sudo dmzctl ha ca show` on either node into `/etc/prometheus/dmz-pair-ca.pem`, and each job's `ca_file` points at it
   ([OBSERVABILITY.md](OBSERVABILITY.md), *Scraping a pair*); the old per-node certificate files can go.
5. **dmz-mcp:** `dmz-mcp setup --host root@<node> --force` writes `pair-ca.pem` and `ca_file` beside the pin; by hand, add
   `"ca_file": "~/.config/dmz/pair-ca.pem"` to `mcp.json`. **Terraform:** `ca_file` (or `DMZ_CA_FILE`) in the provider block.

There is no switch back: from this version on every pair has the CA (`ha peer setup` makes it when it is missing), and the pin in `admin.peer`
stays the fallback. A **new CA** (a lost or exposed CA key): remove both CA files on both nodes (`sudo rm /etc/dmz/ha/api-ca.key
/etc/dmz/ha/api-ca.crt`), run `sudo dmzctl ha peer setup` on the primary, and give Prometheus, dmz-mcp and Terraform the new CA file. A
secondary that has another CA than the primary is refused by `ha peer setup`, naming the two files to remove there.

## 11c. A pair that failed halfway: `dmzctl ha peer recover`

A node refuses the apply for a missing HA secret or sync key and the pair will not come back: `sudo dmzctl ha peer recover [--via LOGIN@PEER]` (read only; exit 1 while something is wrong) lists what is missing or differs and prints the console steps in a fixed order. It will not pick which node's secrets are right; when it cannot tell it says so and you choose. Steps: [HA-SETUP.md](../install/HA-SETUP.md), Recovering a pair.

## 12. After the upgrade that fixes report-80: remove the tmpfiles override

Packages before this fix had `d /etc/dmz/ha 0700 root root -` in `/usr/lib/tmpfiles.d/dmzd.conf`; systemd applies that line at every boot, before
networkd reads the HA overlay key, so a paired node came up without `wgha0` ([report-80](../../bug_reports/report-80.md)). The field workaround was an
override, `/etc/tmpfiles.d/dmzd.conf`, with `d /etc/dmz/ha 0750 root systemd-network -`. The fixed package says the same itself (R-SEC-41), so after the
upgrade, on both nodes:

    sudo rm /etc/tmpfiles.d/dmzd.conf            # the override: a file there replaces the whole package file, so it would also hide later changes
    sudo systemd-tmpfiles --create dmzd.conf     # applies the package's lines now
    stat -c '%a %U:%G' /etc/dmz/ha               # 750 root:systemd-network
    sudo dmzctl doctor                           # ha.overlay-key and ha.overlay ok (R-DOC-10)

## 13. Before a planned failover: the standby must hold the active node's flows — V21

The standby keeps a copy of every flow through the pair (conntrackd's external cache), so that a failover keeps them. It gets that copy from events
(flows that change) and from one full resync it asks for when it becomes the standby. A conntrackd that restarts at any other moment (an apply or
upgrade that changes its configuration or its drop-in, a late start at boot, a restart by hand) comes up with an empty copy and, on releases before
the fix of [report-81](../../bug_reports/report-81.md), never asks again: idle sessions (an SSH session left open, a database connection) are missing
on the standby and are reset by the next failover.

**Until the fix is installed on both nodes** (R-HA-35: conntrackd asks for the resync itself after every start), after any apply or upgrade that
restarted conntrackd (the apply prints `restart conntrackd`), and before a planned `dmzctl ha failover`, ask for the resync on the **standby**:

    sudo conntrackd -C /etc/conntrackd/conntrackd.conf -n   # on the standby: the active node sends every flow it has
    sudo conntrackd -C /etc/conntrackd/conntrackd.conf -s   # a few seconds later: "cache external" near the active node's "cache internal"

On a shared-WAN pair `sudo dmzctl ha maintenance on`, then `off`, on the standby does the same (the standby goes to FAULT and back to BACKUP, and the
notify script asks for the resync); on a VIP pair it does not (maintenance lowers the standby's priority, it stays BACKUP, nothing asks).

**With the fix:** every conntrackd start runs the role step (`journalctl -t dmz-ha | grep 'conntrackd role step'`), `sudo dmzctl ha resync` runs it
by hand, and `dmzctl ha status` (with the pair's API linked, section 11) says `failover NOT ready` with the counts when the standby holds under half
of 100 or more flows (R-HA-36); `dmzctl doctor` warns the same (`ha.replication`).

## 14. A long-lived flow that leaves the WAN without NAT (report-84)

A flow whose conntrack entry was created (or committed into the kernel by conntrackd at a failover) without a NAT binding leaves the WAN with its private
LAN source for as long as it keeps the entry alive: a WireGuard tunnel, IPsec NAT-T or a VoIP trunk sends and never receives, while new flows work
([report-84](../../bug_reports/report-84.md)). To see it on the **active** node:

    sudo conntrack -L -p udp --dport <port> -o extended     # "[UNREPLIED] src=<peer> dst=<the LAN host>": the reply goes to the private address, no NAT
    sudo tcpdump -ni wan0 udp port <port>                    # the source on wan0 is the LAN host's private address

**Until the fix is installed on both nodes**, delete the entry on the active node; conntrackd passes the delete to the standby, and the flow's next
packet creates a fresh entry that is masqueraded:

    sudo conntrack -D -p udp -s <LAN host> -q <LAN host> --dport <port>   # -q: only the entry whose reply still goes to the private address
    sudo tcpdump -ni wan0 udp port <port>                                  # the source is now the WAN address

Do it again after each failover or takeback while the old release runs: the commit at the takeover can bring the entry back.

**With the fix** (R-NAT-8 to R-NAT-10): such a packet never leaves (the `nat_guard` chain drops and counts it, AL-NAT-1), and dmzd deletes the entry
itself when the counter rises, at every MASTER step after the conntrackd commit, when the shared WAN gets its lease and after every ruleset load
(`journalctl -t dmz-nat` names each flow it deleted). `sudo dmzctl conn nat-heal --check` lists such entries, `sudo dmzctl conn nat-heal` deletes them,
and `dmzctl test nat.loaded` and `dmzctl doctor` (`nat.leak`) report them. A count that keeps rising after the heal is a new defect: report it with
those journal lines.
