# Setting up two nodes as an HA pair

Two boxes, `primary` and `secondary`, share addresses (the VIPs) with VRRP (keepalived), keep each other's connection table (conntrackd) and, with DHCP, run Kea in hot standby.
This page is how the two nodes find each other and what must agree between them. The spec is `formula:docs/spec/10-ha.md` (R-HA-*); the first run is [BOOTSTRAP.md](BOOTSTRAP.md).

## What you need

- A **dedicated link** between the nodes: a direct cable or a VLAN that nothing else uses. VRRP authentication (`PASS`) is a shared password sent in clear on it (SR-008), and conntrackd
  sends the connection table over it.
- A small network on it, a /30 or larger: `192.168.255.1/30` on the primary, `192.168.255.2/30` on the secondary.
- Static WAN addresses for each node and a WAN VIP (`wan.mode: gateway`), or `ha.wan.shared` for one shared DHCP address (below). HA with several LAN zones, and with `performance.flowtable`,
  is refused (R-HA-2).

## The two configs

Each node has its **own** `node.yml` (the `ha` block, the addresses, the host name) and the same `dmzd.yml` ([TWO-FILES.md](TWO-FILES.md)), which also holds each zone's DHCP (`zones.<zone>.dhcp`: the pool and reservations both nodes serve, R-CFG-62). The own parts differ; the shared parts are equal. A pair from `examples/vip-ha/`:

| Key | Primary | Secondary | |
|---|---|---|---|
| `ha.role` | `primary` | `secondary` | differ |
| `ha.interface.address` | `192.168.255.1/30` | `192.168.255.2/30` | own |
| `ha.peer` | `192.168.255.2` | `192.168.255.1` | the other node's address, on the same network, not your own |
| `wan.address`, `lan.address` | own | own | the VIPs must not equal them |
| `ha.vip.lan`, `ha.vip.wan`, `ha.vip.secondary` | same | same | same network and prefix as the real address, not equal to it |
| `ha.vrid` | same | same | 1 to 255, default 10: typed on both |
| `ha.preempt` | same | same | default `true` |
| `ha.auth_pass_file` | `/etc/dmz/ha/vrrp.secret` | same path | the content is the same, see below |
| `ha.sync_key_file` | `/etc/dmz/ha/sync.key` | same path | required in every pair (Q-HA-27); at least 32 bytes, mode 0600, the same content on both nodes |

`dmzctl validate` checks each file on its own; it cannot see the other node. `dmzctl bootstrap --join` checks `vrid`, `vip.lan` and the peer address against the token (a mismatch is a refusal).

## The VRRP secret

- `ha.auth_pass_file`: owned by root, mode 0600, content (trimmed) **1 to 8 characters**: the VRRP `PASS` limit (R-HA-8). The apply refuses a file readable by others or a longer secret, before it changes anything.
- The same content on both nodes. `dmzctl bootstrap` creates it on the primary; `bootstrap --join` copies it to the secondary over SSH (nothing in the clear, no secret on a command line).
- The apply never rewrites the file. The rendered `keepalived.conf` carries a placeholder; the secret is substituted when the file is installed, so a change of the secret changes `keepalived.conf` on the next apply
  and restarts keepalived (R-APPLY-26, R-HA-3). Rotating it: [KEY-ROTATION.md](../admin/KEY-ROTATION.md).

## Tunnel keys

With WireGuard, **both nodes must hold the same server key** for each tunnel (`/etc/dmz/wg/<tunnel>/`), because the VIP moves and the partner must find the same key behind it. The first apply makes a key on
a node that has none, so a secondary that applied first holds a different one. `bootstrap --join` copies the primary's keys before the secondary's first apply and refuses to replace different keys unless `--replace-keys`.
Syncing the keys over the HA channel is decided ([Q-HA-3](../decision/Q-HA-3.md)) and not built yet.

Site-to-site peers (a partner with an `endpoint`) are held by the VRRP MASTER only; the BACKUP node keeps them out of the tunnel until it takes over ([Q-HA-6](../decision/Q-HA-6.md), `docs/dev/DEVIATIONS.md`).
Otherwise both nodes dial the partner, and the partner follows the backup's address. A road warrior that stalls after a failover is restarted by `dmz-client watch` ([Q-HA-7](../decision/Q-HA-7.md), [INSTALL.md](INSTALL.md)).

## What talks over the HA link

The firewall accepts from `ha.peer` on the HA interface exactly: VRRP (IP protocol 112), conntrackd (udp 3780), ssh and the Kea HA API (tcp 22 and 8000), ICMP echo and the error messages (R-HA-15). Nothing else
from the peer. With a shared WAN also the guard's channel (tcp `ha.sync_port`, default 7307). conntrackd and VRRP must not leave on the WAN (R-SW-2); a counter in the firewall says if they do.

## Check that they see each other

On each node, after the takeover and the first apply:

    dmzctl ha status

It shows the role, the VRRP state (read from `/run/dmz/ha.state`), whether keepalived runs, whether the peer answers on the HA link (`reachable` or `NOT reachable`), which shared addresses this node holds,
and the conntrackd lines. Expect `MASTER` on one node (the primary, with `preempt: true`) and `BACKUP` on the other, the VIPs held on the MASTER only.

    dmzctl ha failover        # demote this node so the peer takes over (maintenance stays on)
    dmzctl ha maintenance off # back to normal; the primary takes the addresses back (preempt)

Priorities: primary 150, secondary 100; maintenance subtracts 80, a failing gateway ping 60 (R-HA-5). The WAN gateway is pinged only for a static WAN with a gateway.

## Setting up a pair with `dmzctl setup`

`dmzctl setup -- --output FILE` asks "configure an A/B failover pair" and then the **shape** (R-CLI-65):

- `vip`: static WAN and LAN addresses; you give the shared WAN address (`vip.wan`) and the shared LAN address.
- `shared`: one WAN address held by whichever node is active, taken from the ISP by DHCP (`ha.wan.shared: true`). The shape is always asked. A static WAN cannot be a shared one: choosing `shared` with a static WAN makes setup ask "switch the WAN to DHCP?" (default no); on no it continues with `vip`. A bird WAN refuses `shared`. You give no shared WAN address; you give the other node's own LAN address (`peer_lan`), an optional witness host in the LAN, the takeback delay (default 300 s) and the shared LAN address.

Run it on each node (primary first; copy the secret it prints to the secondary). Re-running with `--edit` offers the file's values as defaults.

To turn a box that runs standalone into a pair, `dmzctl ha convert` writes both files from its `dmzd.yml`; the written procedure, with the rollback of each step and what happens while the second box is not there, is [HA-CONVERT.md](HA-CONVERT.md).

## Differences with a shared WAN (`ha.wan.shared: true`)

One MAC and one DHCP address for the pair (`formula:docs/spec/11-shared-wan.md`): `vip.wan` is forbidden, both nodes start `BACKUP` with `nopreempt`, a **guard** (`dmz-ha-guard`) decides who holds the WAN, and
the guard's channel needs a key file (`ha.sync_key_file`, root-only 0600, **the same content on both nodes, at least 32 bytes, a different file than the secret**). `bootstrap` creates it on the primary and `--join`
copies it. `dmzctl ha status` also shows the guard.

## Several zones on a static-VIP pair (`ha.vip.zones`, R-HA-19)

A pair may have more than one LAN zone (a routing DMZ next to the LAN, say). The first zone keeps `ha.vip.lan` (and `ha.vip.secondary`); every zone after the first lists its VIPs in `ha.vip.zones`, by zone name:

    lan:
      - {match: {mac: "52:54:00:00:00:02"}, address: 10.10.0.2/24}          # the first zone, lan0
      - {match: {mac: "52:54:00:00:00:05"}, name: dmz, address: 10.11.0.2/24}
    ha:
      vip:
        lan: 10.10.0.254/24
        wan: 203.0.113.10/24
        zones:
          dmz: [10.11.0.254/24, 10.11.0.253/24]                              # several VIPs are allowed

- Every VIP of every zone is in the **one** VRRP instance, each on its own zone's interface, so they all move together; keepalived also tracks every zone's interface, so a zone whose NIC fails demotes the node.
- The clients of a zone are given its first VIP as router and DNS server. A BGP neighbor in a zone is given that zone's VIP as the next hop.
- A zone after the first with no entry in `ha.vip.zones` is refused with the old message (`several LAN zones with HA are not supported yet`).
- **Not built yet** (Q-HA-30, step one): DHCP failover and DNS for the zones after the first, NAT per zone pair (Q-FW-13) and the rig proof (a second zone with four BGP peers on a VIP pair).

## Upgrading a pair

R-HA-31, Q-HA-19. The two nodes may run different dmzd versions while you upgrade, as long as their **pair protocol versions** are the same or one apart (`dmzctl ha status` and `GET /v1/ha/pair-facts` show `pair_protocol` and `dmzd_version`). Outside that window sync is refused with "pair protocol skew" (AL-HA-16, doctor `ha.version`); upgrade the older node first. While the builds differ the drift alarm (AL-HA-15) is held back, and the doctor says so. Order:

1. Check `dmzctl doctor` and `dmzctl ha status` say `failover ready` on both nodes.
2. Put the **backup** in maintenance (`dmzctl ha maintenance on`), upgrade it, check that it comes back and `dmzctl doctor` on it shows no defect other than "held back", then `dmzctl ha maintenance off`.
3. Fail over to the upgraded node (`dmzctl ha maintenance on` on the old primary), upgrade the old primary, then lift maintenance.
4. When both run the same build, push the sync if the doctor shows a drift (`sudo dmzctl ha sync push` on the primary); AL-HA-15 is raised again from this point.

Never upgrade both nodes together: that is an outage. A pair that is more than one pair protocol version apart must be brought level by upgrading the older node in steps through the intermediate release. Not verified on a rig yet (a phase with the pair at N and N-1 is open).

## Recovering a pair

A takeover or a join that stopped halfway can leave a node that refuses `dmzctl apply` because its HA secret or sync key is missing, while the repair of a NIC needs that apply. `dmzctl ha peer recover` (R-HA-54, R-HA-55) breaks the circle: it only reads, and prints what is wrong and the steps to run on the consoles. It never prints a secret (presence, mode and a short hash only) and never decides which node to trust.

```
sudo dmzctl ha peer recover                  # this node
sudo dmzctl ha peer recover --via admin@192.168.255.2   # and the peer, compared by hash (ssh host key confirmed first)
```

Each item is `ok`, `MISSING`, `DIFFERS` or `unknown`; then the evidence (which node issued the secret, whether the join's files are intact, who is MASTER) and a numbered plan: secrets, links, apply under the rollback window, pairing, `dmzctl converged`. Run the steps yourself, in order, and run the command again after each: it changes nothing, so it can be repeated, and exit 0 means nothing is wrong. When the evidence conflicts it says `I can't tell which node holds the right secret` and what each choice would lose; you decide, on the consoles. A sealed node (`ha seal`) must be unsealed first.

## Config sync

R-HA-18: the formula has none; every value that must agree is kept equal by hand (`vrid`, the secret, `preempt`, the VIPs). dmzd's API can sync the shared sections (firewall, vpn, dns, monitor, performance)
between the nodes over the admin overlay; addresses, MACs and roles stay local, and the per-node values above are still yours (`docs/dev/design/overlay-api-v2.md`, S2b). Not verified here: setting that up from scratch.

## Common mistakes

| What | What you see |
|---|---|
| a secret longer than 8 characters, or readable by others | the apply stops first: "must be 1 to 8 characters" / "must be owned by root with mode 0600" |
| different secrets on the two nodes | keepalived on each side ignores the other's advertisements (an authentication failure in its log), so each node thinks it is alone: both become MASTER and hold the VIPs. (VRRP behaviour; not measured on the rig) |
| different `vrid` | the same symptom: two VRRP groups, each with one member |
| `ha.peer` is wrong, or the HA NIC has no address | `dmzctl ha status`: `peer … NOT reachable`; the unicast peer never answers |
| both nodes `role: primary` | each file validates alone; both have priority 150. `bootstrap --join` refuses it |
| tunnel keys differ | the tunnel works on the node the partner knows and fails after a failover; `bootstrap --join` compares sha256 hashes and refuses |
| `vip` equal to the node's own address, or on another network | validation: "same network and prefix as …, not equal to it" |
| the secondary applied before it had the secret | the apply refuses: "HA secret file … is missing" |
| HA with a DHCP WAN and no `ha.wan.shared` | validation: "HA needs a static WAN address (or wan.mode 'bird'; or ha.wan.shared: true …)" |
| a DHCP relay (`dhcp-helper`, a router's helper address) pointed at the VIP | no lease is ever offered, and Kea logs nothing: its raw sockets see the packet before the firewall and only answer a packet sent to a node's own address. The node holding the VIP counts such packets and raises AL-DHCP-1 (critical) naming the relay; `dmzctl doctor` lists it (`dhcp.vip`). `dmzctl validate` warns when a zone with `relay_subnets` is on an HA pair; see "DHCP relays" below |

## Checking the pair: dmzctl doctor

`dmzctl doctor` runs the baseline checks of a node and its HA pair. It is read-only and changes nothing, so it is safe to run at any time, on either node.

    dmzctl doctor            # findings, one per line, then a summary
    dmzctl doctor --json     # the same findings as JSON

Each line is `ok`, `warn` or `DEFECT`. On a terminal the label is coloured (green, yellow, red; R-DOC-11); `NO_COLOR=1` or `--color never` turns it off, `--color always` keeps it in a pipe (`| less -R`), and `--json` is never coloured. A defect that is an alert carries its alert id (docs/admin/ALERT-CATALOGUE.md):

| id | what it means |
|---|---|
| AL-HA-2 | the HA link is down on both paths (the guard reports phase `link_down`) |
| AL-HA-11 | a tunnel's public key differs from the HA peer's (or the peer has no key for it) |
| AL-HA-14 | a shared zone key differs from the HA peer's (Q-HA-11, see below) |
| AL-HA-20 | the VRRP state is FAULT: this node carries no traffic |

Exit codes: 0 everything passes, 1 warnings only, 2 at least one defect.

**A tunnel key that differs between the nodes is fixed by hand.** It can be the result of tampering or a disaster recovery, so doctor never rewrites a key. Decide
which key is correct, then copy the tunnel's key directory (`/etc/dmz/wg/<tunnel>/`) to the other node and apply there. Node keys (the overlay between the nodes)
are rotated by hand too (Q-HA-8).

## Zone keys that must be equal (Q-HA-11)

Kea runs hot-standby and the DNS names come from the same zone table, so these keys of each `lan[]` zone are equal on both nodes: `dhcp` (range, lease time,
reservations), `domain`, `dns` (including `register_leases` and `advertise_peer`), `to_local`, `to_wan` and `ipv6.ra`. The node's own keys stay per node: `match`, `name`, `address`,
`secondary`, `ipv6.address`, `link`. Zones are matched by `name`; a zone on one node only is reported, never created.

- The config sync (`/v1/sync/*`, the WebUI) carries these keys with the shared sections; its status and push result list the per-zone differences
  (`zone_diff`: zone, key, here, peer).
- `dmzctl doctor` compares them with the peer and raises AL-HA-14 (a defect, exit 2) per zone on a difference.
- `dmzctl validate --peer PEER.yml` refuses (exit 1) a pair whose shared zone keys differ; use it on both files before applying.

## The standby as a backup resolver (R-DNSN-6)

Per zone, off by default: `dns: {enabled: true, advertise_peer: true}` with `ha.peer_lan` set to the other node's own LAN address (on a pair without the shared WAN
too). Kea's DHCP option 6 is then the VIP, followed by both real LAN addresses in address order, the same list on both nodes. See docs/dev/design/dns-names.md.

## DHCP relays (`relay_subnets`) on a pair (R-DHCP-10, Q-DHCP-4)

Point every relay at **both nodes' own LAN addresses**, never at the VIP. For `dhcp-helper` that is two `-s` options (`-s 10.20.0.2 -s 10.20.0.3`); for a router's helper address, add both addresses. Kea keeps raw sockets (it must, to answer clients that have no address yet), and a raw socket sees a packet before the firewall, so a relayed packet sent to the VIP is never answered and nothing redirects it. Both nodes answer a relayed request; the hot-standby hook decides which one hands out the lease, so the client gets one offer. A relay that can name only one server is given one node's address and loses DHCP for its subnets while that node is down: use a relay that can name two. The config cannot see the relay's setting, so `dmzctl validate` only reminds you (a warning, never an error); once the pair runs, a relay that sends to the VIP is seen: the node holding the VIP counts it and raises AL-DHCP-1 with the relay's address and both nodes' addresses, and `dmzctl doctor` lists it, until an hour after its last packet (R-DHCP-15).
