# Changing a running box: interfaces, zones, static routes and access to the box

How to add an interface, add a zone, add static routes and open more of the box to its LAN. Every YAML example here was run through `dmzctl validate` (1.40.70); the key
names and limits come from the validator, [spec/network.md](../spec/network.md), [spec/firewall.md](../spec/firewall.md) and [spec/routing.md](../spec/routing.md).

There is **no `dmzctl` command that adds an interface, a zone or a route**: these are edits of `node.yml` (interfaces, addresses, the HA role: `dmzctl edit node`) or `dmzd.yml` (zones, routes, policy: `dmzctl edit`). What `dmzctl` edits for you are addresses
(`dmzctl addr add`), DHCP reservations (`dhcp reserve`), DNS overrides (`dns override`) and port forwards (`fw forward`).

## 0. The way every change goes

On a box that is not managed by Terraform (a Terraform box takes the same edit in its `dmz_config`; `dmzctl` refuses there, R-CLI-57):

1. Edit `/etc/dmz/dmzd.yml`, or `/etc/dmz/node.yml` for an interface (a restore point is taken before every apply: `dmzctl backup list`).
2. `dmzctl validate`. It prints the **zone matrix** (who may start connections to whom) and warnings. Fix every warning you did not intend.
3. `dmzctl apply --check` shows what would change and changes nothing.
4. `dmzctl apply`, then `dmzctl confirm` within the rollback window (default 5 minutes, `--window MIN`; without a confirm the box returns to the previous state).
5. A change that touches the link you are logged in over: use the console, not ssh.
6. Undo: `dmzctl rollback` (while the apply waits), or `dmzctl restore --last-good` afterwards.

In an HA pair every node has its own file: make the change on both (what is shared must match; `dmzctl validate --peer FILE` compares) and see section 2.

## 1. Add an interface

An interface is declared by its **MAC address**: the entry says `match: {mac: ...}` and the NIC is renamed to the entry's `name`.

1. Find the NIC and its MAC: `ip -br link` (or `dmzctl host probe`, which lists name, MAC, link and speed of every physical NIC).
2. Declare it, in one of three ways.

**a. A plain NIC as a new LAN zone** (the usual case, see section 2 for the whole zone):

```yaml
lan:
  - name: dmz
    match: {mac: "aa:bb:cc:dd:ee:03"}
    address: 10.30.0.1/24
```

**b. A VLAN on a NIC you already use.** Declare the NIC and the VLAN in `links:`; a zone then names the VLAN with `link:` instead of `match:`:

```yaml
links:
  - {name: trunk0, kind: ethernet, match: {mac: "aa:bb:cc:dd:ee:02"}}
  - {name: v20, kind: vlan, parent: trunk0, id: 20}
  - {name: v30, kind: vlan, parent: trunk0, id: 30}
lan:
  - {name: office, link: v20, address: 10.20.0.1/24}
  - {name: iot,    link: v30, address: 10.30.0.1/24}
```

In this example the NIC the VLANs sit on (`trunk0`) is a trunk and has no address of its own.

**c. A bond or a bridge** (two NICs together, or a VLAN-filtering bridge): `links:` entries of `kind: bond` or `kind: bridge`; the complete shape is
[../reference/examples/gateway-bond-bridge.yml](../../reference/examples/gateway-bond-bridge.yml) (LACP) and `gateway-vlan.yml`.

**d. A NIC's MTU and hardware features.** A declared ethernet link takes `mtu` and a `nic:` block (`gro`, `gso`, `tso`, `lro`, `rx_checksum`,
`tx_checksum`, `rx_vlan`, `tx_vlan`, `rx_udp_gro_forwarding`, each true or false, and `ring: {rx, tx}`); `performance.nic` is the default for every
NIC dmzd tunes. Both are set at the apply and at boot, and a rollback puts the NIC's own values back:
[../snippets/links-nic.yml](../snippets/links-nic.yml). Not every NIC has every feature: `dmzctl ifconfig features <nic>` shows what it can change
before you write the keys, and a setting it cannot take is reported, not hidden (`dmzctl doctor`, AL-NET-10); the others are still made. A feature
change can reset the link briefly.

**The rename.** The first apply that names a NIC with another name than it has now stops with `not named as configured yet` (the `.link` rename takes effect at the next
udev run). Either reboot, or from the **console** apply with the rename switched on (each link drops briefly):

```
dmzctl apply -e dmz_rename_links=true
```


## 2. Add a zone

A zone is one entry of `lan:`. A standalone file written by `dmzctl setup` has `lan:` as a single mapping; to add a zone, make it a **list** (`- name: ...`). The first zone stays
first: HA, VPN and bird refer to it.

A complete standalone file with a second zone `dmz` on its own NIC (validated):

```yaml
schema_version: 2
hostname: fw-a
wan:
  match: {mac: "aa:bb:cc:dd:ee:01"}
  name: wan0
  mode: gateway
  address: 203.0.113.2/29
  gateway: 203.0.113.1
  dns: [9.9.9.9, 149.112.112.112]
lan:
  - name: lan0
    match: {mac: "aa:bb:cc:dd:ee:02"}
    address: 10.10.0.1/24
    domain: lan.example.net
    dhcp:
      enabled: true
      range: 10.10.0.100 - 10.10.0.253
    dns: {enabled: true}
  - name: dmz
    match: {mac: "aa:bb:cc:dd:ee:03"}
    address: 10.30.0.1/24
    to_local: [dhcp, icmp]          # what the box offers THIS zone (see section 4)
    dhcp: {enabled: true, range: 10.30.0.100 - 10.30.0.199}
    dns: {enabled: false}
firewall:
  lan_to_wan: allow                 # a zone may override it with to_wan: allow|deny
  wan_to_local: [icmp]
  lan_to_local: [ssh, dhcp, dns, icmp]
  zones:                            # who may START connections to whom (replies are always allowed)
    - {from: lan0, to: dmz, action: allow}
    - {from: dmz, to: lan0, action: deny}
```

What to know:

- **Zones are isolated from each other by default** (`firewall.between_zones: deny`). Allow a direction with a `firewall.zones` rule; `between_zones: allow` allows every direction. Inside one zone everything is allowed.
- **A zone with its own `to_local`** gets exactly those services; without one it gets `firewall.lan_to_local`. If a zone has `dhcp` or `dns` switched on, that service must be in its `to_local`, or the
  validator warns that the box will not answer there.
- **Internet access** is `lan_to_wan` (default allow); give a zone `to_wan: deny` to cut it off.
- **DHCP** needs a `range` inside the zone's network and not over any static address (reservations, a BGP neighbour, a route next hop: the 10.76.2.11 case). A range that contains the zone's own address is refused (`contains lan.address`).
- **A second address range on the same segment** (instead of a new zone): with the single-mapping form of `lan:`, `dmzctl addr add lan 10.10.5.1/24` (`wan` or `lan`; `dmzctl addr list` shows the result; under HA add `--vip`). `dmzctl addr` refuses the **list** form of `lan:` (`addr works on the mapping form of wan:/lan: only`): there, add the address by hand to the zone entry, `secondary: [10.11.0.1/24]` (validated).
- **HA**: several zones need a shared address per zone after the first, `ha.vip.zones` (R-HA-2, R-HA-19); without it the validator says `several LAN zones with HA are not supported yet`.
- Between the changes and the apply: `dmzctl validate` prints the zone matrix; read it.

## 3. Add static routes

Networks behind a router (masquerade, BGP, DHCP helper addresses) are in [HOWTO-ROUTED-NETWORKS.md](HOWTO-ROUTED-NETWORKS.md).

Static routes need `schema_version: 2` and live in a top-level `routes:` list. From the command line (R-CLI-119), each change validated, checked with `nft -c` and applied under the rollback timer like any edit:

```
sudo dmzctl route list                                         # TO VIA ZONE METRIC NAME
sudo dmzctl route list --live                                  # plus KERNEL: yes, via <other gw>, or missing
sudo dmzctl route add 10.77.0.0/16 10.10.0.2 --name core       # --metric N, --zone Z; --dry-run shows the change
sudo dmzctl route rm 10.77.0.0/16                              # to change a route: rm, then add
```

Or in dmzd.yml (`dmzctl edit`). Validated:

```yaml
schema_version: 2
routes:
  - {to: 10.77.0.0/16, via: 10.10.0.2, name: core}
  - {to: 192.168.50.0/24, via: 10.10.0.3, zone: lan0, metric: 100}
```

| Key | Meaning |
|---|---|
| `to` | the destination network, canonical (`10.77.0.0/16`, not `10.77.0.1/16`); IPv4 or IPv6 |
| `via` | the next hop: an address **inside one of the box's directly attached LAN zones**, not the box's own address, the same family as `to` (an IPv6 link-local next hop is not accepted) |
| `zone` | optional: name the zone holding the next hop when it is not obvious |
| `metric` | optional, 1 to 65535 |
| `name` | optional label |

The validator refuses: a `to` that overlaps a zone, the WAN network or another route (the same `to` twice too); a `via` outside every zone; an unknown key. What the route does:

- it becomes a `[Route]` in the `.network` of the zone holding the next hop (on both nodes of a pair);
- the routed network counts as part of that zone for the firewall: it is an allowed source on that zone's interface (anti-spoofing), and `firewall.zones`, port forwards and DNS `only` accept it where they accept the zone's own network (R-RT-1 to R-RT-3).

Check it: `ip route show` on the box and `dmzctl validate`. Routes **to the WAN side** are not expressed here (the WAN gateway is the default route); a network that must be learned
dynamically is the `routing:` section (OSPF/BGP, see `dmzctl routing status`).

## 4. Allow broader access to the box's LAN interface

What the box itself offers on a LAN interface is a list of **service names**. The names are a closed set (the validator rejects anything else, `unknown service 'snmp' (allowed: api, dhcp, dns, icmp, ssh)`):

| Service | Opens |
|---|---|
| `ssh` | tcp 22 (administration; LAN ssh is not rate-limited) |
| `dhcp` | udp 67 (Kea) |
| `dns` | tcp+udp 53 (dnsdist) |
| `icmp` | ping and ICMP errors |
| `api` | tcp 8443, the dmzd API, **LAN interfaces only**, never the WAN (R-API-8); the listener itself is `api.listen` (below), which also opens its own port |

Where you set them:

```yaml
firewall:
  lan_to_local: [ssh, dhcp, dns, icmp, api]   # every zone without its own list
lan:
  - name: lan0
    ...
  - name: guest
    to_local: [dhcp, icmp]                    # this zone only: nothing else reaches the box
```

A zone's list is the whole list for that zone (it replaces `lan_to_local`, it does not add to it). The rule is matched on the interface the traffic **arrives** on, so a host in
`guest` reaching the box's `lan0` address is governed by `guest`'s list. The WAN offers only `icmp` and `ssh` (`wan_to_local`). NTP is not a service name: it follows the zone's `ntp.enabled`.

**What cannot be done today:** opening any other port to the box (a web page, SNMP, a metrics exporter, a second ssh port) or limiting a service to some source networks. There is no
such key; the closed list above is the whole mechanism. If that is what you need, it is a new feature (a requirement and a decision record, for example a `firewall.local_ports` list of
`{proto, port, from}` entries), not a setting you have missed. A port forward (`firewall.port_forwards`, `dmzctl fw forward`) sends traffic to **another host**, not to the box.

## 5. Quick reference

| I want to | Edit | Then |
|---|---|---|
| a new LAN on a spare NIC | `lan:` list entry with `match: {mac}` | validate, apply (rename: console + `-e dmz_rename_links=true`) |
| VLANs on one NIC | `links:` ethernet + vlan, zones with `link:` | validate, apply |
| a NIC's MTU, offloads or rings | `links:` ethernet with `mtu` and `nic:`, or `performance.nic` (`dmzctl ifconfig features` first) | validate, apply; `dmzctl doctor` (AL-NET-10) |
| zones talking to each other | `firewall.zones` rules, or `between_zones: allow` | read the zone matrix |
| cut a zone off from the internet | `to_wan: deny` on the zone | validate, apply |
| a static route | `routes:` (schema 2) | `ip route show` |
| the API from the LAN | `api: {listen: <LAN address>:8443}` (schema 2, R-API-14): dmzd opens the listener and the firewall admits the port on that LAN | `dmzctl test api.lan` |
| ssh only from one zone | `to_local` with `ssh` in that zone, `lan_to_local` without | validate (a lock-out warning needs `firewall.allow_lockout: true` to accept) |
| undo | | `dmzctl rollback` while it waits, `dmzctl restore --last-good` after |
