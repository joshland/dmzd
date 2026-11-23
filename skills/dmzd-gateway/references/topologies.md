# Topologies and templates

Copy a template, change MACs and addresses, then validate. The templates are the dmzd repo's examples (a test keeps them identical); all are `schema_version: 2`.

| Topology | Template | When |
|---|---|---|
| `single` | `templates/single.yml` | one firewall |
| `vip-ha` | `templates/vip-ha-node-a.yml` (+ node B: role `secondary`, its own addresses and MACs) | two firewalls share a WAN address and a LAN gateway address (VRRP); the WAN needs a static range holding both nodes and the VIP |
| `shared-ha` | `templates/shared-ha-node-a.yml` (+ node B) | two firewalls behind an ISP that allows one MAC and one DHCP address |

## Questions to ask (one batch)

1. Single or pair? If a pair: which topology, a direct cable between the nodes for the HA link (and its MAC), node names.
2. NIC MACs (`ip -br link`): WAN, LAN (one per zone or VLAN trunk), HA link.
3. WAN: static (address/prefix, gateway) or DHCP; ISP resolvers for the box.
4. LAN zones: name, CIDR (the box's own address), domain, DHCP range (outside the reservations), DNS on or off, reservations (hostname, MAC, IP).
5. VLANs: parent NIC and ids (`links` of `kind: vlan`).
6. Inbound: port forwards (proto, port, target host; `from` to restrict sources).
7. Networks behind another router: `routes` (`to`, `via` on a LAN, optional `metric`, `name`).
8. IPv6: none, SLAAC, a Hurricane Electric tunnel (ids and the user's own password file), PD.
9. Routing: static only, or OSPF (area, interfaces, filters); not together with HA yet.
10. Pair only: offer the standby as a backup resolver per zone (`dns.advertise_peer`, once it exists); most sites want it.
11. VPN, DNS overrides, monitoring: only if asked.

## Pair notes

- One file per node; the shared sections (`firewall`, `vpn`, `dns`, `ha.vip`, `ha.vrid`, `ha.auth_pass_file` content) are the same on both.
- `ha.auth_pass_file` is the VRRP password file, at most 8 characters, the same value on both nodes: the user makes it on one node and copies it themselves (the model never sees it).
- Several LAN zones with HA are refused today.
- Zone settings that are shared in meaning (DHCP range, reservations, domain, DNS, `to_local`) must be equal on both nodes; Kea HA needs it and the DNS names depend on it (Q-HA-11). Ask once, write both files from the same answers.
- Suggest `dns.advertise_peer: true` on every LAN zone of a pair (design R-DNSN-6, docs/dev/design/dns-names.md): clients then get the VIP and the other node's real LAN address as resolvers, so DNS keeps working during a failover. It is off by default and **not in the schema yet**: say so, and add it only when `dmzctl validate` accepts it.
