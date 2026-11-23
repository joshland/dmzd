# gateway.yml key cheat sheet (schema v2)

Authoritative: `dmzctl validate` and the repo's `reference/gateway.schema.json` + `docs/dev/design/routing-nat-v2.md`. This is the short map.

Top level: `schema_version: 2`, `hostname`, `links`, `wan`, `lan` (a mapping, or a list of zones), `ha`, `bird`, `routing`, `routes`, `firewall`, `monitor`, `performance`, `vpn`, `dns`, `admin`, `ipv6_pd`, `sysctl`.

- `links`: `{name, kind: ethernet, match: {mac}}`, `{name, kind: vlan, parent, id}`, bond/bridge. With `link:` on `wan`/`lan`, the interface is the link (no `name` on the WAN).
- `wan`: `match: {mac}`, `name`, `mode: gateway|bird`, `address: CIDR|dhcp`, `gateway`, `dns: [..]`, `secondary: [CIDR]`, `ipv6: {mode: slaac|static|tunnel, tunnel: {type: he, server_ipv4, client_ipv6, server_ipv6, update: {tunnel_id, username, password_file}}}`. A DHCP WAN with a tunnel needs `update`.
- `lan` zone: `match|link`, `name` (not `lan`/`wan`), `address: CIDR` (the box's own), `domain`, `dhcp: {enabled, range: "a - b", lease_time, reservations: [{hostname, mac, ip}]}` (**default on**: write `enabled: false` when unused), `dns: {enabled}`, `to_wan`, `to_local`, `secondary`, `ipv6: {prefix, address, ra}`.
- `ha`: `enabled, role: primary|secondary, interface: {match|link, name, address /30}, peer, vip: {wan, lan, lan6, secondary}, vrid, auth_pass_file, preempt`; shared WAN adds `wan`, `peer_lan`, `witness`, `sync_port`, `sync_key_file`.
- `firewall`: `lan_to_wan: allow|deny`, `wan_to_local: [icmp, ssh]`, `lan_to_local: [dhcp, dns, icmp, ssh]` (keep `ssh` on one zone unless `allow_lockout: true`), `port_forwards: [{proto, port (n or "lo-hi"), to, to_port, wan_ip, from: [CIDR]}]`, `snat: [{from, wan_ip, to, static_ports, ports}]`, `zones: [{from, to, action}]`, `inbound` (IPv6 pinholes), `hold_ssh`, `between_zones`.
- `routes` (v2): `[{to: CIDR, via: IP on a LAN, zone, metric, name}]`; a forward may target a host in a route's `to`.
- `routing` (v2): `router_id`, `static.export_routes`, `ospf: {enabled, version 2|3, areas: [{id, interfaces: [{name, type, cost, hello, dead, passive, auth: {type: md5, key_id, key_file}}]}], import, export}`, `filters: [{name, default, rules: [{match, or_longer, source, set: {preference, ospf_metric}, action}]}]`. Not with HA yet.
- `dns`: `upstream: {mode: recurse|forward, servers, dnssec}`, `overrides: {hosts: [{name, address, only}], zones}`, `log`.
- `vpn`: tunnels, namespaces, peers and policy (see `docs/spec` in the repo before writing one).

Common validator messages: `outside the LAN` (a forward target not on a zone or route), `invalid zone name 'lan'`, `dhcp.range required when DHCP is enabled`, `needs schema_version: 2`, `listed twice` (merge duplicates into one entry with several addresses).
