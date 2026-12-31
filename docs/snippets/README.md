# Configuration snippets

An index of small, working configuration examples: one shape, one file, each with what it shows. Owner, 2026-12-03 (Q-CFG-11): "a docs/snippets folder which will have a index of configuration exmaples".

## Rules for a snippet

- One file per snippet in this folder, named for the shape (`port-forward-ha-vip.yml`), schema 2 only, with a first comment line saying what it shows.
- Every snippet is validated by a test (`dmzctl validate`'s own function) so it cannot rot; a snippet that fails the validator is not committed.
- A snippet carries no field data: documentation addresses only (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 10.x examples).
- Until the snippets exist, an example is a complete one-file document (the legacy `gateway.yml` form, read for one more release) and is named as such: `dmzctl -c FILE validate FILE` works on one file. A configuration is now two files, `node.yml` (hostname, `wan`, `lan`, `ha`) and `dmzd.yml` (everything else); `dmzctl migrate split` splits a one-file document ([TWO-FILES.md](../install/TWO-FILES.md)). A new snippet is a `node.yml` part or a `dmzd.yml` part and says which.
- Every snippet has a row below.
- The Prometheus-side files (`prometheus-scrape-*.yml`) are not dmzd configuration: they go in `prometheus.yml` on the monitoring host, and `tests/test_snippets_prometheus.py` checks them against the shipped job in `contrib/observability/prometheus/dmzd.yml`.

## Snippets

| Snippet | File | What it shows |
|---|---|---|
| [ha-shared-split.yml](ha-shared-split.yml) | dmzd.yml part | The shared part of ha of the split-ha pair (vrid, secret files; the VIPs are in the slices) (R-CFG-66) |
| [ha-timing.yml](ha-timing.yml) | dmzd.yml part | The pair's HA timing values under `ha_timing:` (takeback delay and period, damping), every value the default (R-CFG-63, Q-CFG-15) |
| [time.yml](time.yml) | dmzd.yml part | The clock: NTP `servers` (host, pool, NTS), the system `tz`, and where serving time to a zone is switched (R-TIME-2, R-TIME-5, R-TIME-17) |
| [sync-block.yml](sync-block.yml) | dmzd.yml part | Block a section from the pair's config sync for an upgrade, with the `reason`; `all` and `dmzctl ha sync off` (R-HA-57) |
| [node-wan-static.yml](node-wan-static.yml) | node.yml part | One box: a static WAN address, gateway, DNS and one LAN zone (R-CFG-58) |
| [node-wan-dhcp.yml](node-wan-dhcp.yml) | node.yml part | One box whose WAN address is leased from the ISP (`address: dhcp`) (R-CFG-58) |
| [node-interfaces.yml](node-interfaces.yml) | node.yml part | Plain interfaces: addresses and routes on a NIC with no role, closed by the firewall, and a dummy loopback (Q-NET-12); set with `dmzctl ifconfig set` (R-NET-17, R-FW-51, R-CLI-117) |
| [node-multiwan.yml](node-multiwan.yml) | node.yml part | Multi-WAN: a static WAN on tier 1, a DHCP backup line under `uplinks` on tier 2, each with its `check`; `dmzctl status uplinks` shows them (R-MWAN-1, R-MWAN-2, R-MWAN-8) |
| [node-two-zones.yml](node-two-zones.yml) | node.yml part | Two LAN zones (office, guest) on two NICs, with a per-zone `to_local` (R-CFG-58) |
| [node-ha-vip.yml](node-ha-vip.yml) | node.yml part | The `ha` block of a vip-ha pair, the primary's own side: link, address, peer; what differs on the secondary (R-CFG-58, R-CFG-66) |
| [ha-shared.yml](ha-shared.yml) | dmzd.yml part | The pair's shared part of ha under `ha_shared:`: the VIPs, vrid, secret files (R-CFG-66, Q-CFG-18) |
| [node-ha-split.yml](node-ha-split.yml) | node.yml part | A split-ha pair's `wan`, `lan` and `ha`: `network` instead of node addresses, `mode: split` and two `slices`, each with a WAN VIP (R-SPLIT-1, R-SPLIT-2, R-SPLIT-12, R-SPLIT-13) |
| [dhcp-zone.yml](dhcp-zone.yml) | dmzd.yml part | A LAN zone's DHCP under `zones:`, every key: range, lease time, reservations, NTP option, DNS/TFTP/boot overrides for the zone, a reservation and a relay subnet, relay subnets (R-CFG-62, R-TIME-8, R-CFG-52, R-DHCP-16) |
| [dhcp-two-zones.yml](dhcp-two-zones.yml) | dmzd.yml part | DHCP for the two zones of node-two-zones.yml (R-CFG-62) |
| [nat.yml](nat.yml) | dmzd.yml part | The NAT table `firewall.nat` (per zone or network: none, snat, masquerade, auto) and the `snat` pin (R-NAT-11, Q-FW-15) |
| [port-forward.yml](port-forward.yml) | dmzd.yml part | Port forwards, one bound to a WAN address with `wan_ip` (Q-FW-17) |
| [publish.yml](publish.yml) | dmzd.yml part | Several TLS names on one WAN address, each passed unopened to its own server; Let's Encrypt on port 80 (R-FW-47) |
| [firewall-basic.yml](firewall-basic.yml) | dmzd.yml part | The firewall's own policy: services on WAN and LAN, `hold_ssh`, `hold_strict`, `local_ports` (R-FW-6, R-FW-41, R-FW-42) |
| [firewall-rules.yml](firewall-rules.yml) | dmzd.yml part | Filter rules in on an interface, aliases and interface groups; after the fixed rules, before the presets (R-FW-52 to R-FW-56) |
| [firewall-aliases.yml](firewall-aliases.yml) | dmzd.yml part | Aliases (host, network, port; IPv4 and IPv6 in one) and interface groups, and rules that use them (R-FW-52, R-FW-53) |
| [firewall-allows.yml](firewall-allows.yml) | dmzd.yml part | Pass rules for common cases: browsing with `lan_to_wan: deny`, one host's exception, a printer across zones, admin ssh and monitoring on the WAN (R-FW-54, R-FW-55) |
| [firewall-blocks.yml](firewall-blocks.yml) | dmzd.yml part | Block and reject rules: guests off private networks, mail only from the mail server, a bad network both ways, a quarantined host, a rule kept disabled (R-FW-54, R-FW-55) |
| [firewall-zones.yml](firewall-zones.yml) | dmzd.yml part | Which LAN zones may talk to each other: `between_zones` and `zones` rules (R-CFG-22) |
| [dns.yml](dns.yml) | dmzd.yml part | DNS: upstream mode and servers, local host records, a forwarded and a blocked zone |
| [routes.yml](routes.yml) | dmzd.yml part | Static routes `routes:` through a router on a LAN zone, with `metric` and `name`, a more specific route inside another (R-RT-1, Q-RT-2) |
| [node-remote-networks.yml](node-remote-networks.yml) | node.yml part | Remote networks: a zone's envelope over private space (`allow`, `deny`, `learn: bgp`), the list form, and a second zone carved out of it (R-CFG-53, R-RTG-15, Q-RTG-9) |
| [remote-networks.yml](remote-networks.yml) | dmzd.yml part | What remote networks are used for: a BGP neighbour's accept set inside the envelope, a port forward and a SNAT for sites behind the router, a static route on another zone (R-NAT-7, R-RTG-16) |
| [routing-ospf.yml](routing-ospf.yml) | dmzd.yml part | OSPF version 2, area 0 on a zone, md5 key file, an export filter for connected and static routes (R-RTG-1, R-RTG-3) |
| [routing-filters.yml](routing-filters.yml) | dmzd.yml part | Named `routing.filters` (match with `ge`/`le` or `or_longer`, source, `set` local_pref/med) used as a BGP neighbor's import and export; `static.export_routes` (R-RTG-1, R-RTG-6) |
| [bgp-upstream.yml](bgp-upstream.yml) | dmzd.yml part | eBGP to the ISP on the WAN with `allow_default`, and a multihop neighbor reached through a zone (`source`, `via`, `connect_only`) (R-RTG-2, R-RTG-13, R-RTG-16) |
| [bgp-ha.yml](bgp-ha.yml) | dmzd.yml part | BGP on an HA pair: `standby_prepend`, `next_hop: vip` (R-RTG-8, R-RTG-6) |
| [ipsec-tunnel.yml](ipsec-tunnel.yml) | dmzd.yml part | One site-to-site IPsec tunnel with a pre-shared key and an outbound policy (R-IPSEC-3, Q-VPN-3) |
| [vpn-remote-access.yml](vpn-remote-access.yml) | dmzd.yml part | WireGuard remote access: one tunnel with endpoint, DNS and a policy, a laptop on the tunnel's policy, a phone with its own and a full tunnel (R-VPN-1, R-VPN-4, R-VPN-16) |
| [logging-ship.yml](logging-ship.yml) | dmzd.yml part | Ship the journal to Loki with Vector (R-LOG-15) |
| [bgp-neighbor-accept.yml](bgp-neighbor-accept.yml) | dmzd.yml part | A BGP neighbor with `accept:` and `announce:`, a `prefix_sets` entry and the zone's `remote_networks: {allow, deny, learn}` bound it narrows (R-RTG-15, R-RTG-16, Q-RTG-7) |

Next: WireGuard site-to-site tunnels (`vpn:`), a port entry on the firewall's own address (`firewall.ports`, Q-FW-17, not built), the IPv6 zone keys. Every snippet is tested by `TestSnippets_RCFG63_AllValidate` in `internal/validate/snippets_test.go` (ha-timing.yml and bgp-neighbor-accept.yml by their own tests); the routing snippets also render a BIRD file that a real `bird -p` parses (`TestSnippets_RRTG2_RoutingSnippetsParseInBird`).

## Whole-document examples that exist today

These are `reference/examples/` (the owner's golden inputs; not edited here), each a complete one-file document. They are the only complete documents until the snippets exist.

| Example | schema_version |
|---|---|
| [gateway-6in4.yml](../../reference/examples/gateway-6in4.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-bird-ha.yml](../../reference/examples/gateway-bird-ha.yml) | 2 |
| [gateway-bond-bridge.yml](../../reference/examples/gateway-bond-bridge.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-dns-site.yml](../../reference/examples/gateway-dns-site.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-dns.yml](../../reference/examples/gateway-dns.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-ha-6in4.yml](../../reference/examples/gateway-ha-6in4.yml) | 2 |
| [gateway-ha-shared-wan-lab.yml](../../reference/examples/gateway-ha-shared-wan-lab.yml) | 2 |
| [gateway-ha-shared-wan-secondary.yml](../../reference/examples/gateway-ha-shared-wan-secondary.yml) | 2 |
| [gateway-ha-shared-wan.yml](../../reference/examples/gateway-ha-shared-wan.yml) | 2 |
| [gateway-ha-vpn.yml](../../reference/examples/gateway-ha-vpn.yml) | 2 |
| [gateway-ipv6-slaac.yml](../../reference/examples/gateway-ipv6-slaac.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-ipv6.yml](../../reference/examples/gateway-ipv6.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-multi-lan.yml](../../reference/examples/gateway-multi-lan.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-standalone.yml](../../reference/examples/gateway-standalone.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-vlan.yml](../../reference/examples/gateway-vlan.yml) | 1 (to be rewritten, Q-CFG-11) |
| [gateway-vpn-policy.yml](../../reference/examples/gateway-vpn-policy.yml) | 1 (to be rewritten, Q-CFG-11) |
| [links-nic.yml](links-nic.yml) | node.yml part | A NIC's MTU and hardware features (GRO, TSO, LRO, checksums, VLAN offload, rings); set at the apply, restored on rollback (R-LINK-3, R-NET-16, Q-CFG-17) |
| [performance-nic.yml](performance-nic.yml) | dmzd.yml part | The hardware features of every NIC dmzd tunes, as a default; a NIC's own `nic` block in `links:` wins (R-NET-16) |
| [links-vlan.yml](links-vlan.yml) | node.yml part | VLANs: one trunk NIC by name and a `kind: vlan` link per tag; a WAN or HA link on a VLAN (R-LINK-1, R-LINK-2, Q-CFG-17) |
| [node-vlan-zones.yml](node-vlan-zones.yml) | node.yml part | Two LAN zones on those VLANs, each named by `link:`; how to add a VLAN later (R-CFG-58, R-LINK-2) |
| [node-secondary-addresses.yml](node-secondary-addresses.yml) | node.yml part | Extra node addresses: `wan.secondary`, and `lan.secondary` as an alias or a second network on the zone; `ha.vip.secondary` for addresses that move (R-CFG-58) |
| [logging-vector-loki.yml](logging-vector-loki.yml) | dmzd.yml part | Logs to Loki through Vector step by step: the credentials JSON file, Fedora's repository, apply, checks, labels, disk buffer, removal (R-LOG-13 to R-LOG-16) |
| [metrics-api.yml](metrics-api.yml) | dmzd.yml part | Open the API on a LAN address for Prometheus (`api.listen`, `api` in `lan_to_local`), the read token and the certificate; host metrics with `dmzd-prometheus` (R-API-8, R-API-14, R-API-15) |
| [prometheus-scrape-node.yml](prometheus-scrape-node.yml) | Prometheus side | Scrape one standalone node: `/metrics` and `/metrics/node`, bearer token file, the pinned certificate, the rules file (R-API-15) |
| [prometheus-scrape-pair.yml](prometheus-scrape-pair.yml) | Prometheus side | Scrape an HA pair: both nodes' own addresses (never the VIP), one token, the pair CA (R-API-18 to R-API-23) |
