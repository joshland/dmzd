# OPNsense migrator (Q-MIG-2)

`dmzctl migrate opnsense --in config.xml [--out DIR] [--mac DEV=MAC]... [--node a|b]` reads an OPNsense backup and writes `gateway.yml` (schema v2, Q-CFG-5) and
`migration-report.md`. Exit 0 when the file validates, 1 when it still needs edits. Code: `internal/migrate/opnsense`, `internal/ctl/migrate`.

`schema_version: 2` is the standard (Q-CFG-5): v2 is a superset of the formula's v1 and adds dmzd's own sections; v1 files are still read.

## Requirements

- **R-MIG-1** Offline and read-only: the backup is read, nothing on the host is touched; the output is run through the `dmzctl validate` validator and its errors go in the report.
- **R-MIG-2** No secret is copied: CARP, sync, broker and VPN passwords, keys and certificates never reach the YAML or the report. The YAML names `*_file` paths instead.
- **R-MIG-3** A MAC is not in a backup. `--mac DEV=MAC` supplies it (`ix0`, `vtnet1`, `ha0`); a missing one is written as `FILL-IN-MAC-OF-<dev>`, which fails validation.
- **R-MIG-4** Nothing is guessed: only what has an exact v1 meaning is written; everything else is in the report as *not migrated* with the reason.
- **R-MIG-5** Interfaces: `wan` and the interfaces with a static IPv4 address become the WAN and LAN zones (loopbacks, tunnels and address-less ones are reported); VLANs become `links`; the WAN gateway is looked up by name in the OPNsense gateways.
- **R-MIG-6** Rules: an enabled "LAN to any" pass rule gives `lan_to_wan: allow`, else `deny`. Destination NAT becomes `port_forwards` only for TCP/UDP to one IPv4 target on a directly attached LAN or behind a mapped route (R-MIG-10), on a WAN address, with ports, port ranges or port aliases (a range only to the same range), from any source or from a source network, host or alias (`from`: every entry of an alias, as CIDRs; a negated source or destination is listed). Outbound NAT becomes `snat`: an IPv4 source (host, CIDR or alias; one entry, one rule) leaving one IPv4 WAN address, to any destination or one destination network (`to`). A static-port rule becomes `static_ports` (with `ports` from its source port list when it names ports; without ports only for one host source; a named destination port is listed, since SNAT cannot match it). A rule that uses the interface address is not written. Other filter rules are listed, never translated.
- **R-MIG-10** Static routes: an enabled OPNsense route becomes `routes:` (`to` the network, `via` the gateway's address or the address of a gateway named in Gateways, `name` the description). It is mapped only when the next hop is inside a LAN zone the migrator wrote and the route passes the validator's checks (it does not overlap a zone, the WAN network or another route, and the next hop is not this node's address). A disabled route is left out; the others are listed with the reason.
- **R-MIG-7** A `gif` interface on the WAN becomes the HE 6in4 tunnel; the broker id and login are not in the backup (placeholders on a DHCP WAN).
- **R-MIG-8** CARP virtual IPs on the WAN and first LAN become `ha.vip`; the HA link, the secret and the peer's addresses are for the admin. `--node` sets the role (default: advskew 0 is primary).
- **R-MIG-9** DHCP (ISC ranges and static maps, Kea subnets and reservations) and Unbound host overrides are migrated; duplicate names merge, invalid names are reported.

## Not migrated (listed in the report)

Other filter rules, IPv6 pinholes, bonds/bridges, WireGuard, OpenVPN, IPsec, BGP/OSPF, HAProxy, Nginx, IDS, and everything else under `OPNsense/`. WireGuard is the first candidate for a next step.

## Tests

Synthetic fixtures `internal/migrate/opnsense/testdata/pair.xml` and `nat-routes.xml` (routes, NAT, aliases); `TestConvert_RealExports` runs over `samples/` (never committed) when present.
