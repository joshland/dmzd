# Networks behind a router: masquerade, BGP, extra internal blocks, SNAT and DHCP helpers

For a box whose LAN side is one segment with a **router** on it, and more networks behind that router:

```
[public] -- [fw] -- [dmz segment] -- [router] -- [ordinary lan]
```

How the firewall treats the networks behind the router, how they reach the internet (masquerade), how BGP fits, how to add more internal blocks, pin a source address (SNAT) and answer the
router's DHCP helper (relay). The configs below were run through `dmzctl validate` (1.40.70), and the first and the last through `dmzd render` to read the rules they produce.
General edits (interface, zone, routes, services to the box): [HOWTO-NETWORK.md](HOWTO-NETWORK.md).

## 1. The idea: the clients behind a router are the zone's clients

The firewall has one interface on the dmz segment: that is **one zone**. The router and every network behind it are on the far side of that interface, so they belong to the same zone (R-NAT-7). Two
consequences you should know first:

- **The firewall cannot tell the dmz hosts from the ordinary LAN hosts.** They are one zone: everything within a zone is allowed, and traffic between a dmz host and the ordinary LAN goes through the
  router, not through the firewall. If they must be separated by the firewall, the router's LAN side needs its own interface on the firewall (a second zone, [HOWTO-NETWORK.md](HOWTO-NETWORK.md) section 2).
- **What is translated is a list you keep.** The `lan_nets` set is: the zone's own network, the zone's static-route destinations, its DHCP relay subnets and its `remote_networks`. Traffic from those
  leaves through the WAN **masqueraded** (`oifname "<wan>" ip saddr @lan_nets masquerade`; under HA, `snat` to the shared WAN address). A prefix the router announces that is *not* on the list is routed
  but **not translated**. There is no per-network "do not translate" and no per-zone policy yet (Q-FW-13: only this first part is built; owner: "All of the private networks require nat").

## 2. Setup: masquerade for the dmz and the ordinary LAN, with BGP to the router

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
  - name: dmz
    match: {mac: "aa:bb:cc:dd:ee:02"}
    address: 10.10.0.1/24
    remote_networks: [10.50.0.0/16]   # the ordinary LAN: learned by BGP, but DECLARED here so it is translated and a legal source
    dhcp: {enabled: false}
    dns: {enabled: false}
routing:
  router_id: 10.10.0.1
  bgp:
    enabled: true
    asn: 65000
    neighbors:
      - {name: core, address: 10.10.0.2, asn: 65001, default_originate: true}
firewall:
  lan_to_wan: allow                   # the zone, and everything behind its router, may go to the internet
  wan_to_local: [icmp]
  lan_to_local: [ssh, icmp]           # keep ssh: the validator refuses a box nobody can ssh into
```

What the render produces for this (checked):

- `lan_nets = { 10.10.0.0/24, 10.50.0.0/16 }` and one rule `oifname "wan0" ip saddr @lan_nets counter masquerade`: the dmz **and** the ordinary LAN are translated.
- `iifname "dmz" ip saddr 10.10.0.2 tcp dport 179 accept` for the BGP session (derived from the neighbor's address; nothing to open by hand), no anti-spoof rule on that zone, and forwarding within the zone.
- BIRD: protocol `dmzbgp_core` with `import all`; `default_originate: true` announces `0.0.0.0/0` to that router only (the router sends its internet traffic to the firewall), and the networks it announces are
  installed in the kernel. `dmzctl routing status` shows the session.

**Static instead of BGP** (or besides it): `routes: [{to: 10.50.0.0/16, via: 10.10.0.2}]` (section 3 of [HOWTO-NETWORK.md](HOWTO-NETWORK.md)); a static destination is in `lan_nets` too, so `remote_networks`
is only for what BGP or OSPF learns and you do not list as a route. The same prefix must not be both in `routes` and in `remote_networks` (the validator refuses overlaps).

**From OPNsense:** `dmzctl migrate opnsense` maps an enabled BGP neighbor (address, remote AS, update source, multihop, next-hop-self, default-originate), the local AS, prefix lists and the route maps that
only match them, and redistribution of connected and static routes (R-RTG-9). Everything else (communities, AS-path lists, BFD, graceful restart, route-reflector client, neighbor passwords) is a warning on the
console and in the report, never migrated; a session password is set up by hand. The migrator does not know which networks behind the router you want translated: **add them to `remote_networks` yourself** after
the import (the report lists what it did with the static routes). BGP **towards an upstream provider on the WAN** is a different feature (`wan.mode: bird`, [BGP.md](BGP.md), HA part R-BGP-9 never run on a rig);
this page is the router-on-the-LAN case.

## 3. More internal networks that must be translated

| What it is | Where you declare it | Translated to the WAN? |
|---|---|---|
| a network behind the router, learned by BGP or OSPF | `lan[].remote_networks: [...]` of the zone the router is on | yes |
| a network behind a router, with a static route | `routes: [{to, via}]` | yes |
| a second address range on the same segment | `secondary: [10.11.0.1/24]` in the zone entry (`dmzctl addr add lan ...` works only on the single-mapping form of `lan:`, not on a list) | yes, it is the zone's own |
| a DHCP relay's subnet (section 5) | `lan[].dhcp.relay_subnets` | yes |
| a new directly attached network | a new zone ([HOWTO-NETWORK.md](HOWTO-NETWORK.md) section 2) | yes (unless the zone has `to_wan: deny`) |
| the other end of a WireGuard site-to-site tunnel | `vpn` peer `networks` | **no**: the LAN-to-WAN rule does not cover tunnel sources; a peer's internet egress is the VPN policy (`permit to: internet`, R-NAT-4) |

Up to 256 `remote_networks` per document; each must be a canonical IPv4 network that does not overlap a zone, the WAN, a route or a relay subnet. IPv4 only: there is no NAT66.

## 4. SNAT: pinning the source address of a host or a network

Masquerade uses the WAN address. To make a host or a network leave with **another** WAN address (a server that must come from its own public IP):

```yaml
wan:
  secondary: [203.0.113.3/29]          # the extra public address (it must exist in the config)
firewall:
  snat:
    - {from: 10.50.1.0/24, wan_ip: 203.0.113.3}     # a host or a network inside a client network
```

or `dmzctl fw snat ...` (`dmzctl fw snat --help`). The rule is `oifname "wan0" ip saddr 10.50.1.0/24 counter snat ip to 203.0.113.3`, placed **before** the general masquerade so the pinned network does not fall into it
(and rendered even when LAN-to-WAN is denied). `from` may name an address or subnet inside a zone's client network, including a network behind the router. `wan_ip` must be a configured WAN address (under HA, the
shared one). Static ports for a pinned source (R-NAT-6) are not built.

## 5. DHCP helper addresses (relay) for the router's networks

The router runs a DHCP relay (`ip helper-address` on a Cisco-like box, `dhcp-helper` or an ISC relay elsewhere) on the ordinary LAN and forwards the clients' broadcasts to the firewall as unicast, with the relay's own
address on the client network (`giaddr`). Kea picks the subnet from `giaddr`. Declare each relayed subnet under the zone that carries the router:

```yaml
lan:
  - name: dmz
    match: {mac: "aa:bb:cc:dd:ee:02"}
    address: 10.10.0.1/24
    remote_networks: [10.60.0.0/16]          # other networks behind the router; NOT the relay subnet (it is in lan_nets by itself)
    dhcp:
      enabled: true                          # the zone itself must serve DHCP, or it serves no relay subnets
      range: 10.10.0.100 - 10.10.0.199
      relay_subnets:
        - subnet: 10.50.1.0/24               # the ordinary LAN segment the clients are on
          range: 10.50.1.100 - 10.50.1.199
          via: 10.10.0.2                     # the relay (router) address on THIS zone's network: the way back to that subnet
          gateway: 10.50.1.1                 # optional: the default gateway the clients get (default: the subnet's first host)
          options: {dns_servers: [10.10.0.1]}
    dns: {enabled: true}
firewall:
  lan_to_local: [ssh, dhcp, dns, icmp]       # 'dhcp' must be in the zone's services: udp 67 is accepted on the interface
```

What the render produces (checked): a Kea `subnet4` for `10.50.1.0/24` after the zone's own, with the pool and the `routers` and `domain-name-servers` options; a static route `10.50.1.0/24 via 10.10.0.2` in the zone's
networkd file (the reply goes by unicast to `giaddr`, so the box needs the way back); `udp dport 67 accept` on the dmz interface; and the subnet in `lan_nets`, so those clients are masqueraded and served by DNS and time.

**On the router:** point the helper address at **the firewall's own address on the dmz segment, `10.10.0.1`**, not at a shared (VIP) address. Under HA, give the helper **each node's own address** (two helper
addresses), never the VIP: Kea binds the interface's primary address and the VIP arrives later, so a relayed packet to the VIP reaches the interface and Kea never sees it (found on the rig, Q-DHCP-4).

Rules the validator enforces: the subnet is a canonical IPv4 network of /8 to /30, unicast, not overlapping the zone, the WAN, a route, a `remote_network` or another relay subnet (`10.50.0.0/16` in `remote_networks`
next to a relay subnet `10.50.1.0/24` is refused as an overlap: list only what the relay does not serve); the range lies inside the subnet, not on its network or broadcast address and not on the gateway; `gateway`
(if given) is inside the subnet and outside the range. Relay subnets exist in schema 2 only.

Check: `dmzctl dhcp status` (pool use, packet counters), `dmzctl dhcp leases`, and on the router the helper counters.

## 6. Applying it

Edit, `dmzctl validate` (read the warnings), `dmzctl apply --check`, `dmzctl apply`, `dmzctl confirm` ([HOWTO-NETWORK.md](HOWTO-NETWORK.md) section 0). Verify the translation with `dmzctl fw show` (the `lan_nets` set and
the `masquerade` line) and the session with `dmzctl routing status`.
