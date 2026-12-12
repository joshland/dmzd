# Internal BGP with dmzd

For the box that peers with its own routers (a core switch, another firewall, a lab) over BGP. dmzd renders BIRD's BGP protocols from `routing.bgp` in `dmzd.yml` (schema 2), opens the firewall for the sessions, and exports what it learns to Prometheus. The WAN-side BGP of an ISP is not this (R-BGP-9, open). The requirements are R-RTG-5 to R-RTG-10 in [spec/routing.md](../spec/routing.md); the decisions are Q-RTG-1 and Q-RTG-2.

## A neighbor on the LAN

```yaml
schema_version: 2
routing:
  router_id: 10.20.0.2
  bgp:
    enabled: true
    asn: 65001
    neighbors:
      - name: core
        address: 10.20.0.31       # on a LAN zone's network: the firewall rule is derived from this
        asn: 65100
        source: lan0              # BIRD's `local`: a zone name, or an address of this node
        import: bgp-in            # a routing.filters name; without one everything is imported
        redistribute: [connected] # what is announced; a neighbor with neither redistribute nor export announces nothing
  filters:
    - name: bgp-in
      rules:
        - {match: 10.200.0.0/16, ge: 24, le: 24, action: accept}   # a filter ends in reject
```

No key carries a secret: a neighbor `password` is an unknown key and is refused. dmzd does not build BGP authentication.

## What dmzd does for you, and what it does not

- **The firewall.** The input chain admits `tcp 179` from each neighbor's address on the interface its network lives on, and nowhere else. A zone that holds a neighbor has no static antispoof rule (the networks behind a neighbor are legal sources there; the kernel's reverse-path filter still checks them) and forwards within the zone (the networks the neighbor announces are behind the same interface).
- **A neighbor on no attached network** (reached through a route, `multihop`) must say how its session arrives, or the config is refused (Q-RTG-2): `via: lan0` (or `via: wan`) admits it on that interface from its address; `connect_only: true` means this node always opens the session and nothing is admitted inbound. A refused config names the neighbor and both ways out. Nothing is silently blocked.
- **BIRD is native (R-RTG-11, Q-RTG-3).** With `routing:` and no `bird:` block dmzd renders BIRD's main configuration (`/etc/bird/dmz-bird.conf`: router id, the LAN networks, the kernel protocol that installs what BGP and OSPF learn, and the files dmzd renders), links `/etc/bird.conf` to it (a file of yours is kept once as `/etc/bird.conf.dmz-orig`), installs the `bird` package and runs the service. Nothing is copied by hand. If you want your own main configuration, add a `bird:` block with `config_file` and dmzd leaves it alone (`dmz-example.conf` is then there as a starting point). A box without `routing:` and without any bird use installs no BIRD at all: routing is part of dmzd and entirely optional.

## Loop protection you get without writing anything (R-RTG-12 to R-RTG-14)

Every neighbor, whatever filters you wrote, refuses on import: the default route (unless the neighbor has `allow_default: true`), martians (loopback, link-local, documentation and multicast space), and **this box's own networks** and anything inside them. That last one matters when a peer sits on the same segment: a peer that announces your connected LAN back would otherwise be believed (and its next hop, the VIP, would beat the connected route on that peer). Every neighbor also has a limit of 1000 accepted prefixes (`max_prefixes: 50` to change it); past it the session restarts and the session alert fires. A route learned from one neighbor is never announced to another unless the neighbor's `export:` filter has a rule `{source: bgp, action: accept}`. VPN site peers (`routing: bird`) get the same guards and `bgp_max_prefixes`. If a neighbor on the same segment is a router you run yourself, put the same rule on its side: reject your own connected prefixes on import. Saying "this neighbor may only announce 10.20.0.0/16" in one line is the next section (design: [../dev/design/bgp-filters.md](../dev/design/bgp-filters.md)).

## Saying who may be believed, and what you announce (R-RTG-15, R-RTG-16)

You do not write filters for the common case. The zone says who may be believed; each neighbor can narrow that and says what it is told.

```yaml
lan:
  remote_networks:
    allow: [10.20.0.0/14]   # the list form, remote_networks: [10.20.0.0/14], means the same
    deny:  [10.23.0.0/16]   # beats allow at any prefix length
    learn: bgp
routing:
  prefix_sets:
    branch-lans: [10.20.0.0/16, 10.21.0.0/16]
  bgp:
    neighbors:
      - {name: core0, address: 10.10.0.2, asn: 64513, accept: [branch-lans], announce: [connected]}
```

- `accept:` lists prefixes (each with everything longer inside it), `prefix_sets` names, `any` or `none`. An entry outside the zone's `allow`, or inside its `deny`, is refused by `dmzctl validate`, naming both. With no `accept:` a neighbor on a zone with `remote_networks` takes the zone's `allow`; with neither it believes any prefix the guards allow, and `validate` warns about it.
- `announce:` lists prefixes, `prefix_sets` names, `connected`, `static`, `any`, `none` or `learned`. `learned` is the declared re-export: without it a route learned from one neighbor is never passed to another. `redistribute:` is the older name for `announce: [connected, static]`.
- The guards (no default route, no martians, none of this box's own networks, the prefix limit) stay in front of all of it, and a named `import:` or `export:` filter applies after them.
- `dmzctl validate` prints what you ended up with, per neighbor and per VPN site peer: what it accepts, what it refuses, the limit, what it announces and any re-export. `learn: bgp` is accepted and printed; it does not yet add the learned networks to the zone's client networks (see R-RTG-15).
- A complete example: [../snippets/bgp-neighbor-accept.yml](../snippets/bgp-neighbor-accept.yml).

## Under HA

Both nodes speak BGP all the time (Q-RTG-1, H2). The standby's routes carry an AS-path prepend (`standby_prepend`, default 2), written by the HA gate into `/etc/bird/dmz-role.conf` and applied with `birdc configure`, which keeps every session. The next hop is the LAN VIP, so a role change moves the traffic with the VIP and no session resets. The neighbor must peer with both nodes' addresses.

## Seeing it

- `dmzctl routing status`: the sessions, the routes.
- `dmzctl doctor`: `routing.bgp-admit <neighbor>` reads the loaded firewall and raises AL-RTG-2 for a neighbor with no admit rule (the file was edited by hand since the last apply, or the ruleset was changed); `dmzctl test bgp.admitted` asks the same.
- Prometheus: `dmz_bgp_session_up`, routes imported, exported and filtered per neighbor; alert AL-RTG-1 when a session is not Established for 30 s. The Grafana dashboard is `contrib/observability/grafana/dmzd-routing.json` ([OBSERVABILITY.md](OBSERVABILITY.md)).

## From OPNsense or pfSense

`dmzctl migrate opnsense` maps what it can test (neighbors, update source, multihop, next-hop-self, default-originate, prefix lists and route maps that only match them as filters, redistribution) and warns about every other item; no password or key is ever copied. A neighbor that was not on an attached network comes out refused by the validator until you give it `via` or `connect_only`.

## When a session does not come up

1. `dmzctl routing status`, and on the neighbor `birdc show protocols all`.
2. `dmzctl doctor`: AL-RTG-2 says the firewall does not admit it (run `dmzctl apply`).
3. The neighbor's AS and address, the `source`, and that the neighbor's own firewall admits tcp 179 from this node.
4. `journalctl -u bird`; a protocol in state `Idle` after a wrong AS is expected.

## Networks behind the router: `remote_networks` (R-NAT-7)

A common site is `[public]-[private1 + bgp]-[bgp-router]-[private2]`: the firewall (or HA pair) has the WAN and one LAN zone (private1, where the BGP router sits), and most clients live on
networks behind that router (private2, a branch reached over a WireGuard site-to-site link, whose routes the router learns). The firewall learns those networks over BGP, but NAT, the resolver
and the time service are decided when the configuration is rendered, so the networks are declared on the zone:

```yaml
schema_version: 2
lan:
  address: 10.10.0.1/24            # private1: the DMZ with the router at 10.10.0.9
  remote_networks: [10.40.0.0/16, 10.50.1.0/24]    # private2 and the branch, behind the router
  dhcp:
    enabled: true
    range: 10.10.0.100 - 10.10.0.199
    relay_subnets:                  # clients whose DHCP the router relays
      - {subnet: 10.60.1.0/24, range: 10.60.1.10 - 10.60.1.250, via: 10.10.0.9}
routing:
  bgp: {enabled: true, asn: 65001, neighbors: [{name: edge, address: 10.10.0.9, asn: 65100, source: lan0, import: bgp-in}]}
  filters: [{name: bgp-in, rules: [{match: 10.40.0.0/16, action: accept}, {match: 10.50.1.0/24, action: accept}]}]
firewall:
  port_forwards:
    - {proto: tcp, port: 8443, to: 10.40.0.10, to_port: 443}    # a DNAT from the public address to a host on private2
```

The zone's own networks, the static routes of the zone, the relay subnets and the remote networks are the zone's **client networks**: all of them are translated to the WAN, served by the resolver
and the time service, and legal sources on the zone; a port forward or a SNAT may name a host or subnet inside them. The list is the policy: a prefix the router announces that is not on it is
not translated. The filter (`import`) decides what the firewall learns; `remote_networks` decides whom it serves. Keep the two in step.

