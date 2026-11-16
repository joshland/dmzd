# Routes and internal routing (R-RT, R-RTG)

Schema v2 static routes (`routes:`) and the internal routing section (`routing:`, BIRD 2 OSPF with typed filters). The NAT half of the same owner decision (Q-FEAT-5,
Q-FW-9, Q-FW-10) is R-NAT in [firewall.md](firewall.md). The reasoning, the YAML shape and the open items (B1 to B12) are in
[../design/routing-nat-v2.md](../design/routing-nat-v2.md) and [../design/bird-routing.md](../design/bird-routing.md). The WAN/VPN BGP renderer is R-BIRD in [bird.md](bird.md).

## Static routes (R-RT)

**R-RT-1** (built; TestRoutes_RRT1, TestAntispoof_RRT1_Q_RT1_RoutedNetworkIsASource) Validation shall refuse a route whose `to` is not a canonical network, that overlaps a zone, the WAN network or another route (the same `to` twice is an error), whose `via` is not in exactly one zone, or whose `via` is this node's own address. A network routed behind a LAN zone is a legitimate source on that zone's interface for the anti-spoof rule (Q-RT-1).

**R-RT-2** (built; TestRoutes_RRT2, TestRoutes_RRT2_NoRoutes) networkd shall get a `[Route]` (Destination, Gateway, Metric) in the `.network` of the zone that holds the next hop. Under HA the route is on both nodes.

**R-RT-3** (built; TestRoutes_RRT3) A route's destination belongs to its zone's address set: port-forward `to`, DNS `only`, firewall zone rules and `vpn explain` accept it wherever they accept the zone's own prefix.

**R-RT-4** (built; TestRoutes_RRT4) A schema v1 document with `routes:` shall be refused (`routes needs schema_version 2`), like the other v2 sections.

## Internal routing (R-RTG)

**R-RTG-1** (built; TestRouting_RRTG1) Validation shall check that every OSPF interface name exists (a zone, a link, the WAN, `ha0` under HA), that `type` is one of broadcast, ptp, nbma, ptmp, stub, that authentication keys are absolute file paths (an inline key is an unknown key), that filter names are unique and a referenced filter exists, that a filter rule's prefix has the family of the OSPF version, and that an enabled OSPF has an area 0 or says why not.

**R-RTG-2** (built; TestRouting_RRTG2, TestRouting_RRTG2_NoRouting, TestRouting_RRTG2_RemovedFileIsOwned) `/etc/bird/dmz-routing.conf` shall be rendered from typed models, with `bird -p -c` as the apply-time validate command; dmzd never stops bird. A removed section removes the file it owned. Nothing has run against a real BIRD or on a rig yet (design/bird-routing.md B1).

**R-RTG-3** (built, gap; TestRouting_RRTG1) HA together with `routing.ospf` shall be refused (Q-SCOPE-1) until a rig run passes. Who speaks OSPF on a pair is open (design/bird-routing.md B4).

**R-RTG-4** (built; TestRouting_RRTG4) `dmzctl routing status` shall show `birdc show ospf neighbors` and the route table, read-only like the other status commands.

## Internal BGP (R-RTG-5 to R-RTG-9; Q-RTG-1)

**R-RTG-5** (planned; Q-RTG-1) `routing.bgp` (schema 2) shall describe the BGP neighbors of the node: `{enabled, asn, neighbors: [{name, address, asn, source?, multihop?, next_hop_self?, default_originate?, import?, export?, redistribute?}]}`.
`asn` is 1 to 4294967295 (private ranges are the usual case); `address` is an IPv4 address reached directly (inside a zone, the WAN or a link) or, with `multihop` (1 to 255), through a route; `source` is an address of this node or a zone name (BIRD `local`); `import` and `export` name a filter of `routing.filters`; `redistribute` is a list of `connected` and `static` and may not be given together with `export`. Names are unique and become `[A-Za-z0-9_]`. No key carries a secret: an inline `password` is an unknown key, and neighbor authentication is not built (it would be a `*_file` key like OSPF's, R-SEC-16). A neighbor with nothing to export exports **nothing** (default deny, design B11). Each neighbor is the BIRD protocol `dmz_bgp_<name>` in `/etc/bird/dmz-routing.conf`; the router id is `routing.router_id`.

**R-RTG-6** (planned) The filter language of `routing.filters` shall be extended: a rule's `match` may carry a prefix length range (`ge`, `le`; BIRD `net ~ [P{ge,le}]`), `source` may be `bgp` (`source = RTS_BGP`), and `set` may carry `local_pref`, `med` and `next_hop` (an IPv4 address, or `vip` for the zone's service address, which is a validation error without HA). Existing OSPF rules and goldens do not change. A filter that a BGP neighbor uses must be family 4.

**R-RTG-7** (planned) `default_originate` shall render a static default route into BIRD's own table and an export rule that announces it to that neighbor only; `next_hop_self` renders `next hop self`; `multihop` renders `multihop N`; `source` renders `local <address>`. The rendered file passes `bird -p` (R-RTG-2) for every example and a test checks it with a real bird where one is installed.

**R-RTG-8** (planned; Q-RTG-1 H2; a gap until the rig blocks of design/bird-routing.md pass) Under HA **both nodes shall speak BGP all the time**: nothing is disabled on the backup. The standby's announcements are made less preferred by an AS-path prepend of `routing.bgp.standby_prepend` (default 2) applied while the node's role value says standby; the role value is `/etc/bird/dmz-role.conf` (`define DMZ_STANDBY = true|false;`), written by dmzd at apply from the node's role and rewritten by the HA role script on a state change, followed by `birdc configure` (a reload, never a session restart). The default next hop under HA is the VIP. `routing.ospf` with HA stays refused (R-RTG-3).

**R-RTG-9** (planned; Q-RTG-1 M1) The OPNsense migrator shall map only what a fixture tests: an enabled neighbor (address, remote AS, update source, multihop, next-hop-self, default-originate), the local AS, prefix lists and the route maps that only match them (as filters), redistribution of connected and static routes, and a route map that sets the next hop to the VRRP address (as `next_hop: vip`). Every other BGP item (communities, AS-path lists, disabled maps, BFD, graceful restart, route reflector client, as-override, kernel redistribution) is a warning in the report and on the console that names the item, says why it was not migrated and what to do by hand. **No neighbor password, MD5 or TCP-AO key and no `*_file` reference is ever migrated**; a neighbor that had one is reported as "session authentication not migrated, set it up by hand". The pfSense path follows Q-MIG-3.

