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
