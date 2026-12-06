# report-99: at a VIP-pair takeover nat-heal deletes the committed entries of tunnel flows before the tunnel routes are back, and their next packet is masqueraded out of the WAN

- **Status:** fixed in 2.1.17 for the heal (the configured tunnel networks are never selected, R-NAT-9); step 3 fixed in 2.1.19 (Q-FW-19, R-FW-45: the forward chain drops a tunnel network towards the WAN, so no masqueraded entry is made); rig check: the failover suite records `tunnel_leak` and `nat_leak` per node across the failovers (F/G `.leaks.<node>`, 2026-12-06); of both pending
- **Found:** 2026-12-05, decision audit, while checking the claim in Q-HA-44 that "the VRRP-MASTER heal fired on rig-1 (VIP-HA, which has no standby route)"
- **Area:** HA notify (`notify.sh`, the MASTER step), NAT heal (`internal/natleak`, R-NAT-9), site-to-site VPN and BIRD on a pair
- **Requirements:** R-NAT-9 (the heal and its selection), R-HA-49 (the commit beside the pivot), R-VPN (the s2s namespace on a pair), R-NAT-3
- **Severity:** high if confirmed: a UDP flow through a site tunnel (irtt, WireGuard over the tunnel, VoIP) that crosses a takeover is sent out of the
  WAN with the WAN address for as long as it keeps sending; every check is green.

## What the journal shows

rig-1 (VIP pair), 2026-12-04 03:22 UTC, the end of a rig run: keepalived stopped on hosta at 03:22:38, hostb became MASTER, and one second later

    rig1-hostb nat-heal (VRRP MASTER, after the commit): 4 conntrack entries left the WAN with a LAN source and no NAT (R-NAT-9, report-84);
    deleted 4: udp 10.50.17.21:34871 -> 10.100.17.21:2112, udp 10.50.17.21:56865 -> 10.200.17.21:2112, ...

10.50.17.21 is rig-1's routed client, 10.100.17.21 and 10.200.17.21 the clients of rig-sa and rig-2, 2112 irtt: cross-rig flows that run through the
site tunnel **without NAT on purpose**. The heal selects only an entry whose destination the kernel routes out of the WAN (`ip route get`), so at that
second hostb had no tunnel route to those networks. The same pattern, TCP (iperf3 5201 to 5203) and once 202 and once 254 entries (a scan to
10.200.17.1), appears on 2026-12-02 and 2026-12-03 on rig-1, rig-2 and rig-sa (Loki, `|~ "nat-heal" |~ "deleted [1-9]"`). The other heals of the period
are the entry phase I1 injects on purpose and, on 2026-12-02 only, DHCP broadcasts (before the `forwardable` filter). **No heal in ten days deleted a LAN
client's flow to the internet on rig-1**: the shared-WAN mechanism of report-84 and Q-HA-44 (the standby route loop) is not contradicted.

## The mechanism (to be confirmed)

The MASTER step of `notify.sh` runs, in order: the WAN pivot and the commit, then `dmzctl conn nat-heal`, then the conntrackd flush, resync and bulk, then
`systemctl --no-block reload dmz-vpn@s2s`, then `bird-gate.sh`. The tunnel routes (and BIRD's routes over the tunnel) are therefore not in place when the
heal runs:

1. the commit brings the old master's tunnel flows in, correctly without NAT;
2. the heal sees their destinations routed out of the WAN and deletes them;
3. the flow's next packet, still before the routes return, takes the default route; `oifname "wan0" ip saddr @lan_nets masquerade` binds it to the WAN
   address, and NAT is decided once per flow;
4. when the tunnel route is back the packets go into the tunnel with the WAN address as source (or keep leaving by the WAN), and a steady stream keeps
   the entry alive.

Without the heal, step 3 can still happen for a packet that arrives between the pivot and the tunnel; the heal adds every committed flow to it.

## Expected

A flow through a site tunnel keeps its addresses across a takeover: its committed entry stays, and no entry of it is created with NAT while the
tunnel is coming up.

## Reproduction

Rig phase F (`rig-failover-suite.yml`, run 1260): irtt voice and game streams between the three rigs' clients across a manual failover; then on the new
master `conntrack -L -p udp --dport 2112` (a NATed reply tuple is the fault) and the nat-heal lines in Loki.

## Reproduced (rig run 1260, 2026-12-05)

The heal fired at a **ruleset load**, not only at a takeover, and on the single node too:

    01:46:37 rig2-host  nat-heal (ruleset load): deleted 6: udp 10.200.17.21:57421 -> 10.50.17.21:2112, udp ... -> 10.100.17.21:2112, tcp ...
    01:46:54 rig1-hostb nat-heal (ruleset load): deleted 6: tcp 10.50.17.21:36124 -> 10.200.17.21:5201, udp ... -> 10.200.17.21:2112, ...

An apply re-creates the site tunnels' routes after the ruleset load, and the heal runs in between. The window is every apply, not only a takeover.

## Fix (2.1.17)

`natleak.Scope.Routed` holds the IPv4 networks of every configured tunnel peer (its address and prefixes); `Candidates` never selects a destination in
them (TestCandidates_RNAT9_NeverAConfiguredTunnelNetwork, TestScopeOf_RNAT9_RoutedHoldsTheTunnelPeersNetworks). BGP-learned prefixes over a tunnel
are not in the configuration and stay judged by the route. Still open, step 3: a packet of a tunnel flow with no entry in that window takes the default
route and is masqueraded; the masquerade rule could exclude the tunnel networks (a decision if it is needed after the rig check).

## Fix candidates (as first written)

- the heal does not select an entry whose destination is a network the configuration routes without NAT (the tunnel peers' allowed networks, routed
  networks, BIRD-learned prefixes), whatever the momentary route says;
- the heal runs after the VPN reload and the BIRD gate (it is not on the critical path, Q-HA-43), or the VPN routes are in place before the commit;
- the masquerade rule excludes those destinations, so no packet can bind them to the WAN.

## Related

report-84, report-96, Q-HA-42, Q-HA-43, Q-HA-44, R-NAT-8, R-NAT-9.
