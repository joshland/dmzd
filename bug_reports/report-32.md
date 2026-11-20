# report-32: M.v6route.set/after.ping fails on all four firewalls (run 671); cause not yet proven

- **Status:** open (diagnostics added; no product change)
- **Found:** 2026-11-20, rig run 671 (1.40.52, phase M). hosta, hostb, sa-a, sa-b all fail `M.v6route.{set,after}.ping`. sa-a and sa-b failed since run 668; hosta and hostb passed in 664 and 668.
- **Area:** unknown (product or harness); IPv6 static route R-RT-5, R-RT-7
- **Severity:** a red check; the route itself is installed.

## Evidence
On hosta at failure: the route `fd00:dead:beef:1::/64 via 2001:470:b:659::50 dev ens19` is present, `ip -6 route get` picks src 2001:470:b:659::1, the neighbour ::50 is REACHABLE (cli1's MAC), the antispoof chain rendered locally from the mesh config allows `fd00:dead:beef:1::/64` on ens19, and the journal has no `dmz-drop` line for the IPv6 traffic. cli1 had `::7` put on lo (M.v6route.host.cli1 PASS) and a normal RA default route. 100% loss with nothing logged, so the request or the answer is lost silently.

## What changed between the runs
Hosta and hostb, 668 to 671: only report-31 (ND accepted in the VPN namespace, not on this path; a 6in4 plan local of "any" is no longer drift, so he-ens18 is no longer deleted and recreated by every apply). sa, 664 to 668: report-30 (link-local transit); in 664 he-wan0 was DOWN on sa-a at this point. Common to the failing runs: the HE tunnel is up at the time of the ping; in the passing runs it was down or just recreated. Correlation only; no mechanism found (the /64 route is more specific than the tunnel default).

## Added (harness only)
Failure-time DUT diag now has the antispoof and input chain counters, ICMPv6 and IP6 error counters (nstat) and a tcpdump of ICMPv6 echo on ens19 during a repeat ping. The clients (cli1, sa-cli) print their own tcpdump during the DUT's ping window, the lo addresses, routes, neighbours and counters (m_v6route_cli; test_v6route_block_has_client_evidence). The next run shows whether the request reaches the client and whether an answer leaves it.
