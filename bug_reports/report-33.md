# report-33: M.v6route.set/after.ping: cli1 cannot resolve the firewalls' addresses (run 674); cause open

- **Status:** open (diagnostics widened; no product change)
- **Found:** 2026-11-20, rig run 674 (1.40.53, phase M), all four firewalls.
- **Area:** unknown (neighbour discovery between the LAN client and the firewall pair); R-RT-5, R-RT-7
- **Requirements:** R-RT-5, R-RT-7

## Evidence (cli1, run 674)
tcpdump on ens19 sees every echo request from hosta (::1) and hostb (::3) to fd00:dead:beef:1::7, so DUT to client works. cli1 sends no echo reply: `ip -6 neigh` shows ::1 and ::3 INCOMPLETE and both firewalls' link-local addresses (including the RA default router) FAILED; Ip6OutNoRoutes 1, Icmp6InEchos 136, no OutEchoReps. The firewall side learned cli1 (::50 REACHABLE), so the firewall's solicitations reach cli1 and are answered. cli1's solicitations get no answer, or never arrive.
The echo-only capture hid the ND packets, and the antispoof and input chain lines in the hosta diag were cut by the log tail.

## What I checked
- A kernel test in a user namespace (two netns, veth, the same antispoof rules with the fib check, input chain with ND accept, a ULA on the client's lo, a route via the client): the ping works and the client learns the router from the router's own solicitation. So the ND accept, the anti-spoof set and the fib rule are not enough to explain it.
- The rendered rules allow fd00:dead:beef:1::/64 on ens19; the output chain is policy accept.
- A client sends a neighbour solicitation for a reply sourced from lo's ULA with that ULA as the source address (kernel source choice for global-scope addresses on another device); not confirmed here.
- Not shown: any change between runs 668 and 674 on this path (report-31's namespace ND accept and the 6in4 any-as-unset change are not on it). Whether bridge MLD snooping on the rig plays a part (solicited-node multicast groups) is a guess.

## Added (harness only)
Both ends now capture ICMPv6 types 128, 129 and 133 to 136 during the ping window (client for 28 s, firewall during a repeat ping), the firewall prints the anti-spoof counters and the input chain's ND and invalid rules separately, the client prints ens19's accept_ra, accept_dad, forwarding and disable_ipv6 and its neighbour-discovery counters. Test: test_v6route_diag_captures_neighbour_discovery.
