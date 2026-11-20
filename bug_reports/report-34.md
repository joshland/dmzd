# report-34: M.v6route.set/after.ping: cli1 holds FAILED neighbour entries for the firewalls (run 677); harness mitigation, cause unproven

- **Status:** mitigated in the harness (rig proof pending); root cause not shown
- **Found:** 2026-11-20, rig run 677 (1.40.54, phase M), all four firewalls; v6s2s.ping and carried pass.
- **Area:** rig harness (tests/rig/suite_m.py m-v6route-prep, m-v6route); product not implicated by any evidence
- **Requirements:** R-RT-5, R-RT-7

## Evidence
Run 677: neither capture shows any neighbour solicitation or advertisement during the ping window, only the echo requests and the firewall's RA. cli1's entries for ::1, ::3 and hostb's link-local address are FAILED, the RA router STALE; Icmp6OutNeighborSolicits 77, InNeighborAdvertisements 8, Ip6OutNoRoutes 1, no echo replies. So cli1 failed to resolve the firewalls at some earlier time and sends nothing new while the firewall pings.

## Hypothesis tested and not reproduced
That the client's first neighbour solicitation is sourced from the lo address fd00:dead:beef:1::7 and is dropped before the route and anti-spoof entry exist. In a rootless two-namespace replica (same anti-spoof chain with the fib rule, input chain with ND accept, ULA on the client's lo, the anti-spoof entry and the route added only after a first failed ping from the ULA) the client's neighbour entry for the firewall is REACHABLE, the later ping works at once and still works 30 s later. The kernel took the on-link address as the solicitation source, not the lo address. The real FAILED entries therefore have another origin (unknown).

## Mitigation (harness)
After the lo address is added, m_v6route_prep on the client flushes `ip -6 neigh` for ens19 and pings the firewall pair (::1, ::2, ::3 of the LAN /64) from ens19, printing the neighbour table before and after; m_v6route_cli prints it again at the start of the window. Test: test_v6route_prep_flushes_and_resolves. If the ping still fails after this, the FAILED state is not the cause.
