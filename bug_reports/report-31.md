# report-31: namespace firewall drops IPv6 neighbour discovery; every apply on the active rig-sa node recreates he-wan0

- **Status:** fixed (rig proof pending); item 2 below is not explained
- **Found:** 2026-11-20, rig run 668 (1.40.51, phase M): M.v6s2s.ping.{cli1,sa-cli}, M.v6route.{set,after}.ping.{sa-a,sa-b}, M.v6route.reapply.sa-a.
- **Area:** render/vpn.go, apply/links.go (product)
- **Requirements:** R-VPN-32, R-APPLY-15, R-APPLY-19

## 1. M.v6s2s.ping: product bug
sa-cli's `ping -6` got `From 2001:470:1f19:32d::1 icmp_seq=1 Destination unreachable: Address unreachable`: the site firewall itself had no usable next hop. The host routes the other site's /64 via `fe80::2` (report-30), but the namespace's `input` chain is `policy drop` and ND is untracked, so the namespace never answered the host's neighbour solicitation. IPv4 has ARP, which nft inet does not filter. Fix: accept `nd-neighbor-solicit` and `nd-neighbor-advert` in the namespace input chain when the namespace has an IPv6 network. Test TestVPN_RVPN32_NamespaceAcceptsNeighbourDiscovery. Not proven on a rig. The earlier 664 pass was most likely over the HE tunnel; the check does not prove the site tunnel carried it (a harness weakness, not changed).

## 3. reapply changed=2: product bug
options.go writes an unset 6in4 `local` as `"any"`; planDrops (report-18) only ignored the live lease address when the plan local was `""`. On the node holding the shared lease the live tunnel has local 10.77.9.170, so every apply deleted he-wan0 (journal: `he-wan0: Link DOWN ... Interface he-wan0 deleted/added` at each apply on sa-a, not on hosta) and then ran the R-APPLY-19 try-restart of kea, knot and dnsdist (the reported change line). Fix: `"any"` counts as unset. Test row "report-30b" in TestLinks_RAPPLY15_PlanDrops.

## 2. M.v6route.set/after.ping on sa-a and sa-b: cause not found
The route is in the table (table checks pass), the same render passes on hosta/hostb, and it passed on sa in run 664. No journal line, nft drop or diag covers it (the diag only lists IPv4). Not changed. Next step: have the diag print `ip -6 route`, `nft list ruleset | grep ip6` and the sa-cli side for a failed v6route ping. Possibly related to the he-wan0 recreation in item 3 (in 664 he-wan0 was down on sa-a at that point); unproven.
