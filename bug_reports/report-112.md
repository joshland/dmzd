# report-112: the replies to a shared-WAN standby's own traffic are dropped on the standby (antispoof, and the reverse-path check where no routing daemon runs)

- **Status:** fixed in 2.1.56; rig proof pending: `N10.standby-internet-ping` and `-tcp` on rig-sa
- **Found:** 2026-12-07, rig-sa runs 1374 to 1386, while proving report-111: the standby sent its packets with its own source and the active node forwarded and answered them, yet the standby counted none of the replies
- **Area:** the antispoof chain (`internal/render/firewall.go`), the standby's policy rules (`internal/render/sharedwan.go`, `wan.sh`)
- **Requirements:** R-SW-35 (the standby's own traffic reaches the internet through the active node), R-FW-15, R-FW-16 (antispoof, rp_filter), Q-HA-44
- **Severity:** high for a shared-WAN standby that runs no routing daemon: nothing it sends to the internet ever gets an answer. The field unit dmzd-1 has BIRD and BGP on the LAN, which switch the antispoof rule off (R-RTG-5) and put a default in the main table, so it hit report-111 only.

## What happens

Run 1380 (trace on both nodes, 2.1.55): the active node sees eight echo requests in on the LAN NIC, out on `wan0` as 100.64.77.10, eight replies in on `wan0`, and eight out on the LAN NIC to the standby.
Run 1381: the standby's LAN NIC receives all eight replies, and the ping counts none. Run 1386: the drop counter of the antispoof rule on the standby went from 0 to **8**.

`iifname "lan0" ip saddr != { <the LAN>, 0.0.0.0/32 } counter drop` runs at priority raw, before conntrack, and a reply from the internet has a foreign source.
Without that rule the kernel's reverse-path check would drop it too wherever the main table has no route to the source: the reverse lookup of 203.0.113.10 on `lan0` finds no default in main,
the policy rule `iif lo lookup 2000` does not apply (the packet did not come from the node), and the last table, 2001, is the blackhole of R-SW-48; a blackhole fails the check under strict and loose rp_filter alike.
(The rig's main table holds the rig's management default, so the rig hides this part; the unit test and the rule below cover it.)

## Expected

A reply to the standby's own flow, coming back from the active node through the VIP, is delivered. A packet that is not such a reply stays dropped.

## Fix and test

- `antispoof` (raw) leaves a packet addressed to the node's own LAN address to a second chain, `antispoof_new` (priority mangle, after conntrack), which drops a **NEW** flow with a foreign source to that address: only replies (established) and the LAN's own sources get in. Only on a node with a standby route (`model.StandbyRoute`: schema 2, shared WAN, a LAN VIP) and only on the first LAN. Everything else is as before.
- `wan.sh` adds `rule add from <own LAN address> lookup 2000 pref 32769` in the BACKUP and FAULT pivots: the reverse lookup of a reply's source has the node's own address as its "source", so it takes table 2000 and the road back through the VIP. A forwarded packet has a client's source and never matches (Q-HA-44's loop stays closed).
- Tests: `TestSharedWAN_RSW35_StandbyReplyIsNotSpoofed`; goldens `etc__dmz__nftables.nft` and `usr__lib__dmz__ha__wan.sh` of `gateway-ha-shared-wan`, `-lab`, `-secondary`, `gateway-ipsec-shared-wan`; `nft -c` accepts the four rulesets (in a user namespace). Rig: `N10.standby-internet-ping`, `-tcp`, and the antispoof counter `N10.standby-internet-antispoof`.
- A spoofed NEW packet to the standby's own address from outside the LAN is dropped by `antispoof_new`; it is not covered by a rig block yet.

## Related

report-111 (the NAT entry), Q-HA-44, Q-HA-4, R-RTG-5.
