# report-127: after a takeback the IPsec tunnel carries the site's traffic in and nothing back out

**Status:** open (diagnostics in the rig, run pending)
**Found:** 2026-12-11, rig-fed pair run 1582 (feature ipsec, Fedora 45, 2.1.71, dmzd_t enforcing)
**Area:** IPsec in a VIP pair (internal/render ipsec, the notify chain, conntrack sync)
**Requirements:** R-IPSEC-15, R-IPSEC-8, R-HA-14
**Severity:** high: a VIP pair with a site tunnel loses the site after a planned takeback until something else happens

## What happens

fed-isp pings fed-cli through the tunnel for 140 s while the pair fails over (`dmzctl ha maintenance on` on fed-1a) and back (`off`).
The failover is clean: the longest gap through the tunnel is 1.4 s while fed-1b's charon takes over. After the takeback fed-1a's charon
has a new SA with fed-isp 6 s after it holds the VIPs, but the probe gets nothing back to its end: a gap of at least 31 s, still open when it
stopped. fed-isp's view of the new SA after 79 s:

    in  c55f222b,     84 bytes,     1 packets,    79s ago
    out ca56ffb4,  13188 bytes,   157 packets,     0s ago

So the site's pings reach fed-1a, and either they do not get to fed-cli or the replies do not go back into the tunnel. fed-cli's own probe
of the LAN VIP shows a 3 s outage at most, so the LAN side is up.

## Expected

R-IPSEC-15: the tunnel follows the WAN VIP both ways, in either direction of a move.

## Next

tests/rig/fed_pair.py now checks it on fed-1a after the takeback (FP.FO.tunnel.sa, FP.FO.tunnel.both-ways: the XFRM interface counts packets
in and out over 10 s while fed-isp pings) and dumps the namespace's routes, the XFRM states and policies, the nft counters and the ICMP
conntrack entries. Suspects: a conntrack entry synced from fed-1b (R-HA-14) that sends the replies the old way; a route or the XFRM
interface in the namespace not restored for the new SA (its interface id); the R-NAT-8 guard.

## Related decisions

Q-VPN-2, Q-VPN-5.
