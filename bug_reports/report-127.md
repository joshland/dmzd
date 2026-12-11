# report-127: after a takeback the IPsec tunnel is down for 30 s or more (first read as one-way)

**Status:** open (run 1585 narrowed it; the journal of the takeback in the next run)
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

## Run 1585 (2026-12-11)

Not one-way. fed-1a's new SA, dumped 12 s after it was installed, carried 56 packets each way, and the XFRM interface counted the site's
pings in and the replies out (48 each in 10 s, FP.FO.tunnel.both-ways PASS). What run 1582's counters showed was the window before that SA:
fed-isp still sending on the SA it had, nothing coming back. The defect is the time: **after the takeback fed-1a's tunnel is back only 30 to
37 s after fed-1a holds the VIPs** (fed-isp's trailing gap 36.8 s; the SA 12 s old at the dump that followed the SA wait and a 10 s sample),
while **fed-1b's takes 1.4 s** in the other direction. The XFRM interface counted 6 transmit errors: replies sent before an SA existed.
tests/rig/fed_pair.py now dumps the journal of charon, keepalived, the notify chain and dmz-vpn on both nodes for the takeback.

## Related decisions

Q-VPN-2, Q-VPN-5.
