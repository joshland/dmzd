# report-127: after a takeback the IPsec tunnel seemed to stop answering (a harness artefact)

**Status:** closed 2026-12-11, not a product defect: the rig harness tore the pair down while the site still pinged (run 1591, proven by run 1594: the longest outage through the tunnel 3.0 s; run 1588's first reading, the client's address, was wrong)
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

## Run 1588: the cause

fed-1a's journal: it holds the VIPs, charon starts, initiates and has the IKE and child SA in 13 ms (21:47:36.504 to .517). fed-isp's SA,
established at that moment: `in c9db85b2, 147 packets, 59s ago`: the replies came for about 30 s and then stopped. What stopped them is the
client: fed-cli's own probe (110 s) ends before fed-isp's, and its `finally` removes its test address 192.168.93.50, the address fed-isp
pings. Every run's "trailing gap" was that, and run 1582's counters too. The tunnel follows the takeback in milliseconds.

Fix (harness): with the ipsec feature fed-cli keeps its address 45 s longer, past the site's probe. R-IPSEC-15 holds.

## Run 1591: the real cause

With the address kept (fed-cli removed it at 07:11:36, after the site's probe ended at 07:10:44) the trailing gap was still there (31.6 s,
from 07:10:13). The finish jobs of fed-1a and fed-1b need only the firewalls' failover jobs: they started at 07:09:37 and tore the pair down
(dmzd's configuration, charon) from about 07:10:00, while the site still pinged. The fix of run 1588 was right that the gap is the
harness's, wrong about which step: the finish jobs now also need failover-cli and failover-isp. fed-cli's longer hold of its address stays
(harmless). R-IPSEC-15 holds: fed-1a's SA is up 13 ms after it takes the VIPs, and the XFRM interface counts both ways after it.

Run 1594, with the finish jobs waiting: the site's probe 534 of 550 through the failover and the takeback, the longest outage through the
tunnel 3.0 s, no trailing gap.

## Related decisions

Q-VPN-2, Q-VPN-5.
