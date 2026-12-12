# INV-8: HTTP through the vip-ha pair loses about 0.7 % of new connections with no failover

- **Status:** open
- **First seen:** rig-1 runs 1662 (2.1.87, phase S, stress vip, 15 min, no failovers) and 1663 (2.1.87, 25 min, applies on)
- **Promote to:** a bug report if a node counter shows the pair dropping the connections (conntrack `invalid`, `insert_failed`, softnet or NIC drops)

cli1's HTTP load (about 110 to 200 new TCP connections a second, through the LAN VIP and the WAN to cliw's stress server, backlog 4096) failed
0.80 % (1662: 789 of 98384) and 0.66 % (1663: 1169 of 176902) against the check's 0.1 % when no failovers run. UDP to the same host lost 0.04 %.
The 0.5 s HTTP probe saw 37 single lost probes in 15 minutes (each reported as a 2.5 s outage: its 2 s timeout plus the interval), spread over
the whole run; the 60-minute torture runs 1652 and 1655 saw 33 and 21 in an hour. Neither node changed VRRP state (S.ha-flaps 0), memory and
daemons were flat, and the only `dmz-drop` lines were late ACKs on the rig's management network (10.77.5.0/24), not on the client path.

The forward chain drops `ct state invalid` without a counter, so a connection conntrack refuses leaves no line. TCP-only loss with no log
fits that, but is not shown.

## Next

- Phase S now records the kernel counters that rose on each node during the run (`S.kernel-drops`, information only: `conntrack -S`, softnet
  drops and squeezes, each interface's drops). The next S run says whether the pair drops the connections and where.
- If `invalid` rises with the load: find which state (port reuse against TIME_WAIT entries at about 200 connections a second is the first
  suspect) and whether a forward-chain counter on `ct state invalid` belongs in the product.
