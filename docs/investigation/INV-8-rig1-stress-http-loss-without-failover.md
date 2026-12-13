# INV-8: HTTP through the vip-ha pair loses about 0.7 % of new connections with no failover

- **Status:** promoted to report-136 (2026-12-12): [report-136](../../bug_reports/report-136.md) (conntrackd without an external cache echoes flows back; Q-HA-59)
- **First seen:** rig-1 runs 1662 (2.1.87, phase S, stress vip, 15 min, no failovers) and 1663 (2.1.87, 25 min, applies on)
- **Promote to:** a bug report if a node counter shows the pair dropping the connections (conntrack `invalid`, `insert_failed`, softnet or NIC drops)

cli1's HTTP load (about 110 to 200 new TCP connections a second, through the LAN VIP and the WAN to cliw's stress server, backlog 4096) failed
0.80 % (1662: 789 of 98384) and 0.66 % (1663: 1169 of 176902) against the check's 0.1 % when no failovers run. UDP to the same host lost 0.04 %.
The 0.5 s HTTP probe saw 37 single lost probes in 15 minutes (each reported as a 2.5 s outage: its 2 s timeout plus the interval), spread over
the whole run; the 60-minute torture runs 1652 and 1655 saw 33 and 21 in an hour. Neither node changed VRRP state (S.ha-flaps 0), memory and
daemons were flat, and the only `dmz-drop` lines were late ACKs on the rig's management network (10.77.5.0/24), not on the client path.

The forward chain drops `ct state invalid` without a counter, so a connection conntrack refuses leaves no line. TCP-only loss with no log
fits that, but is not shown.

## Run 1669 (2.1.89, 25 min, applies on)

HTTP lost 0.73 % (1248 of 169882) again. The node counters (`S.kernel-drops`): on hosta, the master, conntrack `invalid` rose by 25562 and
`insert` by 139332; on hostb, the standby, `insert` rose by 267743 and `invalid` by none; softnet and the client-path NICs dropped nothing
(`ens21`, the VLAN test NIC, 44 on both). So the master's conntrack marks packets invalid and the forward chain drops them silently: the loss is
in the pair, not the rig network.

## Run 1680 (2.1.90)

Every HTTP failure is the same kind: `timeout@4s` (1024 of 1024; no reset, refusal or early close). The client sent its SYN at 0, 1 and 3 s
and had no usable answer by its 4 s timeout: the handshake is what is lost. `invalid` on the master +20774 (about 20 per failed connection).
`nf_conntrack_log_invalid` logged nothing in runs 1672, 1677 and 1680: dmzd's `nfnetlink_log` holds the IPv4 logger, and replacing it through
`/proc/sys/net/netfilter/nf_log/2` did not take. The next run logs the invalid packets with a temporary `log` rule at the top of the forward chain.

Working hypothesis (not shown): a server socket in TIME_WAIT answers a new SYN on the same NATed tuple with a bare ACK; conntrack, in
SYN_SENT, calls that ACK invalid and the forward chain drops it, so the client retries into the same answer until it gives up.

## Runs 1686 and 1687 (2.1.90): the invalid packets, and the wide port range

The nft log rule worked. In 60 s on the master: 660 (1686) and 599 (1687) invalid packets, **every one a client's FIN|ACK** going LAN to WAN
(client ephemeral port to the server's 8081), retransmitted with the same sequence number. No SYN, SYN|ACK or data packet was invalid.
`invalid` is about 21 per failed request (20827 for 990 in 1686), the count of an orphaned FIN's retransmits.

| Run | Client ports | Requests | Failed | Loss | Invalid on the master | Inserts on the master |
|---|---|---|---|---|---|---|
| 1686 | 32768-60999 | 136194 | 990 | 0.722 % | 20827 | 111146 |
| 1687 | 1024-65535 | 164506 | 728 | 0.441 % | 12870 | 160695 |

Reading (not yet proven): `timeout@4s` is the whole request's timeout, so a failure can be a lost reply as well as a lost handshake. A failed
request's conntrack entry is gone from the master while the connection is open: the server's reply, to the WAN address and port, then matches no
NAT mapping and never reaches the client; the client gives up at 4 s and its FIN is invalid (a FIN cannot open an entry, even with `tcp_loose`).
The master inserted fewer entries than it carried connections in 1686 (a reused tuple reopens a TIME_WAIT entry instead of inserting), and the
wide range, which makes reuse rarer, cut the loss by 40 %.

Suspect: conntrackd without an external cache (Q-HA-47 1B, 2.1.43). The standby writes the master's entries into its own kernel table (hostb
inserts about 213000 per run, twice the master); if the standby's copy of an old connection expires on its own timer and conntrackd sends that
destroy back, the master deletes its live entry for the same, reused, tuple. The next run reads conntrackd's counters on both nodes (external
inject on the master) and then runs once with conntrackd stopped (`ctsync: off`).

## Runs 1690 and 1691: the cause

| Run | conntrackd | Requests | Failed |
|---|---|---|---|
| 1690 | on (1B) | 124989 | 1103 (0.875 %) |
| 1691 | stopped on both nodes | 240008 | 0 |

In 1690 the active node's conntrackd injected 110243 creates, 221065 updates and 5350 destroys from the standby while it inserted 110253 entries
itself: the standby echoes every flow back. **Closed: became [report-136](../../bug_reports/report-136.md)**, the fix waits for
[Q-HA-59](../decision/Q-HA-59.md).

## Next (superseded by report-136)

- Phase S now records the kernel counters that rose on each node during the run (`S.kernel-drops`, information only: `conntrack -S`, softnet
  drops and squeezes, each interface's drops). The next S run says whether the pair drops the connections and where.
- Phase S now has the kernel log the packets conntrack calls invalid for 60 s mid-run on the master (`nf_conntrack_log_invalid`), a sample to
  Loki (`[S.invalid.<node>]`): which flags and states.
- If `invalid` rises with the load: find which state (port reuse against TIME_WAIT entries at about 200 connections a second is the first
  suspect) and whether a forward-chain counter on `ct state invalid` belongs in the product.
