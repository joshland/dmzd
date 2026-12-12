# report-55: N7 on the single rig: a SNAT `to` flow's replies are not translated back (the "N7 snat flake")

- **Status:** closed 2026-12-12: the rig harness (a stale ARP entry at the far end), not dmzd; the product question it raises is Q-NET-10
- **Found:** listed in NEXT-RELEASE section 4 as "the N7 snat flake on cli2/hostc (unexplained)"; seen again 2026-11-25 in rig run 789 (1.40.92):
  `N.N7.snat-to` and `N.N7.static-port.flow` FAIL on cli2; the same checks PASS on the vip-ha pair (cli1) in the same run
- **Area:** firewall, NAT
- **Requirements:** R-NAT-2, R-NAT-3
- **Severity:** unknown until reproduced: a pinned SNAT to a secondary WAN address may not carry replies on a single box

## What happens (from the run's diagnostics)

Diagnostics are in Loki (the rig's addresses stay out of this public file):
`python3 tools/loki.py '{rig="dmz", syslog_identifier="rig-diag"} |~ "N7.snat"' --start 2026-11-25T05:35:00Z --end 2026-11-25T05:37:30Z`

1. The LAN client's SYN leaves the single box translated to the secondary WAN address the SNAT rule names (`to`), as R-NAT-2 asks.
2. The far end receives it and answers with SYN-ACK to that address, at the single box's WAN MAC (its neighbour entry is right).
3. The LAN client never receives the SYN-ACK (only its own SYN retries in its capture).
4. On the single box the conntrack entry has the right reply tuple but is in state CLOSE (TCP) and [UNREPLIED] (the UDP static-port flow).

So the reply reaches the box and is not translated back to the client. A CLOSE entry suggests the reply was delivered locally to the secondary address and
answered with a reset, i.e. conntrack did not match it; why is not known. No notrack rule exists in the ruleset; the antispoof chain (prerouting, priority raw)
does not touch the WAN.

## Reproduction

Phase N on rig-2: `python3 -u tests/rig/ci_run.py dispatch rig-suite.yml --suite "phases: N; he: off"`. Intermittent in earlier runs, failed in 789.

## Next step

Capture on the single box's WAN and LAN during N7 (`tcpdump -ni any host <far end>`), `conntrack -E` for the flow, the nft counters of the input chain's
`ct state invalid drop` and of `drop_log`; compare the rendered `postrouting`/`prerouting` of the single and the pair. Then a netns test of a SNAT to a
secondary WAN address (tier 2) if the ruleset is the cause.

## Related decisions

Q-FW-10.

## Sighting 2026-12-01

Run 1047 (2.0.48, `22daf590`, phase N on rig-1 and rig-2): N7.snat-to and N7.static-port.flow failed on cli2 (hostc); the other 130 jobs passed. Same signature as before (cliw sees `None`, the flow times out). Still unexplained; the plan of diagnostics above stands.

Run 1435 (2.1.67, `fb1e7272`, phase N on rig-2, 2026-12-09): the same two checks failed on cli2, the same signature. The private diagnostics (Loki, `[N7.snat.cliw]`) show cliw answering the SYN from 10.77.5.166 with a SYN-ACK to hostc's WAN MAC (bc:..:f8:55, the MAC of .167 too), five times; cli2 never sees the answer, and hostc finally answers with a RST from 10.77.5.166. So the reply reaches hostc and is not translated back to the client: hostc takes it as its own. Still open.

## Cause (2026-12-12, runs 1627 and 1637, 2.1.83 and 2.1.85)

Not dmzd. The secondary WAN address of the single node is the rig's `SPARES[0]`, which earlier phases put on another node (phase A; phase C K6 adds
it to hosta's WAN). cliw kept that node's MAC for it. In cliw's capture (Loki `[N7.snat.cliw]`) the SYN-ACKs leave at once with no ARP; at
+5 s the kernel sends three unicast ARP probes to the cached MAC, none answered; at +10 s a broadcast ARP is answered by hostc, the next SYN-ACK
reaches hostc, is translated back and the client, which gave up at +5 s, answers it with a RST that hostc NATs to the secondary address. That RST
is the "hostc answers with a RST" of the earlier sightings, and the CLOSE state of the entry. hostc translated every reply it received; the pair
passes because its address is the VIP, which keepalived announces.

Fix: phase N's N7 on cliw clears its neighbour entry for `SPARES[0]` first (tests/rig/suite_n.py `n7_snat`). The product question, whether dmzd
should announce a static WAN address with gratuitous ARP when it adds one (a real ISP router cannot be cleared by the harness, and the OPNsense
cutover moves addresses), is [Q-NET-10](../docs/decision/Q-NET-10.md).
