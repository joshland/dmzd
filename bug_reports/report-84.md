# report-84: on a shared-WAN pair a long-lived outbound flow can leave the WAN without NAT, for good

- **Status:** fixed (R-NAT-8, R-NAT-9, R-NAT-10, AL-NAT-1; the window is the standby-route loop of Q-HA-44, fixed in 2.1.7). Rig proof on 2.1.15: phase I1 passed on rig-1 (run 1257) and on the shared-WAN pair rig-sa (run 1259), a UDP keepalive through a failover and a takeback with no entry without NAT. Open: the field confirmation, and report-99 (the heal deletes tunnel flows at a takeover)
- **Found:** 2026-11-30, the field pair (shared-WAN HA, converted with `ha convert`), on 2.0.38; the owner's report
- **Area:** NAT (`internal/render/firewall.go`, the `nat` chain), HA pivots (the guard, the notify script, conntrackd), self-test and doctor
- **Requirements:** R-NAT-3 (the masquerade rule `oifname "<wan>" ip saddr @lan_nets masquerade`), R-SW (the pivot), R-HA-9 (the notify's conntrackd steps); new: R-NAT-8, R-NAT-9, R-NAT-10
- **Severity:** high. A persistent UDP flow (WireGuard keepalive, IPsec NAT-T, VoIP) is black-holed with no end, and every check is green.

## What happens

A LAN host's WireGuard tunnel (fixed source port, a packet every few seconds) to an internet peer sends but never receives. On the active node
the conntrack entry has no NAT binding: `udp ... src=<lan host> dst=<peer> sport=P dport=P [UNREPLIED] src=<peer> dst=<lan host> ...`.
tcpdump shows the packet leaving `lan0`, `wan0` and the physical parent `wan0p` with the private source; the ISP drops it. The route is
correct (`via <wan gw> dev wan0`). New short flows on the same node are NATed. Netfilter decides NAT once, on a flow's first packet, and the
host's packets keep the entry's UDP timeout refreshed, so the entry never expires and is never re-evaluated. Deleting it
(`conntrack -D -p udp --dport P`) is the workaround (to be confirmed in the field). `dmzctl test` passes `nat.loaded`; the doctor reports
nothing.

## Windows that can create an entry without NAT

None is confirmed. In order of likelihood from what dmzd does:

1. **A conntrackd commit at a pivot.** The standby's own conntrack entries (it forwards a flow itself, for example a LAN host whose route
   names that node's own address, such as a BGP next hop; R-SW-35 sends the standby's traffic on to the active node over the LAN) have no NAT
   on the standby, because only `oifname "wan0"` is masqueraded and the standby has no `wan0`. conntrackd replicates them to the peer's
   external cache, and the notify script's MASTER step commits the external cache into the kernel (`conntrackd -c`). The flow's next packet
   then matches the committed entry, without NAT, and leaves the new holder's `wan0` with the private source.
2. **No ruleset at boot.** `ip_forward` is set by sysctl at boot; `nftables.service` loads the hold, then the real ruleset (R-FW-7). The field
   node showed `nftables.service` **inactive**, while the table was loaded (dmzd loads it with `nft -f /etc/nftables.conf` at each apply). If
   the unit did not run at boot, the node forwarded with no `inet dmz` table at all, and every flow created then has no NAT (and no filter).
3. **A route out of another interface during a pivot**, before `wan0` exists or has its lease (1.7 s on the field pair): only a packet that
   leaves through an interface the masquerade rule does not match is confirmed without NAT. A masquerade on `wan0` without an address drops
   the packet instead.

## Field evidence, 2026-11-30 11:56 (local)

- Active node (dmzd-0): the kernel entry has no NAT (`[UNREPLIED] src=<peer> dst=<lan host>`, timeout 29 s, refreshed by the host); conntrackd's
  **internal** cache holds the same entry, `active since 3967s`, i.e. since about 10:50, the takeback of 10:49.
- Standby (dmzd-1): no kernel entry; conntrackd's **external** cache holds the flow, `active since 3980s`.
- The owner: the tunnel has not worked since the HA migration (2026-11-29); other services work.

So the entry has crossed at least the failover of 10:43 and the takeback of 10:49 without ever getting NAT, while short flows created after each
move are NATed. That fits window 1 as the way it **survives**: at each MASTER step the new active node commits the external cache
(`conntrackd -c`), which carries the flow as it was, without a NAT binding, and the host's keepalive keeps it alive on both nodes. Where it was
first created without NAT (the conversion, a boot, a pivot) is still open, but it no longer matters for the fix: once such an entry exists,
replication keeps it across every move.

Workaround to try: delete it on the active node (`conntrack -D -p udp --dport <port>`); conntrackd sends the destroy to the standby's external
cache; the next packet creates a fresh, NATed entry. Check with `tcpdump -ni wan0 udp port <port>` (the source must be the WAN address).

## Expected

A flow from a LAN network never leaves the WAN with a private source address, and a flow that was created without NAT is replaced, not
kept, once NAT applies to it.

## Evidence wanted (field)

On both nodes, while the flow is broken: `conntrack -L -p udp --dport P -o extended`, `conntrackd -C /etc/conntrackd/conntrackd.conf -i | grep P`
(internal cache) and `-e | grep P` (external cache): an entry without NAT in the active node's external cache, or the standby's internal
cache, points at window 1. On the LAN host: `ip route get <peer>` (which next hop: the VIP or a node's own address). On the active node:
`systemctl status nftables`, `systemctl is-enabled nftables`, `journalctl -b -u nftables` (window 2). The guard and notify lines around the
last pivot: `journalctl -t dmz-ha -t dmz-ha-guard --since -2h`.

## Fix and test

Built on the branch (owner's direction, 2026-11-30), independent of how the first entry without NAT was created:

- **Never leak (R-NAT-8).** Wherever the `lan -> wan` NAT rule is rendered, the main ruleset has the named counter `nat_leak` and the chain
  `nat_guard` (`type filter hook postrouting priority srcnat + 10`) with `oifname "<wan>" ip saddr @lan_nets counter name nat_leak drop`: the NAT
  core has rewritten the source by then, so a packet that still has a `lan_nets` source belongs to an entry without NAT and is dropped. Exactly the
  networks the masquerade rule covers; nothing on a box without a zone allowed to the WAN. Not in the hold: it forwards nothing (no forwarded flow is
  confirmed while it is in force), has no NAT, and R-FW-5 allows two chains and no counter. A rise of the counter raises **AL-NAT-1** (critical).
- **Self-heal (R-NAT-9).** `internal/natleak`, run as `dmzctl conn nat-heal`: from `conntrack -L -o extended` it selects the IPv4 entries whose
  original source is in `lan_nets`, whose original destination is not, whose reply destination equals the original source (no SNAT) and whose reply
  source equals the original destination (no DNAT), and whose destination `ip -j route get` sends out of the WAN device (a standby without the WAN, a
  VPN peer, a network behind a LAN router are never selected); it deletes each with `conntrack -D [-p P] -s SRC -d DST -q SRC [--sport --dport]`
  (`-q`: the kernel deletes only an entry still without SNAT), at most 256 a run, and logs one `dmz-nat` journal line. It runs after `conntrackd -c`
  in notify.sh's MASTER step (every HA pair), in the shared WAN's dhcpcd hook on every lease event, after every `reload nftables` of an apply, and in
  the daemon at its start and whenever `nat_leak` rose (at most every 10 s). conntrackd cannot be told not to replicate such entries: its `Filter`
  matches addresses, protocols and states, never "has no NAT".
- **See it (R-NAT-10).** `dmzctl test nat.loaded` fails while such an entry exists (naming the flows) and reports the counter; `dmzctl doctor`
  reports `nat.leak` (a defect with the flows, or a warning when only the counter shows that the heal ran).
- **Workaround until installed:** docs/admin/FIELD-OPERATIONS.md section 14 (`conntrack -D -p udp -s <host> -q <host> --dport <port>` on the active
  node, again after each move).

Tests: TestNatGuard_RNAT8_AfterSrcnatOnlyWhereTheLanIsTranslated, TestNatGuard_RNAT8_NotInTheHold, TestNATLeak_RNAT8_RaisesWhenTheCounterRises; the
selection and the deletes against sample `conntrack -L -o extended` tables: TestSelect_RNAT9_OnlyUnNATedEntriesThatLeaveTheWAN,
TestSelect_RNAT9_StandbyWithoutAWANDeletesNothing, TestHeal_RNAT9_DeletesByTupleOnlyWithoutSNAT, TestHeal_RNAT9_Bounded, TestHeal_RNAT9_UnreadableTable,
TestWatch_RNAT9_HealsAtStartAndWhenTheCounterRises, TestNatHeal_RNAT9_TheDaemonHealsWhenTheCounterRises, TestNotify_RNAT9_MasterHealsRightAfterTheCommit,
TestHook_RNAT9_HealsOnceTheSharedWANHasItsLease; TestNatLoaded_RNAT10_LooksAtTheLiveTable, TestDiagnose_RNAT10_EntriesWithoutNATAreADefect. The packet
proof: TestNetns_RNAT8_RNAT9_AnEntryWithoutNATNeverLeavesAndIsHealed loads the rendered standalone ruleset, injects an entry without NAT with
`conntrack -I`, and shows that its packets are dropped and counted (the server never sees the private source), a new flow is masqueraded, the heal
deletes exactly that entry and the next packet is masqueraded; with `nat_guard` deleted the injected entry leaks (the control). Bed: tests/vm V22
(a VIP pair, a UDP keepalive, an injected entry healed by the daemon, then replicated to the standby's external cache, committed at a failover and a takeback and healed by the MASTER step): 18 of 18 passed on 2026-11-30; the ISP never saw the private source.
Goldens: GOLDEN-CHANGES and DEVIATIONS rows of this change (27 files: every main ruleset, the six notify.sh, the three dhcpcd hooks).

Still open: the boot item below (why `nftables.service` was inactive on the field node) and where the first entry came from.

## Fix and test (proposed, as written when found)

- **Never leak:** a chain at postrouting after srcnat (priority > 100) that counts and drops `oifname "<wan>" ip saddr @lan_nets` (a packet
  that still has a LAN source after NAT), in the main ruleset and the hold; a named counter feeds a metric and a critical alert, as the
  DHCP-to-VIP alert does. Never on a node with `masquerade` turned off by the user (to settle in the spec).
- **Self-heal:** after the MASTER step (commit), after the guard brings up `wan0` with its lease, after a WAN address change and after a
  ruleset load, delete the conntrack entries that egress the WAN from a LAN source without a source NAT binding (orig src in `lan_nets`,
  reply dst equal to the orig src, orig dst not local).
- **See it:** `dmzctl test` and the doctor check the conntrack table for such entries, not only that a masquerade rule exists.
- **Boot:** find why `nftables.service` was inactive on the field node, and whether forwarding can happen before the hold is loaded.
- A bed scenario: a LAN host with a UDP keepalive flow through a shared-WAN pair, failover and takeback (and a flow forwarded by the
  standby), the flow is NATed after each move.

## Related findings in the owner's report

- `dmz_ha_path_damped` contradicts itself: report-85.
- `systemd-networkd-wait-online` 120 s at boot, an unused NIC suspected: INV-1.
- `dmz-he-update.timer` not enabled after the conversion: by design under HA (the notify script starts it on MASTER, R-HA-9 / R-V6-*); to
  check that it runs on the active node.
- `radvd` not running with `lan.ipv6.ra: true`: under HA radvd is not enabled and the notify script starts it on MASTER (R-V6-11); if it is not
  running on the active node, that is a defect to report with `journalctl -t dmz-ha | grep -i radvd`.
- BGP sessions after the conversion: report-76, fixed in 2.0.33 for `ha convert` and `ha add` (R-CLI-83).
- `ha convert` left `admin.peer` unset: `dmzctl ha peer setup` (2.0.36) links an existing pair; whether `ha convert` should call it is open.
- A stale port-forward target carried to both nodes: the sync did its job; a doctor check that a forward's target answers ARP would have
  shown it.

## Related decisions

None.

## Addendum 2026-12-04: the window that creates the entry (Q-HA-44)

The status line said the window that first creates the entry was not identified. It is, on a shared-WAN pair: at a takeover the standby default route of R-SW-35 (`default via <VIP> dev lan0 metric 2000`) forwards the client packets the old master had queued between the two nodes. They pass each other until the TTL runs out (failover8: 15 packets per TTL value, 62 down to 1, both directions, about 3 ms), leave through `lan0` and so get no NAT, and both nodes confirm an entry without NAT. The decision is [Q-HA-44](../docs/decision/Q-HA-44.md): the route serves only the node's own traffic, plus a silent transit drop. The same symptom is in the rig logs of a VIP-HA pair (no standby route), so the loop is not the only source; R-NAT-8, R-NAT-9 and the heal stay.
