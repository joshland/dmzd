# report-111: the standby of a shared-WAN pair cannot reach the internet: the sync puts the active node's NAT entry of the standby's own traffic into the standby's kernel table

- **Status:** fixed in 2.1.55 (the active node no longer sends entries of the peer's own LAN address); rig proof pending: `N10.standby-internet*` on rig-sa
- **Found:** 2026-12-07, field unit dmzd-1 (the BACKUP of a shared-WAN pair) on 2.1.48: `ping 4.2.2.2` from the standby gets no answer; "this regression has happened in the last 4 releases" (owner)
- **Area:** conntrackd configuration (`internal/render/conntrackd.go`), the standby's route through the active node (R-SW-35)
- **Requirements:** R-HA-12 (the conntrackd address filter), R-SW-35 (the standby's own traffic through the active node), Q-HA-47 1B (no external cache)
- **Severity:** high for a unit that needs its standby's own traffic (NTP, updates, DNS, the operator's own `ping`): none of it works on a shared-WAN standby

## What happens

`ip route get 4.2.2.2` on the standby says `via 10.76.2.5 dev lan0 src 10.76.2.7`, the neighbour of the VIP is REACHABLE, and the routes and rules are those of R-SW-35 and R-SW-48.
`tcpdump -ni lan0 icmp and host 4.2.2.2` on the standby shows the echo requests leaving with source **50.39.184.114**, the shared WAN address, not 10.76.2.7:

    10:24:48.453481 IP 50.39.184.114 > 4.2.2.2: ICMP echo request, id 21489, seq 26, length 64

The nftables NAT rule is `oifname "wan0" ip saddr @lan_nets masquerade`, so nothing in the ruleset does this on `lan0`. A conntrack entry does: an entry carries its translation and
rewrites every later original-direction packet of the flow wherever it leaves.

## The mechanism

1. The standby's own packet goes via the VIP to the active node, which forwards it and masquerades it: an entry `10.76.2.7 -> 4.2.2.2` with the reply addressed to the WAN address.
2. conntrackd on the active node sends the entry to the standby. Its `Filter From Userspace` / `Address Ignore` holds the addresses the active node owns (R-HA-12), not its peer's own LAN address.
3. Since 2.1.43 (Q-HA-47 1B, `DisableExternalCache on`) the standby writes the entry into its kernel table at once; before it sat in the external cache and was committed only at a takeover.
4. The standby's next packet of that flow (the next echo, a TCP retry, an NTP or DNS flow reusing its port) matches the entry and is translated on the standby to the WAN address. The active node receives a
   packet from its own WAN address on its LAN and drops it.

The owner's condition for Q-HA-47 was that the change must not create "the failed NAT problem that we had with shared-ha passive node"; the V21/V22 bed and the rig-sa check named there do not cover the
standby's own traffic (the spec said so: R-SW-35's gap, "not yet shown: the standby's own traffic reaching the internet through the active node").

## Expected

The standby's own packets reach the internet through the active node with their own source address, every packet of a flow.

## Reproduction

A shared-WAN pair on 2.1.43 or later, from the BACKUP: `ping 4.2.2.2` (all packets lost after the first, or all), `conntrack -L -o extended | grep "src=<own LAN address> "` shows an entry with a reply to the WAN address.
Rig-sa, phase N block N10 (`N10.standby-internet*`, new): the probe is bound to the node's LAN address with a temporary rule to table 2000, because the rig's main table holds the rig's own management default.

## Where in the code

`ctConfText` in `internal/render/conntrackd.go`: the ignore set held the node's own addresses, the VIP and the HA link, not `ha.peer_lan`.

## Fix and test

Each node ignores its peer's own LAN address too (`ha.peer_lan`, from `ha.shared.peer_lan` or the v2 key), so neither node sends an entry of the other's own traffic. Without `peer_lan` (a static-VIP pair has a WAN on
both nodes and no standby route) nothing changes.

- `TestConntrackd_RHA12_PeerOwnLanAddressIgnored` (fails on 2.1.54); goldens: `etc__conntrackd__conntrackd.conf` of `gateway-ha-shared-wan`, `-lab`, `-secondary` and `gateway-ipsec-shared-wan`, one line each.
- Rig: `N10.standby-internet-route`, `-ping` (one flow, every packet answered), `-tcp`, `N10.standby-no-natted-own-entry` (the standby's table holds
  no NATed entry of its own address) and `N10.standby-internet-evidence.lan-wan-src` (an evidence window, Q-DIAG-2: no packet leaves the LAN NIC with the shared WAN address as source, and the
  control, the node's own packets to the target, was seen; tests/rig/evidence.py); judges tested in `tests/test_rig_suite.py` (`test_standby_internet_judges_report111`, `test_evidence_judges_QDIAG2`).
- Not covered: entries the standby already holds when it gets the fix are not removed by the apply; they end with their own timeouts (a UDP or ICMP flow within a minute or two, an idle TCP flow much later), or at once with `conntrack -D -s <the node's LAN address>` on the standby. The report was not tested for this.

## Related decisions

Q-HA-47 (1B), Q-HA-44, Q-HA-4.
