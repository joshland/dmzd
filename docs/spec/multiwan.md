# Multi-WAN: uplinks, health checks, tiers (area MWAN)

Decided by [Q-RT-3](../decision/Q-RT-3.md) (owner, 2026-12-18: "you can proceed with multi-wan"): single-node first, proved on the local KVM bed with two
WANs ([tests/vm](../../tests/vm/README.md)), then one rig-sa block, before any field use. Policy routing by rule (a rule that names a gateway) waits for
[Q-FW-21](../decision/Q-FW-21.md); HA multi-WAN is a later decision.

**The design in one paragraph.** `wan` stays what it is; `uplinks:` adds more WANs beside it. Every member (the WAN and each uplink) has a routing table
and a packet mark of its own. networkd owns every route and every policy rule (it removes foreign ones: `ManageForeignRoutes=` and
`ManageForeignRoutingPolicyRules=` default to yes), so dmzd never adds a route at runtime. A connection is pinned to one member by its conntrack mark: a
connection that arrives on a member keeps that member (replies leave where the request came in), and a new outbound connection takes the mark the
selector chooses. The selector is dmzd: an in-process ICMP check per member, a state per member, and the lowest tier with a member up wins. Changing the
choice rewrites one nftables chain in one transaction; nothing else moves. A document without `uplinks` renders byte for byte as before.

## 1. Configuration

**R-MWAN-1** (built, gap; TestUplinks_RMWAN1_Validation, TestUplinks_RMWAN1_RefusedWithBirdAndV1, TestUplinks_RMWAN1_Accepted, TestMembers_RMWAN1_OrderTiersAndChecks, TestSchemaV2_RMWAN1_Uplinks, bed `tests/vm/flow.py V30`; gap: one node only (HA with uplinks is refused); not yet run on a rig (R-MWAN-9)) **`uplinks` (schema 2, node.yml).** A list of further WANs, each a mapping with the closed key set: `name` (IFNAME, not RESERVED,
unique among every interface name of the document; required), `match` or `link` (as for `wan`, [config.md](config.md); exactly one), `address` (`dhcp` or a
CIDR4, required), `gateway` (IP4 inside the address's network; required with a static address, refused with `dhcp`), `tier` (integer 1-9, default 2),
`check` (R-MWAN-2), `dhcp_servers` (as `wan.dhcp_servers`). `wan` takes `tier` (default 1) and `check` too, only in a document with `uplinks`. Validation
shall refuse, naming Q-RT-3: `uplinks` in a schema 1 document; with `ha`; with `wan.mode: bird`; with `performance.flowtable: true` (offloaded flows skip the
marks); an empty list; an uplink address that overlaps the WAN's, another uplink's, a zone's, a route's or the HA link's network; more than 15 members.
`uplinks` belongs to node.yml (R-CFG-58: what is true of this node).

**R-MWAN-2** (built; TestDecodeCheck_RMWAN2, TestSelector_RMWAN7_FailoverAndBack, bed `tests/vm/flow.py V30`) **`check`.** Keys: `targets` (1 to 8 of the classes and addresses of `wan.monitor`, R-ALERT-14: `gateway`, `dhcp_dns`, `public`, an
IPv4 address; default `[gateway]`), `interval` (duration 200ms-60s, default `1s`), `down_after` (duration, at least two intervals, default `5s`),
`up_after` (duration, at least `down_after`, default `30s`). `wan.monitor` (the alert-only pinger) is unchanged and independent.

## 2. What is rendered

Member index `i`: the WAN is 0, the uplinks 1 to n in file order. Table `200+i`, mark `0x100+i` (decimal in the networkd files, `256+i`; hex in nftables).

**R-MWAN-3** (built, gap; TestNetwork_RMWAN3_TablesAndRules, TestNetwork_RMWAN3_DHCPWanTakesItsTable, TestExtras_RMWAN3_UplinkNICIsNamed, TestNumbering_RMWAN3, TestNetns_RMWAN5_PickInboundAndOwnAddress (the WAN's table emptied), bed `tests/vm/flow.py V30` (a real networkd: the tables, the rules kept through the WAN's carrier loss); gap: an uplink is not in the NIC tuning list of R-NET-10) **networkd.** With `uplinks`:
- The WAN's `10-dmz-wan.network` renders its default route into table 200: static `[Route]` `Gateway=<g>` `Table=200` in place of `Gateway=` in
  `[Network]`; DHCP `[DHCPv4]` `RouteTable=200`. Everything else in the file is unchanged (R-NET-3).
- Each uplink gets `10-dmz-uplink-<name>.link` (a `match`) and `10-dmz-uplink-<name>.network`: `[Match] Name=<name>`; `[Network]` `Address=<a>` or
  `DHCP=ipv4`, `LinkLocalAddressing=no`, `IPv6AcceptRA=no`, then the LLDP lines as for the WAN (R-LINK-14), `IgnoreCarrierLoss=yes` and the lines of a
  carrying link; static `[Route]` `Gateway=<g>` `Table=<200+i>`; DHCP `[DHCPv4]`
  `RouteTable=<200+i>` `UseDNS=no` `UseNTP=no` `UseHostname=no`; `[Link]` `RequiredForOnline=no` (a backup uplink that is down must not hold the boot).
- Policy rules, each `[RoutingPolicyRule]` in the file of its member, after its `[Route]`: in the WAN's file first `Table=main` `SuppressPrefixLength=0`
  `Priority=100` (every non-default route of the main table, zones, routes, BIRD, the VPN hosts, wins first); in each member's file `FirewallMark=<256+i>`
  `Table=<200+i>` `Priority=<1000+i>`; last in each member's file `Table=<200+i>` `Priority=<32000+i>`: an unmarked packet's first lookup takes the WAN's table, also before dmzd runs, and
  falls through to the next member's when that table is empty (a DHCP lease that ended), so the box's own connection still gets a route and a source
  address; `mwan_out` then routes it by the pick (R-MWAN-5).
- Every member's `[Network]`, the WAN's included, gets `IgnoreCarrierLoss=yes` (after the LLDP lines): networkd removes a link's rules with its carrier
  otherwise, and the WAN's carrier loss would take the rule at priority 100 with it, so every marked packet, the replies to the LAN and to the box
  included, would follow the uplink's table (found on the bed, V30). The selector reads the carrier itself (R-MWAN-6).
- An uplink's NIC is in the apply's link list after the LAN zones (named, renamed, never given the unused-NIC file of R-NET-13).
- The main table then has no IPv4 default route. IPv6 is the WAN's alone (`wan.ipv6`, unchanged); uplinks have no IPv6 in this stage.

**R-MWAN-4** (built; TestSysctl_RMWAN4_LooseOnEveryMember, bed `tests/vm/flow.py V30`) **sysctl.** With `uplinks`, per member `<d>`: `net.ipv4.conf.<d>.rp_filter = 2` (a reply to a connection pinned to another member is
not a spoof), and `net.ipv4.conf.all.src_valid_mark = 1`.

**R-MWAN-5** (built, gap; TestFirewall_RMWAN5_WanSideAndChains, TestNetns_RMWAN5_PickInboundAndOwnAddress (a real kernel: two ISPs, the pick moved, inbound and own-address marks, the box's unbound connection pinned and then following the pick, a control), bed `tests/vm/flow.py V30` (a LAN client's and the box's own connections on the picked member, after a carrier loss and a silent WAN); TestFirewall_RMWAN5_UplinkAddressRules (`snat[].wan_ip`, `port_forwards[].wan_ip` and `firewall.nat` `address` on an uplink's address, on that uplink); gap: `publish[].wan_ip` on an uplink uses the same lookup but has no test; the hash pick of R-MWAN-7 has not been loaded by a kernel yet (the netns tier skips it where `nft_hash` cannot be loaded)) **nftables.** With `uplinks`, the table `inet dmz` gains:
- the **wan group** (firewall.md) holds every member, so every rule written for the WAN side (input from the WAN, R-FW-42 metering, `lan -> wan`, the
  masquerade, the port forwards, R-FW-28, R-FW-45) covers every uplink. `snat[].wan_ip`, `port_forwards[].wan_ip`, `firewall.nat` `address` and `publish[].wan_ip` may name an
  uplink's static address; that rule then names that uplink's interface. A DHCP uplink gets the WAN's DHCP-client input rule on its own interface.
- chain `mwan_pre` `type filter hook prerouting priority mangle; policy accept;`: per member `iifname "<d>" ct state new ct mark set <mark>` (comment
  `uplink <d>: inbound stays`), then `ct state new ct mark 0 meta nfproto ipv4 jump mwan_pick`, then `meta mark set ct mark`.
- chain `mwan_out` `type route hook output priority mangle; policy accept;`: `ct state new meta mark != 0 ct mark set meta mark` (a socket's own mark,
  the checks of R-MWAN-6, wins), `ct state new ip protocol 41 ct mark set 0x100` when a 6in4 tunnel exists (the tunnel's local address is the WAN's), per
  `ct state new ct mark 0 jump mwan_own`, `ct state new ct mark 0 meta nfproto ipv4 jump mwan_pick`, `meta mark set ct mark`.
- chain `mwan_own` (regular): per member with a static address `ct state new ip saddr <address> ct mark set <mark>` (comment `<d>: its own address
  leaves by it`): a socket bound to it leaves by it. As rendered it holds every static member; the selector keeps only the members that count as up
  (R-MWAN-7), because the first route lookup gives an unbound socket of the box the WAN's address, and the WAN's pin would keep the box's own
  connections (DNS forwarding, NTP, updates) on a WAN that is down.
- in the nat `postrouting` chain, after the LAN masquerade: `oifname <wan group> fib saddr type local fib saddr . oif type != local counter masquerade`
  (comment `the box's own connection leaves by another member: its address`): a connection of the box whose source is not an address of the member it
  leaves by takes that member's address. A DHCP member's address has no pin: a socket bound to it follows the pick like an unbound one.
- chain `mwan_pick` (regular): exactly one rule, the selector's choice (R-MWAN-7). As rendered it is the boot choice, R-MWAN-7's choice with every member
  up (the lowest tier): `ct mark set 0x100` (comment `uplink pick: wan0 (rendered)`) when the WAN is alone in tier 1.
- the per-member rule of `mwan_pre` has the comment `<d>: inbound stays on it`. The chains come last in the table, after every other chain, in the order
  `mwan_pre`, `mwan_out`, `mwan_own`, `mwan_pick`.

## 3. The selector

**R-MWAN-6** (built, gap; TestTracker_RMWAN6, TestSelector_RMWAN6_RouteLostIsConfiguredAgain, TestNetns_RMWAN6_ProbeAndGateway (a real kernel: the probe through a member's mark and table, the gateway read over netlink, a cut link), bed `tests/vm/flow.py V30` (down at once without carrier, down after `down_after` with carrier and no answer, up after `up_after`)) **The check.** dmzd shall, per member, send one ICMP echo per target every `interval` from an in-process socket with `SO_MARK` set to
the member's mark and `SO_BINDTODEVICE` to its interface (no started tool: [Q-HA-43](../decision/Q-HA-43.md)), and read `gateway` from the member's own
table (netlink, not `ip`). A member is `up` while any target answered within `down_after`; it goes `down` when none has for `down_after`; a `down` member
goes `up` after answers for `up_after` without a gap longer than `down_after`. A member with no carrier is `down` at once. Before the first verdict a member
is `unknown` (counted as up for the WAN and down for the uplinks); its first answer makes it `up`, and `down_after` without one makes it `down`. The
probes of one round go to every target at once, each with a timeout of the interval or one second, whichever is shorter. A member with carrier whose own
table has had no default route for 10 s (the kernel deletes a link's routes when the link goes down, and networkd, which keeps a member's
configuration through a carrier loss, does not put them back when it comes up) is configured again by networkd (`networkctl reconfigure`, one
journal line), at most once a minute (report-165; recovery, not the failover path, so a started tool is within Q-HA-43).

**R-MWAN-7** (built, gap; TestChoose_RMWAN7, TestPickRule_RMWAN7, TestSelector_RMWAN7_FailoverAndBack, TestSelector_RMWAN7_VerifyRewritesAReset, TestSelector_RMWAN7_OwnPinsFollowTheState, TestPickMarks_RMWAN7, bed `tests/vm/flow.py V30` (the switch, the journal line, the pick written again after a ruleset load); gap: the hash pick for a tier of several members has not been loaded by a kernel (R-MWAN-5)) **The choice.** The active set is the members of the lowest tier that has a member up; with none up anywhere, the lowest tier (the
box keeps trying). One member active: `mwan_pick` is `ct mark set <mark>`. Several: `ct mark set jhash ip saddr mod <n> map { 0 : <mark>, ... }`, one
client's connections on one member. `mwan_own` holds the pins (R-MWAN-5) of the static members that count as up. dmzd shall write both chains
(`flush chain inet dmz mwan_own`, its rules, `flush chain inet dmz mwan_pick`, the new rule) in one `nft -f -` transaction, only when the set or the pins
change; and every 5 seconds it shall read the live chains and write them again when the marks differ, because every load of the main ruleset (an apply, a
rollback, a restart of nftables.service) puts back the rendered chains. One journal line per change: `mwan: new connections leave
by <members> (was <members>; down: <members>)`. Existing connections keep their member (sticky); when a member goes down, dmzd shall delete the conntrack entries that carry its mark, so their
clients reconnect at once through the new choice.

## 4. Observing

**R-MWAN-8** (built, gap; TestFormatUplinks_RMWAN8, TestMultiWANConds_RMWAN8, TestSelector_RMWAN7_FailoverAndBack (the journal line), bed `tests/vm/flow.py V30` (`dmzctl status uplinks`, AL-MWAN-1 and AL-MWAN-3 firing))
**Status, metrics, alerts.** `dmzctl status uplinks` prints one row per member (`MEMBER TIER STATE RTT LOSS SINCE`, a `*` before each member that
carries new connections, then the number of switches) from the daemon's `GET /v1/uplinks` on its root-only socket (root need: yes; the API's read scope serves the same answer); metrics `dmz_uplink_up{uplink,tier}`,
`dmz_uplink_active{uplink,tier}`, `dmz_uplink_rtt_seconds{uplink,tier}`, `dmz_uplink_switches_total`; alerts (ids in
[ALERT-CATALOGUE](../admin/ALERT-CATALOGUE.md)): a member down (AL-MWAN-1, warning), new connections on a tier other than the lowest configured
(AL-MWAN-3, warning), every member down (AL-MWAN-2, critical). Each change of the active set is one journal line with the members before and after and the
reason (R-MWAN-7).

## 5. Proof

**R-MWAN-9** (built, gap; bed `tests/vm/flow.py V30`; gap: sticky and inbound-on-the-uplink are proved in the netns tier only (TestNetns_RMWAN5_PickInboundAndOwnAddress); the
rig-sa block, phase MW, is written (`tests/test_rig_suite.py` PhaseMW) and not yet run) **The bed.** `tests/vm` has a second WAN (`vm.start(..., uplink=True)`: a second qemu user network, `10.0.3.0/24`, as `eth2`)
and V30: the takeover, the uplink applied, both members up in `dmzctl status uplinks`, the tables and rules; a LAN client's and the box's connections on
the WAN; the WAN's carrier cut with QMP `set_link` (the uplink carries new connections within `down_after` plus one interval, the rules stay, the LAN
reaches the box, both connections leave by the uplink, the journal line, AL-MWAN-1 and AL-MWAN-3); failback after `up_after`; the WAN silent with its
carrier up (its echo requests dropped), both connections on the uplink while the WAN's table still holds its route; a ruleset load undone by the
selector. Then the rig-sa block, phase MW (`tests/rig/suite_mw.py`, rig-sa-suite.yml `phases: MW`): sa-a alone with the WAN on ens18 (the segment's
gateway, also the runner's path, so the WAN is made silent and never cut) and the uplink on ens21, on an isolated bridge to rig-sa-isp2, whose fake ISP
(`ispfix.py --profile isp2`) leases 100.64.78.10 and masquerades it; the uplink's carrier taken away on sa-a, the WAN silenced, a ruleset load and the
failback, with sa-cli as the LAN client (docs/ci/RIG-NETWORK.md).

## Not in this stage

HA with uplinks; IPv6 on uplinks; a rule that names a gateway (Q-FW-21); weights within a tier; DDNS for an uplink (the `ddns:` entries follow the WAN only);
shaping on an uplink; the migrator mapping *Sense gateway groups (reported *not migrated*).
