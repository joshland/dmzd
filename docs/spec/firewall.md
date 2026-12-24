# FIREWALL: firewall

Imported on 2026-11-09 from the earlier spec of this area (docs/spec/README.md). Status and evidence name dmzd's tests and the rig. Differences from the inherited goldens are folded in below and listed in [../DEVIATIONS.md](../dev/DEVIATIONS.md).

The nftables rulesets dmzd renders: the main ruleset (`table inet dmz`), the hold ruleset, the `nftables.service` drop-in, and the per-namespace VPN ruleset
(`table inet dmz_ns`). The
shared-WAN additions (`ha_leak`, `wan_mcast`, the underlay rules) are stated here only as far as their position in the ruleset; their purpose and acceptance are R-SW-2 and
R-SW-17 in [shared-wan.md](shared-wan.md). Validation of every `firewall.*` key is in [validation.md](validation.md); this file names a validation rule only
where the ruleset depends on it.

Notation: `<wan>` is `wan.name` (the device; under `ha.wan.shared` the macvlan, R-SW). `<tun>` is the 6in4 device `he-<wan>` and exists only when `wan.ipv6.mode: tunnel`.
The **wan group** is `[<wan>]` plus `<tun>` when it exists. `<lans>` are the LAN zones in file order; each has an interface name (`lan[].link`, or `name` for a `match:`
entry) and a zone name (01). **multi** means more than one LAN zone. `ipv6_on` is true when `wan.ipv6` or any `lan[].ipv6` is set. A zone's effective `to_local` is
`lan[].to_local` when present, else `firewall.lan_to_local`; its effective `to_wan` is `lan[].to_wan` when present, else `firewall.lan_to_wan`. "Tunnels" are all
WireGuard tunnels in namespace order, then tunnel order within a namespace (01, 08). `<veth>` of a namespace is `vh-<namespace>`.

## 1. Files, loading and validation

**R-FW-1** (built; every golden `plan.json`) The firewall component shall produce these files, all `root:root` `0644`:

| Path | Component | Validate | Notify | Content |
|---|---|---|---|---|
| `/etc/dmz/nftables.hold` | `hold` | `/usr/bin/nft -c -f %s` | none | the hold ruleset (R-FW-5) |
| `/etc/systemd/system/nftables.service.d/dmz.conf` | `hold` | none | `daemon-reload` | the boot drop-in (R-FW-7) |
| `/etc/dmz/nftables.nft` | `firewall` | `/usr/bin/nft -c -f %s` | `reload nftables` | the main ruleset (sections 2 to 10) |
| `/etc/nftables.conf` | `firewall` | none | `reload nftables` | 3 lines: `#!/usr/bin/nft -f`, `# dmzd: loads only its own table.`, `include "/etc/dmz/nftables.nft"` |

It shall add the package `nftables`, add `nftables.service` to both components with `enabled: true` and no state (a oneshot loader: asking for "started" would report a
change on every apply), and own `/etc/dmz/nftables.nft`, `/etc/dmz/nftables.hold` and the drop-in (stale removal, 12). `/etc/nftables.conf` is overwritten: whatever
the host had there is not kept.

**R-FW-2** (built; every golden; Firewall.test_replaces_only_its_own_table) Every ruleset file dmzd renders (main, hold, namespace) shall start with its header
comment and then the three statements `table inet <T>`, `delete table inet <T>`, `table inet <T> {`, and end with `}` and a newline. Loading such a file replaces table
`<T>` atomically (one transaction) and touches no other table; `nft -c` of it succeeds whether or not `<T>` exists. Nothing dmzd runs flushes the whole ruleset.
Main header: `# dmzd. Do not edit; change /etc/dmz/gateway.yml.`

**R-FW-3** (built; rig C6) A ruleset file shall be checked with `nft -c -f <temp file>` before it replaces the
installed file; a file that fails the check is not installed, the apply fails, and the loaded ruleset and the installed file stay as they were. `dmzctl` commands that
edit `gateway.yml` shall render the main ruleset and run `nft -c -f -` on it before the edit is written; a ruleset that does not load rejects the edit with the first
line of nft's error (skipped when nft cannot run or answers "Operation not permitted", 13; was SR-007).

**R-FW-4** (built; role handler `Reload nftables`) The `reload nftables` handler shall run `nft -f /etc/nftables.conf` (not `systemctl reload`; the plan's handler
table text `systemctl reload nftables` is descriptive only). A failed load leaves the previous `inet dmz` table in force.

**R-FW-5** (built; every golden `etc__dmz__nftables.hold`, tests TestHold_RFW5_PerSourceICMPAndND and TestHold_RFW6_SSHModes; rig C3.hold.icmp, C3.hold.ssh, C3.hold.no-forward, C3.hold.no-dns; was SR-003,
SR-010; changed by Q-FW-11) The hold ruleset shall be table `inet dmz` with exactly two chains, no counters or comments other than those below, and only the per-source meter sets below, in this order:

1. Header lines `# dmzd. The hold ruleset: fail closed until /etc/dmz/nftables.nft is loaded.` and `# ssh while it is in force (firewall.hold_ssh): <value>`, and with `firewall.hold_strict` a third, `# ssh only from the configured networks (firewall.hold_strict)` (R-FW-42).
2. The meter sets `icmp4_src` and `icmp6_src` (as the main ruleset's, R-SEC-14: `size 65535`, `flags dynamic,timeout`, `timeout 1m`), and with `hold_ssh: all` also `ssh4_src` and `ssh6_src` (`timeout 5m`).
3. `chain input`, `type filter hook input priority filter; policy drop;`, rules: `iif "lo" accept`; `ct state invalid drop`; `ct state established,related accept`;
   ICMP echo-request metered per source (`add @icmp4_src { ip saddr limit rate over 10/second burst 10 packets } drop`) then accepted; ICMPv6 `{ echo-request, nd-router-solicit,
   nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, destination-unreachable, packet-too-big, time-exceeded, parameter-problem }` metered per source
   (`add @icmp6_src { ip6 saddr limit rate over 50/second burst 50 packets } drop`), then the four ND types accepted only with `ip6 hoplimit 255` and `{ echo-request,
   destination-unreachable, packet-too-big, time-exceeded, parameter-problem }` accepted; `udp sport 67 udp dport 68 accept` and `udp sport 547 udp dport 546 accept`, each followed by an nft `#` comment (exact bytes: golden); then
   the ssh rules of R-FW-6, if any. No global (shared) rate limit remains: one source's flood cannot use up the budget of another, so neighbour discovery on the LAN is not starved from the WAN.
4. `chain forward`, `type filter hook forward priority filter; policy drop;`, no rules.

The hold has no output chain, no NAT and nothing that depends on the config except the ssh rules (R-FW-6) and the admin overlay port (R-OVL-4).

**R-FW-6** (built; every golden is `lan` by default; tests TestHold_RFW6_SSHModes, TestHold_RFW6_AllMeterBeforeAccept, TestHold_RFW6_AllMeterCoversWANGroup; changed by Q-FW-11) `firewall.hold_ssh` (default `lan`) shall select the hold's ssh rules. `lan` renders
the two source-limited rules of R-FW-42 on `iifname != <wan group + the HA link>` (one name as `"wan0"`, several as `{ "wan0", "he-wan0" }`, R-FW-12); with `ha.wan.shared` the group also holds the
underlay, `{ "wan0", "wan0p" }` (Q-FW-2); no ssh is admitted from the WAN side. `all` renders, in order, the R-SEC-15 per-source meter for the WAN group
(`iifname <wan group> tcp dport 22 ct state new add @ssh4_src { ip saddr limit rate over 10/minute burst 5 packets } drop`, and the same with `ip6`/`@ssh6_src`), then `tcp dport 22 accept`: ssh from the WAN side is reachable but metered; an admin who reaches the box only from the WAN sets `all`.
`none` renders no rule. The lock-out guard (R-FW-38) is unchanged.

**R-FW-7** (built; golden `etc__systemd__system__nftables.service.d__dmz.conf`; rig run 80 good boot, run 82 corrupted ruleset; was SR-010) The drop-in shall reset
`ExecStart=` and set two `ExecStart=` lines: `/usr/bin/nft -f /etc/dmz/nftables.hold`, then `/bin/sh -c 'test ! -e /etc/dmz/nftables.nft || exec /usr/bin/nft -f
/etc/dmz/nftables.nft'` (exact bytes: golden). At boot the hold is loaded first; the main ruleset replaces it atomically; when the main ruleset fails to load the unit
fails (`systemctl --failed`) and the hold stays in force. At boot `/etc/nftables.conf` is not read. Nothing orders networkd or `ip_forward` after nftables: forwarding is
safe because the hold's forward chain drops.

**R-FW-8** (built; the clean-host first apply is not rig-verified; was SR-003) On apply, before sysctl and network files are
converged, the hold component shall be installed, and when `nft list table inet dmz` fails (no table loaded) the hold shall be loaded with `nft -f
/etc/dmz/nftables.hold`. An apply that stops anywhere after that point leaves a box that forwards nothing. The order of the whole apply is R-APPLY (12).

## 2. Main ruleset layout

**R-FW-9** (built; every golden) Inside `table inet dmz {` the main ruleset shall declare, in this order, each only under its condition:

| # | Object | Condition |
|---|---|---|
| 1 | set `lan_nets` | always |
| 2 | set `bogons` | always |
| 3 | set `src_<ident(tunnel)>` per tunnel | per tunnel, tunnel order |
| 4 | meter `icmp4_src` | always |
| 5 | meter `icmp6_src` | `ipv6_on` |
| 6 | meter `ssh4_src` | `ssh` in `firewall.wan_to_local` |
| 7 | meter `ssh6_src` | `ssh` in `wan_to_local` and `ipv6_on` |
| 8 | flowtable `ft` | `performance.flowtable` (R-FW-35) |
| 9 | named counters `ha_leak`, then `wan_mcast` (`    counter <name> {` / `    }`) | `ha.wan.shared` (R-SW-2) |
| 10 | chain `antispoof` | it has at least one rule (R-FW-15) |
| 11 | chains `input`, `forward`, `output`, `drop_log` | always (`output` also when empty) |
| 12 | chains `pol_*` (all), then `inb_*` (all), each in VPN unit order (R-FW-30) | VPN tunnels exist |
| 13 | chain `prerouting` | at least one port forward |
| 14 | chain `postrouting` | at least one rule (R-NAT-3) |
| 15 | chain `nat_guard` (its named counter `nat_leak` is declared after the R-DHCP-15 objects) | the `lan -> wan` NAT rule of R-NAT-3 is rendered (R-NAT-8) |

Indentation is 4 spaces for objects and 8 for their lines; every chain is `    chain <name> {`, an optional header line, the rules, `    }`.

**R-FW-10** (built; every golden) Address sets shall render as `set <name> {`, `type ipv4_addr`, `flags interval`, `auto-merge`, then `elements = { a, b }` only when
the set is non-empty, then `}`. Contents: `lan_nets` = every LAN zone's networks (primary network, then secondary addresses' networks in other subnets), in zone order,
without duplicates; `bogons` = `10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.0/8` in that order; `src_<t>` = for each peer of the
tunnel in peer order, `<peer ip>/32` (when the peer has `ip`) then its `remote_prefixes`. A tunnel without peers renders a set without `elements`. Elements are written as
networks (`10.99.0.2/32`, never a bare address).

**R-FW-11** (built; every golden; was SR-014, SR-015) A meter shall render as `set <name> {`, `type ipv4_addr|ipv6_addr`,
`size 65535`, `flags dynamic,timeout`, `timeout <t>`, `}` with `timeout 1m` for `icmp4_src`/`icmp6_src` and `timeout 5m` for `ssh4_src`/`ssh6_src`.

**R-FW-12** (built) Name and value forms:
- `ident(parts...)`: each part with every character outside `[A-Za-z0-9_]` replaced by `_`, parts joined with `_`. Peer chains are `ident("pol", tunnel, "", peer)`, so
  a double underscore separates tunnel and peer (`pol_wgr0__bob_phone`).
- An interface list renders as `"a"` for one distinct name and `{ "a", "b" }` for several, in first-seen order with duplicates removed.
- A network list renders as `{ a, b }`, also for one element (`ip saddr { 10.99.0.3/32 }`, `ip daddr { 203.0.113.2 }`).
- A port list renders as `{ 22, 443 }` (a range as `low-high`), also for one port (`tcp dport { 443 }`).

**R-FW-13** (built; was SR-007) A rule comment shall be appended as ` comment "<text>"` with every `"` in the text replaced by `'`,
and clipped to 128 bytes of UTF-8: a longer text becomes its first 125 bytes (cut back to a character boundary) plus `...`. nft rejects a comment over 128 bytes, and one bad
comment fails the whole ruleset.

**R-FW-14** (built; no golden for `rule_counters: false`) `performance.rule_counters`
(default true): when false, the word `counter` followed by whitespace, not preceded by a word character or `-`, shall be removed from every rule of `antispoof`, `input`,
`forward`, every `pol_*` and `inb_*`, `prerouting` and `postrouting`, outside the comment text. `drop_log` (its `counter drop` always counts) and `output` (named counters)
are never stripped, and neither are the two DHCP-to-VIP rules of the input chain (R-DHCP-15, item 1a of R-FW-17: `counter name ...`, a named counter;
TestStripCounter_RFW14_NamedCounterStays) nor the tunnel-network drops of the forward chain (R-FW-45, `counter name tunnel_leak`), nor the rule of `nat_guard` (R-NAT-8, TestNatGuard_RNAT8_AfterSrcnatOnlyWhereTheLanIsTranslated on gateway-vpn-policy). With the default every rule listed in this file with `counter` carries an anonymous counter; rules without `counter` are as written.

Chain headers (base chains): `antispoof` `type filter hook prerouting priority raw; policy accept;`; `input` and `forward` `type filter hook <hook> priority filter;
policy drop;`; `output` `type filter hook output priority filter; policy accept;`; `prerouting` `type nat hook prerouting priority dstnat;`; `postrouting`
`type nat hook postrouting priority srcnat;`. `drop_log`, `pol_*`, `inb_*` are regular chains (no header).

## 3. Source validation (`antispoof`)

**R-FW-15** (built; goldens gateway-standalone, gateway-multi-lan, gateway-ipv6, gateway-ha-6in4; rig phase V blocks spoof4, spoof6,
spoof-fib (runs 79, 80); was SR-001, SR-011) Chain `antispoof` runs at prerouting, priority raw (before conntrack, so for every packet including the box's own input). Rules
in this order:
1. Per LAN zone in order, skipped for a zone with `mode: bird`: `iifname "<if>" ip saddr != { <zone networks>, 0.0.0.0/32 } counter drop`, comment
   `spoofed IPv4 source on <if>`.
2. Only when `ipv6_on`: per LAN zone with `ipv6` (bird zones included): `iifname "<if>" ip6 saddr != { <prefix>, fe80::/10, ::/128 } counter drop`, comment
   `spoofed IPv6 source on <if>`.
3. Only when `ipv6_on`: `ip6 saddr { fe80::/10, ::/128 } accept`, comment `link-local and DAD sources`.
4. Only when `ipv6_on`: `meta nfproto ipv6 fib saddr . iif oif missing counter drop`, comment `IPv6 source with no route back through the ingress interface`.

When no rule results (every LAN is `mode: bird` and IPv6 is off; golden gateway-bird-ha) the chain is not rendered.

**R-FW-16** (built) IPv4 has no `fib` rule: reverse-path checking for IPv4 is the kernel's `rp_filter` (1, or 2 when bird is used anywhere; R-NET in 03), and the per-zone
rule covers the LANs under loose mode. IPv6 rule 4 applies on every interface (WAN, `<tun>`, HA link) and drops a LAN prefix arriving on the tunnel (a spoofed protocol 41
packet), the box's own addresses, and another zone's prefix arriving on the wrong LAN.

## 4. Input chain

**R-FW-17** (built; every golden) The `input` chain shall hold, in
this order (each item only under its condition):

| # | Rule(s) | Condition | Comment |
|---|---|---|---|
| 1 | `iif "lo" accept` | always | none |
| 1a | the two DHCP-to-VIP counting rules of [dhcp.md](dhcp.md) R-DHCP-15 (`meta pkttype host ip daddr { <LAN VIPs> } udp sport 67 udp dport 67 counter name dhcp_relay_to_vip update @dhcp_relay_to_vip_src { ip saddr }`, then the same with `udp sport 68` and `dhcp_client_to_vip`); no verdict | HA with a zone Kea serves | `R-DHCP-15: a relay sends DHCP to the VIP; count only, point it at the nodes' own addresses`, `R-DHCP-15: a client sends DHCP to the VIP; count only` |
| 2 | `ct state invalid drop` | always | none |
| 3 | `meta l4proto icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } add @icmp4_src { ip saddr limit rate over 10/second burst 10 packets } counter drop` | always | `ICMP flood limit per source (established ICMP flows included)` |
| 4 | `meta l4proto ipv6-icmp icmpv6 type echo-request add @icmp6_src { ip6 saddr limit rate over 10/second burst 10 packets } counter drop` | `ipv6_on` | `echo-request flood limit per source (IPv6)` |
| 5 | `ct state established,related accept` | always | none |
| 6 | `meta l4proto ipv6-icmp icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept` | `ipv6_on` | `icmpv6: neighbour discovery and errors`. Known difference from the hold (R-FW-5): the hold accepts the four ND types again only with `ip6 hoplimit 255`; this rule does not check the hop limit. |
| 7 | HA peer rules (R-FW-19) | `ha.enabled` | |
| 8 | services per LAN zone, zone order (R-FW-18), match `iifname "<if>"`, label `lan` (single zone) or `lan <zone>` (multi) | always | |
| 9 | underlay services (R-FW-18), match `iifname "<underlay>"`, label `underlay`, outside | `ha.wan.shared` with `underlay_address` | |
| 10 | `iifname "<underlay>" jump drop_log` | `ha.wan.shared` | `the shared WAN's underlay is not a zone` |
| 11 | WAN services, match `iifname "<wan>"`, label `wan`, outside, from `firewall.wan_to_local` | always | |
| 12 | 6in4 rules (R-FW-20), then tunnel services, match `iifname "<tun>"`, label `wan tunnel`, outside | `<tun>` exists | |
| 13 | WAN DHCP client (R-FW-21) | `wan.address: dhcp` | |
| 14 | `iifname "<wan>" udp dport { <ports> } accept` | any tunnel | `wireguard` |
| 15 | VPN rules (R-FW-22) | per namespace, per tunnel | |
| 16 | `meta pkttype { broadcast, multicast } drop` | always | none |
| 17 | `jump drop_log` | always | none |

Item 1a precedes items 2 and 5 so that every unicast DHCP packet to a VIP is counted whatever its conntrack state, and has no verdict, so the
items below decide as without it. Item 3 precedes item 5 because an ICMP echo flow keeps one id and is ESTABLISHED after its first packet. Item 6 precedes item 16 because neighbour discovery uses
multicast. Item 14's ports are the distinct `listen_port`s of all tunnels, sorted ascending. Item 16 drops broadcast and multicast silently (no log line).

**R-FW-18** (built; goldens gateway-standalone, gateway-multi-lan, gateway-ipv6, rig-gateway-hosta; rig E1-E7, E10, Z5; was SR-015)
Service rules shall be emitted for each service in the order of the configured list (the default lists are `[ssh, dhcp, dns, icmp]` for LAN and `[icmp]` for WAN), with
`<m>` the match and `<z>` the label:

| Service | Rules (in order) | Comments |
|---|---|---|
| `icmp` | `<m> meta l4proto icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } accept`; when `ipv6_on` also `<m> meta l4proto ipv6-icmp icmpv6 type echo-request accept` | `<z> icmp`, `<z> icmpv6 echo` |
| `ssh` | outside only: `<m> tcp dport 22 ct state new add @ssh4_src { ip saddr limit rate over 10/minute burst 5 packets } counter drop`, and when `ipv6_on` the same with `@ssh6_src { ip6 saddr ... }`; then always `<m> tcp dport 22 accept` | `<z> ssh: new connections per source`, `<z> ssh: new connections per source (IPv6)`, `<z> ssh` |
| `dhcp` | `<m> udp dport 67 accept` | `<z> dhcp server` |
| `dns` | `<m> meta l4proto { tcp, udp } th dport 53 accept` | `<z> dns` |

"Outside" applies to the WAN, the 6in4 tunnel and the underlay; LAN ssh is not metered. `wan_to_local` accepts only `icmp` and `ssh`; `dhcp` and `dns` are LAN-only (02).
The ICMPv6 echo rule is added for every zone with `icmp` when `ipv6_on`, also a zone that has no `ipv6` of its own. A service listed twice renders twice (not deduplicated).

**R-FW-19** (built; goldens gateway-ha-vpn, gateway-ha-6in4, gateway-ha-shared-wan; was SR-008) With HA, with
`<h>` = `iifname "<ha link>" ip saddr <ha.peer>`, the HA peer rules shall be, in order: `<h> ip protocol vrrp accept` (`HA peer: vrrp`); `<h> udp dport 3780 accept`
(`HA peer: conntrackd state sync`); `<h> tcp dport { 22, 8000 } accept` (`HA peer: ssh, kea ha api`); only with `ha.wan.shared`: `<h> tcp dport <sync_port> accept`
(`HA peer: guard sync channel`); `<h> meta l4proto icmp icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } accept` (`HA peer: ping`).
Nothing else from the HA link is accepted. The HA link shall be a direct cable or a VLAN nothing else uses (VRRP PASS travels in clear; conntrackd and Kea HA are not
authenticated; R-SEC-8).

**R-FW-20** (built; goldens gateway-6in4, gateway-ha-6in4; was R-4.2) With a 6in4 tunnel, before the tunnel's services:
`iifname "<wan>" ip saddr <server_ipv4> meta l4proto 41 accept` (`6in4 from the broker <server_ipv4>`) and `iifname "<wan>" ip saddr <server_ipv4> meta l4proto icmp
icmp type echo-request limit rate 5/second accept` (`tunnel broker reachability ping`). Protocol 41 from any other source falls to `drop_log`. `<tun>` belongs to the wan
group: it gets `wan_to_local`, LAN-to-WAN forwarding and pinholes.

**R-FW-21** (built; golden gateway-ha-shared-wan (unpinned), gateway-ha-shared-wan-lab (pinned); was SR-024) With a DHCP WAN:
when `wan.dhcp_servers` is set, `iifname "<wan>" ip saddr { <servers> } udp sport 67 udp dport 68 accept` (`wan dhcp client (pinned servers)`); otherwise
`iifname "<wan>" ip saddr != 127.0.0.0/8 ip saddr != @lan_nets udp sport 67 udp dport 68 accept` (`wan dhcp client`). An on-link check is not possible before the first
lease. There is no DHCPv6 client rule in the main ruleset (a SLAAC WAN uses RA only).

**R-FW-22** (built; golden gateway-ha-vpn; rig K1, K10) Per namespace in order, per tunnel of that namespace, with `<v>` = `iifname
"vh-<ns>"` and `<s>` = `ip saddr @src_<ident(t)>`:
1. `<v> <s> meta l4proto icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } accept` (`vpn <t> icmp`).
2. When the tunnel has `dns` and at least one LAN zone has `dns.enabled`: `<v> <s> meta l4proto { tcp, udp } th dport 53 accept` (`vpn <t> dns`).
3. Per peer with `routing: bird` and an `ip`, peer order: `<v> ip saddr <peer ip> ip daddr <bgp_source> tcp dport 179 accept` (`bgp <peer>`); `bgp_source` defaults to the
   namespace's host-side transit address.

A VPN peer never reaches ssh on the box.

## 5. Forward chain

**R-FW-23** (built; every golden; rig E8, F1-F13) The `forward` chain shall hold, in this order:

| # | Rule(s) | Condition | Comment |
|---|---|---|---|
| 1 | `ct state invalid drop` | always | none |
| 2 | `oifname "<tun>" meta l4proto tcp tcp flags & (syn\|rst) == syn tcp option maxseg size set rt mtu`, then the same with `iifname "<tun>"` | `<tun>` exists | `MSS clamp to the tunnel MTU` (both) |
| 3 | `ct state established meta l4proto { tcp, udp } flow add @ft` | `performance.flowtable` | `software flow offload` |
| 4 | `ct state established,related accept` | always | none |
| 5 | `meta l4proto ipv6-icmp icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept` | `ipv6_on` | `icmpv6 errors (path MTU discovery)` |
| 5a | the VPN zones' source drops (R-FW-61), then `firewall.rules` (R-FW-55) | rules | |
| 6 | VPN outbound jumps, unit order (R-FW-30) | tunnels | |
| 7 | VPN inbound jumps, unit order (R-FW-30) | tunnels | |
| 8 | `firewall.zones` rules, file order (R-FW-24) | | |
| 9 | LAN-to-LAN rules (R-FW-25) | | |
| 10 | `iifname <to_wan zones> oifname <wan group> accept` | at least one zone with effective `to_wan` allow | `lan -> wan` |
| 11 | port-forward accepts (R-FW-26), `port_forwards` order | | |
| 12 | IPv6 pinholes (R-FW-27), `firewall.inbound` order | | |
| 13 | `jump drop_log` | always | none |

Item 2 sits before item 4 so the SYN is clamped before any accept. `<to_wan zones>` lists the interface names of the zones whose effective `to_wan` is allow, in zone
order (R-FW-12 form).

**R-FW-24** (built; golden gateway-multi-lan; rig Z3, Z4; was R-2.5) Each `firewall.zones` entry `{from: A, to: B, action}` shall render
`iifname "<if of A>" oifname "<if of B>" accept` for `allow` and `iifname "<if of A>" oifname "<if of B>" counter jump drop_log` for `deny`, comment `zone A -> B: <action>`.
The first matching rule wins. A rule is one-way; replies pass as established.

**R-FW-25** (built; goldens gateway-multi-lan (deny), gateway-ha-vpn (networks); no golden for `between_zones: allow`; was SR-009)
LAN-to-LAN after the zone rules:
- multi and `firewall.between_zones: deny` (default): per zone, zone order, `iifname "<if>" oifname "<if>" accept` (`within one lan zone`). Traffic between two zones that
  no `firewall.zones` rule allows falls to `drop_log`.
- multi and `between_zones: allow`: one rule `iifname { <all LAN ifs> } oifname { <all LAN ifs> } accept` (`between lan zones`) (the v1.x behaviour).
- a single zone with more than one network: `iifname "<if>" oifname "<if>" accept` (`between lan networks`).
- a single zone with one network: nothing.

**R-FW-26** (built; goldens gateway-standalone, rig-gateway-hosta; rig F3-F7, F11) Per port forward: `iifname "<wan>" oifname <ifs> ip daddr <to> <proto> dport <to_port>
ct status dnat counter accept`, comment `port forward <proto>/<port>` plus ` on <wan_ip>` when `wan_ip` is set. `<ifs>` = the LAN zones whose networks contain `to`
(all LAN zones when none does). The rule matches the packet after DNAT (R-NAT-1), so the port is `to_port`.

**R-FW-27** (built; golden gateway-ipv6 (tcp, `from: wan`); rig S5.pinhole, S5.drop, T4.pinhole, T4.drop; was R-3.4) Per `firewall.inbound`
entry: `[iifname <wan group> ]oifname <ifs6> ip6 daddr <to> <match> counter accept`, comment `ipv6 pinhole <proto> to <to>`. The `iifname` part is present for
`from: wan` (default) and absent for `from: any`. `<ifs6>` = the LAN zones with `ipv6` whose prefix contains `to` (all LAN zones when none does; unreachable after
validation). `<match>`: `icmp` renders `meta l4proto ipv6-icmp icmpv6 type echo-request limit rate 20/second` (the ` counter accept` follows); `tcp`/`udp` with ports render
`<proto> dport { <ports> }`; `tcp`/`udp` without ports would render `meta l4proto <proto>` but validation requires ports for tcp/udp. There is no NAT66: a pinhole is the
only way in from the WAN for unsolicited IPv6.

**R-FW-28** (built; rig E10) The forward chain shall contain no other path from the wan group or the underlay to a LAN than R-FW-26 and
R-FW-27; a trunk parent with no address and the underlay match nothing and are dropped.

## 6. VPN policy chains

**R-FW-29** (built; golden gateway-ha-vpn; rig K3, K4) The policy of a tunnel, or of a peer that has its own `policy:` (which replaces
the tunnel's), shall compile to an ordered list of steps (the policy compiler), shared with `dmzctl vpn explain` so its verdict is the firewall's (08):
- outbound: one step per `rules` entry in order; then, with `default: allow`, a step `default allow (internal destinations only)`; then always `default deny`.
- inbound: one step per `inbound.rules` entry in order; then `default allow` or `default deny` per `inbound.default` (default `deny`).
A step's label is `Rule.describe()`: `<action> <target>`, plus ` <proto>` when set, plus `/<ports joined by ",">` when ports are set (`permit lan tcp/22,443`); the target
is `lan`, `internet`, the tunnel name, or the network as written in CIDR form (`10.10.0.5/32`).

**R-FW-30** (built; golden gateway-ha-vpn) VPN units, in order: per tunnel, each peer with its own policy (peer order), then the tunnel itself. Unit `(t, p)` has chains
`pol_<ident(t,"",p)>` / `inb_<ident(t,"",p)>`, `(t)` has `pol_<ident(t)>` / `inb_<ident(t)>`. Forward-chain jumps:
- outbound (item 6): peer unit `iifname "vh-<ns>" ip saddr { <peer networks> } jump <pol>` (`vpn <t>/<p> policy`); tunnel unit `iifname "vh-<ns>" ip saddr @src_<t> jump
  <pol>` (`vpn <t> policy`). Peer units come first, so a peer with its own policy never reaches the tunnel chain.
- inbound (item 7): `iifname <all LAN ifs> oifname "vh-<ns>" ip daddr <dst> jump <inb>` with `<dst>` = `{ <peer networks> }` or `@src_<t>`, comment
  `lan -> vpn <t>[/<p>]`.

Each `pol_*` chain holds the outbound steps' rules with comment `<t>[/<p>]: <label>`; each `inb_*` chain the inbound steps' rules with comment
`inbound <t>[/<p>]: <label>`. Every chain ends in a default step, so no packet falls through a policy chain.

**R-FW-31** (built; golden gateway-ha-vpn for `lan`, `net`, `internet`, ports; no golden for `to: <tunnel>`, `from: <net>`, `from: <tunnel>`, `default: allow`,
`icmp` or bare proto) Outbound step rules (verdict `counter accept` for permit, `counter jump drop_log` for deny; `<pm>` = proto match below):

| Step | Rule(s) |
|---|---|
| `to: lan` | `ip daddr @lan_nets <pm> <verdict>` |
| `to: <cidr>` | `ip daddr <network> <pm> <verdict>` |
| `to: internet` | `oifname "<wan>"`, then ` ip daddr != @bogons` unless `internet_allow_private`, then `<pm> <verdict>` |
| `to: <tunnel>`, deny | `ip daddr @src_<tunnel> <pm> counter jump drop_log` |
| `to: <tunnel>`, permit | the destination hand-over of R-FW-32 with `<pm>` |
| `default allow` | `ip daddr @lan_nets counter accept`; then, only when this tunnel is not isolated, for every other non-isolated tunnel in tunnel order, its hand-over rules (R-FW-32) without proto match |
| `default deny` | `counter jump drop_log` |

`<pm>`: none without `proto`; `meta l4proto icmp` for icmp; `<proto> dport { <ports> }` for tcp/udp with ports; `meta l4proto <proto>` for tcp/udp without ports. Inbound
step rules: `from: lan` `ip saddr @lan_nets`, `from: <cidr>` `ip saddr <network>`, `from: <tunnel>` `ip saddr @src_<tunnel>`, then `<pm> <verdict>`; defaults
`counter accept` / `counter jump drop_log`. `default: allow` never reaches the internet or an isolated tunnel.

**R-FW-32** (built; rig K13; was SR-013) A packet from one tunnel to another shall pass the source's outbound policy and then
the destination's inbound policy. Hand-over to destination tunnel D: for each VPN unit of D in unit order, `ip daddr <dst> [<pm> ]counter jump <inb chain>` with `<dst>` =
`{ <peer networks> }` for a peer unit and `@src_<D>` for the tunnel unit. So `inbound: {default: deny}` on a site keeps other tunnels out unless an inbound rule
`from: <tunnel>` permits them. Traffic between peers of one tunnel, and between two tunnels that share a namespace, is routed inside the namespace and decided by its ruleset (R-FW-36:
same tunnel per `client_isolation`, two tunnels never), so the main policy does not see it.

## 7. Output chain and drop logging

**R-FW-33** (built; goldens gateway-ha-shared-wan, gateway-ha-shared-wan-lab) `output` (policy accept) is empty except with
`ha.wan.shared`, where it holds the four rules of R-SW-2/R-SW-17 with `<leave>` = `{ "<wan>", "<underlay>" }`, in order: `oifname <leave> ip protocol vrrp counter name
ha_leak drop`, `... udp dport 3780 counter name ha_leak drop`, `... tcp dport <sync_port> counter name ha_leak drop`, `... ip daddr 224.0.0.0/4 counter name wan_mcast
drop` (comments: golden). Forwarded traffic is not affected.

**R-FW-34** (built; every golden; rig G1-G4, G6; was SPEC 4.10) Every default drop and every explicit deny
jumps to `drop_log`, which shall hold, in order:
1. `limit rate <monitor.nflog_rate>/second log prefix "dmz-drop: " group <monitor.nflog_group>`, comment `copy to netlink monitor (nflog)`. `nflog_rate` defaults to 100;
   with `0` the `limit rate ...` part is omitted (unlimited; no golden).
2. `limit rate 10/second log prefix "dmz-drop: "`, comment `kernel log, rate limited, for dmzctl`.
3. `counter drop` (no comment; never stripped by R-FW-14).

`nflog_group` defaults to 1 (0-65535). An nflog group has one listener: the monitor owns it; `dmzctl conn drops` reads the kernel-log copy from the journal (14).
Drops that do not go through `drop_log`: `ct state invalid drop`, the broadcast/multicast drop, the ICMP and ssh meter drops, the antispoof drops, the HA leak counters.

## 8. NAT (R-NAT)

**R-NAT-1** (built; goldens gateway-standalone, rig-gateway-hosta; rig F3-F7; Q-FW-14; Q-FW-9) Chain `prerouting` (rendered only with port
forwards), per port forward in order: `iifname "<wan>" <daddr>` `<proto> dport <port> counter dnat ip to <to>:<to_port>`, comment as R-FW-26. `<daddr>`: with `wan_ip`,
`ip daddr <wan_ip> ` (bare address); otherwise, when the WAN address set (R-NAT-2) is non-empty, `ip daddr { <set> } `; otherwise nothing (a DHCP WAN: every address on
the device).

**Note (Q-FW-14, option A):** no NAT reflection (hairpin) rule is rendered: a LAN client reaches a port-forwarded service through split DNS (the DNS overrides), not through the WAN address. To be revisited with the NAT policy per zone pair (Q-FW-13); see docs/dev/NEXT-RELEASE.md.

**R-NAT-2** (built; golden gateway-standalone; Q-FW-3) The WAN address set shall be: the WAN's own address, then `wan.secondary` addresses; with HA, then `ha.vip.wan` and each
`ha.vip.secondary` address that lies in the WAN's primary network; duplicates removed, order kept.

**R-NAT-3** (built; goldens gateway-standalone, gateway-ha-vpn, gateway-ha-6in4; rig F1, F2, F8, K6, R2.egress-pinned; Q-FW-9, Q-FW-10) Chain `postrouting` (rendered when it has a rule) shall hold, in order:
1. Per `firewall.snat` entry in order: `oifname "<wan>" ip saddr <from network> counter snat ip to <wan_ip>`, comment `pinned: <from> -> <wan_ip>` (no golden). First so a
   pinned host does not fall into a broader rule; rendered also when LAN-to-WAN is denied. An entry with a destination (`to`, Q-FW-9) adds `ip daddr <to>` after the
   source; an entry with `static_ports` (Q-FW-10) adds `meta l4proto { tcp, udp } th sport <ports>` (or `meta l4proto { tcp, udp }` without `ports`) and keeps the
   source port (no randomisation flag), and its comment ends ` (static ports)` (`snatRule` in `internal/render/firewall.go`).
2. VPN internet egress (R-NAT-4).
3. When at least one zone has effective `to_wan` allow: `oifname "<wan>" ip saddr @lan_nets counter <nat>`, comment `lan -> wan`, with `<nat>` = `snat ip to <ha.vip.wan>`
   under HA with a `vip.wan`, else `masquerade`.

**R-NAT-4** (built; golden gateway-ha-vpn; Q-FW-5) For each VPN unit in unit order whose policy has at least one `permit to: internet` rule: key = the policy's `egress_ip`, else
the HA `vip.wan` address, else none; targets = the peer's networks (peer unit) or the networks of the tunnel's peers that have no own policy (tunnel unit). Targets are
grouped by key in first-seen key order (lists concatenated, not deduplicated); per key with a non-empty list: `oifname "<wan>" ip saddr { <targets> } counter <nat>`,
`<nat>` = `snat ip to <key>` or `masquerade`, comment `vpn internet egress` plus ` via <key>` when a key exists. A peer policy without `egress_ip` does not inherit the
tunnel policy's `egress_ip` (the peer policy replaces the tunnel's). A unit without an internet rule is never NATed. VPN traffic to internal networks is routed, not NATed.

**R-NAT-5** (built) NAT and the VPN `internet` match are IPv4 only and use `<wan>` only, never `<tun>`. There is no NAT66 or NPTv6.

**R-NAT-6** (not built; Q-FW-12, option A; rig block SN-2 in [../design/rig-routing-nat-tests.md](../dev/design/rig-routing-nat-tests.md)) A `firewall.snat` entry shall be able to ask for **static ports**, so
that the source port a client uses is the source port the far end sees (a UDP flow from port 3000 leaves as 3000). Limits, stated rather than hidden: the kernel keeps the port only while it is
free in conntrack for that address and protocol, so two clients that use the same port at once collide and the later one is remapped; ICMP has no port. The key name, the
validation (R-VAL) and the rendered rule (the nft form that keeps ports and never randomises them) are still to be specified and decided; this requirement is the placeholder the decision names.

**R-NAT-7** (built; TestRemoteNetworks_RNAT7_TheClientsBehindARouterAreTranslatedAndServed, TestRemoteNetworks_RNAT7_ForwardsAndSNATsMayNameHostsBehindTheRouter; Q-FW-13, owner 2026-11-17: "All of the private networks require nat"; Q-RTG-4) **The clients behind a router on a zone are the zone's clients.** A zone's **client networks** are its own networks, the destinations of the static routes of the zone and its relay subnets (R-RT-1, R-DHCP-11) and its `lan.remote_networks` (R-CFG-53: networks behind a router that the firewall does not hold a route for, because BGP or OSPF learns them; declared, never learned). The client networks of every zone shall be the `lan_nets` set, so that the `lan -> wan` rule of R-NAT-3 translates them like the zone's own networks (masquerade, or `snat` to the WAN VIP under HA); a remote network shall be a legal source on its zone (R-RT-1: the anti-spoof rule of a zone that has no BGP neighbor lists it); the resolver (R-DNS-7) and the time service (R-TIME-5) serve the client networks of a zone; a `port_forwards[].to` and a `firewall.snat[].from` may name an address or subnet inside a client network behind a router (the forward leaves on the zone that carries it, R-RT-3). A prefix that a router announces and that is not a client network is not translated: the list is the firewall's policy. This is the first part of the NAT policy of Q-FW-13; the policy per zone pair (masquerade, snat, none) and a default VIP per zone are not built.

**R-NAT-8** (built, gap; rig I1.nat-guard I1.counted I1.never-leaves (passed on rig-1 run 1257; passed on rig-sa run 1259, 2.1.15); TestNatGuard_RNAT8_AfterSrcnatOnlyWhereTheLanIsTranslated, TestNatGuard_RNAT8_NotInTheHold, TestNetns_RNAT8_RNAT9_AnEntryWithoutNATNeverLeavesAndIsHealed, TestNATLeak_RNAT8_RaisesWhenTheCounterRises, TestNATLeak_RNAT8_TakeoverRiseIsAWarning; every golden `etc__dmz__nftables.nft`; [report-84](../../bug_reports/report-84.md), [report-99](../../bug_reports/report-99.md)) With IPsec tunnels the guard skips a packet IPsec is about to encrypt (R-IPSEC-25).
**A LAN source never leaves the WAN untranslated.** Netfilter decides NAT once, on a flow's first packet: a conntrack entry that has no source NAT binding (created
while no rule translated it, or committed into the kernel by conntrackd as the peer had it, R-HA-9) sends every later packet of the flow out with its private
source, and a flow that refreshes its entry (a WireGuard keepalive) never gets another chance. Wherever the `lan -> wan` rule of R-NAT-3 is rendered (at least one
zone with effective `to_wan` allow; on a single box, a VIP pair and a shared-WAN pair alike), the main ruleset shall declare the named counter `nat_leak`
(`    counter nat_leak {` / `    }`, after the R-DHCP-15 objects) and, after the `postrouting` chain, the chain
`nat_guard` with the header `type filter hook postrouting priority srcnat + 10; policy accept;` and one rule:
`oifname "<wan>" ip saddr @lan_nets counter name nat_leak drop`, comment `R-NAT-8: a LAN source after NAT (an entry without NAT) never leaves`. The NAT core rewrites
the source at priority srcnat (100), so this chain sees the translated packet; one that still has a source in `lan_nets` (exactly the networks the NAT rule
translates, R-NAT-7) was not translated, and is dropped and counted. The VPN egress networks (R-NAT-4) and the `firewall.snat` pins are not in `lan_nets` and are
not guarded. A box with no zone allowed to the WAN renders neither the counter nor the chain. `rule_counters: false` keeps the rule as written (a named counter,
R-FW-14). The **hold** (R-FW-5) carries none of it: its forward chain drops every forwarded packet, so no forwarded flow is ever confirmed in conntrack while the
hold is in force, it has no NAT to leak past, and R-FW-5 allows exactly two chains and no counter. The daemon exports the counter as
`dmz_nft_counter_packets_total{name="nat_leak"}` like every named counter, and the alert engine raises **AL-NAT-1** (a defect, critical, at once, until
acknowledged, like AL-HA-6) when it rose between two looks, naming the count, the self-heal of R-NAT-9 and the manual fix (`dmzctl conn nat-heal`;
`conntrack -D -s <host> -q <host>`). When the rise happens while the role-change limiter counts a change (`dmz_ha_rolerate_changes` above 0), it is the known effect of a takeover (conntrackd commits entries without NAT, [report-96](../../bug_reports/report-96.md)) and the alert is a warning of class problem that clears by itself (TestNATLeak_RNAT8_TakeoverRiseIsAWarning). Gap: with `performance.flowtable` an offloaded flow skips the postrouting hook, so the guard cannot see it (the flowtable is
rejected with HA; R-NAT-9 still heals); bed V22 passed (2026-11-30), no rig run yet.

**R-NAT-9** (built, gap; rig I1.check-lists I1.heal I1.healed I1.natted-again I1.never-selected I1.failover-no-entry I1.takeback-no-entry I1.standby (partly on rig-1 run 1257 (I1.standby skipped there); passed on rig-sa run 1259, 2.1.15); TestCandidates_RNAT9_NeverMulticastBroadcastOrLinkLocal, TestSelect_RNAT9_OnlyUnNATedEntriesThatLeaveTheWAN, TestSelect_RNAT9_StandbyWithoutAWANDeletesNothing, TestHeal_RNAT9_DeletesByTupleOnlyWithoutSNAT, TestHeal_RNAT9_Bounded, TestHeal_RNAT9_UnreadableTable, TestWatch_RNAT9_HealsAtStartAndWhenTheCounterRises, TestRouteDev_RNAT9, TestCandidates_RNAT9_NeverAConfiguredTunnelNetwork, TestScopeOf_RNAT9_RoutedHoldsTheTunnelPeersNetworks, TestNatHeal_RNAT9_TheDaemonHealsWhenTheCounterRises, TestNotify_RNAT9_MasterHealsFirst, TestHook_RNAT9_HealsOnceTheSharedWANHasItsLease, TestNetns_RNAT8_RNAT9_AnEntryWithoutNATNeverLeavesAndIsHealed; goldens `usr__lib__dmz__ha__notify.sh` of the six HA examples, `usr__lib__dmz__ha__dhcpcd-hook.sh` of the three shared-WAN examples; [report-84](../../bug_reports/report-84.md))
**An entry without NAT is replaced, not kept.** The self-heal (`internal/natleak`) shall read `conntrack -L -o extended` and select every IPv4 entry whose original
source is in the networks the `lan -> wan` rule translates (`lan_nets`), whose original destination is not, whose reply destination equals its original source
(no source NAT) and whose reply source equals its original destination (no destination NAT), whose original destination is not in a network the configuration routes through a VPN tunnel (every peer's address and prefixes, whatever the momentary route: at a ruleset load or a takeover the tunnel route may not be back yet, report-99; R-FW-45 keeps a new entry towards such a network from being made through the WAN), and whose original destination the kernel routes out of the WAN
device (`ip -j route get <dst>`, one lookup per distinct destination, at most 256): a flow to a VPN peer, to a network behind a LAN router, to the box itself, or
any flow of a shared-WAN standby (no WAN device; it sends through the active node, R-SW-35) is never selected. It shall delete each selected entry with
`conntrack -D [-p <proto>] -s <src> -d <dst> -q <src> [--sport <p> --dport <p>]` (ports for tcp, udp, sctp, dccp, udplite; addresses only otherwise): the
`-q` (reply destination) makes the kernel delete only an entry still without source NAT, so a NATed entry, or one replaced by a NATed entry in the meantime, is
never touched; "0 flow entries" is not a failure. At most 256 deletes per run, the rest at the next. When it found something it writes one journal line (tag
`dmz-nat`): why it ran, how many, how many deleted, the first five flows, the failed deletes. The flow's next packet creates a fresh entry that the NAT rule
translates. It runs: (1) in the MASTER step of `notify.sh` right after `conntrackd -c` (R-HA-9; every HA pair); (2) in the shared WAN's `dhcpcd-hook.sh` on
every lease event of the WAN (`BOUND`, `REBOOT`, `RENEW`, `REBIND`: the WAN has its address, a new one included), in the background; (3) after every
`reload nftables` handler of an apply (best effort; the apply prints the summary when it found something); (4) in the daemon, at its first look after a start
and whenever the `nat_leak` counter of R-NAT-8 rose, at most once per 10 s. Each of the first two runs `dmzctl conn nat-heal --why <event>` (R-CLI-21 table;
`--check` lists without deleting); none of them on a node without a `lan -> wan` NAT rule. conntrackd keeps replicating such entries: its `Filter` matches
addresses, protocols and states, never "has no NAT", so the heal on the node that commits is the remedy. Gap: no rig run yet (the local bed, tests/vm V22, passed 2026-11-30: an entry
replicated to the standby and committed at a failover and a takeback was deleted by the MASTER step); how the field entry was first created is open (report-84). An entry whose original destination is a multicast, the limited broadcast or a link-local address is never selected: it cannot be forwarded to the WAN (found by the local bed's V5.off in 2.0.47: the box's own IGMP report from its LAN address to 224.0.0.22, which `ip route get` answers with the default route). **The failure line (2026-12-04):** the HA notify script keeps what a failing `dmzctl conn nat-heal` printed and writes it into the journal line (`dmzctl conn nat-heal failed (R-NAT-9): <first 300 bytes>`); the output used to go to /dev/null and the failures on rig1-hostb had no cause (TestNotify_RNAT9_AFailingHealLogsItsOutput).

**R-NAT-10** (built; rig I1.doctor-defect I1.doctor-after (passed on rig-1 run 1257; passed on rig-sa run 1259, 2.1.15); TestNatLoaded_RNAT10_LooksAtTheLiveTable, TestDiagnose_RNAT10_EntriesWithoutNATAreADefect; [report-84](../../bug_reports/report-84.md))

**R-NAT-11** (built, gap; TestNatTable_RNAT11_FirstMatchWins, TestNatTable_RNAT11_Validation; Q-FW-15) **The NAT table.** `firewall.nat` (schema 2) is a list of `{from, to, action, address}`, first match wins. `from` is a LAN zone (its client networks, R-NAT-7) or an IPv4 network; `to` is `wan`; `action` is `auto`, `masquerade`, `snat` (needs `address`) or `none`; `address` is a configured WAN address (a shared one under HA). Entries render after the `firewall.snat` pins and before the VPN egress and the implicit `lan -> wan` rule, which stays the last row (`auto`). `none` accepts, so nothing translates the packet later, and the R-NAT-8 leak guard exempts those sources. A document without the key renders as before. Gap: `to` other than `wan`, symbolic addresses (`wan.vip`), `family: 6` and `dmzctl nat` are not built.
**The checks look at the live table, not only at the rule.** `dmzctl test`'s `nat.loaded` (R-CLI-45) shall, once the NAT rule is loaded, run R-NAT-9's
selection read only: an entry found fails the check, naming the count, the first five flows and the fix (`dmzctl conn nat-heal`); a `nat_leak` counter above zero
is reported in the text; without conntrack the table is not checked and the rule alone passes; an unreadable table fails. `dmzctl doctor` shall report check
`nat.leak`: an entry found is a defect (AL-NAT-1) with the flows and the fix; packets dropped since the ruleset was loaded with no entry left is a warning
(AL-NAT-1, see `journalctl -t dmz-nat`); otherwise OK; a missing conntrack or an unreadable table is a warning. Nothing on a node without a `lan -> wan` NAT rule.

## 9. Flowtable

**R-FW-35** (built; rig F12; no golden) With `performance.flowtable: true` the table shall declare
`    flowtable ft {`, `        hook ingress priority 0`, `        devices = { "<wan>", "<lan if>", ... }`, `    }` with the WAN (omitted under `ha.wan.shared`;
unreachable, since flowtable with HA is rejected) and every LAN interface in zone order, duplicates removed; and forward item 3 of R-FW-23. Offloaded flows skip the
rest of the stack (antispoof, rule counters, conntrack accounting). The flowtable stays in the main transaction (a flowtable naming a missing device loads on the target
kernel; SR-010 examination).

## 10. VPN namespace ruleset (`inet dmz_ns`)

**R-FW-36** (built; goldens gateway-ha-vpn `etc__dmz__vpn__remote.nft`, `etc__dmz__vpn__s2s.nft`; rig K1, K5) Per namespace `/etc/dmz/vpn/<ns>.nft`, mode `0640`, component `vpn`, validate `/usr/bin/nft -c -f %s`, notify `vpn:<ns>`. Header
`# dmzd (namespace firewall).`, table `inet dmz_ns` (R-FW-2), chains in order:
- `input` (policy drop): `iif "lo" accept`, `ct state invalid drop`, `ct state established,related accept`, `meta l4proto icmp icmp type { echo-request,
  destination-unreachable, time-exceeded, parameter-problem } limit rate 20/second accept` (one shared bucket).
- `forward` (policy drop): `ct state invalid drop`; per tunnel `oifname "<wg>" meta l4proto tcp tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu` (as the main ruleset: before `established accept`, with the SYN mask; Q-FW-6, TestVPNNs_RFW36_ClampBeforeEstablished); `ct state established,related accept`;
  then per tunnel `iifname "<wg>" oifname "host0" accept`, `iifname "host0" oifname "<wg>" accept`, and, only with `client_isolation: false`, `iifname "<wg>" oifname
  "<wg>" accept`.
- `output` (policy accept), empty.

No comments, no counters. Peer-to-peer traffic in one tunnel is decided here (`client_isolation`, default true), never by the main policy. The MSS rule sits after the
established accept, so it clamps only SYNs that open a connection towards the peers.

**R-FW-37** (built; was SR-006) `dmz-vpn up|reload` shall load
the namespace ruleset (`ip netns exec <ns> nft -f <file>`) right after the namespace exists and before the veth and tunnels, and enable forwarding in the namespace last;
a failure anywhere leaves a namespace that forwards nothing (08).

## 11. Guards that protect management access

**R-FW-38** (built; rig B3; was SPEC 3.1 rule 9; Q-FW-1) Unless `firewall.allow_lockout: true`, validation shall reject a config in which no
LAN zone allows `ssh` to the box, and a `tcp/22` port forward without `wan_ip` while `wan_to_local` has `ssh` (it would hijack ssh to the box). Exact paths and texts: 02.
The hold keeps ssh per `hold_ssh` (R-FW-6); `dmz_vlinks` refuses to delete the device the management session uses (03); a failed load never removes the previous table
(R-FW-2 to R-FW-4).

**R-FW-39** (built; TestTime_RTIME5_RTIME6_PerZoneServingAndInputRule, TestTime_RTIME12_PeerMayFollowWhenZoneNotServed; goldens of the schema 2 examples; Q-TIME-1) In a schema 2 document the input chain shall
accept NTP from served zones only: for each LAN zone that is served NTP ([time.md](time.md) R-TIME-5), right after the zone's service rules, `iifname "<zone if>" udp dport 123 accept` (comment `lan ntp server`, or
`lan <zone> ntp server` with several zones). There is no such rule for the WAN, the underlay or a tunnel (`wan_to_local` has no NTP), and none for a zone with `ntp.enabled: false`. In a shared-WAN pair, when the first
LAN zone is not served, `iifname "<lan>" ip saddr <ha.peer_lan> udp dport 123 accept` (`HA peer: ntp follower`) takes its place (R-TIME-12). A schema 1 document renders none of these.

## 12. Related kernel settings (stated in 03)

The ruleset relies on: `net.ipv4.conf.all.rp_filter` 1 (2 with bird); `nf_conntrack_tcp_loose = 0` without HA (a stray ACK is INVALID and dropped by `ct state invalid
drop`; rig E8) and `1` plus `tcp_be_liberal = 1` with HA (mid-stream pickup of synced flows); no `ip_nonlocal_bind`; IPv6 `forwarding = 1`, `accept_ra = 0`,
`accept_redirects = 0` when `ipv6_on`, IPv6 disabled otherwise (R-NET).

**R-FW-42** (built, gap; TestHold_RFW42_LANSideAdmitsPrivateRanges, TestHold_RFW42_APublicLANRangeIsAlwaysAdmitted, TestHold_RFW42_StrictAdmitsOnlyTheConfiguredNetworks, TestHold_RFW42_HALinkIsOwnedByItsPeer, TestHold_RFW42_AllAndNoneAreUnchanged, TestHoldStrict_RFW42_Validation, TestSchemaV2_RFW42_HoldStrict; every golden `etc__dmz__nftables.hold`; Q-FW-18) **Who the hold admits for ssh.** With `hold_ssh: lan` (R-FW-6) the hold admits ssh, on the interfaces that are neither the WAN group nor the HA link, only from (a) the networks configured on the LAN zones (their client networks, R-NAT-7), whatever their addresses (a public range on a LAN is admitted), and (b) the private ranges: IPv4 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and 100.64.0.0/10, IPv6 fc00::/7 and fe80::/10. Two rules, `ip saddr { ... }` and `ip6 saddr { ... }`; a configured network inside a private range is not listed again. On the HA link (the physical interface of `ha.link`) it admits ssh from the link's own network (when it has one) and from `fe80::/10`, in both modes: the pair's link carries no other host, and the peer's link-local address is not known when the hold is rendered. `firewall.hold_strict` (boolean, default false, schema 2, needs `hold_ssh: lan`) selects strict: only (a) and the HA link, and an IPv4-only box has no IPv6 ssh rule; the header gains the line `# ssh only from the configured networks (firewall.hold_strict)`. With no network configured at all strict falls back to (b). `hold_ssh: all` still adds the WAN group metered per source (R-SEC-15) and admits every other source as before; `none` is unchanged; neither takes `hold_strict`. Gap: the takeover preflight does not yet compare the source address of the admin's ssh session with these sets (it reads the interface only), and the doctor does not say that strict is in force.

**R-FW-43** (planned; Q-FW-18; shape not yet decided) **`dmzctl hold open`.** A command that, in one step, loads a hold ruleset that admits ssh from any non-WAN source (and `--wan` from any source, metered), and returns the box to the rendered hold after a time limit (recommended: 15 minutes) or on `dmzctl hold close`. It acts on a box whose hold is in force and is audited (R-SEC audit).

**R-FW-44** (built, gap; TestList_RFW44_PerAddress; Q-FW-17) **The ports report.** `internal/ports` lists what the configuration opens, one row per open port: address, interface, protocol, port, target (`local`, or the address a forward translates to), allowed sources and the key that opened it. It reads today's keys only (`wan_to_local`, `lan_to_local` and per-zone `to_local`, `local_ports`, time on served zones, `port_forwards` with the WAN address they match, `inbound` pinholes); it never lists the api on the WAN side (R-API-8). Gap: the `firewall.ports` entry shape, BGP, the API listener itself, the overlay port and `--live` are not listed yet.

**R-FW-45** (built; TestForward_RFW45_TunnelNetworkNeverLeavesThroughTheWan; goldens gateway-ha-vpn, gateway-vpn-policy, gateway-dns-site `etc__dmz__nftables.nft`; Q-FW-19, report-99) **A tunnel's networks never leave through the WAN.** For every tunnel the forward chain shall drop and count, after `ct state invalid drop` and before `ct state established,related accept`, what leaves through the wan group towards the tunnel's networks: `oifname <wan group> ip daddr @src_<tunnel> counter name tunnel_leak drop` (and `ip6 daddr @src6_<tunnel>` when the tunnel has IPv6 networks, R-VPN-32), comment `R-FW-45: tunnel <name> never through the wan`. The named counter `tunnel_leak` is declared in the table whenever there is a tunnel and, being named, keeps counting with `rule_counters: false` (R-FW-14). Reason: while a namespace's host routes (R-VPN-7) are missing, during an apply or a takeover, such a packet would take the default route, leave unencrypted, be masqueraded (R-NAT-3), and its entry would keep that NAT after the route returns; a dropped first packet is never confirmed, so no such entry is made, and the client's retry takes the tunnel. **Gap:** the rig check (the failover suite shows no masqueraded entry towards a site network) is not written.

## 13. Not built

From older documents, not built (detail in 17): per-WAN health verdict hooks (was R-2.2) and reply-symmetry connmark rules (was R-2.3), both multi-WAN; sets
`lan_nets6`, `bogons6`, `zone_<name>`, `ifaces_<zone>`; DHCPv6 client/server accepts and link-local input per link (was R-3.3; the hold has a DHCPv6
client accept, the main ruleset does not); ICMPv6 redirect from link-local (was R-3.3); `bridge.filter`; zone selectors on port forwards and VPN egress (was
R-2.4); per-WAN NAT (was R-2.7); a user-supplied raw ruleset; time-based rules; per-host LAN rules.

## 14. Branches without a golden

Unit tests or rig only, no golden file: `hold_ssh: none`; `rule_counters: false`; flowtable; `between_zones: allow`; `firewall.snat` pins; port forward with `wan_ip`
(forward and DNAT form); pinholes with `from: any`, `proto: icmp`, `proto: udp`; `nflog_rate: 0`; `ssh6_src` and the IPv6 ssh meter rule; `ssh` in the underlay's
services; VPN `to: <tunnel>`, `from: <cidr>`, `from: <tunnel>`, `default: allow` (internal
hand-over), `inbound.default: allow`, `proto: icmp` and proto without ports in policy rules; `client_isolation: false` in `dmz_ns`; a tunnel without peers (set without
`elements`); a LAN with `mode: bird` and `ipv6`. Golden examples for several of these are being added separately.

**R-FW-40** (built, gap; TestNetns_RFW40_StandaloneRuleset, TestNetns_RFW40_ZonesRuleset; remediation A-4c) **The rendered ruleset behaves, without the rig.** The netns tier (`internal/netns`) shall render the standalone and the multi-lan examples, load `/etc/dmz/nftables.nft` into a router network namespace wired by veth pairs to an ISP host (WAN) and to LAN segments (office and guest for multi-lan), and probe it from the other side with TCP, UDP and ICMP: what the input chain allows is answered and what it does not is silent (R-FW-17), forwarding follows the zones (R-FW-23, R-FW-24), the LAN reaches the internet only as the WAN address (R-NAT-3, the server sees `203.0.113.2`), a port forward reaches its target through the WAN address and the target is not reachable directly from the WAN (R-FW-26, R-NAT-1, R-FW-28). Each refusal is paired with a control on the same path. The tests need namespaces: they run as root with `ip netns`, or an unprivileged user through `unshare -Urnm` (the test binary re-runs itself inside it; nothing outside the sandbox is touched), and skip with the reason when neither is possible or the kernel cannot load the nf_tables ct, limit, log and nat expressions; `DMZD_REQUIRE_NETNS=1` turns that skip into a failure (the CI job). Gap: the assertions have not yet run to a verdict anywhere: where they were written, the kernel's module directory was gone, so they skipped (the lab wiring, the probes and a refusal were checked there with a stand-in ruleset). The evidence to come is the CI job `netns` (privileged Arch container, allowed to fail and not part of `summary` until it has run green once); until then this is `built, gap` and the rig blocks F1-F8, E1-E10 and Z3-Z5 remain the evidence of the behaviour.

**R-FW-41** (built; rig I5.local-ports I5.lan-reaches I5.wan-refused I5.removed (passed on rig-1 run 1257; passed on rig-sa run 1259, 2.1.15); TestLocalPorts_RFW41_Validation, TestLocalPorts_RFW41_RenderOnTheZoneInterface, TestLocalPorts_RFW41_BeforeTheZoneDrop; Q-FW-16 option B; no golden: no example uses the key; Q-CFG-9) **Extra ports on the firewall's own LAN interfaces.** `firewall.local_ports` is a list of `{proto, port, from?, zones?, comment?}`. For each LAN zone it names (every zone when `zones` is absent) the input chain shall carry, right after that zone's services and before the chain's closing drop, `iifname "<zone nic>" [ip saddr { <from> }] <proto> dport <port> accept comment "lan <zone> local <proto> <port>[: <comment>]"`; `from` is an anonymous set of IPv4 networks, a range of `from` is expanded to CIDRs, and without `from` any source on the interface is accepted. Never on the WAN, the underlay or a tunnel. The default (no key) renders nothing. Validation shall refuse: a `proto` other than tcp or udp; a `port` that is not an integer 1-65535 or a range `low-high`; a `from` that is empty or holds an invalid IPv4 network (it is not tied to the zone's own networks: the rule sits on the zone's interface and the anti-spoof chain, R-FW-17, drops a source that does not belong there); a `zones` that is empty or names an unknown LAN zone; an unknown key; a duplicate entry (same proto, port, zones and `from`); a port that dmzd serves itself (tcp and udp 53, udp 67, tcp 8443, udp 123, tcp 179), which is opened by its service name; and tcp 22 for a zone whose effective `to_local` has `ssh` (take ssh out of the list to limit it with `local_ports`). The per-zone `lan[].local_ports` and named service catalogues of Q-FW-16 options B and C are not built.

**R-FW-47** (built, gap; bed `tests/vm/flow.py S2`, TestPublish_RFW47_Validation, TestPublish_RFW47_Config, TestPublish_RFW47_InputPerAddress, TestPublish_RFW47_AbsentRendersNothing, TestSnippets_RCFG63_AllValidate; [Q-FW-20](../decision/Q-FW-20.md)) **Publishing by name.** `firewall.publish` (schema 2) is a list of `{wan_ip, ports, hosts}`, one entry per WAN address. A TLS connection to `wan_ip` on one of `ports` (default 443) shall go to the host whose `name` is the server name in its ClientHello: `to` on `to_port` (default 443). The TLS is passed through unopened: dmzd holds no certificate for it. `*.example.org` stands for every name below `example.org`, at any depth, and an exact name wins over a wildcard whatever their order. A connection without TLS, without a name or with an unknown name shall be closed. With `acme_port` on a host, tcp 80 opens on the address too, for Let's Encrypt: a request under `/.well-known/acme-challenge/` goes to that host's server on `acme_port`, every other request for a listed name gets a 301 to https, an unlisted name gets a 404; no other plain HTTP is ever passed on. With `proxy_protocol: true` the server is told the client's address (PROXY protocol v2, TLS ports only); otherwise it sees the firewall's. The input chain shall admit each address's ports on the WAN interface, for that address only. Under HA both nodes listen on every published address all the time, held or not, so nothing starts at a failover; connections through the proxy end with the node that carried them (accepted by the owner). Gap: IPv4 only; LAN clients reach a published name by split DNS (Q-FW-14); HTTP/3 (udp 443) is not published.

**R-FW-48** (built, gap; bed `tests/vm/flow.py S2` (checks `no-privilege`, `contained`), TestPublish_RFW48_OutputConfinesTheUser, TestPublish_RFW48_UnitConfined; Q-FW-20) **The proxy is contained.** HAProxy parses what anyone on the internet sends, so it shall be treated as a program that may be taken over: systemd opens its ports (`dmz-publish.socket`, `FreeBind=yes`; `ip_nonlocal_bind` stays 0, R-SEC-17) and hands them over, and `dmz-publish.service` runs as user 61100 (account `dmz-publish`, made by `systemd-sysusers` from `/etc/sysusers.d/dmz-publish.conf` before the proxy starts and kept when the feature goes; the unit and the ruleset name the number, from the range systemd leaves unused, so that the two cannot disagree) with no capability, `NoNewPrivileges`, a read-only file system, `/etc/dmz`, `/run/dmz` and `/var/lib/dmz` out of reach, a syscall filter, and limits on memory, tasks, files and connections. The output chain shall let that user send replies and open connections to the published servers and ports only, and drop and count everything else, loopback included. The configuration has no Lua, no statistics page and no admin socket. Gap: no AppArmor or SELinux profile of dmzd's own; not yet run on Debian or Fedora.

**R-FW-49** (built; bed `tests/vm/flow.py S2` (checks `reload`, `killed`, `failover`, `reboot`, `removed`), TestPublish_RFW49_HandlersAndOrder, TestPublish_RFW49_FailureIsAWarning, TestPublish_RFW49_RemovedStopsTheUnits; Q-FW-20) **Applying it.** The apply shall install the `haproxy` package, check the new configuration with `haproxy -c` before it replaces the old one, and then: a change of names or servers reloads the proxy and open connections stay; a change of ports restarts the socket and the proxy. A proxy that does not start shall be a warning, never an apply's failure, and never moves a slice: systemd keeps restarting it and AL-SVC-1 names it. When the last entry goes, the proxy and its ports are closed and the files removed.

**R-FW-50** (built, gap; TestPublish_RFW50_NeverTheFirewallItself, TestPublish_RFW50_HAPairNamesItsPeer; Q-SEC-9, Q-SEC-10, report-152, report-154) **A published server is never the firewall.** A `to` of `firewall.publish` that is an address the document gives to this node, its peer or the pair (every zone's address and secondaries, the HA link, `ha.peer`, `ha.peer_lan`, every VIP), or a LAN network's own or broadcast address, shall be refused: the proxy connects from the firewall itself, so the API, the web page and ssh, which no rule opens from the WAN (R-API-8), would be reachable from the internet. An HA pair with `firewall.publish` (not split-ha, whose LAN addresses are all slices of the document) shall name the peer's own LAN address in `ha.peer_lan`, checked as for `lan.dns.advertise_peer`. Gap: the peer's addresses in the other LAN zones of a VIP pair are in no document and are not refused.

## 15. Rules, aliases and groups (Q-FW-21, phase 1)

One rule model anchored on interfaces ([Q-FW-21](../decision/Q-FW-21.md) A, owner 2026-12-19: "Approve A, phased (Recommended)"). Phase 1 is
aliases of addresses and ports, interface groups, filter rules *in on an interface*, the lock-out guard, today's keys shown as presets in the same
list, and the migration of *Sense filter rules. Schedules, URL and GeoIP aliases are phase 3; `gateway` (policy routing) is phase 4; *Sense
floating out-rules are not migrated (decision point 3). A document without `firewall.rules`, `firewall.aliases` and `firewall.groups` renders
byte for byte as before: no golden changes.

**R-FW-52** (built; TestNetns_RFW54_RuleMatrix, TestRules_RFW52_RFW53_RFW54_Validation, TestFirewall_RFW52_RFW55_RFW56_Rules, snippet firewall-rules.yml; Q-FW-21 A) **Aliases.** `firewall.aliases` (schema 2, dmzd.yml) is a list of `{name, type, items, comment}`: `name`
`^[a-z][a-z0-9_]{0,30}$`, unique among aliases, groups and the document's interface names, not one of `any`, `self`, `wan`, `lan`, `local`;
`type` `host` (addresses), `network` (networks and addresses) or `port` (ports 1 to 65535 and ranges `a-b`, a < b); `items` 1 to 4096 entries
of the type, IPv4 and IPv6 mixed freely in `host`/`network` (a network with host bits is refused); an alias names no other alias (the migrator
flattens nested *Sense aliases); `comment` optional. An alias no rule uses is kept and rendered. Each alias renders as nft named sets in
`table inet dmz`, after the sets of R-FW-10: `al_<name>_4` (`type ipv4_addr; flags interval; auto-merge;`) when it has an IPv4 item,
`al_<name>_6` (`ipv6_addr`) when it has an IPv6 item, `al_<name>_p` (`type inet_service; flags interval;`) for a port alias, elements as R-FW-10
writes them.

**R-FW-53** (built; TestNetns_RFW54_RuleMatrix, TestRules_RFW52_RFW53_RFW54_Validation, TestFirewall_RFW52_RFW55_RFW56_Rules; Q-FW-21 A) **Groups.** `firewall.groups` is a mapping of a group name (the alias name rule, unique among aliases, groups and
interface names) to a list of 2 to 32 interface names. A rule's interface may be a group; every place that shows the rule (`dmzctl fw rules`,
the UI) shows the group with its members.

**R-FW-54** (built; TestNetns_RFW54_RuleMatrix, TestRules_RFW52_RFW53_RFW54_Validation, TestRules_QNET12_DummyIsNoRuleInterface, snippet firewall-rules.yml; Q-FW-21 A; Q-NET-12) **Rules.** `firewall.rules` is a list of mappings, first match wins per interface, in file order:
- `id` (optional; `^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`, unique): stable across reorders. `dmzctl`, the UI and the migrator write `r-` and eight hex
  digits when they add a rule; a rule without `id` is counted by its position.
- `interface` (required): an interface name, a list of them or a group. The names a rule may name are the WAN, every LAN zone, every uplink
  (R-MWAN-1), every plain interface (R-NET-17, which opens it, R-FW-51) and every VPN namespace by its name (R-FW-61); not the HA link, the
  underlay, a tunnel or a namespace's link.
- `action` (required): `pass`, `block` (dropped silently) or `reject` (`tcp reset` for `proto: tcp`, otherwise ICMP administratively prohibited).
- `proto`: `any` (default), `tcp`, `udp`, `tcp/udp`, `icmp` (IPv4 only), `ipv6-icmp` (IPv6 only).
- `from`, `to`: `any` (default), or one value or a list of: an address or network of either family, an alias of type `host` or `network`, an
  interface name (its configured networks: a zone's networks and prefix, a static WAN's or uplink's network, a plain interface's networks; an
  interface whose network is only learnt from DHCP is refused). `to` also takes `self` (the box). A single value may start with `!` (not).
  A dummy interface (R-NET-17 `kind: dummy`, Q-NET-12) is no rule's interface and no group member: nothing arrives on a loopback, and the
  refusal says to name the interface the traffic comes in on. `to` may name it or its address: every rule is in the input chain too (R-FW-55).
- `ports` (destination) and `from_ports` (source): a port, a range `a-b`, a list, or a port alias; only with `tcp`, `udp` or `tcp/udp`.
- `log` (default false), `enabled` (default true; a disabled rule is validated and not rendered), `comment` (optional).
- `schedule` and `gateway` are refused with the phase that brings them (Q-FW-21 phases 3 and 4).
Validation refuses an unknown key, an undefined alias or group, an alias of the wrong type, `self` in `from`, `self` with `!`, and a rule whose
`from`, `to` and `proto` have no address family in common.

**R-FW-55** (built; TestNetns_RFW54_RuleMatrix, bed V32 12/12 2026-12-19, TestFirewall_RFW52_RFW55_RFW56_Rules (nft -c on the whole ruleset), TestNetns_RFW55_RFW56_RulesComeFirstAndFirstMatchWins (a real kernel: a rule before the preset, first match, a pass to self); Q-FW-21 A) **Rendering.** A rule is *in on its interfaces*. One with `to: self` renders in the input chain only, without a
destination match; every other rule renders in the input chain and in the forward chain with the same match, so that a destination that holds one
of the box's addresses matches there as in *Sense. Per family the rule has (IPv4 when `from`, `to` and `proto` admit IPv4, the same for IPv6):
`iifname <ifs> [ip|ip6 saddr [!=] <set>] [ip|ip6 daddr [!=] <set>] [meta l4proto <p> | meta l4proto { tcp, udp }] [th sport <ports>]
[th dport <ports>] counter name rule_<id> [log prefix "dmz-rule <id> " level info] <verdict>` with comment `rule <id>[: <comment>]` (`<id>` with `-` as `_` in the counter name; `#<position>` in place of the id for a rule without one); a rule with
`from: any`, `to: any` and `proto: any` renders once with no family match. A `<set>` is `@al_<name>_4|6` for an alias and an inline list (R-FW-12)
otherwise; a negated value whose family has no element adds no address match, and the rule then matches its family with `meta nfproto ipv4|ipv6`. `<verdict>` is `accept`, `drop`, or the reject of R-FW-54. A position-counted
rule's counter is `rule_n<position>`. Every rule counter is declared as a named counter object in `table inet dmz`.
Placement: input chain after item 7 of R-FW-17 (the HA peer rules) and the lock-out guard (R-FW-56); forward chain after item 5 of R-FW-23
(ICMPv6 errors), before the VPN jumps, which are the VPN zones' presets (R-FW-61). Everything before them (invalid drop, flood limits,
established, ICMPv6, HA peers, anti-spoof, MSS clamp, and a VPN zone's source drop, R-FW-61) is fixed and no rule precedes it. The presets follow (items 8 onward), then `drop_log`. A user rule can therefore block what a preset allows and allow what it
denies.

**R-FW-56** (built; bed V32 12/12 2026-12-19, TestFirewall_RFW52_RFW55_RFW56_Rules, TestFirewall_RFW56_GuardOnlyWithRules, TestNetns_RFW55_RFW56_RulesComeFirstAndFirstMatchWins; Q-FW-21 A) **The lock-out guard.** With at least one enabled rule, unless `firewall.allow_lockout: true`, the input chain holds,
right before the first rule, `iifname <zones with ssh in lan_to_local> tcp dport 22 accept` (comment `lock-out guard: ssh from the LAN`) and, with
the `api` service, the same for the API port (comment `lock-out guard: dmzd api`). No rule can come before it, so no rule locks the admin out.

**R-FW-57** (built, gap; TestRules_RFW57_OneListPerInterface, TestRules_QNET12_LoopbackListHasNoRows, TestFwRules_RFW57_ListsPerInterface, TestFwRules_RFW57_ZoneNamed, TestUI_RFW57_RulesByInterface; gap: the page's view is checked by hand on dmzd-uidemo (add, keep, move, change, off, a refused rule, delete), not by a browser test; Q-FW-21 A) **One list per interface.** `dmzctl fw rules [INTERFACE]` prints, per interface (the WAN, each zone, each uplink,
each plain interface; a dummy, Q-NET-12, is listed as kind `loopback` with its address, a line that it is the box's own address, and no rows), its address line and a table `#  ACTION  PROTO  FROM  TO  PORTS  HITS  ORIGIN`: the fixed rules that concern the interface
(`-`, origin `fixed: <what>`), the user rules that name it (numbered, origin `rule <id>`, a group shown as `group <name> (a, b)`, `[disabled]`),
the presets in their order (numbered on, origin `preset <key>`: `lan_to_local`, `wan_to_local`, `lan_to_wan`, `zones`, `between_zones`,
`port_forwards`, `inbound`, `local_ports`, `publish`), and the default (`-`, `default (drop_log)`). HITS reads the rule's named counter when the
ruleset is loaded, `-` otherwise. `--json` prints the same rows, a row's `hits` where the table shows a number. The page's Zones tab shows the same lists under "Rules by interface", a zone by its name and the internet side as Internet, the fixed rows and the default greyed, the presets marked, and HITS from the rule counters of `GET /metrics`; a user rule with an id is added, changed (or turned off), moved among the interface's rules and deleted there through R-FW-60, the fixed rows and presets are read only. `GET /v1/firewall/rules` (R-FW-60) answers the same lists as `lists`, a zone's with its name (`zone`, Q-WEB-20 point 1), each row of a
user rule with its `id`, without HITS (the page reads them from the metrics); `lists` is absent when the document on disk does not resolve.

**R-FW-58** (built, gap; TestExpand_RFW58_ExactPresets, TestNetns_RFW58_ExpandedPresetsAcceptTheSameFlows, TestFwExpand_RFW58_Review, TestUI_RFW58_ExpandButton; gap: the page's button is checked by hand on dmzd-uidemo; Q-FW-21 A) **Expanding a preset.** `dmzctl fw preset expand KEY [--zone ZONE]` replaces a preset by the user rules it
stands for, appended after the existing rules, through the edit path (R-VAL-14, the confirm). The expanded rules accept exactly what the preset
accepted (a test probes the same flows on a real kernel before and after), and nothing but the firewall reads what is taken out, so only two
expand: `local_ports` (every entry, or the entries that apply to the zone; an entry that also applies to other zones keeps those), one pass rule to
`self` per entry with its `from`, protocol and ports; and the `dns` part of `lan_to_local` (every zone's, or the zone's), one `tcp/udp` port 53
rule to `self`, the zone's `to_local` written without `dns` (the R-VAL-13 note about a zone that serves DNS without `dns` counts such a rule).
Refused, with the reason: `ssh` and `api` (the lock-out guard keeps them ahead of the rules, R-FW-56, and R-FW-38 reads `ssh`), `dhcp` (Kea
answers only the zones that list it, R-SEC-23), `ntp` (it is the zone's `ntp.enabled`, which chrony and the DHCP time option read too), `icmp`
(the preset accepts four ICMP types, a rule all of them), `wan_to_local` (its `ssh` is metered per source), and `lan_to_wan`, `zones` and
`between_zones` (they match the outgoing interface, which a phase 1 rule cannot). Those wait for the rule model to grow ICMP types, rate limits
and an outgoing interface (a later decision). `POST /v1/firewall/expand` (scope `plan`) is the same expansion as a review for the page: the
edited document and its plan, applied as any other change ([firewall-rules-api](../contracts/firewall-rules-api.md)). On the Zones tab, a zone's `local_ports` rows and its `lan_to_local: dns` row carry an Expand button that asks first, then shows that review with the summary line; no other preset row has one.

**R-FW-59** (built; TestConvert_RFW59_FilterRulesInPlace, TestConvert_RMIG6_PortForwards, TestConvert_RMIG6_Report53_LegacyFilterRules, TestConvert_RealExports, TestRules_RFW59_DisabledAndNotMigrated, TestRules_RFW59_AliasesAndGroups, TestRules_OneRowPerRuleAndTheDefaultLANRule, TestConvert_Report168_GroupRulesBeforeInterfaceRules, TestConvert_Report169_MVCRulesBySequence, TestConvert_Report170_PassAnyReachesTheOtherZones, TestConvert_QMIG6_AccessToTheBoxFromTheRules, TestNetns_RFW59_ExportReplay; Q-FW-21 A; Q-MIG-6 A; R-MIG-4) **Migration.** The OPNsense and pfSense migrators turn each filter rule that is *in on an interface*
into a rule in the same position, its aliases into aliases (nested ones flattened) and its interface groups into groups. A field with no exact
meaning in R-FW-54 (a schedule, a gateway, a state type, a tag, an OS fingerprint, a limiter) gives `enabled: false` and the reason in the report;
a floating rule, an out rule, a rule on an interface the migration does not map, and an IPv6 rule on a zone without IPv6 (it matches nothing) are listed as not migrated. The stock "LAN to any" rule still becomes `lan_to_wan: allow` only when no later rule on its interface could change the outcome by being decided before it (a rule of the other family, a floating or an out rule does not count, and neither does a pass, which was dead on *Sense after it and passes what the preset passes: TestConvert_RFW59_PassAnyFollowedByPassesIsThePreset, field 2026-12-22); otherwise it is a rule in its place. The preset is the way to the internet only: where the export has other zones or migrated routes, the rule is also written in its place as a pass to their networks, which *Sense's rule reached too (report-170), and as a pass to `self`, the firewall itself, which *Sense's `any` held too (Q-MIG-6). The rules keep *Sense's order of evaluation: OPNsense's MVC rules by their `sequence` (report-169), an interface group's rules before its members' own (report-168). `dmzctl migrate check` matches each rule of the export to the rule of that id in gateway.yml: OK, DIFFERS (interface, action, protocol, ends, ports), MISSING, REVIEW while a rule written disabled stays disabled, BY HAND with the reason for one not migrated. A gateway.yml with no `firewall.rules` key was migrated before this requirement: its rules stay BY HAND, as that migration reported them, and none fails as MISSING (owner, 2026-12-19: "yeah, your recommendation is fine."); with the key present, even empty, every rule is compared by id, and each alias and interface group by name (an alias's type and items as a set, a group's interfaces as a set): OK, DIFFERS, MISSING, EXTRA. The netns replay (TestNetns_RFW59_ExportReplay) proves the order on a real kernel: it migrates a synthetic export with every kind of rule (and,
locally, the field exports kept outside the repository), loads the result, fires a probe inside and beside each rule, and compares each verdict with
an independent pf evaluator of the export; traffic to the box itself is judged like the rest (Q-MIG-6 A), except on the ports *Sense opens by itself (the anti-lockout rule, DHCP).

**R-FW-60** (built, gap; TestFwRules_RFW60_ByID, TestUI_RFW57_RulesByInterface; gap: the page's calls are checked by hand on dmzd-uidemo, not by a browser test; Q-FW-21 A) **API.** The API serves the rules and aliases by id: list, read, add, change, move, delete; each change is a review of
the edited document (validated and planned), applied through the same apply and confirm as any other change ([firewall-rules-api](../contracts/firewall-rules-api.md)).

**R-FW-61** (built, gap; TestFirewall_RFW61_VPNZone (`nft -c` on the whole ruleset), TestExplain_RFW61_ZoneRuleFirst; gap: no real-kernel test, no rig block; [Q-WEB-20](../decision/Q-WEB-20.md) point 3, D; owner, 2026-12-20: "yes") **VPN zones.** Each VPN namespace (R-VPN-1: a
group's shared namespace, named after the group, or an isolated tunnel's, `<group>-<tunnel>`) is a zone of the rule model under its namespace
name: a rule may name it as its `interface` and in `from` and `to` (its tunnels' addresses and the networks its peers route), as it names a LAN
zone (R-FW-54). Its rules render in the main ruleset on the namespace's link `vh-<ns>`, before the presets, as any interface's. `dmzctl fw rules`,
the API's lists (R-FW-57, R-FW-60) and the page show one list per VPN zone, kind `vpn`, with the namespace's own policy (R-VPN-16 to R-VPN-20)
as preset rows; `dmzctl vpn explain` names both the zone rule and the policy line that decide a flow. The link and the WireGuard interface names
are never names a rule takes; a namespace and an interface of the same name are refused when a rule names it. A rule may move ahead of the
tunnel's policy only what came from the zone: when an enabled rule names a VPN zone as its interface, the input and forward chains first drop
what comes in on `vh-<ns>` from outside the zone's networks, per family (`jump drop_log`, comment `vpn zone <ns>: only its own sources
(R-FW-61)`), as the policy jumps, which match the tunnels' sources only, did alone. The zone's list (kind `vpn`) shows that drop as a fixed row,
the rules, the policies (the peers' first, R-VPN-15) as preset rows, then the default.

## Old-ID map

| Old | New |
|---|---|
| SPEC 4.6 (firewall) | R-FW-1 to R-FW-41, R-NAT-1 to R-NAT-5 |
| SPEC 4.10 drop logging | R-FW-34 (logging side: 14) |
| SPEC 3 `firewall:` keys, `snat`, port forwards | R-FW-26, R-NAT-1 to R-NAT-3; validation 02 |
| SPEC 3.1 rule 9 (lock-out guard) | R-FW-38 |
| SPEC 3.2 `performance.flowtable`, `rule_counters`, `monitor.nflog_*` | R-FW-35, R-FW-14, R-FW-34 |
| R-2.5 zone matrix | R-FW-24, R-FW-25 |
| R-2.2, R-2.3, R-2.4, R-2.7 | not built (17) |
| R-3.3 (firewall, IPv6) | R-FW-17 items 4 and 6, R-FW-18, R-FW-23 item 5; `bogons6`/DHCPv6 not built |
| R-3.4 pinholes | R-FW-27 |
| R-4.2 (6in4 firewall) | R-FW-20, R-FW-23 item 2 |
| the shared-WAN firewall items | R-FW-9 item 9, R-FW-17 items 9-10, R-FW-19, R-FW-21, R-FW-33, R-FW-35 (owner: R-SW-2, R-SW-17) |
| SR-001, SR-011 | R-FW-15, R-FW-16 |
| SR-003 | R-FW-5, R-FW-8 |
| SR-006 | R-FW-37 |
| SR-007 | R-FW-13, R-FW-3 |
| SR-008 | R-FW-19 |
| SR-009 | R-FW-25 |
| SR-010 | R-FW-5, R-FW-7 |
| SR-013 | R-FW-32 |
| SR-014 | R-FW-11, R-FW-17 items 3-4, R-FW-34 |
| SR-015 | R-FW-11, R-FW-18 |
| SR-024 | R-FW-21 |

## Deviations from earlier documents

- Fixed 2026-10-27 (Q-FW-2, Q-PAR-1): with `ha.wan.shared` and `hold_ssh: lan`, the hold's WAN group was `wan.name` only, so ssh was admitted on
  the underlay (the ISP-side NIC) while the hold was in force. The group now includes the underlay (R-FW-6). No golden changed (all goldens use `hold_ssh: all`).
- docs/FIREWALL.md says "IPv4 only (IPv6 is disabled by sysctl)": IPv6 is supported when a zone has `ipv6`; the same `inet dmz` table covers both families.
- docs/FIREWALL.md service table says `icmp` is "limited per source address (10/s, burst 10)" in the service rule: the per-zone `icmp` rule is a plain accept; the per-source
  limit is the earlier meter rule (R-FW-17 item 3) and applies to every interface.
- docs/FIREWALL.md "Per-rule counters on policy/NAT rules": counters are on every rule written with `counter` in antispoof, input, forward, policy, NAT chains (R-FW-14).
- docs/FIREWALL.md "Traffic between multiple LAN networks (secondaries on other subnets) is accepted" holds for a single zone only; with several zones see R-FW-25.
- docs/FIREWALL.md says the VPN namespace input is "ICMP only (rate-limited)": the limit is one shared 20/s bucket, not per source.
- docs/SPEC.md 3.2 says `monitor.nflog_rate` defaults to unlimited and 4.10 shows the nflog copy without a limit: the default is 100/s, `0` is unlimited (SR-014).
- docs/SPEC.md 4.6 says "Not supported: IPv6": superseded.
- docs/SPEC.md 4.6 and 9.5 describe `/etc/nftables.conf` as the loader at boot: with the drop-in, `nftables.service` loads the hold and `/etc/dmz/nftables.nft` directly;
  `/etc/nftables.conf` is used only by the role's reload handler.
- docs/SPEC.md 9.5 (`lan_nets6`, `bogons6`, `zone_<name>`, `ifaces_<zone>`, verdict hooks, connmark) and R-3.3 (DHCPv6 accepts, link-local input, redirects): not built.
- docs/SPEC.md R-2.5 says LAN to LAN defaults to allow: the default is deny (`between_zones: deny`, SR-009).
- docs/SPEC.md R-4.2 says MSS is clamped "on traffic forwarded into" the tunnel: it is clamped in both directions.
- docs/ci/TEST-PLAN.md E11 expects spoofed sources "dropped (rp_filter)": they are dropped by the `antispoof` chain (and rp_filter). E12 expects ICMP "bounded at about 20/s":
  the bound is 10/s burst 10 per source address.
- The SR-003 examination proposed `-nft -f` in the drop-in; the built drop-in uses `/bin/sh -c 'test ! -e ... || exec nft -f ...'` so a missing file is not a failure
  and a failed load fails the unit.

**R-FW-46** (planned; [Q-NET-9](../decision/Q-NET-9.md), [Q-FW-17](../decision/Q-FW-17.md)) **An endpoint is an address name.** In the shared `dmzd.yml`, `address: endpoint.<name>` in a `firewall.ports` entry (the entry shape of Q-FW-17, not built) and `listen: endpoint.<name>` in a service that binds an address are symbolic, like `address: wan.vip`; each node resolves them from its own `node.yml` endpoint of that name (R-NET-14). An entry offers local services only (`to: local`); a forward to or from an endpoint is refused. A document that names an endpoint the node's `node.yml` does not define is a validation error on that node. Ports are offered on every address of the endpoint (both families) unless the entry names one.

**R-FW-51** (built; TestFirewall_RFW51_PlainInterfaceIsClosed; [Q-NET-11](../decision/Q-NET-11.md) A) **A plain interface is closed.** No rule of the ruleset accepts a packet that enters on an interface of `interfaces` (R-NET-17), to the box or through it, and no forward rule accepts a packet that leaves by one: the input and forward chains end in their drop as for any interface no rule names. The hold (R-FW-6) admits no ssh on it with `hold_ssh: lan`; `hold_ssh: all` means every interface and keeps its meaning. Replies to the box's own connections out of it pass by the established rule, so the box can use the address. A filter rule of the general rule model (Q-FW-21) is what opens it. The rendered ruleset names the interface in no accept rule.
