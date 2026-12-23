# DHCP: Kea DHCPv4 per LAN zone


Area: **R-DHCP**. The box serves DHCPv4 to its LAN zones with Kea (`kea-dhcp4`, Kea 3.x, no control agent). Key types and defaults (`lan[].dhcp.*`,
`lan[].domain`, `lan[].to_local`, `firewall.lan_to_local`): [config.md](config.md); range and reservation rules: [validation.md](validation.md).
Exact bytes: the goldens' `etc__kea__kea-dhcp4.conf` (gateway-standalone, gateway-multi-lan, gateway-ha-vpn, gateway-ha-shared-wan-secondary, ...).
There is no DHCPv6 ([ipv6.md](ipv6.md)).


## 1. Which zones are served

**R-DHCP-1** (built; golden gateway-multi-lan; rig H8, V.Z1, V.Z2) The **served zones** shall be the LAN zones, in file
order, with `dhcp.enabled` true (default true) **and** `dhcp` in the zone's effective service list (`lan[].to_local` when present, else `firewall.lan_to_local`,
default `[ssh, dhcp, dns, icmp]`). Reason (SR-023): Kea receives the initial DISCOVER/REQUEST on a raw (AF_PACKET) socket before netfilter, so the firewall's input
verdict cannot stop it; the zone's service list therefore decides at the Kea level. Was SPEC 4.3, R-2.6 (DHCP part), SR-023.

**R-DHCP-2** (built; rig H8) When no zone is served the plan shall: write no Kea file, still own
`/etc/kea/kea-dhcp4.conf` (an existing one is removed as stale, [apply.md](apply.md)), and set `kea-dhcp4.service` disabled and stopped (component `dhcp`). The `kea`
package is not added (and not removed).

`dmzctl validate` warns (not an error) for each zone with DHCP enabled that is not served: `zone '<zone>': dhcp is enabled but 'dhcp' is not in its to_local
services, so Kea does not answer there` ([cli.md](cli.md) owns the warning list).

## 2. The configuration file

**R-DHCP-3** (built; goldens; TestRender_RDHCP3_RDNS1_FamilyValues, TestKeaSocket_RDHCP3, TestRender_RDHCP3_DebianKeaOnlySocketDiffers, TestRender_RAPPLY3_DebianFamily) With at least one served zone the plan
shall install `/etc/kea/kea-dhcp4.conf`: owner root, group `kea`, mode 0640 (what Arch's tmpfiles rule sets at every boot; anything else is rewritten by the next
apply and restarts Kea, found by rig C3), component `dhcp`, notify `restart kea`, validate `kea-dhcp4 -t %s` (a syntax check that loads no hooks, opens no sockets and
does not check interfaces), package `kea`, service `kea-dhcp4.service` enabled and started. **Debian** (R-APPLY-3, Q-PKG-9; Kea 2.6.3): group `_kea`; validate `runuser -u _kea -- kea-dhcp4 -t %s` (the enforcing
AppArmor profile takes `dac_override` from root, which then cannot enter `/etc/kea`, `_kea:_kea 0750`); service `kea-dhcp4-server.service`; and the `control-sockets` row below is one
`control-socket` object with the same two keys (Kea 2.x refuses the list). Nothing else in the file differs: with that change all 23 golden files pass Kea 2.6.3's check. The content is JSON, 2-space indent, keys in the order below, a final newline.
One object `Dhcp4`:

| Key | Value |
|---|---|
| `interfaces-config` | `interfaces`: the served zones' interface names in order (never the WAN, the HA link or `*`); `dhcp-socket-type` `raw`; `service-sockets-max-retries` 20; `service-sockets-retry-wait-time` 5000 (the LAN address may appear after Kea starts) |
| `control-sockets` | `[{socket-type: unix, socket-name: /run/kea/kea4-ctrl-socket}]` on Arch; on Fedora `/var/run/kea/kea4-ctrl-socket`, the only directory Fedora's Kea build accepts (`kea-dhcp4 -t`; `/var/run` is a link to `/run`, so the same socket) (TestRender_RDHCP3_RDNS1_FamilyValues, TestKeaSocket_RDHCP3) |
| `lease-database` | `type` `memfile`, `persist` true, `name` `/var/lib/kea/kea-leases4.csv`, `lfc-interval` 3600 |
| `valid-lifetime` | the **first served** zone's `dhcp.lease_time` (default 3600) |
| `authoritative` | true |
| `multi-threading` | `enable-multi-threading` true, `thread-pool-size` 4, `packet-queue-size` 1024 (was 64: rig phase K, runs 399 to 405 on both rigs, hosta's Kea counted `pkt4-queue-full` 1307 of 11051 received packets and lost offers and ACKs in a storm of 200 clients a second; test `TestKea_RDHCP3_PacketQueueHoldsAStormBurst`) |
| `hooks-libraries` | `[{library: libdhcp_lease_cmds.so}]`, plus the HA hook (R-DHCP-7) with HA, plus (schema 2, when lease names are on, R-DHCP-9) `libdhcp_run_script.so` with `name` `/usr/share/kea/scripts/kea-leaselink` (the Zig hook binary, R-DNSN-13) and `sync` false (R-DNSN-7) |
| `subnet4` | one entry per served zone (R-DHCP-4), then one per relay subnet of the served zones (R-DHCP-10) |
| `loggers` | `[{name: kea-dhcp4, severity: INFO, debuglevel: 0, output_options: [{output: stdout}]}]` (journald via the unit) |

**R-DHCP-4** (built; goldens gateway-standalone, gateway-multi-lan) Subnet entry of the served zone with 1-based position *k* among the served zones, keys in order:

| Key | Value |
|---|---|
| `id` | *k* (so ids follow the served order: a zone that stops being served renumbers the later ones) |
| `subnet` | the zone's primary network (`lan.address`'s network); secondary networks get no subnet and no pool |
| `pools` | `[{pool: "<first> - <last>"}]` from `dhcp.range` (required when DHCP is enabled; inside the network, excluding the box's addresses, the VIP and every reservation: [validation.md](validation.md)) |
| `option-data` | R-DHCP-5 |
| `reservations` | per `dhcp.reservations` item inside the zone's network (R-DHCP-13), in order: `{hw-address: <mac, lower-case colon form>, ip-address: <ip>}` plus `hostname: <h>` when given; an empty list when none |
| `valid-lifetime` | only when the zone's `lease_time` differs from the global `valid-lifetime` |

No `interface` key per subnet: Kea refuses a subnet naming an interface that does not exist yet (before a rename), and `interfaces-config` already binds only the
served zones.

**R-DHCP-5** (built; TestTime_RTIME7_RTIME8_RTIME9_Option42; rig H2, V10, V.Z2) Options, in this order:
1. `routers`: the zone's service address (the LAN VIP `ha.vip.lan` under HA, else `lan.address`'s IP).
2. `domain-name-servers`: when the zone has `dns.enabled` (default true), the service address; otherwise `wan.dns` joined with `", "`; the option is omitted when
   that list is empty (a DHCP WAN without `wan.dns`). The address is handed out even when `dns` is missing from the zone's service list (`validate` warns:
   `zone '<zone>': dns is enabled but 'dns' is not in its to_local services, so its clients cannot reach the resolver (they would be handed its address by DHCP)`).
3. `domain-name`: `lan.domain`, only when set.
4. `ntp-servers` (option 42; schema 2 only, [time.md](time.md) R-TIME-7 to R-TIME-9): the zone's own list `lan[].dhcp.ntp_servers` joined with `", "` when it is given, **always**
   (also with the time service off for the zone); otherwise the zone's service address (the VIP under HA) while the zone is served NTP (`lan[].ntp.enabled`, default true);
   otherwise the option is not rendered, so no client is pointed at a server the firewall does not run. A schema 1 document never renders it.
No other option (MTU, static routes, search list) is rendered. (Was: "no other option (NTP, ...)", amended by Q-TIME-1.)

## 3. Firewall interplay

**R-DHCP-6** (built; [firewall.md](firewall.md); rig H9) The firewall's input rule `iifname "<zone if>" udp dport 67 accept` (comment `lan dhcp server` / `lan <zone> dhcp server`) exists for every
zone whose service list has `dhcp`; it admits what passes netfilter (unicast renewals, relayed requests); broadcast requests reach Kea through the raw socket whatever the
verdict, which is why R-DHCP-1 couples the two. Kea's replies leave through the raw socket (the output chain's policy is accept in any case). Under HA the input
chain accepts `tcp dport { 22, 8000 }` from `ha.peer` on the HA link only (the Kea HA API, comment `HA peer: ssh, kea ha api`). There is no DHCP verdict on the
forward path and no reply-symmetry (policy routing) involvement: DHCP is local to each zone. After a virtual link was recreated the apply try-restarts
`kea-dhcp4.service` (Kea binds its raw sockets to the interface index; [apply.md](apply.md)).

## 4. HA: hot standby

**R-DHCP-7** (built; goldens gateway-ha-vpn (primary), gateway-ha-shared-wan-secondary (secondary); rig phase B) With HA on (a single LAN zone; several zones with HA are refused), the second hook shall be:
```
{library: libdhcp_ha.so, parameters: {high-availability: [{
  this-server-name: <me>, mode: hot-standby, heartbeat-delay: 3000, max-response-delay: 10000, max-ack-delay: 5000, max-unacked-clients: 5,
  peers: [<primary entry>, <standby entry>],
  multi-threading: {enable-multi-threading: true, http-dedicated-listener: true, http-listener-threads: 2, http-client-threads: 2}}]}}
```
`<me>` is `dmz-primary` for `ha.role: primary`, `dmz-secondary` for `secondary`. Each peer entry is `{name, url, role}`; the list is always primary first. This node's
entry has `url` `http://<ha.interface.address IP>:8000/`, the other's `http://<ha.peer>:8000/` while the pair is not paired; once the overlay is active (the first apply after pairing) the URLs are the inner addresses of R-SW-39, `http://[<inner>]:8000/`, and the native tcp 8000 rule is gone (R-SW-43, Q-HA-28; TestOverlay_RSW43_InnerAddressesOnceActive). Until the pair is paired the standby's Kea is configured but stopped (TestHold_RSW43_UnpairedStandbyKeaIsStopped), so a new pair serves DHCP from the primary only. Roles: `dmz-primary` `primary`, `dmz-secondary` `standby`. The HA
traffic runs on Kea's own HTTP listener (no `kea-ctrl-agent`); the listener binds the address of this node's entry. Plain HTTP on the HA link; the link is trusted
([ha.md](ha.md), SR-008). The same config applies with a shared WAN port: R-SW changes nothing in Kea. Was SPEC 4.3 "HA".

## 5. Leases, the control socket and lease names

**R-DHCP-8** (built) Leases are kept by Kea in `/var/lib/kea/kea-leases4.csv` (memfile, persistent, cleaned every 3600 s). dmzd never reads the file;
`dmzctl dhcp leases|status|release` and `dmzctl dns leases` use the control socket `/run/kea/kea4-ctrl-socket` (unix stream, one JSON request
`{command, service: [dhcp4], arguments?}` per connection; `lease4-get-all` comes from `libdhcp_lease_cmds.so`). `dmzctl dhcp history` reads the `kea-dhcp4` journal.
Command behaviour: [cli.md](cli.md).

**R-DHCP-9** (built, gap; rig N2, N3, N4; Q-DNS-5, Q-DNS-6) DHCP lease names in DNS. **Schema 1** (kept): no Kea hook is rendered; `dmzctl dns leases --sync` pulls `lease4-get-all`,
maps active leases with a hostname to `<label>.<zone domain>` for zones with `dns.register_leases` and a `domain`, and writes `/etc/dmz/dns-leases.lua` for dnsdist. **Schema 2** (dmzd): the names daemon
owns the table ([dns-names.md](dns-names.md), R-DNSN-1 to R-DNSN-11): Kea's `libdhcp_run_script.so` hook (R-DNSN-7) hands each lease event to it, it pushes names to dnsdist over the console, and
`dmzctl dns leases --sync` goes through the daemon. Reservation hostnames are names the box itself answers (dns.md) and win over a lease of the same name. **Gap:** the stage 2 daemon
`dmz-leased` (Zig) is not built here; the Go names daemon replaces it (Q-CORE-4).

## 6. Relay subnets: remote subnets behind a DHCP relay

A relay (a router running a DHCP relay agent, `dhcp-helper`, an ISC relay) forwards a remote client's broadcast to the server as a unicast with `giaddr` set to the relay's own address on the client's network. Kea answers it
only when `giaddr` is inside a configured `subnet4`; the box has no interface on that subnet, so it needs the subnet written down (Q-DHCP-2, owner 2026-11-13, option A) and a route back to it.

**R-DHCP-10** (built; TestRelay_RDHCP10_KeaSubnets, TestRelay_RDHCP10_Golden, TestRelay_RDHCP10_HAPairRendersTheSame, TestRelay_RDHCP10_NoRelayNoChange; golden testdata relay-subnets; Q-DHCP-2, Q-DHCP-1) For every entry of a served zone's
`lan[].dhcp.relay_subnets` ([config.md](config.md) R-CFG-52, [validation.md](validation.md) R-VAL-442) the Kea file shall carry one more `subnet4`, after all the zones' own, zone by zone in file order. Its keys, in order: `id`, `subnet`,
`pools` (one pool, the entry's `range`), `option-data` (R-DHCP-12), `reservations` (the zone's reservations inside the subnet, R-DHCP-13; `[]` when none) and, when the zone's lease time differs from the global `valid-lifetime`, `valid-lifetime` (the zone's value). The **id** is the
network address as a 32-bit number (`10.200.1.0/24` is 180879616): it depends only on the subnet, so it does not move when another subnet is added, removed or reordered (Q-DHCP-1), and, as validation keeps relay subnets out of
0.0.0.0/8, it can never meet a zone's position id of R-DHCP-4 (1, 2, ...). No `relay` key and no `interface` key is rendered: Kea picks the subnet from `giaddr`, and `interfaces-config` is unchanged (the zone's interface, raw sockets: a relayed packet arrives on the zone's interface). **A relay must be pointed at the nodes' own addresses** (both nodes of a pair), **not at the VIP**: Kea's udp socket on port 67
is bound to the interface's primary address and the VIP is added later by keepalived, so a relayed unicast to the VIP reaches the interface and Kea never sees it (rig run 375: the packets arrived on `ens19`, Kea counted none). **A relay must therefore be pointed at each node's own address, never at the VIP** (owner, Q-DHCP-4, 2026-11-16: "we must answer consistently. We'll just let people know that's required"): Kea keeps `dhcp-socket-type: raw`, which sees a packet before the firewall, so a redirect of the VIP onto the node cannot work, and `udp` cannot serve directly connected clients. A relay that can name only one server is given one node's address. The operator documentation says so, and a relay pointed at the VIP is counted and alerted on (R-DHCP-15).
The standby of a pair stays quiet while the active node answers (hot-standby, R-DHCP-7). A zone that is not served (R-DHCP-1) serves no relay subnets. In an HA pair both nodes render the same
subnets, so the hot-standby hook ([ha.md](ha.md), R-DHCP-7) replicates their leases like the zone's own. **Proven on a real Kea by rig block K9** (run 377, rig-1: 2000 of 2000 relayed clients leased, each in its own relay's subnet, through dhcp-helper pointed at both nodes' addresses): Kea's selection by giaddr and the reply by unicast to `giaddr` through the route of R-DHCP-11.

**R-DHCP-11** (built; TestRelay_RDHCP11_RouteBack; Q-DHCP-2, R-RT-1) The reply to a relayed request goes by unicast to `giaddr`, so the box shall have a route to every relay subnet. Each relay subnet is a **static route of its zone**:
`to` the subnet, `via` the entry's `via` (the relay's address on the zone's network: the relay is the next hop towards its own subnet), as if the document had a `routes:` entry (R-RT-2, R-RT-3) for it, appended after the
document's own. So the zone's networkd file carries `[Route] Destination=<subnet> Gateway=<via>` (both nodes of a pair), and the anti-spoof rule accepts the subnet as a source on that zone's interface (Q-RT-1), which a relayed
client's later unicast renewal needs. The `routes:` section stays for networks that are not DHCP clients; a relay subnet may lie inside or around a `routes:` entry (the more specific route wins), only the same prefix twice is refused (R-VAL-442, Q-DHCP-7, TestRelay_QDHCP7_RelaySubnetInsideARoute). The input rule `iifname "<zone>" udp dport 67 accept` of R-DHCP-6 (present
when `dhcp` is in the zone's services) admits the relay's unicast; no new rule is needed. Relayed clients are **not** given forwarding or NAT by this key: the firewall treats their traffic as it treats any routed network
behind a zone (R-RT-3), and `snat` and the zone sets are unchanged.

**R-DHCP-12** (built; TestRelay_RDHCP12_Options, TestRelay_RDHCP12_ClassifyRelayLease, TestRelay_RDHCP12_LeaseNamesAndResolver; Q-DHCP-2, R-DNSN-2) A relay subnet's `option-data`, in this order, is R-DHCP-5's with these differences:
`routers` is the entry's `gateway` (the subnet's first address when none is given), not the box; options 6, 42 and 15 are the zone's own unless the entry's `options.dns_servers`, `options.ntp_servers` or `options.domain`
replaces them. Leases from relay subnets are the zone's leases for every other service: the zone's lease-name table (`/etc/dmz/leased.json`, R-DNSN-7) lists the relay subnets among the zone's networks, so the names rules
(R-DNSN-2 rule 4) name `laptop` under `<zone domain>` when the lease is in a relay subnet (before, such a lease was skipped as "its zone does not register lease names"), and the hook, the ledger and the peer sync need no change;
dnsdist's zone `nets` (R-DNS-7) and chrony's `allow` lines (R-TIME-5) include the relay subnets of the zone, so the clients can use the resolver and the time service they are handed.

**R-DHCP-13** (built; TestRelay_RDHCP13_ReservationsGoToTheirSubnet, TestRelay_RVAL453_ReservationInARelaySubnet; Q-DHCP-5) **Reservations in a relay subnet.** A zone's `dhcp.reservations` may hold addresses in one of the zone's
relay subnets as well as in its own network (validation R-VAL-453). Each reservation is rendered in the Kea `subnet4` that holds its address, in document order: the zone's own subnet carries the reservations inside the zone's
network, each relay subnet those inside it. There is no new key: `dmzctl dhcp reserve` and the lease-name table (R-DNS-8, R-DNSN-7) treat a relay reservation like any other. A relay subnet's reservations replicate in a pair like its leases (R-DHCP-7).

**R-DHCP-14** (built; TestReservations_RDHCP14_InsideTheRangeIsAccepted, TestRelay_RVAL453_ReservationInARelaySubnet; golden_errors dhcp-range-contains; Q-DHCP-6) **A reservation may be inside the dynamic range**, of the
zone or of a relay subnet; validation does not refuse it (R-VAL-220 removed). Kea (`reservations-out-of-pool` left at its default, false) skips a reserved address when it allocates to other clients, so a pinned host keeps its
address without moving it out of the pool. When another client already holds the address as the reservation is added, Kea gives the reserved client a different address until that lease ends or the other client renews,
at which point Kea moves the other client off; `dmzctl dhcp leases --ip <ip>` shows who holds it.

**R-DHCP-15** (built, gap; rig I3.rules I3.counted I3.sender-listed I3.client-not-raised I3.standby-counts-nothing I3.relay-counted I3.relay-raised (passed on rig-1 run 1257; passed on rig-sa run 1259, 2.1.15); TestDhcpToVip_RDHCP15_EveryHANodeWithDHCPCounts, TestDhcpToVip_RDHCP15_CountOnlyNeverBroadcast, TestStripCounter_RFW14_NamedCounterStays, TestNetns_RDHCP15_UnicastToTheVIPIsCountedNeverJudged, TestDHCPVIP_RDHCP15_SendersFromTheRuleset, TestDHCPToVIP_RDHCP15_NamesTheSenderAndTheNodes, TestDiagnose_RDHCP15_ListsTheSenders; goldens of the five HA examples with DHCP; owner 2026-11-29, NEXT-RELEASE section 2)
**DHCP sent to a LAN VIP is counted and raises an alert.** Kea never answers DHCP addressed to a VIP (R-DHCP-10, Q-DHCP-4), so a relay pointed at the VIP leaves
its clients without leases, silently. On every HA node with a zone Kea serves (R-DHCP-1), always on, the main ruleset shall carry, for the LAN VIPs of the served
zones (the first zone's `ha.vip.lan`, a `ha.vip.secondary` address inside a served zone's networks, `ha.vip.zones` of a later served zone; never a WAN VIP):
the named counters `dhcp_relay_to_vip` and `dhcp_client_to_vip`, the dynamic sets `dhcp_relay_to_vip_src` and `dhcp_client_to_vip_src` (`type ipv4_addr`,
`size 1024`, `flags dynamic,timeout`, `timeout 1h`) and, in the input chain right after `iif "lo" accept` ([firewall.md](firewall.md) R-FW-17 item 1a), the two rules
`meta pkttype host ip daddr { <VIPs> } udp sport 67 udp dport 67 counter name dhcp_relay_to_vip update @dhcp_relay_to_vip_src { ip saddr }` (a relay agent) and the
same with `udp sport 68` and `dhcp_client_to_vip` (a client renewing against the VIP), with the comments of the golden. The rules have no verdict: they count and
record the sender and the chain goes on as before, so nothing is ever dropped or accepted by them; they precede `ct state invalid drop` and
`ct state established,related accept` so that every such packet reaches them; packets from `lo` are the node's own. `meta pkttype host` and the VIP as destination
leave out every broadcast: a DISCOVER to 255.255.255.255 or to the subnet broadcast never matches. `rule_counters: false` keeps both rules as written (their
counter is a named one, R-FW-14). Only the node that holds a VIP receives unicast to it (keepalived answers ARP for the VIP on that node only, R-HA-2; on the other
node a frame for the VIP is not local and never reaches the input chain), in VIP-HA and in the shared-WAN shape alike, where the LAN VIP is keepalived's too: the
standby counts nothing, by construction. The hold ruleset (R-FW-5) carries none of it: it allows no counter, it is in force only from boot until the main ruleset
loads (and the replace starts the counters again from zero), and a relay that keeps sending is counted a moment later by the main ruleset.

The daemon exports the counters as `dmz_nft_counter_packets_total{name="dhcp_relay_to_vip"|"dhcp_client_to_vip"}` like every named counter and each sender in the
sets as `dmz_dhcp_to_vip_sender{kind="relay"|"client",sender}` = 1. While a **relay** is in its set the alert engine raises **AL-DHCP-1** (critical, at once, one per
relay, subject `<sender> (relay)`); a client is counted and listed but never raised, since it renews by broadcast at rebinding (owner, 2026-11-30: "We'll let clients revert to broadcast."): the reason names the sender and, for each VIP, this node's own address in the VIP's network and the peer's (`ha.peer_lan`
when the document names it, otherwise "the peer's own address on <interface>"), and the fix: point the relay's helper addresses at the nodes' own addresses, never
at the VIP (R-DHCP-10). It clears when the sender's entry expires, an hour after its last packet. `dmzctl doctor` lists the senders (check `dhcp.vip`: one defect per relay with the same text, one OK line per client; OK when there is none). Gap: no bed or rig run of a real relay pointed at the VIP yet; the packet test is the netns tier.

**R-DHCP-16** (built; TestDhcpOptions_RDHCP16_Validation, TestKea_RDHCP16_Overrides; Q-DHCP-8) DHCP options can be overridden at three levels, each an `options` mapping:
the zone (`lan[].dhcp.options`: `dns_servers`, `tftp_server`, `boot_file`), a relay subnet (`relay_subnets[].options`: those three and `ntp_servers`, `domain`)
and a reservation (`reservations[].options`: all five). `dns_servers` and `ntp_servers` are non-empty lists of IPv4 addresses, `domain` a lower-case domain
name, `tftp_server` an IPv4 address or a host name, `boot_file` a file name or URL of 1 to 127 characters (letters, digits and `. _ - / : + ~ = ? & @`; no comma, space,
quote or shell character). The zone's `dns_servers` replace the generated option 6 (this box, the VIP, or the WAN's resolvers) for the zone and the relay subnets that
give none; a relay subnet's own values win over the zone's. `tftp_server` is option 66 (`tftp-server-name`) and, when it is an IPv4 address, the subnet's
`next-server` (siaddr); `boot_file` is option 67 (`boot-file-name`) and the BOOTP file field (`boot-file-name` of the subnet); many PXE ROMs read the header
fields, not the options. A reservation's options are that reservation's own `option-data` in Kea (over the subnet's, and over a split slice's where they
name the same option), with its own `next-server` and `boot-file-name`. Nothing changes when no `options` is given.

## Deviations from earlier documents

- SPEC 4.3 "If `lan.dhcp.enabled: false`, the unit is disabled and no config is written": also true when `dhcp` is missing from the zone's services (R-DHCP-1),
  and per zone with several LANs; the config file is then removed as stale, not only left unwritten.
- SPEC 4.3 "Options handed to clients: ... DNS server = same": only when the zone's DNS is enabled; otherwise `wan.dns` (or no option).
- SPEC 3.1 rule 6 says DHCP hands out the LAN address as DNS "if DHCP is enabled and DNS is enabled"; the per-zone `to_local` is not consulted for the DNS option (only warned).
- SPEC 4.3 "Journald logging": Kea logs to stdout, which the unit sends to the journal.
- R-2.6 "Kea listens on exactly the LAN links": on exactly the served zones' interfaces (R-DHCP-1).
- DNS-DESIGN.md / LEASED-SPEC.md describe the lease-name hook and `dmz-leased` as the planned side; as built it is the `dmzctl dns leases --sync` pull (stage 1).
- There is no global DHCP setting: lease time, range, reservations and options are per zone; the global `valid-lifetime` is a byproduct (the first served zone's value).
