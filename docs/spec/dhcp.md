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

**R-DHCP-3** (built; goldens) With at least one served zone the plan
shall install `/etc/kea/kea-dhcp4.conf`: owner root, group `kea`, mode 0640 (what Arch's tmpfiles rule sets at every boot; anything else is rewritten by the next
apply and restarts Kea, found by rig C3), component `dhcp`, notify `restart kea`, validate `kea-dhcp4 -t %s` (a syntax check that loads no hooks, opens no sockets and
does not check interfaces), package `kea`, service `kea-dhcp4.service` enabled and started. The content is JSON, 2-space indent, keys in the order below, a final newline.
One object `Dhcp4`:

| Key | Value |
|---|---|
| `interfaces-config` | `interfaces`: the served zones' interface names in order (never the WAN, the HA link or `*`); `dhcp-socket-type` `raw`; `service-sockets-max-retries` 20; `service-sockets-retry-wait-time` 5000 (the LAN address may appear after Kea starts) |
| `control-sockets` | `[{socket-type: unix, socket-name: /run/kea/kea4-ctrl-socket}]` |
| `lease-database` | `type` `memfile`, `persist` true, `name` `/var/lib/kea/kea-leases4.csv`, `lfc-interval` 3600 |
| `valid-lifetime` | the **first served** zone's `dhcp.lease_time` (default 3600) |
| `authoritative` | true |
| `multi-threading` | `enable-multi-threading` true, `thread-pool-size` 4, `packet-queue-size` 64 |
| `hooks-libraries` | `[{library: libdhcp_lease_cmds.so}]`, plus the HA hook (R-DHCP-7) with HA, plus (schema 2, when lease names are on, R-DHCP-9) `libdhcp_run_script.so` with `name` `/usr/share/kea/scripts/kea-leaselink` and `sync` false (R-DNSN-7) |
| `subnet4` | one entry per served zone (R-DHCP-4) |
| `loggers` | `[{name: kea-dhcp4, severity: INFO, debuglevel: 0, output_options: [{output: stdout}]}]` (journald via the unit) |

**R-DHCP-4** (built; goldens gateway-standalone, gateway-multi-lan) Subnet entry of the served zone with 1-based position *k* among the served zones, keys in order:

| Key | Value |
|---|---|
| `id` | *k* (so ids follow the served order: a zone that stops being served renumbers the later ones) |
| `subnet` | the zone's primary network (`lan.address`'s network); secondary networks get no subnet and no pool |
| `pools` | `[{pool: "<first> - <last>"}]` from `dhcp.range` (required when DHCP is enabled; inside the network, excluding the box's addresses, the VIP and every reservation: [validation.md](validation.md)) |
| `option-data` | R-DHCP-5 |
| `reservations` | per `dhcp.reservations` item in order: `{hw-address: <mac, lower-case colon form>, ip-address: <ip>}` plus `hostname: <h>` when given; an empty list when none |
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

## Deviations from earlier documents

- SPEC 4.3 "If `lan.dhcp.enabled: false`, the unit is disabled and no config is written": also true when `dhcp` is missing from the zone's services (R-DHCP-1),
  and per zone with several LANs; the config file is then removed as stale, not only left unwritten.
- SPEC 4.3 "Options handed to clients: ... DNS server = same": only when the zone's DNS is enabled; otherwise `wan.dns` (or no option).
- SPEC 3.1 rule 6 says DHCP hands out the LAN address as DNS "if DHCP is enabled and DNS is enabled"; the per-zone `to_local` is not consulted for the DNS option (only warned).
- SPEC 4.3 "Journald logging": Kea logs to stdout, which the unit sends to the journal.
- R-2.6 "Kea listens on exactly the LAN links": on exactly the served zones' interfaces (R-DHCP-1).
- DNS-DESIGN.md / LEASED-SPEC.md describe the lease-name hook and `dmz-leased` as the planned side; as built it is the `dmzctl dns leases --sync` pull (stage 1).
- There is no global DHCP setting: lease time, range, reservations and options are per zone; the global `valid-lifetime` is a byproduct (the first served zone's value).
