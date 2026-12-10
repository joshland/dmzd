# IPV6: IPv6 and 6in4 tunnels


Areas: **R-V6** (IPv6 addressing, RA, sysctl, DNS, HA) and **R-HE** (the 6in4 tunnel to a broker, Hurricane Electric style). This is the earlier IPv6 and 6in4 specs
**as built**. Key types and defaults (`wan.ipv6.*`, `lan[].ipv6.*`, `ha.vip.lan6`, `firewall.inbound`): [config.md](config.md); validation texts:
[validation.md](validation.md); firewall rules (ICMPv6 set, antispoof, pinholes, proto 41, MSS clamp): [firewall.md](firewall.md); the resolver:
[dns.md](dns.md); keepalived and conntrackd: [ha.md](ha.md); networkd file rules in general: [network.md](network.md).


## 1. What is built and what is not

Built: WAN `mode` `static`, `slaac` or `tunnel` (6in4); per LAN zone one explicit /64 with RA (SLAAC) and RDNSS; v6 firewall (routed, no NAT66, explicit
pinholes); DNS on v6; HA with a 6in4 tunnel on the WAN VIP, a shared LAN gateway address and radvd on the master.

**R-V6-1** (built, gap; TestPD_Render, TestPD_NoPDLeavesTheNetworkUntouched, TestPD_DhcpWanAsksForBoth, TestSharedWANTunnel; Q-FEAT-3, [not-built.md](not-built.md)) The following are not implemented and are refused or absent: WAN `dhcpv6` and `dhcpv6-pd` (refused:
`wan.ipv6.mode: must be one of slaac, static, tunnel (dhcpv6 and dhcpv6-pd are not supported yet)`); prefix delegation; stateful DHCPv6 (Kea6) and DHCPv6 on the
LANs (RA flags `Managed`/`OtherInformation` are always off); LAN `prefix: auto` (refused; Q-V6-5 replaced it by `assign`, R-V6-13); several tunnels or several WANs
(R-4.5); a per-node static or SLAAC v6 WAN with HA; IPv6 on a shared WAN port (`wan.ipv6: not allowed with ha.wan.shared yet ...`); VPN tunnels and peers
over v6 (R-3.6); BIRD over v6 (R-3.8); v6 in `dmzctl conn/fw/addr/dhcp/vpn explain` (R-3.9); NPTv6/NAT66; the validator warning for a private `local_ipv4`
behind NAT (R-4.3); `dmz-setup` import of the tunnel page (R-4.9); the tunnel route metric "from the v6 default-route order" (R-4.1).
**dmzd deviations (schema 2 only; schema 1 keeps every refusal above):** `ipv6_pd:` (LAN IPv6 by DHCPv6 prefix delegation through networkd, Q-FEAT-3) is built, so "prefix delegation" and a WAN `dhcpv6` request are no longer refused in a schema 2 document with `ipv6_pd`; a 6in4 tunnel on a shared WAN (`ha.wan.shared` with `wan.ipv6.mode: tunnel`) is accepted (the tunnel ends on the active node's DHCP address, `local_ipv4` must be `auto`, `tunnel.update` required, the lease hook tells the broker at once, `ha.vip.wan` is not needed), where schema 1 refuses `wan.ipv6` on a shared WAN (DEVIATIONS: Q-FEAT-3 and the 2026-10-30 direction). Everything else in the list stays not built.

## 2. Turning IPv6 on

**R-V6-2** (built; goldens gateway-standalone vs gateway-ipv6) IPv6 is **on** when `wan.ipv6` is
present or any LAN zone has `ipv6`. Off: the sysctl file disables IPv6 (`disable_ipv6 = 1`), no v6 address, `LinkLocalAddressing=no` everywhere, no v6
firewall rules beyond the base ones of [firewall.md](firewall.md). On: the sysctl block of [network.md](network.md) R-NET-7 (forwarding on, `default.accept_ra = 0`, redirects off,
temporary addresses off, `disable_ipv6 = 0` explicitly), dnsdist also listens on `[::]:53` ([dns.md](dns.md)), the v6 rules of [firewall.md](firewall.md), and with HA
conntrackd syncs `IPv6-ICMP` (R-V6-10). Kernel RA processing is never used: networkd handles the SLAAC WAN's RAs in user space.

## 3. WAN

**R-V6-3** (built; golden gateway-ipv6; rig phase V `.v6`) `wan.ipv6.mode: static`: `10-dmz-wan.network` gets, after the
IPv4 lines, `Address=<wan.ipv6.address>` and `Gateway=<wan.ipv6.gateway>` (the address is a global or ULA interface address with prefix /126 or larger; the gateway
is link-local or inside that network), then `LinkLocalAddressing=ipv6`, `IPv6AcceptRA=no`.

**R-V6-4** (built; no golden) `wan.ipv6.mode: slaac`: no v6 address line; `LinkLocalAddressing=ipv6`, `IPv6AcceptRA=yes`, and a
section `[IPv6AcceptRA]` `UseDNS=no` after the `[DHCPv4]` section (if any) and before `[Link]`. The default route comes from the router advertisement; `address`,
`gateway`, `tunnel` are refused with `slaac`.

`wan.ipv6.mode: tunnel`: the WAN device itself gets **no** v6 (`LinkLocalAddressing=no`, `IPv6AcceptRA=no`); everything is on the tunnel device (section 6).

## 4. LAN zones

**R-V6-5** (built; goldens gateway-ipv6, gateway-6in4, gateway-ha-6in4; rig V.S1-S5) Per LAN zone with `ipv6`:
- `prefix`: required, a global or ULA /64.
- this node's address: `ipv6.address` (an interface address inside the prefix, not the subnet-router anycast `::`), default `<prefix>::1/64`. Rendered as
  `Address=<addr>` after the IPv4 addresses in the zone's `.network`, with `LinkLocalAddressing=ipv6` and `IPv6AcceptRA=no`.
- advertised DNS servers (RDNSS): `ipv6.dns: auto` (default) = [this node's address] when the zone's `dns.enabled`, else none; `false` = none; a list = those
  addresses. Under HA every entry equal to this node's own address is replaced by the shared gateway address (R-V6-9), so `auto` advertises the VIP.
- several zones may each have a /64; prefixes must not overlap each other, the static WAN network or the tunnel /64 (`ipv6: <a> <n> overlaps <b> <n>`).

**R-V6-6** (built; goldens gateway-ipv6, gateway-6in4; rig V.S1) RA without HA: when the zone
has `ipv6.ra` true (default) and HA is off, networkd sends the advertisements. `[Network]` gets `IPv6SendRA=yes` (after `IPv6AcceptRA=no`, before the VLAN lines),
and after `[Network]` (and any `[BridgeVLAN]` sections) the zone's `.network` gets:
```
[IPv6SendRA]
Managed=no
OtherInformation=no
RouterLifetimeSec=1800
EmitDNS=yes                    | EmitDNS=no   (when the RDNSS list is empty)
DNS=<a> <b> ...                  (space-separated; only with EmitDNS=yes)

[IPv6Prefix]
Prefix=<prefix>
OnLink=yes
AddressAutonomousConfiguration=yes
```
With `ra: false` the address is configured and nothing is advertised (no golden). No DNSSL, no route information, no explicit prefix lifetimes (networkd defaults).

**R-V6-13** (built; TestRouted_RVAL445to448, TestRoutedMulti_RVAL448, TestSlotPrefix_RV613, TestAssign_RV615_RendersAsTheExplicitPrefix, TestConvert_RMIG12_RoutedPrefixIsToVerify; rig M.v6assign (written, not yet run); Q-V6-4, Q-V6-5) `wan.ipv6.tunnel.routed` and `lan[].ipv6.assign`. `routed` lists the prefixes the broker routes to the tunnel (a /48 and/or /64s, at least /16, no overlap with each other or the tunnel's own `client_ipv6` /64). A LAN's /64 is either explicit (`ipv6.prefix`) or `ipv6.assign: <n>`, the n-th /64 of the routed space (the entries in order, each in address order, from 0) checked out in the file and kept; exactly one of the two. There is no `prefix: auto`: a derived prefix would move, a slot does not. The slot is a number in the file, so it is stateless, identical on an HA pair, and adding or removing a zone never moves another. An explicit prefix always wins and is never changed; with `routed` set it must lie inside one entry (without `routed` there is no check). An assigned slot that equals another LAN's prefix (assigned or explicit) or overlaps a route destination (`routes[].to`) is a validation error, not a silent skip (R-VAL-445 to R-VAL-448). The assigned /64 is resolved before anything else reads the document, so RA, RDNSS, the firewall, DNS and HA treat it exactly as the same explicit prefix: the render is byte-identical (TestAssign_RV615_RendersAsTheExplicitPrefix). If the broker changes the routed /48 only the `routed:` line changes. `dmzctl plan` has no configuration diff; it shows the rendered-file diff, where the prefix change appears in the RA and network files. The OPNsense/pfSense migrator keeps writing explicit prefixes, never `assign` or `auto` (R-MIG-12). Not here: IPv6 BGP and OSPFv3 (Q-VPN-1), reserving a sub-prefix for BGP-learned networks.

**R-V6-14** (built; TestWarnings_RV614_PrivateTunnelAddress; Q-V6-3) **A 6in4 tunnel behind NAT is named.** When the tunnel's local address (`local_ipv4`, else the static WAN address) is private (RFC 1918) or shared address space (100.64.0.0/10), validation and apply shall warn: `wan.ipv6.tunnel: the tunnel's local address <ip> is private, so the box is behind NAT: the broker must be given the public address, and the NAT must pass protocol 41 to this box`. A DHCP WAN with `local_ipv4: auto` gives no warning (its address is not known then).

**R-V6-7** (built; [firewall.md](firewall.md)) No NAT66: LAN prefixes are routed. Unsolicited inbound v6 is dropped except `firewall.inbound` pinholes (`{to, proto, ports, from:
wan|any}`, `to` inside some LAN prefix), which become forward-chain accepts towards the LAN whose prefix holds `to` (all LANs when none), from the WAN group (the WAN and
its tunnel) unless `from: any`; an `icmp` pinhole admits echo-request at 20/second. The ICMPv6 mandatory set, the per-LAN v6 source check and `fib saddr . iif oif
missing` (antispoof), and the v6 echo and ssh meters are [firewall.md](firewall.md). Was R-3.3, R-3.4.

**R-V6-8** (built; [dns.md](dns.md); rig V.S3) DNS over v6: dnsdist listens on `[::]:53` when IPv6 is
on; a zone's v6 prefix is part of its DNS ACL; AAAA records come from recursion and from `dns.overrides.hosts` entries with v6 addresses ([dns.md](dns.md)). Lease names
have A records only.

## 5. HA

**R-V6-9** (built; golden gateway-ha-6in4; rig phase B `V6.*`) IPv6 with HA (`ha.enabled`):
- WAN: only `mode: tunnel` is accepted (`wan.ipv6: with ha only mode 'tunnel' is supported ...`); `ha.vip.wan` is required and the tunnel's local address is
  the WAN VIP: `local_ipv4` must be `auto` or the VIP's address, and the model sets it to the VIP either way (R-HE-2).
- LAN (the single LAN zone of an HA pair): `lan.ipv6.address` (this node's own) and `ha.vip.lan6` (the shared gateway, inside the prefix, different from the own
  address) are required.
- networkd never sends RAs under HA (no `IPv6SendRA`); the tunnel's `.network` has `ActivationPolicy=manual` (R-HE-3).
- radvd (R-V6-11) and the script `ipv6.sh` (R-V6-12) move the v6 pieces with the VRRP state. The v4 VRRP instance is the only source of truth: keepalived carries no v6
  VIPs.
- sysctl: `net.ipv6.ip_nonlocal_bind = 0` (all HA, [network.md](network.md) R-NET-7): nothing binds the VIP; the sit device only uses it as its local address.

**R-V6-10** (built; golden gateway-ha-6in4 `etc__conntrackd__conntrackd.conf`; rig `V6.sync`, `V6.session`)
conntrackd ([ha.md](ha.md)) ignores, besides the v4 ones, `IPv6_address <a>` for every LAN zone's own v6 address, the shared `ha.vip.lan6`, and the tunnel's client address
(sorted, one line each), and syncs protocol `IPv6-ICMP` in addition to TCP, UDP, ICMP whenever IPv6 is on. Forwarded inner v6 flows are synced like v4 ones; the
tunnel's outer protocol-41 state is not synced and not needed.

**R-V6-11** (built; golden gateway-ha-6in4 `etc__radvd.conf`) With HA and at least one LAN zone with `ipv6.ra` true: package
`radvd`; `/etc/radvd.conf` (0644, component `ha`, no notify, owned); service `radvd.service` **not enabled, state left alone** (the notify script starts and stops it).
Content: the line `# dmzd. radvd runs on the HA master only (keepalived notify script).`, then per such zone, in order, one block
`interface <if> { ... };` followed by a blank line: `AdvSendAdvert on`, `MinRtrAdvInterval 30`, `MaxRtrAdvInterval 100` (with the comment of the golden),
`AdvManagedFlag off`, `AdvOtherConfigFlag off`, `AdvDefaultLifetime 1800`, `prefix <prefix> { AdvOnLink on; AdvAutonomous on; AdvValidLifetime 86400;
AdvPreferredLifetime 14400; };`, and when the RDNSS list is non-empty `RDNSS <a> <b> ... { AdvRDNSSLifetime 1800; };`. Layout: the golden.
Without HA (or without an RA zone) `/etc/radvd.conf` is still owned (removed when present), and when IPv6 is on `radvd.service` is disabled and stopped (a box that
was an HA pair). radvd advertises from the node's own link-local address: the router's link-local changes on failover; the old master's stopping radvd sends a
zero-lifetime RA, the new one announces itself on start.

**R-V6-12** (built; golden gateway-ha-6in4 `usr__lib__dmz__ha__ipv6.sh`, `usr__lib__dmz__ha__notify.sh`; rig `V6.state`, `V6.pieces`, `V6.R`, `V6.H`) With HA, when there is anything to move (a `ha.vip.lan6`, a tunnel, or an RA zone), `/usr/lib/dmz/ha/ipv6.sh`
(0755, component `ha`, no notify, owned via `/usr/lib/dmz/ha/*`) is rendered, and keepalived's `notify.sh` calls `[ -x /usr/lib/dmz/ha/ipv6.sh ] &&
/usr/lib/dmz/ha/ipv6.sh "$STATE"` after its conntrackd `case` and before the BIRD gate. `ipv6.sh <STATE>`:
- `MASTER`, in order: per LAN zone with a v6 VIP `ip -6 addr replace <vip/len> dev <if> nodad || logger -t dmz-ha "cannot add the IPv6 gateway address <vip> on <if>"`;
  with a tunnel `ip link set he-<wan> up || logger -t dmz-ha "cannot bring he-<wan> up"`, and with `tunnel.update` first
  `systemctl --no-block start dmz-he-update.timer || logger -t dmz-ha "cannot start dmz-he-update.timer"` and then the background call
  `( /usr/bin/dmzctl ipv6 tunnel update >/dev/null 2>&1 & )` (the broker learns where the tunnel ends now; no `--if-changed`); with an RA zone
  `systemctl --no-block restart radvd.service || logger -t dmz-ha "cannot start radvd"` (restart: an apply that changed the prefix re-runs the script on a running master).
- `BACKUP|FAULT|STOP`, in order: with an RA zone first `systemctl --no-block stop radvd.service 2>/dev/null` (its last RA withdraws this router); per VIP
  `ip -6 addr del <vip/len> dev <if> 2>/dev/null`; with `tunnel.update` `systemctl --no-block stop dmz-he-update.timer 2>/dev/null`; with a tunnel `ip link set he-<wan> down 2>/dev/null`.
- anything else: nothing. Always `exit 0`. Idempotent for the state the node is in.
After every apply with HA and IPv6 on (plan flag `ha_ipv6`), the apply runs `ipv6.sh "$(cat /run/dmz/ha.state)"` when both exist (errors ignored), because
keepalived runs the notify script only on a state change ([apply.md](apply.md)).

## 6. The 6in4 tunnel (R-HE)

Device name: `he-<wan interface name>` (e.g. `he-wan0`). `type` is `he` or `6in4`; it changes only the comment label.

**R-HE-1** (built; golden gateway-6in4; rig V.T0) `/etc/systemd/network/05-dmz-tunnel-he-<wan>.netdev`
(networkd file rules of [network.md](network.md) R-NET-1):
```
# dmzd (6in4 tunnel <type>).
[NetDev]
Name=he-<wan>
Kind=sit
MTUBytes=<mtu>                 (default 1480; 1280-1480)

[Tunnel]
Mode=ip6ip
Independent=yes                (the device exists without a .network naming it as Tunnel=)
Local=<local>                  (R-HE-2)
Remote=<server_ipv4>
TTL=<ttl>                      (default 255; 1-255)
```

**R-HE-2** (built; goldens gateway-6in4 (`any`), gateway-ha-6in4 (VIP)) `Local=` is: `local_ipv4` when it is an
address; else, with HA, the WAN VIP (`ha.vip.wan`); else the static WAN address; else (`auto` on a DHCP WAN) `any`. A private `local_ipv4` (the box behind another
NAT) is accepted without a warning; the upstream NAT must forward protocol 41 to it.

**R-HE-3** (built; golden gateway-6in4; rig V.T0, V.T1) `10-dmz-tunnel-he-<wan>.network`: `[Match] Name=he-<wan>`; `[Network]` `Address=<client_ipv6>` (the tunnel /64,
prefix /126 or larger), `LinkLocalAddressing=ipv6`, `IPv6AcceptRA=no`, `ConfigureWithoutCarrier=yes`; `[Route]` `Destination=::/0` `Gateway=<server_ipv6>`
`GatewayOnLink=yes` (no metric); `[Link]` `RequiredForOnline=no`, plus `ActivationPolicy=manual` with HA. `server_ipv6` is inside the client's network and differs from
it. The tunnel is a virtual link for the apply's teardown step ([network.md](network.md) R-LINK-10): plan entry `{name: he-<wan>, kind: sit, local: <Local= value>, remote:
<server_ipv4>, ttl}`; a live device whose local, remote or TTL differs is deleted before `networkctl reload` ([apply.md](apply.md)). Modules `sit`, `tunnel4`
([network.md](network.md) R-NET-9).

**R-HE-4** (built; [firewall.md](firewall.md); golden gateway-6in4 `etc__dmz__nftables.nft`; rig V.T3, V.T4) Firewall (rules and order in [firewall.md](firewall.md)): protocol 41 accepted on the
WAN from `server_ipv4` only (comment `6in4 from the broker <server>`); ICMP echo-request from `server_ipv4` on the WAN at 5/second (the broker's reachability check); with `update` set, also from `66.220.2.74`, tunnelbroker.net's endpoint checker, at 5/second, right after it (comment `tunnelbroker.net endpoint check (the update is refused without a reply)`: without a reply the broker answers `good 127.0.0.1` and keeps the old endpoint; report-63, TestHE_RHE4_Report63_BrokerEndpointCheckReachesTheWAN); the
tunnel device is in the WAN group (`wan_to_local` services on it, `lan -> wan` forwarding to it, pinholes from it); in the forward chain, after `ct state invalid drop`,
`oifname "he-<wan>"` and `iifname "he-<wan>"` TCP SYNs get `tcp option maxseg size set rt mtu` (comment `MSS clamp to the tunnel MTU`).

**R-HE-5** (built; golden gateway-6in4) With `tunnel.update` set, the plan adds (component `network`):
- `/etc/dmz/he-update.json` (0644, no secrets): JSON, 2-space indent, keys in order `tunnel_id` (string), `username`, `password_file`, `url` (default
  `https://ipv4.tunnelbroker.net/nic/update`), `device` (`he-<wan>`), `wan` (WAN interface name), `server` (`server_ipv4`), `follow_wan` (true when the resolved local
  is not fixed, i.e. `auto` without HA), `state` (`/var/lib/dmz/he-update.json`). Informational: `dmzctl` reads `gateway.yml`, not this file.
- `/etc/systemd/system/dmz-he-update.service` (notify `daemon-reload`): oneshot `ExecStart=/usr/bin/dmzctl ipv6 tunnel update --if-changed`, after
  `network-online.target systemd-networkd.service`, `ConditionPathExists=` the `password_file` (skipped, not failed, while the secret is left for later, R-APPLY-63; report-119, TestHE_RHE5_Report119_UpdateSkippedWithoutItsSecret), confined (SR-027: only `CAP_NET_ADMIN`, for the re-point of R-HE-6 step 4, report-62, TestHE_RHE5_Report62_UpdateUnitMayRepointTheTunnel; `ProtectSystem=strict`, `StateDirectory=dmz`, address families
  `AF_INET AF_INET6 AF_UNIX AF_NETLINK`, ...). Exact bytes: golden.
- `/etc/systemd/system/dmz-he-update.timer` (notify `daemon-reload`): `OnBootSec=1min`, `OnUnitActiveSec=5min`, `AccuracySec=10s`, `WantedBy=timers.target`;
  `dmz-he-update.timer` enabled and started. With HA (Q-V6-2; golden gateway-ha-6in4 `plan.json`, TestHE_RHE5_UpdateFilesAndUnits) it is
  not enabled and not started by the apply (plan: `enabled` false, `state` stopped): `ipv6.sh` starts it on MASTER and stops it on BACKUP, FAULT and STOP (R-V6-12), so
  only the master updates the broker.
The three paths are always owned (removed when the tunnel or `update` goes). `update` is required when the WAN is DHCP and `local_ipv4` is `auto`.

**R-HE-6** (built; rig V.T5, `V6.broker`) `dmzctl ipv6 tunnel update [--if-changed]`:
1. No tunnel configured: error `no 6in4 tunnel configured (wan.ipv6.mode: tunnel)`; no `update` block: `wan.ipv6.tunnel.update is not configured`.
1a. With HA (Q-V6-2; TestUpdateHA_RHE6): when `/run/dmz/ha.state` (R-HA-10) is not `MASTER` (or is missing),
   print `this node is not the HA master (state <STATE|unknown>); the broker is updated by the master only` on stdout, exit 0, no request, no state written.
2. *ip* = with HA and `ha.vip.wan` the WAN VIP's address (no prefix length); else the first global-scope IPv4 address on the WAN device, else the static WAN address;
   none: exit 1, `the WAN <wan> has no IPv4 address yet`.
3. With `--if-changed`, when the state file has the same `ip` and `ok` true: exit 0, `unchanged (<ip>), last update <result>`, no request.
4. When the local follows the WAN (no fixed local, no HA): read the live `local` of `he-<wan>`; when the device exists and its local differs from *ip*, run
   `ip tunnel change he-<wan> local <ip>`; failure: exit 1, `cannot re-point he-<wan> to <ip>: <stderr>`.
5. Read the password: the first line, stripped, of `password_file`, opened without following a symlink; refused when owned by another uid than root (or the caller),
   when any group/other mode bit is set (`... mode <mmmm>; it must be 0600 (nobody else may read it)`), or when empty. The password never appears in output, state or logs.
6. `GET <url>?hostname=<tunnel_id>` (with HA and `ha.vip.wan`: `&myip=<VIP address>`, so the broker never learns a node's own address; TestUpdateHA_RHE6) with HTTP basic auth, `User-Agent: dmzd`, timeout 20 s, certificate verified with the system trust store, **https only**
   (`the update URL must be https://`, also refused by validation), **redirects never followed** (SR-002: the Authorization header must not travel), at most 512 bytes read.
   HTTP error: `the broker answered HTTP <code>`; network error: `cannot reach the broker: <reason>`.
7. Success when the first word of the answer, lower-cased, is `good` or `nochg` and its second word is not `127.0.0.1`: HE.net answers
   `good 127.0.0.1` to a request it could not apply (report-61; TestUpdate_RHE6_Report61_Good127IsAFailure). That answer fails with the hint
   `(the broker could not apply the request: check update.tunnel_id, update.username and the key in password_file, ...)`, and a state file that
   holds it counts as not ok for `--if-changed` and is shown `NOT ACCEPTED` by `status`. Write the state file `/var/lib/dmz/he-update.json`:
   `{"ip", "when" (unix seconds), "ok", "result" (sanitised, at most 80 characters)}`. Print `<ip>: <result>` (exit 0) or, on stderr,
   `<ip>: the broker did not accept the update: <result>` (exit 1).
`dmzctl ipv6 tunnel status` prints the device (state, local, remote, ttl, or `MISSING`), a `ping -6` of `server_ipv6`, the v6 default route, the LAN prefixes and the
last update ([cli.md](cli.md)). Was R-4.4, R-4.8.

**R-HE-7** (built; TestHE_RHE7_TunnelSwitch, TestHE_RHE7_EnabledKey, TestTunnelOff_RHE7; [Q-MIG-5](../decision/Q-MIG-5.md); owner, 2026-11-24: "Hurricane electric migrations might require a feature switch") `wan.ipv6.tunnel.enabled` (boolean, default true). With false the tunnel's settings stay in the file and are validated, and the plan renders no tunnel device or network (R-HE-1, R-HE-3), no protocol-41 rule (R-HE-4) and no update service or timer (R-HE-5); `dmzctl ipv6 tunnel update` (and `status`) says the tunnel is off and exits 0. The LAN IPv6 prefixes behind the tunnel are not announced while it is off. With true, or the key absent, the output is byte-identical to today's (no golden changes).

## Deviations from earlier documents

- Fixed 2026-10-27 (Q-V6-2, Q-PAR-1): with HA and a 6in4 tunnel the broker update timer ran on both nodes and the request carried no `myip`, so
  the standby could register its own address as the tunnel endpoint. Now the timer runs on the master only (`ipv6.sh` starts and stops it; the apply no longer enables
  it), the request carries `myip=<WAN VIP>`, and `dmzctl ipv6 tunnel update` exits 0 doing nothing on a node whose `/run/dmz/ha.state` is not MASTER (R-HE-5, R-HE-6,
  R-V6-12). Goldens changed: gateway-ha-6in4 `plan.json` (timer enabled false, state stopped) and `usr__lib__dmz__ha__ipv6.sh` (timer start and stop lines).
- R-3.1/R-3.2: `dhcpv6`, `dhcpv6-pd`, `prefix: auto`, ULA-from-PD carving, Kea6, managed/other flags and DNSSL are not built (R-V6-1).
- R-3.5 "`accept_ra=2` only on SLAAC WANs": the kernel's RA handling is not used; networkd's `IPv6AcceptRA=yes` does it; sysctl sets only `default.accept_ra = 0`.
- R-3.7 "VRRPv3 carries v6 VIPs ... the VIP's link-local is shared": keepalived carries no v6 VIP; `ipv6.sh` adds `ha.vip.lan6` with `nodad`; there is no shared
  link-local address (radvd uses each node's own; clients follow the zero-lifetime RA of the stopping master and the new master's RA).
- R-3.2 "router advertisements ... from systemd-networkd": only without HA; with HA radvd on the master.
- R-4.1 "metric from the v6 default-route order": the `::/0` route has no metric. "A /64 or /48 routed prefix is routed to the LAN zone(s)": built as `routed` and `assign` (R-V6-13).
- R-4.3 "the validator warns that the upstream NAT must forward protocol 41": no warning exists.
- R-4.4 "re-points the sit `Remote`/`Local` ... run by a networkd-dispatcher/systemd hook and on a timer; result visible in `dmzctl status`": only `Local` is re-pointed,
  only from the 5-minute timer (plus the HA MASTER notify); there is no dispatcher hook; the result is in `dmzctl ipv6 tunnel status`.
- R-4.6 "the conntrack sync does not cover tunnel state, so v6 sessions are expected to re-establish": inner v6 flows are synced and survive a failover (rig `V6.session`).
- R-4.7 "`password_file` exists with mode 0600" is checked when the update runs, not at validation (a 0400 file passes); `tunnel_id` may be an integer or a digit string.
- R-4.2 "the tunnel link is its own zone (`he-<wan>`)": it is a member of the WAN group, not a separate zone.
- The `tunnel` WAN mode is built (section 6), although an earlier status text said it was not.
