# VPN: vpn

Imported on 2026-11-09 from the earlier spec of this area (docs/spec/README.md). Status and evidence name dmzd's tests and the rig. Differences from the inherited goldens are folded in below and listed in [../DEVIATIONS.md](../dev/DEVIATIONS.md).

WireGuard tunnels that end in network namespaces, the peer policy and `dmzctl vpn explain`, the offline enrolment exchange (`dmz-req1:` / `dmz-resp1:`),
the request store, address and port allocation, sites and key rotation. The `vpn:` keys and their validation are in [config.md](config.md) and
[validation.md](validation.md); the nft rule text of the main namespace is in [firewall.md](firewall.md) (this file states the policy model
those rules implement); BGP over a tunnel is in [bird.md](bird.md); the command syntax, output and exit codes of `dmzctl vpn`, `dmz-client` and
`dmz-vpn` are in [cli.md](cli.md). Golden: `tests/golden/gateway-ha-vpn/` (two shared namespaces `remote` and `s2s`, a client tunnel `wgr0` with a peer policy, a site `branch1` with
`routing: bird`).
Rig: phase C (`tests/rig/suite_c.py`, checks K1 to K13).

## 8.1 Model and names

```
 main namespace: nftables table inet dmz (zones lan/wan, pol_*/inb_* chains), bird, kernel routes
    | veth vh-<ns> (host end, transit .1)  <->  host0 (namespace end, transit .2)      routed, no NAT
 netns <ns>: WireGuard interface(s) named after the tunnel, table inet dmz_ns (input drop; forward wg<->host0 only)
```

**R-VPN-1** (built; golden gateway-ha-vpn) Each key of `vpn:` is a *group*. The tunnels of a group without
`isolate: true` share one namespace named after the group. A tunnel with `isolate: true` gets its own namespace named `<group>-<tunnel>`, with its own
`transit`. A group whose `tunnels` is missing or empty is still a namespace (named after the group, with the group's `transit`, no tunnels). Namespaces
are ordered (a group whose tunnels are all isolated has no namespace named after the group): groups in file order; inside a group, the shared namespace is created where its first non-isolated tunnel appears and each isolated
namespace where its tunnel appears. Tunnels inside a namespace keep file order; peers keep file order.

**R-VPN-2** (built; schema `NS_RE`) A namespace name (group name or derived `<group>-<tunnel>`) matches `^[a-z][a-z0-9-]{0,11}$` (at most 12 characters,
because the host veth is `vh-<ns>` and an interface name is at most 15) and is not one of `lan wan ha main local internet default`. A tunnel name is an
interface name `^[a-z][a-z0-9_-]{0,14}$`, not reserved, unique across all groups and distinct from every namespace name. Error texts: 02.

**R-VPN-3** (built) The transit network is a /30. Host end = first host (`.1`), on `vh-<ns>` in the main namespace; namespace end = second host (`.2`),
on `host0` inside the namespace. The systemd unit instance is `dmz-vpn@<ns>.service`.

**R-VPN-4** (built) A peer without `remote_prefixes` is a *client* (road warrior); a peer with `remote_prefixes` is a *site*. A peer's *networks* are
`<ip>/32` (when `ip` is set) followed by its `remote_prefixes` in order. A tunnel's *networks* are the concatenation of its peers' networks in peer order
(the tunnel's own subnet is not included). `bgp_source` defaults to the namespace's host end address. A peer's *effective policy* is its own `policy`
when present, else the tunnel's `policy`, else the empty policy (`default: deny`, no rules, `inbound.default: deny`). A peer policy **replaces** the
tunnel policy as a whole; nothing is merged.

## 8.2 Rendered files (per namespace)

**R-VPN-5** (built; golden gateway-ha-vpn) When at least one namespace exists the plan has packages `wireguard-tools`, `iproute2` and these files
(owned globs `/etc/dmz/vpn/*.json`, `/etc/dmz/vpn/*.nft`, `/etc/systemd/network/*-dmz-vh-*.network` are claimed even without `vpn:`, so stale files are removed):

| File | Mode | Notify | Validate | Content |
|---|---|---|---|---|
| `/etc/systemd/system/dmz-vpn@.service` | 0644 | `daemon-reload` | | the unit template (8.3), once |
| `/etc/dmz/vpn/<ns>.json` | 0640 | `vpn:<ns>` | | state for `dmz-vpn`: JSON, keys sorted, indent 2; no secrets (key *paths* only) |
| `/etc/dmz/vpn/<ns>.nft` | 0640 | `vpn:<ns>` | `/usr/bin/nft -c -f %s` | the namespace ruleset |
| `/etc/systemd/network/20-dmz-vh-<ns>.network` | 0644 | `reload networkd` | | host end of the veth: `Address=<host_ip>/30`, `ConfigureWithoutCarrier=yes`, `LinkLocalAddressing=no`, `IPv6AcceptRA=no`, `RequiredForOnline=no`, one `[Route] Destination=<dst> Gateway=<ns_ip>` per host route |

Service `dmz-vpn@<ns>.service` (component `vpn`) enabled and started. A `vpn:<ns>` notification makes the apply run `systemctl reload-or-restart
dmz-vpn@<ns>.service` for each changed namespace (handler `reload vpn namespaces`, [apply.md](apply.md)); a namespace whose state file became stale is
stopped there too.

**R-VPN-6** (built; golden) State JSON fields: `version` 1, `namespace`, `group`, `isolated` (bool), `veth_host` (`vh-<ns>`), `veth_ns` (`host0`),
`host_ip`, `ns_ip`, `prefixlen` (30), `host_config` (`"networkd"`; the value `"ip"` makes `dmz-vpn` configure the host end itself, unused by the
renderer), `host_routes`, `nft_file` (`/etc/dmz/vpn/<ns>.nft`), `tunnels`: list of `{name, listen_port, address (CIDR), mtu: 1420, key_file:
/etc/dmz/wg/<tunnel>/private.key, psk_dir: /etc/dmz/wg/<tunnel>, routes, peers}`; `routes` = every peer's `remote_prefixes` (static and bird peers),
de-duplicated in first-seen order; `peers`: list of `{name, public_key, allowed_ips (= the peer's networks), endpoint (string or null), keepalive (25 when
the peer has an endpoint, else null)}`.

**R-VPN-7** (built; golden; tests VpnRender.test_host_routes_static_vs_bird) Host routes of a namespace, de-duplicated in first-seen order: for each
tunnel its subnet (network of `address`), then the `remote_prefixes` of each peer whose `routing` is not `bird` (bird peers' prefixes come from BGP, 09).
They appear in the `.network` file and in `host_routes`.

**R-VPN-8** (built; golden `etc__dmz__vpn__*.nft`; tests VpnRender.test_namespace_firewall_isolation_flag) The namespace ruleset is exactly:

```
# dmzd (namespace firewall).
table inet dmz_ns
delete table inet dmz_ns
table inet dmz_ns {
    chain input {
        type filter hook input priority filter; policy drop;
        iif "lo" accept
        ct state invalid drop
        ct state established,related accept
        meta l4proto icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } limit rate 20/second accept
    }
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state invalid drop
        ct state established,related accept
        oifname "<t>" tcp flags syn tcp option maxseg size set rt mtu          # one line per tunnel, all tunnels first
        iifname "<t>" oifname "host0" accept                                  # then per tunnel, in order:
        iifname "host0" oifname "<t>" accept
        iifname "<t>" oifname "<t>" accept                                    # only when client_isolation is false
    }
    chain output {
        type filter hook output priority filter; policy accept;
    }
}
```
(The `#` annotations above are not part of the file.) Peer-to-peer traffic inside one tunnel is therefore dropped in the namespace unless
`client_isolation: false` (default `true`); traffic between two tunnels of one namespace is not forwarded inside the namespace at all.

## 8.3 The namespace unit and `dmz-vpn` (converge order)

**R-VPN-9** (built; golden `etc__systemd__system__dmz-vpn@.service`) The unit template: `Type=oneshot`, `RemainAfterExit=yes`, `ExecStart=/usr/bin/dmz-vpn up
%i`, `ExecReload=/usr/bin/dmz-vpn reload %i`, `ExecStop=/usr/bin/dmz-vpn down %i`, `ConditionPathExists=/etc/dmz/vpn/%i.json`, `After=network-pre.target
systemd-networkd.service nftables.service`, `Wants=systemd-networkd.service`, `WantedBy=multi-user.target`, hardening `NoNewPrivileges`,
`RestrictSUIDSGID`, `LockPersonality` only. It shall **not** use `PrivateTmp`, `ProtectSystem` or `ProtectHome`: each gives the unit a private mount
namespace and the netns bind mount must be visible outside the unit (SR-027, rig run 85). Exact bytes: the golden.

**R-VPN-10** (built; rig C.K1) `up` and `reload` are the same idempotent converge, reading `<state-dir>/<ns>.json`
(default `/etc/dmz/vpn`). Order (SR-006: the ruleset goes in first, forwarding is switched on last, so a failure at any step leaves a namespace that
forwards nothing):

1. Namespace: create with `ip netns add <ns>` unless `ip -j netns list` lists it (fallback: first word of each line of plain `ip netns list`);
   `ip -n <ns> link set lo up`.
2. Ruleset: `ip netns exec <ns> nft -f <nft_file>`; a missing file is an error `missing <nft_file>`.
3. Veth: if `host0` does not exist in the namespace: delete a leftover `vh-<ns>` in the main namespace, then `ip link add vh-<ns> type veth peer name host0
   netns <ns>`. Always: `ip -n <ns> addr replace <ns_ip>/<prefixlen> dev host0`, `ip -n <ns> link set host0 up`, `ip link set vh-<ns> up`. With
   `host_config: "ip"` only: `ip addr replace <host_ip>/<prefixlen> dev vh-<ns>` and `ip route replace <dst> via <ns_ip> dev vh-<ns>` per host route.
4. Each tunnel in order: if the interface does not exist in the namespace: delete a same-named interface in the main namespace, `ip link add <t> type
   wireguard` **in the main namespace** (its UDP socket stays on the WAN side), `ip link set <t> netns <ns>`. Always: `ip -n <ns> addr replace <address>
   dev <t>`, `ip -n <ns> link set <t> mtu <mtu, default 1420> up`, then `ip netns exec <ns> wg syncconf <t> <file>` with a temporary wg config (mode
   0600, removed afterwards, also on error). `syncconf` keeps existing sessions.
5. Stale tunnels: every WireGuard interface in the namespace (`ip -n <ns> -j link show type wireguard`) not in the state is deleted, in name order.
6. Routes: `ip -n <ns> route replace default via <host_ip> dev host0`, and `ip -n <ns> route replace <prefix> dev <t>` for each entry of each tunnel's
   `routes`; then every IPv4 route of `proto boot` in the namespace (`ip -n <ns> -j -4 route show proto boot`) whose `dst` is not one of those is deleted.
7. Forwarding: `ip netns exec <ns> sysctl -qw net.ipv4.ip_forward=1`.

`down`: `ip netns del <ns>` when it exists; then `ip link del vh-<ns>` when it still exists (errors ignored). A command failure stops the run with
`dmz-vpn: <cmd> failed (<rc>): <stderr>`, exit 1 (13).

**R-VPN-11** (built; tests Runtime.test_wg_config_has_key_and_peers_but_is_not_left_behind, test_missing_key_is_a_clear_error) The temporary wg config:

```
[Interface]
PrivateKey = <contents of key_file, stripped>
ListenPort = <listen_port>

[Peer]
# <peer name>
PublicKey = <public_key>
PresharedKey = <contents of <psk_dir>/<peer>.psk, stripped>      only when that file exists
AllowedIPs = <allowed_ips joined by ", ">
Endpoint = <endpoint>                                            only when set
PersistentKeepalive = <keepalive>                                only when set
```
one `[Peer]` block per peer, a blank line before each, and a final newline. An unreadable key file is the error `tunnel <t>: cannot read private key
<key_file>: <strerror>`.

## 8.4 Keys

**R-VPN-12** (built; rig C.K8) Server keys live outside `gateway.yml`. The apply creates `/etc/dmz/wg` (0700) and
`/etc/dmz/wg/<tunnel>` (0700) for every tunnel, then **only if missing** `private.key` (`wg genkey` under umask 077, so 0600) and `public.key`
(`wg pubkey` of it under umask 022, so 0644), each one line with a trailing newline. The apply never rewrites an existing key; rotation is
`dmzctl vpn key rotate` (8.13). The key files are not part of the rendered plan, so a key change does not by itself reload the namespace.

**R-VPN-13** (built; rig C.K11) A preshared key for a peer is `/etc/dmz/wg/<tunnel>/<peer>.psk` (0600, one line), written only by
`dmzctl vpn request approve --psk` (`wg genpsk`). `dmz-vpn` uses it when the file exists (R-VPN-11). Nothing removes it when the peer is removed.

**R-VPN-14** (built) Under HA both nodes must carry the same tunnel private key. dmzd keeps the keys equal: the backup pulls the primary's key pairs sealed over the pinned admin channel (R-HA-21, R-SEC-33, R-SEC-40) and never overwrites a different key of its own. Where a pair is not yet paired (or for the very first apply), the operator copies `/etc/dmz/wg/<tunnel>/` from the primary to the secondary by hand (CLI_GUIDE section 2). The tunnel endpoint given to clients is the shared WAN address
(`endpoint` in the config); clients re-handshake after a failover (`PersistentKeepalive = 25`).

## 8.5 Main namespace pieces (rule text in 04)

**R-VPN-15** (built; golden gateway-ha-vpn `etc__dmz__nftables.nft`; rig C.K12; Q-FW-8) The main ruleset ([firewall.md](firewall.md)) carries, for VPN:

- a set `src_<ident(tunnel)>` (type ipv4_addr, interval) holding the tunnel's IPv4 networks (R-VPN-4; the IPv6 ones are `src6_<t>`, R-VPN-32); `ident` replaces every character outside `[A-Za-z0-9_]` by `_`;
- input: `udp dport { <every listen_port, sorted> }` accepted on the WAN; from `vh-<ns>` with source in the tunnel's set: icmp (`echo-request, destination-unreachable, time-exceeded, parameter-problem`, no rate limit),
  DNS (tcp/udp 53) when the tunnel has `dns` and some LAN has DNS enabled, and tcp/179 from each bird peer's `ip` to its `bgp_source`;
- one *policy unit* per peer that has its own policy, then one per tunnel (the tunnel-level unit covers the peers without their own policy). Unit
  order: tunnels in model order; inside a tunnel its peers with own policy in peer order, then the tunnel unit. Each unit has an outbound chain
  `pol_<t>` or `pol_<t>__<peer>` and an inbound chain `inb_<t>` or `inb_<t>__<peer>` (names through `ident`, so `bob-phone` becomes `bob_phone`);
- forward: `iifname "vh-<ns>" ip saddr <peer networks | @src_<t>> jump pol_...` per unit in unit order, then `iifname <every LAN> oifname "vh-<ns>" ip daddr
  <peer networks | @src_<t>> jump inb_...` per unit in unit order;
- postrouting: VPN internet egress NAT (R-VPN-21).

## 8.6 The peer policy model

**R-VPN-16** (built; golden; tests PolicyEval) A policy has `default` (`allow`|`deny`, default `deny`), ordered `rules`, `inbound`
(`default` allow|deny, default deny; ordered `rules` with `from:`), `egress_ip` (optional), `internet_allow_private` (default false). A rule is `action`
(`permit`|`deny`), a target (`to:` outbound, `from:` inbound), optional `proto` (`tcp`|`udp`|`icmp`) and `ports` (with tcp/udp only; list of ports and
`a-b` ranges). Target kinds: `lan`, `internet` (outbound only), a tunnel name, else a CIDR (non-strict: host bits allowed; a bare address is a /32).
A rule's *label* (`describe`) is `<action> <target>` with target `lan`, `internet`, the tunnel name or the network in CIDR form (`10.10.0.5/32`), then
` <proto>` if set, then `/<ports joined by ",">` with ranges as `a-b`, e.g. `permit lan tcp/22,443`, `deny 10.10.0.5/32`.

**R-VPN-17** (built) The outbound *steps* of a policy, in order: one per rule (first match wins); when `default: allow`, a step `permit` labelled
`default allow (internal destinations only)`; finally a step `deny` labelled `default deny`. The inbound steps: one per inbound rule, then `default allow`
(permit) or `default deny` (deny). The same step list drives the nft chains (04) and `explain` (8.7); the nft comment of a rule is
`<t>[/<peer>]: <label>` (outbound) and `inbound <t>[/<peer>]: <label>` (inbound).

**R-VPN-18** (built; tests PolicyEval.test_default_allow_is_internal_only, test_isolated_unreachable_under_default_allow, Firewall.test_isolated_tunnel_never_gets_other_tunnels)
`default: allow` permits *internal* destinations only: the LAN networks and, when the source tunnel is not isolated, the networks of every other
non-isolated tunnel (subject to R-VPN-20). It never permits the internet and never reaches an isolated tunnel or lets an isolated tunnel out to another
tunnel.

**R-VPN-19** (built; tests Firewall.test_internet_target_excludes_private_ranges, PolicyEval.test_private_destination_is_not_internet; rig C.K6)
The `internet` target matches a packet leaving through the WAN interface whose destination is not in the private set `10.0.0.0/8 172.16.0.0/12
192.168.0.0/16 100.64.0.0/10 169.254.0.0/16 127.0.0.0/8` (nft set `bogons`), unless the policy has `internet_allow_private: true`.

**R-VPN-20** (built; SR-013; tests PolicyEval) Towards another tunnel the destination's inbound policy decides as well: an outbound `permit <tunnel>`
rule, and the `default: allow` step for each other non-isolated tunnel, hand the packet to the inbound chain of the destination unit (peer units of
that tunnel first, matched by the peer's networks, then the tunnel unit by `@src_<t>`), with the outbound rule's proto/port match carried over. An
inbound rule `from: <tunnel>` matches sources in that tunnel's set; `from: <cidr>` matches the source address; `from: lan` matches `@lan_nets`.
A `permit <cidr>` outbound rule hands a packet bound for a peer network of another tunnel to that unit's inbound chain (R-VPN-26 case 1, Q-FW-7); the rest of the cidr is accepted directly.

**R-VPN-21** (built; golden; rig C.K6) Internet egress NAT: for each unit whose policy has a `permit internet` rule (with or without ports), the
unit's sources (a peer unit: the peer's networks; the tunnel unit: the networks of the tunnel's peers without their own policy) are grouped by NAT
source = `egress_ip`, else the shared WAN VIP under HA, else none. Per group in first-seen order: `oifname "<wan>" ip saddr { ... } counter snat ip to
<addr>` or `... counter masquerade` (comment `vpn internet egress[ via <addr>]`); an empty group renders nothing. A peer without an internet permit is
never NATed. Validation (02): `egress_ip` must be a configured WAN address (a shared one under HA) and needs a `permit internet` rule (a tunnel-level
`egress_ip` may serve peers' rules only through the tunnel's own rule).

## 8.7 `dmzctl vpn explain`

**R-VPN-22** (built; tests PolicyEval, VpnViewCmds.test_explain_exit_codes; rig C.K4) `explain PEER --to IP [--proto
tcp|udp|icmp (default tcp)] [--port N]`. PEER resolves to a peer by name (an error if the name exists in two tunnels: `'<name>' is ambiguous: <t1>,
<t2>`), else to a tunnel name (the tunnel-level policy, peer = none), else `no peer or tunnel named '<name>'`. The policy is the peer's effective
policy, or the tunnel policy. The *source kind* label is `peer policy` when a peer with its own policy was named, else `tunnel policy`.

Destination class (`classify`), first hit wins: `lan` when the IP is in any LAN network (primary or secondary of any zone); `tunnel:<name>` for the
first tunnel (model order) with the IP in one of its peers' networks or in its own subnet; else `internet`.

Evaluation:

1. Same tunnel (class `tunnel:<own tunnel>`): with `client_isolation: true` DENY, note `destination is on the same tunnel: dropped inside the namespace
   (client_isolation: true)`, path `<t> -> netns <ns> (dropped)`; else ALLOW, note `same tunnel, client_isolation: false: forwarded inside the namespace,
   the firewall policy does not apply`, path `<t> -> netns <ns> -> <t>`. Stop.
2. Walk the outbound steps from 1. A rule step matches when proto matches (rule without proto matches any) and ports match (a rule with ports needs
   `--port` inside one range) and the target matches: `lan` = class `lan`; CIDR = IP inside it; tunnel = IP in that tunnel's peers' networks;
   `internet` = class `internet` and (allow_private or IP not in the private set). The `default allow` step matches only class `lan`, or a class
   `tunnel:X` where neither the source tunnel nor X is isolated. The final `default deny` always matches. The first match decides; note `<source
   kind>, step <i>: <label>`.
3. If allowed and the class is `tunnel:X`: the destination unit is the first peer of X with its own policy whose networks hold the IP, else X's tunnel
   policy. Walk its inbound steps: a rule step is skipped unless proto/port match and (`from: <tunnel>` equals the source tunnel name, or `from: <cidr>`
   overlaps any source network: the named peer's networks, or the source tunnel's networks for a tunnel query); `from: lan` never matches a tunnel source.
   The first step that matches (the default always does) sets the verdict; note `inbound policy of <peer> (<X>)` or `inbound policy of tunnel <X>`,
   `, step <i>: <label>`.
4. NAT and path. Allowed `internet`: NAT `snat -> <egress_ip or HA WAN VIP>` or `masquerade -> WAN address`; path `<t> -> netns <ns> -> vh-<ns> -> main
   -> <wan> (NAT)`. Allowed `lan`: path `... -> main -> <name of the first LAN whose networks hold the IP, else the first LAN>`. Allowed `tunnel:X`: path
   `... -> main -> vh-<ns of X> -> X`. Denied: path `<t> -> netns <ns> -> vh-<ns> -> main (dropped, logged)`.

Output (stdout) and exit status 0 for ALLOW, 3 for DENY:

```
<peer name | tunnel <t>> -> <IP> <proto>[/<port>]
  <note>                                    one line per note, in order
  => ALLOW|DENY   (destination class: <class>)
  NAT: <nat>                                only when NAT applies
  path: <path>
```
The `/<port>` suffix is printed only when `--port` is given and non-zero.

**R-VPN-23** (built) `explain` evaluates the same step list in the same order as the nft chains (R-VPN-17), so for flows that start in a tunnel
its verdict is the firewall's, except in the cases listed in R-VPN-26. It does not evaluate LAN-to-tunnel flows (inbound only as part of
tunnel-to-tunnel), established/related state, the input chain, or the namespace forward chain beyond the same-tunnel case.

**R-VPN-24** (built; tests PolicyEval.test_access_summary_is_order_aware, VpnViewCmds.test_access) The access summary used by `vpn access` and `vpn
map` (per peer, effective policy; output format in 13):
- LAN column: when `default: allow`: `ALL`, plus ` (not <labels>)` listing every LAN-related deny rule; else the LAN-related permits joined by `; `
  (or `-`). A rule is LAN-related when its target is `lan` or a CIDR overlapping a LAN network. A permit entry is `<ports>` (`any`, `<proto>`, or
  `<proto>/<p1,p2,a-b>`) plus ` <cidr>` for a CIDR target, plus ` (not <labels>)` for the earlier deny rules that intersect it (proto compatible:
  either side without proto or equal protos; and target overlapping, `lan` overlapping everything); a deny label is `lan` or the CIDR, plus
  ` <ports>` when the deny has a proto. CIDR permits that are not LAN-related are listed too, as `<ports> <cidr>`.
- INTERNET column: `-` without an internet permit; else `FULL` when any internet permit has no proto, else `LIMITED <ports joined by ", ">`, then
  two spaces and `nat -> <egress_ip | HA WAN VIP | WAN address>`.
- OTHER TUNNELS: tunnels from `permit <tunnel>` rules whose inbound policy lets this tunnel in (`inbound_reaches`: walking inbound rules in order, a
  permit `from:` this tunnel or from a CIDR overlapping this tunnel's networks answers yes; a deny `from:` this tunnel without proto answers no;
  otherwise the inbound default), plus under `default: allow` every other non-isolated tunnel (when the source is not isolated) that lets it in;
  de-duplicated, joined by `, `, or `-`. `inbound_reaches` always uses the destination *tunnel* policy, not peer policies.

**R-VPN-25** (built) `[INTERNET]` marks a peer whose effective policy has a `permit internet` rule, in `dmzctl status`, `vpn status`, `vpn client list`
(column ACCESS) and `vpn map`.

**R-VPN-26** (built; tests TestVPNPermitCidr_RVPN26_Case1 (renderer, case 1), TestQFW4_CidrIntoTunnelUsesInbound, TestQFW4_TunnelSubnetNotPeer, TestQFW4_FromAddress (explain); no golden example has the case; never run on the rig) `explain` and the nft rules agree in dmzd (Q-FW-4, Q-FW-7). The three cases below are where the formula's explain and rules differed; dmzd decides them as stated in each.
1. A `permit <cidr>` rule whose destination lies in a peer network of another tunnel: the formula's nft accepted in the `pol_` chain (no inbound check); dmzd renders, before the direct accept, one `ip daddr <unit networks> ip daddr <cidr> [proto/ports] jump inb_<unit>` rule per unit of another tunnel whose networks overlap the cidr, and `explain` applies the same inbound policy (Q-FW-7).
2. A destination in another tunnel's *subnet* that is not a peer network (e.g. that tunnel's own gateway address): `classify` gives `tunnel:X`, so the
   `default allow` step matches in `explain`; in nft the `default allow` rules match only `@lan_nets` and the destination units' peer networks, so the
   packet falls to `default deny`.
3. Inbound `from: <cidr>` rules: nft matches the packet's source address; `explain` matches when the CIDR overlaps any network of the source peer
   (or source tunnel), which is wider for a site peer with several prefixes.

## 8.8 Allocation (namespaces, tunnels, peers)

**R-VPN-27** (built) Constants: transit pool `10.99.255.0/24` (/30s, taken **top down**), client tunnel pool
`10.99.0.0/16` (/24s, bottom up), site tunnel pool `172.31.0.0/16` (/30s, bottom up), first listen port 51820.
- *Used networks*: the networks of `wan.address` and `lan.address` (unless `dhcp`/absent), their `secondary` entries, `ha.interface.address`,
  `ha.vip.wan`, `ha.vip.lan`, `ha.vip.secondary[]`, and for every group its `transit`, and for every tunnel its `address`, `transit` and every peer's
  `remote_prefixes`. Unparsable values are skipped. (Only the mapping form of `wan`/`lan` is read.)
- *Free subnet*: the first subnet of the pool at the wanted prefix (pool order, reversed for top down) that overlaps no used network; none left is the
  error `no free /<prefix> left in <pool>; pass the subnet explicitly`.
- *Free port*: the lowest port >= 51820 not used as any tunnel's `listen_port`.
- *Tunnel address* (when not given): the first host of the free subnet, with the subnet's prefix (`10.99.0.1/24`, `172.31.0.1/30`).
- *Peer address* (`--ip auto`): the first host of the tunnel subnet that is neither the tunnel's own address nor any existing peer `ip` of that tunnel;
  none left: `tunnel subnet <net> is full`.

## 8.9 Enrolment wire format (R-ENR)

Client-generated keys, admin approval, offline exchange by any channel; no WAN-facing enrolment service. `dmz-client` ships with only the enrolment
module, so the format below must be implementable without the rest of dmzd.

**R-ENR-1** (built) A blob is `<prefix><body>`: prefix `dmz-req1:` (request) or `dmz-resp1:`
(response); body = base64url (RFC 4648 section 5 alphabet `-_`) **without `=` padding** of the UTF-8 bytes of the JSON object serialised with keys
sorted (code point order), separators `,` and `:` (no spaces), ASCII-only: `"` `\` and the controls `\b \f \n \r \t` as two-character escapes, every
other character outside U+0020..U+007E as `\uXXXX` (lower-case hex; non-BMP as a UTF-16 surrogate pair); `/`, `<`, `>`, `&` are not escaped. Integers
in decimal. The encoder emits the blob on one line; `dmz-client request` and `dmzctl vpn request approve` add a trailing newline when writing it.

**R-ENR-2** (built; tests test_request_tolerates_wrapping, test_request_rejects) Decoding, in order, with these errors (plain text, the caller prefixes
them, 13):
1. Remove every whitespace character anywhere (pasted, wrapped lines are accepted).
2. If the result is longer than 16384 characters (16 KiB, prefix included): `blob too large`.
3. If it does not start with the expected prefix: `not a dmz-req1 blob (expected prefix 'dmz-req1:')` (resp: `dmz-resp1`).
4. Pad the body with `=` to a multiple of 4 and base64url-decode it; characters outside the base64 alphabets are ignored (both `-_` and `+/` decode);
   then decode UTF-8 and parse JSON. Any failure: `blob is corrupt (bad base64/JSON)`. A JSON value that is not an object: `blob is corrupt (not an object)`.
5. Unknown fields: `unknown field(s): <names sorted, joined by ", ">`. Then missing required fields: `missing field(s): <names in the order listed
   below, joined by ", ">`. Then `v` must equal 1: `unsupported blob version <repr>` (the value quoted as in `repr`: `2`, `'1'`, `None`).
6. Field validation (R-ENR-3, R-ENR-4); the value is rebuilt from the validated fields.

**R-ENR-3** (built) Request object:

| Field | Required | Type and rule |
|---|---|---|
| `v` | yes | integer 1 |
| `name` | yes | a hostname label (lower-case letters, digits and hyphens, starting and ending with a letter or digit, at most 63 characters); else `name: lowercase letters, digits and hyphens only (max 63)` |
| `public_key` | yes | WireGuard key: 44 characters of standard base64 (strict alphabet, padding) decoding to 32 bytes, surrounding whitespace stripped; else `public_key: not a WireGuard key (44-character base64)` |
| `created` | yes | integer, Unix seconds (the requester's clock) |
| `tunnel` | no | string `^[a-z][a-z0-9_-]{0,14}$`; else `tunnel: invalid tunnel/interface name` |
| `comment` | no | omitted when empty; a string of at most 200 characters, each printable in the sense of printable Unicode (no character of the Unicode categories C* or Z* except U+0020); else `comment: printable characters on a single line, max 200` |

Field order for "missing": `v, name, public_key, created`. A request expires when `now - created > 604800` (7 days). On storing, `created` is clamped to
`min(created, now)` so a future value cannot extend the life (R-ENR-7).

**R-ENR-4** (built) Response object:

| Field | Required | Type and rule |
|---|---|---|
| `v` | yes | integer 1 |
| `name` | yes | as in the request |
| `server_public_key` | yes | WireGuard key (`server_public_key: not a WireGuard key (44-character base64)`) |
| `server_fingerprint` | yes | the fingerprint (R-ENR-5) of `server_public_key`; a mismatch: `server fingerprint does not match the server key (blob was altered)` |
| `endpoint` | yes | `host:port`, split at the **last** `:`; port 1-65535 decimal; host an IPv4 dotted quad, or a host name (lower-cased, hostname labels joined by `.`) that is not all digits and dots. Errors `endpoint: expected host:port`, `endpoint: port must be 1-65535`, `endpoint: invalid host '<host>'`. IPv6 literals are not accepted |
| `address` | yes | IPv4 interface with an explicit prefix, normalised (`10.99.0.2/24`); else `address: expected IPv4 address with prefix, e.g. 10.99.0.2/24` |
| `dns` | yes | list (else `dns: must be a list`) of IPv4 addresses, normalised; may be empty |
| `allowed_ips` | yes | list (else `allowed_ips: must be a list`) of IPv4 networks, host bits cleared, normalised; non-empty (`allowed_ips: must not be empty`); an IPv6 entry: `allowed_ips: IPv4 only` |
| `persistent_keepalive` | yes | integer 0-65535, not boolean; else `persistent_keepalive: integer 0-65535` |
| `tunnel` | yes | tunnel name rule |
| `psk` | no | WireGuard key; omitted when there is none |

Missing-field order: `v, name, server_public_key, server_fingerprint, endpoint, address, dns, allowed_ips, persistent_keepalive, tunnel`. A field
error after step 5 is reported as `invalid response: <error>`; the fingerprint mismatch is checked last and is not prefixed.

**R-ENR-5** (built; tests test_fingerprint) Fingerprint of a public key: SHA-256 of the 32 raw key bytes; the first 16 hex digits, upper case, in four
groups of four joined by `-`: `XXXX-XXXX-XXXX-XXXX` (64 bits). It is shown on both ends and compared by humans over a separate channel; that comparison
is the only authentication of the exchange. Vector: `iDKv07H1+QnigsJ6qbNXlWzd1nz19/ciDHZsjbgYiUk=` -> `2093-EEED-0698-4692`;
`NCb7xAYQ1JFrsiYD91TkIfcgLkYesYYrBIoMBg8h+Bs=` -> `C6DA-7B90-E9D9-100B`.

**R-ENR-6** (built) Test vectors (exact bytes):

```
request (name josh-laptop, tunnel wgr0, created 1700000000):
{"created":1700000000,"name":"josh-laptop","public_key":"iDKv07H1+QnigsJ6qbNXlWzd1nz19/ciDHZsjbgYiUk=","tunnel":"wgr0","v":1}
dmz-req1:eyJjcmVhdGVkIjoxNzAwMDAwMDAwLCJuYW1lIjoiam9zaC1sYXB0b3AiLCJwdWJsaWNfa2V5IjoiaURLdjA3SDErUW5pZ3NKNnFiTlhsV3pkMW56MTkvY2lESFpzamJnWWlVaz0iLCJ0dW5uZWwiOiJ3Z3IwIiwidiI6MX0

response (server key NCb7..., endpoint vpn.example.net:51820, address 10.99.0.2/24, dns [10.10.0.254], allowed_ips [10.99.0.0/24, 10.10.0.0/24]):
{"address":"10.99.0.2/24","allowed_ips":["10.99.0.0/24","10.10.0.0/24"],"dns":["10.10.0.254"],"endpoint":"vpn.example.net:51820","name":"josh-laptop","persistent_keepalive":25,"server_fingerprint":"C6DA-7B90-E9D9-100B","server_public_key":"NCb7xAYQ1JFrsiYD91TkIfcgLkYesYYrBIoMBg8h+Bs=","tunnel":"wgr0","v":1}
dmz-resp1:eyJhZGRyZXNzIjoiMTAuOTkuMC4yLzI0IiwiYWxsb3dlZF9pcHMiOlsiMTAuOTkuMC4wLzI0IiwiMTAuMTAuMC4wLzI0Il0sImRucyI6WyIxMC4xMC4wLjI1NCJdLCJlbmRwb2ludCI6InZwbi5leGFtcGxlLm5ldDo1MTgyMCIsIm5hbWUiOiJqb3NoLWxhcHRvcCIsInBlcnNpc3RlbnRfa2VlcGFsaXZlIjoyNSwic2VydmVyX2ZpbmdlcnByaW50IjoiQzZEQS03QjkwLUU5RDktMTAwQiIsInNlcnZlcl9wdWJsaWNfa2V5IjoiTkNiN3hBWVExSkZyc2lZRDkxVGtJZmNnTGtZZXNZWXJCSW9NQmc4aCtCcz0iLCJ0dW5uZWwiOiJ3Z3IwIiwidiI6MX0
```
`allowed_ips` and `dns` keep their order (only object keys are sorted).

**R-ENR-7** (built; tests Requests; rig C.K7) Request store: `/var/lib/dmz/vpn/requests/` (created 0700), one file
`<name>.req.json` per pending request, mode 0600, written atomically: the request object (fields in the order `v, name, public_key, created`, then
`tunnel`, `comment` when present) as JSON with indent 1 and a trailing newline, `created` already clamped. A stored request is loaded through the
same field validation; an invalid one is `request '<name>' is corrupt: <error>`; a missing one `no pending request '<name>' (see `dmzctl vpn request
list`)`; an expired one (except for `deny`) `request '<name>' expired (older than 7 days); ask the client to send a new one`. Listing skips corrupt
files and **deletes** expired ones. Storing a new request (import or add) refuses, in this order: an expired request (`request is older than 7 days;
ask the client to send a new one`), a configured peer with the same name (`a peer named '<name>' already exists`) or the same key (`public key already
registered to peer '<peer>'`), a pending file of the same name (`a request named '<name>' is already pending (`dmzctl vpn request deny <name>` to
discard it)`), a pending request with the same key (`same public key is already in pending request '<other>'`). A requested tunnel that is not in
the config only warns (stderr `warning: tunnel '<t>' is not in the config; choose one with approve --tunnel`).

**R-ENR-8** (built; tests Approve, AllowedIps; rig C.K7, C.K11) Approval (`dmzctl vpn request approve NAME`):
1. Load the request (not expired). Tunnel = `--tunnel`, else the request's `tunnel`, else the only tunnel of the config (several or none:
   `the request names no tunnel; use --tunnel (<names joined by ", "> | none defined)`). Unknown: `unknown tunnel '<t>'`. Re-check name/key uniqueness.
2. Address: `--ip auto` (default) allocates (R-VPN-27); an explicit `--ip` must be IPv4 (`--ip: '<v>' is not an IPv4 address`), inside the tunnel
   subnet (`--ip: <ip> is outside the tunnel subnet <net>`) and unused (`--ip: <ip> is already in use`).
3. The tunnel needs `endpoint` (`tunnel '<t>' has no endpoint; set `endpoint: host:port` on it so clients know where to connect`) and a server key at
   `/etc/dmz/wg/<t>/public.key` (`no server key at <path>; run `dmzctl apply` first (the role creates it)`).
4. Peer policy: with `--policy default:allow|default:deny` or `--internet`, the peer gets its own policy = a copy of the tunnel's policy (or
   `{default: deny, rules: []}`), `default` replaced by `--policy`, a rule `{action: permit, to: internet}` appended by `--internet` unless one exists,
   and `egress_ip` dropped when no `permit internet` rule remains. Any other `--policy` value: `--policy must be 'default:allow' or 'default:deny'`.
5. The peer `{name, ip, public_key[, policy]}` is appended to the tunnel's `peers`; the result is validated first (`cannot approve, config would be
   invalid:` and the errors as `\n  - <error>` lines).
6. Print the summary (13); when the effective policy has internet access and `--yes` is not given, ask on a TTY (non-TTY = no): refusal is
   `not approved (use --yes to confirm non-interactively)`.
7. With `--psk` and not `--dry-run`: `wg genpsk`, write `/etc/dmz/wg/<t>/<name>.psk` (directory created 0700, file 0600).
8. Edit the config through the config-edit pipeline (13) and apply. On `--dry-run` or a non-zero result stop here (the request stays pending).
9. Encode the response: `name`, the server public key (file content stripped), the tunnel `endpoint`, `address` `<ip>/<tunnel prefix>`, `tunnel`, `dns` =
   the tunnel's `dns` list (may be empty), `allowed_ips` (R-ENR-9), `psk` when generated, `persistent_keepalive` 25. Write it to `--out` (mode 0600 with
   a PSK, else 0644, trailing newline) or print it to stdout after an empty line; print `server fingerprint (tell the client): <fp>` on stderr; delete
   the request file.

**R-ENR-9** (built; tests AllowedIps) Response `allowed_ips` (what the client routes into the tunnel), de-duplicated in first-seen order: the tunnel
subnet; then for each `permit` rule of the effective policy in order: `lan` -> every LAN network (all zones, primary and secondary), CIDR -> that network,
tunnel -> that tunnel's peer networks; then, when `default: allow`, every LAN network and the networks of every other tunnel when neither is isolated;
finally `0.0.0.0/0` when there is **any** `permit internet` rule (port-restricted too: a client cannot route per port, the firewall enforces ports).
Deny rules and the destination's inbound policy are not reflected.

**R-ENR-10** (built; bin/dmz-client; tests Client) Client side. State directory `--dir` (default `/etc/dmz-client` as root, else
`$XDG_CONFIG_HOME/dmz-client` or `~/.config/dmz-client`), created 0700: `private.key` (0600), `public.key` (0644), `pending/<name>.json` (0600, the
request object as in R-ENR-7 but without clamping), `<tunnel>.conf` (0600). Files are written via `<path>.tmp` and rename. `import` decodes the
response, requires a pending request of the same name (`no pending request named '<name>' in <dir> (was this response meant for another
machine?)`), a matching tunnel when the request named one (`response is for tunnel '<rt>' but the request asked for '<qt>'`), and that `wg pubkey` of the
current private key equals the request's key (`our key changed since the request was made; send a new request`); then the fingerprint confirmation
(13), then writes the wg-quick config and deletes the pending file. The config:

```
[Interface]
PrivateKey = <private key>
Address = <address>
DNS = <dns joined by ", ">                 only when dns is non-empty

[Peer]
PublicKey = <server_public_key>
PresharedKey = <psk>                       only with a psk
Endpoint = <endpoint>
AllowedIPs = <allowed_ips joined by ", ">
PersistentKeepalive = <n>                  only when n is non-zero
```
with a final newline. Full routing (`0.0.0.0/0`) is left to wg-quick (fwmark policy routing keeps the endpoint reachable).

## 8.10 Clients and sites

**R-VPN-28** (built; tests Commands.test_client_rm_and_rotate) A client is replaced by key with `vpn client rotate NAME --pubkey K` (the key is validated,
the config edited); removed with `vpn client rm NAME` (only clients: a site name is `no client named '<name>'`).

**R-VPN-29** (built; tests Sites; rig C.K9, C.K13) `vpn site add NAME --endpoint H:P --pubkey K --remote CIDR[,CIDR...]` builds:
- peer `{name, public_key, endpoint, remote_prefixes}` (+ `routing: bird, bgp_asn: <asn>` with `--bird`, which needs `--asn`);
- with `--tunnel T`: the peer joins existing tunnel T (`ip` = `--ip` or the next free host of T's subnet); `--ns`/`--isolate` are refused with it;
- else a new tunnel named NAME in group `--ns` (default `s2s`; the group is created when missing, with a transit /30 from the transit pool unless
  `--isolate`; an existing group without `transit` gets one unless `--isolate`): `listen_port` = `--port` or the next free port, `address` = `--address`
  or the first host of a free /30 in `172.31.0.0/16`, no `endpoint`; the peer's `ip` = `--ip` or the next free host (with a /30 the remote is `.2`). With
  `--isolate`: `isolate: true` and its own transit /30 from the transit pool.
`vpn site rm NAME` removes the peer; the tunnel too when it has no peers left and is named NAME; the group when it has no tunnels and no `transit`; the
`vpn:` key when it is empty.

**R-VPN-30** (built; tests Sites.test_show_remote) `vpn site show NAME --remote` prints what the other end must configure (exact text: 13): its
`Address` (peer ip with the tunnel prefix), `ListenPort` (the port of the peer's endpoint, when set), our public key (or a placeholder when the key file is
missing), `Endpoint = <our WAN address>:<listen_port>` (the HA WAN VIP, else the static WAN address, else `<this firewall's WAN address>`),
`AllowedIPs` = every LAN network, our tunnel address /32, and for bird the `bgp_source`/32; `PersistentKeepalive = 25`; for bird the BGP neighbour lines.

## 8.11 Key rotation

**R-VPN-31** (built; tests Keys; rig C.K8) `vpn key rotate TUNNEL`: refused under HA without `--force` (both nodes need the same key; the message
tells the operator to copy `/etc/dmz/wg/<t>/` and inform every peer). Steps: `wg genkey`, `wg pubkey`; create the key directory (0700); rename
`private.key` to `private.key.prev` when present; write `private.key` (0600) and `public.key` (0644) atomically; print the new key and fingerprint.
With `--no-apply` stop (the old key stays in `.prev`). Else apply with tags `vpn`, then `systemctl reload-or-restart dmz-vpn@<ns>.service` (the apply
does not reload the namespace for a key change, R-VPN-12); a reload failure is a warning and exit 1. On success `private.key.prev` is deleted unless
`--keep-old` (SR-022: a rotation usually answers a leak). Peers must be given the new server public key; nothing re-issues responses.

**R-VPN-32** (built; tests TestVPN_RVPN32_EndpointNetworksBothFamilies, TestVPN_RVPN32_PolicyTargetIPv6, TestVPN_RVPN32_Validation, TestVPN_RVPN32_IPv6OutputPassesNftCheck (`nft -c` on every ruleset), TestVPN_RVAL450_RemotePrefixesIPv6Overlap, TestSiteAdd_RVPN32_RemoteBothFamilies; rig M.v6s2s (run 664 found the next-hop bug, report-30; TestVPN_RVPN32_IPv6NextHopLinkLocal, TestUp_RVPN32_IPv6DefaultViaLinkLocal); Q-V6-5 item 4) The
*endpoint networks* of a peer (R-VPN-4) are given statically in both families: `remote_prefixes` takes IPv4 and IPv6 CIDRs (strict, host bits clear; `0.0.0.0/0`
and `::/0` refused). The binding is of the endpoint, not of WireGuard: code and spec say "endpoint networks" (an IPsec endpoint would bind the same way). Per family:
AllowedIPs and the state `routes` / `host_routes` list every network (the comma list holds both families); the main ruleset has the set `src_<t>` (ipv4_addr, the
IPv4 networks) and, only when the tunnel has an IPv6 network, `src6_<t>` (ipv6_addr, interval); each policy unit that has IPv6 networks gets, after its IPv4 rules,
`iifname "vh-<ns>" ip6 saddr <peer nets | @src6_<t>> jump pol_...` and `... ip6 daddr <...> jump inb_...`, its chains get the `ip6 daddr` / `ip6 saddr` form of every step
(`lan` = the zones' IPv6 prefixes, `tunnel` = `@src6_<t>`, a CIDR target of either family; the default-allow internal destinations include them), and the input chain
accepts icmpv6 (and DNS when R-VPN-15 does) from `@src6_<t>`. A policy target is a CIDR of either family (a range is IPv4); `::/0` is refused like `0.0.0.0/0`. A tunnel with
IPv4 networks only renders byte for byte as before (no IPv6 set, rule or route). IPv6 internet egress is not built: `internet` and the egress NAT stay IPv4. The namespace routes
IPv6 replies by `-6 default via fe80::1` and forwards IPv6; when a namespace has an IPv6 endpoint network the transit veth also carries the fixed link-local pair `fe80::1` (host end, a static `Address=` in the veth .network) and `fe80::2` (namespace end), and the host's IPv6 routes to the endpoint networks use `Gateway=fe80::2` (an IPv6 route cannot take an IPv4 next hop: the kernel refuses RTA_VIA, run 664, report-30). An IPv4-only namespace's veth file is unchanged. The namespace's input chain also accepts `nd-neighbor-solicit` and `nd-neighbor-advert` when it has an IPv6 network (untracked, so the chain's drop policy would stop the host resolving `fe80::2`; run 668, report-31, TestVPN_RVPN32_NamespaceAcceptsNeighbourDiscovery). `routing: bird` peers stay IPv4 only (BIRD over IPv6 is deferred, NEXT-RELEASE section 10):
an IPv6 `remote_prefixes` entry on a bird peer is a validation error (R-VAL-449), and one overlapping a WAN, tunnel or LAN IPv6 network is another (R-VAL-450). `dmzctl vpn site add --remote` takes both families. There is no IPv6 VPN golden: `reference/examples` has no IPv6 `remote_prefixes` and is the owner's directory; the nft test renders the policy example with a dual-stack peer instead. `vpn explain` takes an IPv6 `--to` and `--from` and walks the same steps.

## Deviations from earlier documents

- SPEC 4.9 named the units `dmz-netns@<ns>.service` and `dmz-wg@<ns>-<tunnel>.service` and `wg setconf`; as built there is one `dmz-vpn@<ns>.service`
  running `dmz-vpn up|reload|down` with `wg syncconf` (R-VPN-9, R-VPN-10).
- SPEC 4.9 said policy chains are "jumped to from the namespace's veth forward hook"; they are in the main namespace's `forward` chain, matched on
  `iifname vh-<ns>` and the source set (R-VPN-15). The namespace ruleset carries no policy.
- SPEC 4.9 put private and preshared keys in `/etc/dmz/wg/<tunnel>/` "(0600)"; the directories are 0700, `public.key` is 0644 (R-VPN-12, R-VPN-13).
- SPEC 4.9 HA: "the setup/apply flow copies" the server key to the other node. Nothing copies it (R-VPN-14).
- SPEC 4.9 `vpn policy show` "includes per-rule hit counters": it does not; counters are in `dmzctl fw counters` (chain `pol_*`/`inb_*`).
- SPEC 4.9 `explain` sample output (`tunnel wgr0 policy, rule 3: permit to internet   => ALLOW`, `NAT: masquerade -> 203.0.113.4 (egress_ip)`) is not
  the built format: notes say `step <i>: <label>`, the verdict is its own line, NAT is `snat -> <ip>` or `masquerade -> WAN address` (R-VPN-22).
- SPEC 4.9 `dmz-client import` "writes the wg config (wg-quick or networkd)": only wg-quick (R-ENR-10). The approval response carries no `allowed_ips`
  for denied ranges; the summary line in SPEC "requires --yes ... when it includes internet" holds.
- SPEC 4.9 `site add ... [--bird bgp --asn N]`: `--bird` is a flag without a value.
- SPEC 4.9 "Anti-spoofing: WireGuard AllowedIPs plus a per-veth source check": the per-veth check is the source-set match of the policy jump; a packet
  from `vh-<ns>` with any other source falls to the forward chain's final `drop_log` (04).
- SPEC 4.9 described the transit /30 as "host .1, netns .2" and the default namespace as `s2s` only for `site add`; both hold. Its example's
  `isolate: true -> namespace s2s-branch1` is the general rule `<group>-<tunnel>` (R-VPN-1).
- CLI_GUIDE section 6 says `explain` uses "the real compiled policy"; R-VPN-26 lists three cases where it differs from the nft rules as built.
