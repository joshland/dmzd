# BIRD: BGP sessions of VPN peers and a bird WAN


As built. dmzd does not run a routing design of its own: the operator owns BIRD's main configuration (`bird.config_file`), and dmzd renders one include with a
BGP session per VPN peer that has `routing: bird`, links `/etc/bird.conf` to the operator's file, loosens `rp_filter`, and, on an HA pair, keeps the `dmz_*` sessions down on
every node that is not the VRRP master.

Related: the keys (`bird:`, `wan.mode`, `lan.mode`, `peers[].routing`, `bgp_asn`, `bgp_source`) in [config.md](config.md) and their errors in
[validation.md](validation.md); the WAN network file without a gateway, and `rp_filter`, in [network.md](network.md); the tcp/179 input rule and antispoof in
[firewall.md](firewall.md); tunnels, namespaces and host routes in [vpn.md](vpn.md); the keepalived notify script in [ha.md](ha.md).

Goldens: `gateway-ha-vpn` (HA, two VPN peers with `routing: bird`: include with `disabled yes`, gate script, drop-in), `gateway-bird-ha` (HA with `wan.mode: bird` and
`lan.mode: bird`, no VPN bird peer: the include says so, gate script, drop-in). No golden has a bird VPN peer without HA.

## 9.1 When BIRD is used

**R-BGP-1** (built) BIRD is in use when `wan.mode: bird`, the (single) LAN has
`mode: bird`, or a VPN peer has `routing: bird`; then the `bird:` block is required (`router_id`, an absolute `config_file`; `local_asn` an integer 1 to 4294967295, required
only when a VPN peer uses bird). A `bird:` block with nothing using bird is refused. `lan.mode: bird` is refused with more than one LAN zone; `wan.mode: bird` is refused with
`wan.address: dhcp` and with `wan.gateway`. Exact texts: [validation.md](validation.md).

**R-BGP-2** (built; goldens `gateway-ha-vpn`, `gateway-bird-ha`; TestBird_RBGP2_NativeBirdIsStoppedWhenRoutingIsDropped, TestBird_RBGP2_OperatorsBirdIsLeftAlone; Q-RTG-6) When the model has a `bird:` block the plan shall have
package `bird`, service `bird.service` (enabled, started), and the files of R-BGP-3 and R-BGP-4 (component `bird`). When it has none, the owned files (the include, the
example, the gate drop-in) are removed, and `bird.service` is left alone: it is never stopped or disabled by dmzd (BIRD may be the operator's for other reasons). **One exception, the unit dmzd owns** (Q-RTG-6, owner 2026-12-02: "if dmzd owns it, if we stop using it, we must shut it off"): when `/etc/bird.conf` is a symlink to dmzd's native main file `/etc/bird/dmz-bird.conf` (R-RTG-11) and the document has neither `routing:` nor a `bird:` block with a `config_file`, the apply stops and disables `bird.service`, removes the link and restores `/etc/bird.conf.dmz-orig` when it exists (check mode reports it as a change). A regular `/etc/bird.conf` or a link to any other file is the operator's and is never touched.

## 9.2 Rendered files

**R-BGP-3** (built; goldens `*/etc__bird__dmz-vpn.conf`; TestBirdInclude_RBGP3_ValidatedOnlyWithAProtocol; rig C.K10.config, C.K10.session, C.K10.import, C.K10.export, C.K10.flip) The include is validated with `bird -p -c` only when it holds a protocol (BIRD refuses a file without one: a config with `routing:` or `wan.mode: bird` and no bird VPN peer renders an include with no protocols, and validating it made every apply fail; rig run 453).
`/etc/bird/dmz-vpn.conf` (0644, notify `reload bird`, validate `bird -p -c %s`, i.e. a parse of the include on its own) shall contain three comment lines (the goldens) and:
- no peer with `routing: bird`: the comment `# (no VPN peers use routing: bird)` and nothing else (golden `gateway-bird-ha`);
- otherwise `filter dmz_out_lan { if net ~ [ <every LAN network of every zone, primary and secondary, without duplicates>, ... ] then accept; reject; }`, then per bird peer, in
  tunnel order then peer order, with `<n>` = the peer name with every character outside `[A-Za-z0-9_]` replaced by `_`:
  - `filter dmz_in_<n> { if net ~ [ <each remote_prefix>+, ... ] then accept; reject; }` (the `+` admits the prefix and every longer one inside it);
  - `protocol bgp dmz_<n> { description "dmz site <peer name>"; local <bgp_source> as <bird.local_asn>; neighbor <peer ip> as <bgp_asn>; multihop 2; [disabled yes;]
    ipv4 { import filter dmz_in_<n>; export filter dmz_out_lan; }; }`, where `disabled yes;` (with the comment `# enabled on the VRRP MASTER by /usr/lib/dmz/ha`) is present
    only with HA.
`bgp_source` defaults to the host end of the namespace's veth (the transit network's first host); `remote_prefixes` are required for a bird peer and are both the import
filter and, with the peer's address, its AllowedIPs ([vpn.md](vpn.md)). IPv4 only.

The BGP sessions run across the tunnel from the main namespace: the firewall input chain admits `tcp dport 179` from the peer's address to `bgp_source` on the namespace's
veth ([firewall.md](firewall.md)); the bird peer's `remote_prefixes` get **no** static host route (BIRD installs them; [vpn.md](vpn.md)). C.K10 (single node,
hosta against a BIRD fixture on cliw, `tests/rig/birdfix.py`) shows: the session is Established; only the prefix inside `remote_prefixes` is imported and reaches the kernel;
only the LAN is exported; after `remote_prefixes` changes, the import follows and the old prefix leaves the kernel; a second apply changes nothing.

**R-BGP-4** (built; goldens `gateway-ha-vpn`, `gateway-bird-ha`) `/etc/bird/dmz-example.conf`
(0644, no notify) shall be a starting point dmzd never uses: `log syslog all;`, `router id <bird.router_id>;`, `protocol device`, `protocol direct lan_direct` with
`ipv4; interface "<first LAN name>";`, `protocol kernel` with `ipv4 { import all; export where source = RTS_BGP; };`, and `include "/etc/bird/dmz-vpn.conf";`. The operator
copies it to `bird.config_file` and adapts it; the include line is how the operator's config picks up the dmz sessions.

## 9.3 `/etc/bird.conf`

**R-BGP-5** (built; rig C.K10.service) BIRD reads `/etc/bird.conf`. When `bird.config_file` is not `/etc/bird.conf` **and** the file
`bird.config_file` exists **and** `/etc/bird.conf` is not already a symlink to it, the apply shall:
1. if `/etc/bird.conf` exists and is a regular file (not a symlink): copy it to `/etc/bird.conf.dmz-orig`, never overwriting an existing `.dmz-orig`, keeping its mode;
2. replace `/etc/bird.conf` with a symlink to `bird.config_file`, and notify `reload bird`.
A missing `bird.config_file` leaves `/etc/bird.conf` untouched (no error). dmzd never writes, validates or removes the operator's file; the symlink and `.dmz-orig` are not
removed when an operator-owned bird is switched off; the link to dmzd's own native main file is removed, and `.dmz-orig` restored, when `routing:` is dropped (R-BGP-2).

**R-BGP-6** (built) The handler `reload bird` runs `systemctl reload-or-restart bird` (it starts a stopped BIRD). There is no check of the
operator's full configuration before the reload (TEST-PLAN J3, not built); a broken operator file fails the reload and BIRD keeps its running configuration.

## 9.4 Interplay with the rest

**R-BGP-7** (built; golden `gateway-bird-ha` `etc__sysctl.d__90-dmz.conf`) With `wan.mode: bird`, `lan.mode: bird` or any `routing: bird` peer,
`net.ipv4.conf.{all,default}.rp_filter` shall be 2 (loose) instead of 1. With `wan.mode: bird` the WAN network file has the address and no `Gateway=`: BIRD owns the default
route ([network.md](network.md)). With `lan.mode: bird` the LAN has no antispoof rule (a routing daemon may learn prefixes behind it; [firewall.md](firewall.md)).
`wan.mode: bird` and `lan.mode: bird` render nothing else in BIRD's files: the sessions for them are the operator's, in `bird.config_file`.

## 9.5 HA gating

**R-BGP-8** (built, gap; earlier status: built, not rig-tested; goldens `gateway-ha-vpn`, `gateway-bird-ha`)
With HA and BIRD in use the plan shall add:
- `/usr/lib/dmz/ha/bird-gate.sh` (0755): read `/run/dmz/ha.state` (missing or unreadable -> `BACKUP`); `MASTER` -> `birdc enable "dmz_*"`, anything else ->
  `birdc disable "dmz_*"`; output discarded, errors ignored, exit 0;
- `/etc/systemd/system/bird.service.d/dmz-ha.conf` (notify `daemon-reload`, `reload bird`): `ExecStartPost=-/usr/lib/dmz/ha/bird-gate.sh` and
  `ExecReload=-/usr/lib/dmz/ha/bird-gate.sh` (the gate is applied again after every start and reload, because the include starts the sessions `disabled`);
- in the keepalived notify script ([ha.md](ha.md) R-HA-9), as its last action, `[ -x /usr/lib/dmz/ha/bird-gate.sh ] && /usr/lib/dmz/ha/bird-gate.sh`.
Only protocols named `dmz_*` are gated: the VPN sessions of R-BGP-3. The operator's own sessions in `bird.config_file` (the WAN and LAN BGP of `wan.mode: bird` or
`lan.mode: bird`) are not touched unless the operator names them `dmz_*`.

**R-BGP-9** (built, gap; TestBird_RBGP9_HAWithABirdWAN; golden gateway-bird-ha; never run on the rig) HA with `wan.mode: bird`: each node keeps its own static WAN address, `ha.vip.wan` is refused,
there is no WAN gateway ping track script (keepalived tracks the LAN and WAN interfaces and the maintenance file only), and the only HA-specific BIRD behaviour is R-BGP-8. **Deferred (owner, 2026-11-11):** a bird WAN is future work; there is no plan to build it soon and no rig case for it. The internal bird (VPN and site peers, R-BGP-3, R-BGP-8, R-BGP-10) comes first, so this requirement stays open. Status
precisely: validation and the rendered files are pinned by golden `gateway-bird-ha` and unit tests; no rig run has exercised BIRD on a WAN at all, single node or HA
(TEST-PLAN J1, J2 not built; L-ha says bird gating is not run; [shared-wan.md](shared-wan.md) 11.13 item 1). The HA gating of
VPN bird sessions (golden `gateway-ha-vpn`) has not run on the rig either: C.K10 is a single node.

Note to R-BGP-9: HA with `wan.mode: bird` is accepted in schema 2 (R-HA-22, Q-HA-24) and refused in schema 1 like all HA (R-HA-32); golden `gateway-bird-ha` is a schema 2 document. Bird stays untested and unvetted (owner, 2026-11-13); it will be implemented later.

**R-BGP-10** (not built; docs/dev/design/bird-routing.md for the routing work of Q-FEAT-5, no BIRD/OSPF in the November 2026 rig campaign) BGP and OSPFv3 over IPv6 for `mode: bird` zones and site peers, with per-family prefix filters (was R-3.8). The include has an `ipv4` channel only.

## 9.6 Loop protection of the VPN site sessions (Q-RTG-7, decided 2026-12-11; design: [../dev/design/bgp-filters.md](../dev/design/bgp-filters.md))

**R-BGP-11** (built; TestBGPGuard_RBGP11_VPNIncludeGuards, TestBird_RBGP3_Include, golden `gateway-ha-vpn`; Q-RTG-7 decided) Every `dmz_in_<n>` filter shall refuse, before it looks at the peer's declared prefixes, the martians (0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 192.0.0.0/24, 192.0.2.0/24, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3, each with every longer prefix) and this box's own networks (every LAN network and the WAN address network, each with every longer prefix), as `define DMZ_VPN_MARTIANS` and `define DMZ_VPN_OWN` in `dmz-vpn.conf`. A broad `remote_prefixes` entry (10.0.0.0/8) therefore cannot make the box believe a peer that announces its own LAN back.

**R-BGP-12** (built; TestBGPGuard_RBGP11_VPNIncludeGuards; Q-RTG-7 decided) A site peer shall import a default route only when `remote_prefixes` declares `0.0.0.0/0` (the accepted set is exactly `remote_prefixes`, each with its longer prefixes, and everything else is rejected); no other key lets a default in.

**R-BGP-13** (built; TestBGPGuard_RBGP11_VPNIncludeGuards, TestBGPGuard_RBGP13_PeerLimitAndNoTransit, TestRouting_RBGP13_PeerMaxPrefixesValidation; Q-RTG-7 decided) Every site session shall have `import limit <n> action restart;`, `n` = the peer's `bgp_max_prefixes` (integer 1 to 1000000) or 1000. Past the limit the session restarts (the session alert fires) instead of the table filling.

**R-BGP-14** (built; TestBGPGuard_RBGP13_PeerLimitAndNoTransit, TestBird_RBGP3_Include; Q-RTG-7 decided) A route learned from one site shall never be announced to another: every site session exports `dmz_out_lan`, the LAN networks, and nothing else.

**R-BGP-15** (built; TestValidateCommand_RBGP15_PrintsSitePeers; Q-RTG-7) `dmzctl validate` and the plan print, per site peer, the accepted set (`remote_prefixes` minus the guards) and the announced set, as for internal neighbors (R-RTG-16): `bgp site <name> (AS, address via tunnel)` with `accepts`, `refuses`, `limit`, `announces` (the LAN networks) and `re-export none`. Printed by `validate`; the effective sets are not part of the rendered plan files.

## Deviations from earlier documents

- SPEC 4.2 says BIRD is installed "only if `wan.mode` or `lan.mode` is `bird`"; as built a VPN peer with `routing: bird` also turns it on.
- SPEC 4.2 says dmzd installs the operator's file and runs `birdc configure check` before the reload; as built it only symlinks `/etc/bird.conf` to it and validates its
  own include with `bird -p -c`.
- SPEC 4.2 and 4.5 say the active node "announces bird routes" and the notify script toggles "a bird filter/`protocol ... disabled`"; as built only `dmz_*` protocols (the VPN
  sessions) are gated, so with `wan.mode: bird` the operator's WAN sessions announce from both nodes unless the operator names them `dmz_*`.
- SPEC 4.5 says a lost uplink is detected by "gateway ping, or bird session state"; there is no bird session check: with `wan.mode: bird` no WAN track script is rendered.
- SPEC 4.1 says a bird WAN gets `[Network] IPv4Forwarding=yes`; the WAN network file has no such line (golden `gateway-bird-ha`); forwarding is the sysctl's
  ([network.md](network.md)).
- The older claim "VRRP gates which node's bird announces" for a bird WAN holds only for `dmz_*` protocols (R-BGP-8).
- The `reload bird` handler runs `systemctl reload-or-restart bird`.
