# BIRD: BGP sessions of VPN peers and a bird WAN

Migrated from the formula's frozen `09-bird.md` on 2026-11-09 (docs/spec/README.md). Status and evidence now name dmzd's tests and the rig; the formula's Python tests are not cited. Differences from the formula are folded in below and listed in [../DEVIATIONS.md](../DEVIATIONS.md).

As built. The formula does not run a routing design of its own: the operator owns BIRD's main configuration (`bird.config_file`), and the formula renders one include with a
BGP session per VPN peer that has `routing: bird`, links `/etc/bird.conf` to the operator's file, loosens `rp_filter`, and, on an HA pair, keeps the `dmz_*` sessions down on
every node that is not the VRRP master. Python origin: `dmz/render/bird.py`, `roles/dmz/tasks/bird_link.yml`.

Related: the keys (`bird:`, `wan.mode`, `lan.mode`, `peers[].routing`, `bgp_asn`, `bgp_source`) in 01-config.md (formula spec) and their errors in
02-validation.md (formula spec); the WAN network file without a gateway, and `rp_filter`, in 03-network.md (formula spec); the tcp/179 input rule and antispoof in
04-firewall.md (formula spec); tunnels, namespaces and host routes in 08-vpn.md (formula spec); the keepalived notify script in 10-ha.md (formula spec).

Goldens: `gateway-ha-vpn` (HA, two VPN peers with `routing: bird`: include with `disabled yes`, gate script, drop-in), `gateway-bird-ha` (HA with `wan.mode: bird` and
`lan.mode: bird`, no VPN bird peer: the include says so, gate script, drop-in). No golden has a bird VPN peer without HA.

## 9.1 When BIRD is used

**R-BGP-1** (built) BIRD is in use when `wan.mode: bird`, the (single) LAN has
`mode: bird`, or a VPN peer has `routing: bird`; then the `bird:` block is required (`router_id`, an absolute `config_file`; `local_asn` an integer 1 to 4294967295, required
only when a VPN peer uses bird). A `bird:` block with nothing using bird is refused. `lan.mode: bird` is refused with more than one LAN zone; `wan.mode: bird` is refused with
`wan.address: dhcp` and with `wan.gateway`. Exact texts: 02-validation.md (formula spec).

**R-BGP-2** (built; goldens `gateway-ha-vpn`, `gateway-bird-ha`) When the model has a `bird:` block the plan shall have
package `bird`, service `bird.service` (enabled, started), and the files of R-BGP-3 and R-BGP-4 (component `bird`). When it has none, the owned files (the include, the
example, the gate drop-in) are removed, and `bird.service` is left alone: it is never stopped or disabled by the formula (BIRD may be the operator's for other reasons).

## 9.2 Rendered files

**R-BGP-3** (built; goldens `*/etc__bird__dmz-vpn.conf`; rig C.K10.config, C.K10.session, C.K10.import, C.K10.export, C.K10.flip)
`/etc/bird/dmz-vpn.conf` (0644, notify `reload bird`, validate `bird -p -c %s`, i.e. a parse of the include on its own) shall contain three comment lines (the goldens) and:
- no peer with `routing: bird`: the comment `# (no VPN peers use routing: bird)` and nothing else (golden `gateway-bird-ha`);
- otherwise `filter dmz_out_lan { if net ~ [ <every LAN network of every zone, primary and secondary, without duplicates>, ... ] then accept; reject; }`, then per bird peer, in
  tunnel order then peer order, with `<n>` = the peer name with every character outside `[A-Za-z0-9_]` replaced by `_`:
  - `filter dmz_in_<n> { if net ~ [ <each remote_prefix>+, ... ] then accept; reject; }` (the `+` admits the prefix and every longer one inside it);
  - `protocol bgp dmz_<n> { description "dmz site <peer name>"; local <bgp_source> as <bird.local_asn>; neighbor <peer ip> as <bgp_asn>; multihop 2; [disabled yes;]
    ipv4 { import filter dmz_in_<n>; export filter dmz_out_lan; }; }`, where `disabled yes;` (with the comment `# enabled on the VRRP MASTER by /usr/lib/dmz/ha`) is present
    only with HA.
`bgp_source` defaults to the host end of the namespace's veth (the transit network's first host); `remote_prefixes` are required for a bird peer and are both the import
filter and, with the peer's address, its AllowedIPs (08-vpn.md (formula spec)). IPv4 only.

The BGP sessions run across the tunnel from the main namespace: the firewall input chain admits `tcp dport 179` from the peer's address to `bgp_source` on the namespace's
veth (04-firewall.md (formula spec)); the bird peer's `remote_prefixes` get **no** static host route (BIRD installs them; 08-vpn.md (formula spec)). C.K10 (single node,
hosta against a BIRD fixture on cliw, `tests/rig/birdfix.py`) shows: the session is Established; only the prefix inside `remote_prefixes` is imported and reaches the kernel;
only the LAN is exported; after `remote_prefixes` changes, the import follows and the old prefix leaves the kernel; a second apply changes nothing.

**R-BGP-4** (built; goldens `gateway-ha-vpn`, `gateway-bird-ha`) `/etc/bird/dmz-example.conf`
(0644, no notify) shall be a starting point the formula never uses: `log syslog all;`, `router id <bird.router_id>;`, `protocol device`, `protocol direct lan_direct` with
`ipv4; interface "<first LAN name>";`, `protocol kernel` with `ipv4 { import all; export where source = RTS_BGP; };`, and `include "/etc/bird/dmz-vpn.conf";`. The operator
copies it to `bird.config_file` and adapts it; the include line is how the operator's config picks up the dmz sessions.

## 9.3 `/etc/bird.conf`

**R-BGP-5** (built; rig C.K10.service) BIRD reads `/etc/bird.conf`. When `bird.config_file` is not `/etc/bird.conf` **and** the file
`bird.config_file` exists **and** `/etc/bird.conf` is not already a symlink to it, the apply shall:
1. if `/etc/bird.conf` exists and is a regular file (not a symlink): copy it to `/etc/bird.conf.dmz-orig`, never overwriting an existing `.dmz-orig`, keeping its mode;
2. replace `/etc/bird.conf` with a symlink to `bird.config_file`, and notify `reload bird`.
A missing `bird.config_file` leaves `/etc/bird.conf` untouched (no error). The formula never writes, validates or removes the operator's file; the symlink and `.dmz-orig` are not
removed when bird is switched off.

**R-BGP-6** (built) The handler `reload bird` runs `systemctl reload-or-restart bird` (it starts a stopped BIRD). There is no check of the
operator's full configuration before the reload (TEST-PLAN J3, not built); a broken operator file fails the reload and BIRD keeps its running configuration.

## 9.4 Interplay with the rest

**R-BGP-7** (built; golden `gateway-bird-ha` `etc__sysctl.d__90-dmz.conf`) With `wan.mode: bird`, `lan.mode: bird` or any `routing: bird` peer,
`net.ipv4.conf.{all,default}.rp_filter` shall be 2 (loose) instead of 1. With `wan.mode: bird` the WAN network file has the address and no `Gateway=`: BIRD owns the default
route (03-network.md (formula spec)). With `lan.mode: bird` the LAN has no antispoof rule (a routing daemon may learn prefixes behind it; 04-firewall.md (formula spec)).
`wan.mode: bird` and `lan.mode: bird` render nothing else in BIRD's files: the sessions for them are the operator's, in `bird.config_file`.

## 9.5 HA gating

**R-BGP-8** (built, gap; formula status: built, not rig-tested; goldens `gateway-ha-vpn`, `gateway-bird-ha`)
With HA and BIRD in use the plan shall add:
- `/usr/lib/dmz/ha/bird-gate.sh` (0755): read `/run/dmz/ha.state` (missing or unreadable -> `BACKUP`); `MASTER` -> `birdc enable "dmz_*"`, anything else ->
  `birdc disable "dmz_*"`; output discarded, errors ignored, exit 0;
- `/etc/systemd/system/bird.service.d/dmz-ha.conf` (notify `daemon-reload`, `reload bird`): `ExecStartPost=-/usr/lib/dmz/ha/bird-gate.sh` and
  `ExecReload=-/usr/lib/dmz/ha/bird-gate.sh` (the gate is applied again after every start and reload, because the include starts the sessions `disabled`);
- in the keepalived notify script (10-ha.md (formula spec) R-HA-9), as its last action, `[ -x /usr/lib/dmz/ha/bird-gate.sh ] && /usr/lib/dmz/ha/bird-gate.sh`.
Only protocols named `dmz_*` are gated: the VPN sessions of R-BGP-3. The operator's own sessions in `bird.config_file` (the WAN and LAN BGP of `wan.mode: bird` or
`lan.mode: bird`) are not touched unless the operator names them `dmz_*`.

**R-BGP-9** (built, gap; formula status: built in validation and rendering only; never run on the rig) HA with `wan.mode: bird`: each node keeps its own static WAN address, `ha.vip.wan` is refused,
there is no WAN gateway ping track script (keepalived tracks the LAN and WAN interfaces and the maintenance file only), and the only HA-specific BIRD behaviour is R-BGP-8. Status
precisely: validation and the rendered files are pinned by golden `gateway-bird-ha` and unit tests; no rig run has exercised BIRD on a WAN at all, single node or HA
(TEST-PLAN J1, J2 not built; L-ha says bird gating is not run; docs/TODO.md "HA with a bird WAN"; 11-shared-wan.md (formula spec) 11.13 item 1). The HA gating of
VPN bird sessions (golden `gateway-ha-vpn`) has not run on the rig either: C.K10 is a single node.

Note to R-BGP-9: in a **schema 2** document HA with `wan.mode: bird` is refused (R-HA-22, ha.md; DEVIATIONS Q-HA-2) until a rig run passes; schema 1 still accepts it, so golden `gateway-bird-ha` stands.

**R-BGP-10** (not built; docs/design/bird-routing.md for the routing work of Q-FEAT-5, no BIRD/OSPF in the November 2026 rig campaign) BGP and OSPFv3 over IPv6 for `mode: bird` zones and site peers, with per-family prefix filters (was R-3.8). The include has an `ipv4` channel only.

## Deviations from earlier documents

- SPEC 4.2 says BIRD is installed "only if `wan.mode` or `lan.mode` is `bird`"; as built a VPN peer with `routing: bird` also turns it on.
- SPEC 4.2 says the formula installs the operator's file and runs `birdc configure check` before the reload; as built it only symlinks `/etc/bird.conf` to it and validates its
  own include with `bird -p -c`.
- SPEC 4.2 and 4.5 say the active node "announces bird routes" and the notify script toggles "a bird filter/`protocol ... disabled`"; as built only `dmz_*` protocols (the VPN
  sessions) are gated, so with `wan.mode: bird` the operator's WAN sessions announce from both nodes unless the operator names them `dmz_*`.
- SPEC 4.5 says a lost uplink is detected by "gateway ping, or bird session state"; there is no bird session check: with `wan.mode: bird` no WAN track script is rendered.
- SPEC 4.1 says a bird WAN gets `[Network] IPv4Forwarding=yes`; the WAN network file has no such line (golden `gateway-bird-ha`); forwarding is the sysctl's
  (03-network.md (formula spec)).
- docs/TODO.md says "VRRP gates which node's bird announces" for a bird WAN; that holds only for `dmz_*` protocols (R-BGP-8).
- `dmz/render/__init__.py` HANDLERS maps `reload bird` to `systemctl reload bird`; the role's handler, which is what runs, uses `reload-or-restart`.
