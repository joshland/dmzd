# NETWORK: network

Imported on 2026-11-09 from the earlier spec of this area (docs/spec/README.md). Status and evidence name dmzd's tests and the rig. Differences from the inherited goldens are folded in below and listed in [../DEVIATIONS.md](../dev/DEVIATIONS.md).

Areas: **R-LINK** (matching, naming, renaming, VLAN/bond/bridge) and **R-NET** (the networkd files of the WAN, the LAN zones and the HA link, sysctl,
modules, NIC tuning). Key types and defaults: [config.md](config.md). Validation of `links:`, `wan`, `lan`, `secondary`: [validation.md](validation.md).
The shared WAN port changes the WAN files and adds sysctls; this file states where, [shared-wan.md](shared-wan.md) states why (R-SW-3, R-SW-16, R-SW-19).
IPv6 lines in the same files: [ipv6.md](ipv6.md). Deleting virtual links that changed (`dmz_vlinks`, `--force-network`): [apply.md](apply.md).


## 1. Terms

| Term | Meaning |
|---|---|
| interface entry | `wan`, each LAN zone (`lan` mapping or list entry), `ha.interface` |
| matched entry | an interface entry with `match: {mac}` or `match: {name}`: a physical NIC renamed to the entry's interface name |
| carried entry | an interface entry with `link: <name>`: it sits on the declared link `<name>`; its interface name is `<name>` and it has no MAC and no match name (model field `via`) |
| declared link | an item of the top-level `links:` list; kind `ethernet` (implicit when `match` is given), `bond`, `bridge`, `vlan` |
| member | an item of a bond's or bridge's `members`: a declared link (`link: <name>` or a bare string) or a NIC matched in place (`match: {mac}` / `match: {name}`) |
| interface name | `wan.link` or `wan.name` (default `wan0`); for a LAN zone `link` or `name` (default `lan0`); `ha.interface.link` or `.name` (default `ha0`) |
| zone name (LAN) | for a carried LAN entry, `name` (default: the link name); for a matched entry, the interface name |
| underlay | with `ha.wan.shared`: the physical WAN NIC, named `ha.wan.underlay_name` (default `<wan.name>p`); `wan.name` is then a macvlan the HA scripts create ([shared-wan.md](shared-wan.md)) |

MACs are normalised to lower-case colon form before rendering.

## 2. Link matching and naming (R-LINK)

**R-LINK-1** (built; goldens gateway-standalone, gateway-vlan; rig D1) A matched entry and a declared `ethernet` link shall be renamed by a
systemd `.link` file: `[Match]` with `MACAddress=<mac>` and `Type=!vlan bridge bond` when `match.mac` is given (a VLAN, bridge or bond carries the
NIC's MAC and must not be matched, renamed and left unconfigured: report-134, TestLink_RLINK1_MacMatchExcludesVirtualChildren), else `OriginalName=<match.name>`; `[Link]` with `Name=<interface name>`.
Exact layout: golden `etc__systemd__network__10-dmz-wan.link`. The first line is `# dmzd (<label>).` (labels in 4.1).
`OriginalName=` (match by name): no golden.

**R-LINK-2** (built; no golden for the name case) A member NIC matched in place shall be matched in its member `.network` by
`PermanentMACAddress=<mac>` (a bond rewrites its members' MACs, so the current MAC is not stable), or `OriginalName=<name>` for `match: {name}`. A member
that is a declared link is matched by `Name=<link name>`. A member NIC matched in place gets **no** `.link` file and is never renamed.

**R-LINK-3** (built; golden gateway-bond-bridge, gateway-dns-site; TestLink_RLINK3_MTUInNetwork; Q-LINK-4, report-138) A declared `ethernet` link with `mtu` shall carry `MTUBytes=<mtu>` as the last line of its `.link` `[Link]`
section. Bond, bridge and VLAN put `MTUBytes=` in their `.netdev` (R-LINK-6). Matched interface entries (`wan.match`, `lan.match`, `ha.interface.match`) have no MTU key.
Those lines act only when udev or networkd creates the device, so the `.network` that configures a declared link with `mtu` (`10-dmz-wan.network` or
the shared-WAN underlay's, `10-dmz-lan*.network`, `10-dmz-ha.network`, `10-dmz-link-<name>.network`) shall also end its `[Link]` section with
`MTUBytes=<mtu>`, after `RequiredForOnline=`: networkd sets it at every reconfigure, so the apply changes a running link's MTU (Q-LINK-4 C). A bond
or bridge member's `.network` has none: the member takes its master's MTU.

**R-LINK-4** (built; TestLink_RLINK4_ExpectedNICList, TestLink_RLINK4_AllMatchedLanZones; report-07) The **expected-NIC list** (plan key `links`,
used by the rename step and the name check) shall be, in this order, `{name, mac, match_name}` (missing MAC as `""`, missing match name as `""`) for:
the WAN (with `ha.wan.shared`: the underlay name with the WAN's match), **every** LAN zone in file order, the HA interface when HA is on, each only if it is a matched entry (a zone on a declared link is not);
then every declared `ethernet` link in `links:` order. Bonds, bridges and VLANs are not listed (networkd creates them). Matched LAN zones 2..n are listed like the first (fixed on feature/next-release, report-07).

**R-LINK-5** (built; rig D1, D9) Renaming during an apply (option `dmz_rename_links`, default false; dmzd: an apply option of the same meaning, apply.md).
After the networkd files are installed and handlers ran:
1. Read the links (`ip -j link show`). *Missing* = the entries of R-LINK-4 whose `name` is not a current interface name.
2. With the option on, for each missing entry: the source interface is the first current interface whose current `address` equals the entry's MAC, else the
   entry's `match_name`; when neither exists the entry is skipped. Run, as one shell, `ip link set dev <src> down; ip link set dev <src> name <name>; ip link set dev <name> up`
   (stop at the first failure). After the loop, when anything was missing, `networkctl reload`.
3. Read the links again. If any entry of R-LINK-4 is still missing (and the run is not a check run), fail with:
   ```
   These interfaces are not named as configured yet:
     <name>  (MAC <mac or n/a>)          (one line per missing entry)
   The .link files are installed, but a NIC is only renamed when udev next
   processes it. Either reboot and run the apply again, or re-run with
   -e dmz_rename_links=true to rename them now (each link drops briefly, so use
   the console, not an SSH session over one of them).
   ```
   Without the option a `.link` file takes effect only when udev next processes the NIC (reboot, replug). The check runs before the firewall, DHCP, DNS, VPN
   and HA components, which all assume the names exist.

### 2.1 Declared links: kinds and files

**R-LINK-6** (built; goldens gateway-vlan, gateway-bond-bridge; rig phase V) Every declared link of kind `bond`, `bridge` or `vlan` shall
render `05-dmz-link-<name>.netdev`:

| Line / section | Condition | Content |
|---|---|---|
| `# dmzd (link <name>).` | always | first line |
| `[NetDev]` `Name=<name>` `Kind=<kind>` | always | |
| `MTUBytes=<mtu>` | `mtu` set | last line of `[NetDev]` |
| `[Bond]` `Mode=<mode>` | bond | mode default `802.3ad`; values `802.3ad`, `active-backup`, `balance-xor` pass through unchanged |
| `LACPTransmitRate=<lacp_rate>` | bond with `lacp_rate` | `fast` / `slow` |
| `TransmitHashPolicy=<hash>` | bond with `hash` | verbatim |
| `MIIMonitorSec=<miimon>ms` | bond, always | default 100 |
| `[Bridge]` `STP=<yes\|no>` `VLANFiltering=<yes\|no>` | bridge | both default `no` |
| `[VLAN]` `Id=<id>` | vlan | |

Sections are separated by one blank line. Was R-1.1, R-1.2, R-1.3, R-1.4, R-1.8 (MTU part). The VLAN's parent is not in the `.netdev`; it is the `VLAN=` line
in the parent's `.network` (R-LINK-8). Bond `primary`: R-LINK-9.

**R-LINK-7** (built; golden gateway-vlan `10-dmz-link-v30.network`, gateway-bond-bridge `10-dmz-link-br0.network`) Every declared link that is neither a carried
interface (named by `link:` of `wan`, a LAN zone or `ha.interface`) nor a member of a bond/bridge shall render `10-dmz-link-<name>.network`:
```
# dmzd (link <name>).
[Match]
Name=<name>

[Network]
LinkLocalAddressing=no
IPv6AcceptRA=no
ConfigureWithoutCarrier=yes
VLAN=<child>                 (R-LINK-8, zero or more)
                             ([BridgeVLAN] sections, R-LINK-8)
[Link]
RequiredForOnline=no
```
A declared link that *is* a carried interface gets no `10-dmz-link-<name>.network`: the interface entry's `.network` (section 4) carries its VLAN lines.
A declared ethernet link always gets its `.link` (R-LINK-1), carried or not.

**R-LINK-8** (built; goldens gateway-vlan, gateway-bond-bridge) VLAN children: for a device D, its children are the declared `vlan` links with `parent: D`, in
`links:` order. The `.network` of D (R-LINK-7, or the interface entry's `.network` when D is carried) shall list `VLAN=<child>` per child at the end of
its `[Network]` section. When D is a bridge with `vlan_filtering: true`, one section per child follows, after `[Network]`: `[BridgeVLAN]` `VLAN=<child id>`
(the bridge itself is a member of each VLAN it carries). VLAN stacking is refused by validation (R-1.4).

**R-LINK-9** (built; goldens gateway-bond-bridge; bond primary: no golden) Members. Each member of a bond or bridge shall get a `.network`:
- a member that is a declared link: file `10-dmz-link-<link>.network`, label `link <link>`; a member matched in place: file `10-dmz-member-<master>-<i>.network`,
  label `<master> member <i>`, where `<i>` is the member's 0-based position in the master's `members` list (declared-link members count in the index).
- content: `[Match]` per R-LINK-2; `[Network]` with `Bond=<master>` or `Bridge=<master>`; then `PrimarySlave=yes` only when the master is a bond whose `primary`
  equals this member's link name (validation allows `primary` only with `active-backup` and only naming a member given as a declared link; a NIC matched in place is
  never primary); then `LinkLocalAddressing=no`, `IPv6AcceptRA=no`.
- master a bridge with `vlan_filtering: true`: one `[BridgeVLAN]` section per id in the list `vlans` (member order), followed by `pvid` when `pvid` is set and not
  already in `vlans`. Each section: `VLAN=<v>`, then `PVID=<v>` if `v == pvid`, then `EgressUntagged=<v>` if `v` is in `untagged`. An id in `untagged` that is in
  neither `vlans` nor `pvid` renders nothing.
- last: `[Link]` `RequiredForOnline=no`.
A member never carries an address and never gets `ConfigureWithoutCarrier`. Was R-1.2, R-1.3.

**R-LINK-10** (built; plan key `virtual_links`) The plan shall list every declared non-ethernet link as `{name, kind, parent, id}`
(`parent`/`id` null except for a VLAN), followed by the 6in4 device (ipv6.md R-HE-3), for the teardown step of apply.md (was R-1.6: networkd never
changes or deletes a netdev it created).

**R-LINK-11** (built; rig I6.networkctl I6.neighbour (partly on rig-1 run 1257 (I6.neighbour skipped there); partly on rig-sa run 1259 (I6.neighbour skipped there), 2.1.15); TestLLDP_RLINK11_ParseNetworkctl, TestLLDP_RLINK11_Parse, TestLLDP_RLINK11_ParseErrorsAndCleaning; the networkctl fixture `networkctl-one.json` is in the shape of one
real reading of systemd 262 with its values replaced, the other fixtures are hand-written, in `internal/lldp/testdata`) `internal/lldp` shall parse the output of
`networkctl lldp --json=short` (systemd-networkd, the source per [Q-LINK-1](../decision/Q-LINK-1.md)) into neighbours (interface, system name and description, chassis id, port id
and description, enabled capabilities); no link or no neighbour is an empty result. networkd reports no VLANs, management addresses or age. The parser of `lldpctl -f json`
(lldpd 1.0.x) is kept (interface, system name, chassis id, port id and description, VLANs, management addresses, age; one item as an object or several as an array; a chassis
without a system name). Text from a frame is cleaned of control characters and bounded to 64 characters.

**R-LINK-12** (built; TestLLDP_RLINK12_Diff) `lldp.Diff` shall report, between two readings, a neighbour added, gone, on another port, or with other VLANs; a neighbour is the pair
(interface, chassis id), so a cable moved to another switch is gone plus added.

**R-LINK-13** (built; rig I6.status-lldp (passed on rig-1 run 1257; passed on rig-sa run 1259, 2.1.15); TestLLDP_RLINK13_Lines) `lldp.Lines` shall render one line per neighbour (interface, switch name or chassis id, port, VLANs, management addresses, age), the
named links first and `no neighbour` for a link without one.

**R-LINK-14** (built; rig I6.lan.lan-files I6.lan-emits I6.wan-silent I6.wan-warning (passed on rig-1 run 1257; partly on rig-sa run 1259 (I6.wan-warning skipped there), 2.1.15); TestNetwork_RLINK14_Render, TestNetwork_RLINK14_NoLLDPOnVlanOrSharedWan, TestLLDP_RLINK14_Validate, TestSchemaV2_RLINK14_LLDP, TestNetwork_RLINK14_WanAdvertiseRendersEmit, TestAlerts_RLINK14_WanAdvertise, TestAlerts_RLINK14_WanRuleFiresAndClears, TestDoctor_RLINK14_WanAdvertiseWarns, TestWarnings_RLINK14_WanAdvertise, TestNetwork_RLINK14_LinkAndMemberFiles; Q-LINK-2, [Q-LINK-3](../decision/Q-LINK-3.md) for the link and member files, L1) LLDP shall be received only when configured. The schema 2 key
`lldp: {enabled, advertise}` at the top level is the default (absent: off, and no line is rendered, so no existing golden changes); `wan`, each `lan` zone and `ha.interface` take the same
mapping and it overrides the default per key. The receiver is networkd: `LLDP=yes` in `[Network]` of the `.network` file of the WAN, a LAN zone or the HA link where `enabled` is true,
`EmitLLDP=nearest-bridge` only where `advertise` is true. `advertise: true` on the WAN is allowed (owner, 2026-12-01: "There are times when this is a legitimate process.") but only through the WAN's own `lldp:` key (the top-level default never reaches the WAN), and it is never silent: while it is set the engine raises AL-LINK-1 (problem, warning, subject the WAN interface; `GET /v1/alerts`, `dmz_alert_firing`) and `dmzctl validate`, the plan and `dmzctl doctor` (warning, exit 1) say so, until the setting is turned off; a link that sits on a declared device (`link:`, a VLAN)
gets no line, and the shared-WAN underlay keeps `LLDP=no`/`EmitLLDP=no` (R-SW). **Link and member files (Q-LINK-3 L1).** The top-level default also reaches the `10-dmz-link-<name>.network` of a declared *ethernet* link that carries no WAN, LAN or HA interface (R-LINK-7: `LLDP=yes` and `EmitLLDP=nearest-bridge` after `ConfigureWithoutCarrier=yes`, before any `VLAN=`) and every bond or bridge member that is a physical NIC (R-LINK-9, the declared-link member file and the matched-in-place `10-dmz-member-*` file: after `IPv6AcceptRA=no`); a bond, bridge or VLAN device never gets a line, even as a member of a bridge, and such a link has no `lldp:` key of its own, so the default is all it follows (and the WAN's own advertise rule never applies to it). `routers-only` is not offered (it hides switches). No package is installed and dmzd runs no agent (Q-LINK-1
option C). The key is in `internal/config/schema_v2.json` (the schema 2 fragment, generated from `internal/sysctl`); `reference/gateway.schema.json` is schema 1 and does not change.

**R-LINK-15** (built; rig I6.status-lldp (passed on rig-1 run 1257; passed on rig-sa run 1259, 2.1.15); TestStatusLLDP_RLINK15_Lines, TestRootRule_RCLI89_EveryCommandDeclares) `dmzctl status lldp` shall run `networkctl lldp --json=short` and nothing else,
print the neighbours (R-LINK-13) with the links named in `gateway.yml` first, print `LLDP is not enabled on any link (networkd LLDP= is off)` when there are none, and fail with
the tool's message when networkctl fails or prints something that is not its JSON. It is read-only and declares no root need (`RootNone`).

**R-LINK-16** (built, gap; [Q-LINK-3](../decision/Q-LINK-3.md); TestLLDPLinks_RLINK16_NamesTheReceivingInterfaces, TestLLDP_RLINK16_NeighbourMetric, TestAlerts_RLINK16_NoNeighbour, TestLLDP_RLINK16_CompareCabling, TestDoctor_RLINK16_NeighbourLines, TestStatus_RLINK16_WanAdvertiseWarning) The neighbours are visible
to the box's own monitoring, `dmzctl doctor` and `dmzctl status`, and the two nodes of a pair are compared.
(1) **Metrics.** On a box that receives LLDP on at least one link (`Model.LLDPLinks`: the physical WAN, LAN and HA links, and the declared ethernet links no interface carries, by the rule of R-LINK-14),
the exporter runs `networkctl lldp --json=short` and exports `dmz_lldp_link_enabled{interface}` (1 per such link), `dmz_lldp_neighbor{interface,chassis,port,system}` (1 per neighbour heard; the text is
cleaned and bounded, R-LINK-11) and `dmz_lldp_up` (0 when networkctl failed, so no neighbour is read as gone); a box with none exports none and runs nothing. A neighbour that moved or was lost is a series that ends
(`changes()`, `absent()`); dmzd keeps no history. (2) **AL-LINK-2** (problem, `info`, held 10 minutes; ALERT-CATALOGUE): a link with LLDP on, a carrier and no neighbour while networkctl answered.
(3) `dmzctl doctor` prints one line per LLDP link (the neighbour, or a note that there is none, never worse than ok) and, on a pair, compares the two nodes' readings
(the peer's from `GET /v1/lldp`, read scope, the neighbours networkd heard on the peer) interface by interface by chassis id (`lldp.CompareCabling`): a chassis heard on interface A of one node and on a
different interface B of the other and not on A there (crossed cables), or a neighbour on one node where the other hears none, is a warning (exit 1) naming **AL-LINK-3** (doctor only); different switches on one
interface are not a difference. (4) `dmzctl status` puts the warning of AL-LINK-1 at the top for as long as the WAN sends LLDP. Not built: an engine rule for a changed neighbour (needs history), the
comparison in the engine, and a rig verdict on real neighbours (the rig's bridges do not forward LLDP: I6.neighbour is skipped there); the declared-link files have no rig block either (the rig fixture declares no `links:`).

## 3. Common file rules (R-NET)

**R-NET-1** (built; goldens) All networkd files shall be written under `/etc/systemd/network/`, mode 0644 root:root, component `network`, notify `reload networkd`
(`networkctl reload`, never a restart). The plan owns the glob `/etc/systemd/network/*-dmz-*`: a file matching it that the plan does not produce is stale and removed
(apply.md). `.netdev` files are prefixed `05-`, `.link` and `.network` files `10-`. Every file ends with exactly one newline. The service `systemd-networkd.service` is
enabled and started (component `network`).

**R-NET-2** (built) File set and order of production (the order of files in the plan): (1) for each declared link in `links:` order, its `.link` or `.netdev`, then
its `.network` when R-LINK-7 or R-LINK-9 gives one; (2) for each bond/bridge in `links:` order, the `10-dmz-member-*` files of its matched-in-place members;
(3) the WAN files; (4) the LAN files, zone by zone; (5) the HA files; then the 6in4 files (ipv6.md). Sysctl, modules and NIC-tune files precede all of them.

| File | Condition |
|---|---|
| `10-dmz-wan.link` | WAN is a matched entry (also with shared WAN: then it names the underlay) |
| `10-dmz-wan.network` | always (shared WAN: the underlay's) |
| `10-dmz-wan-shared.network` | `ha.wan.shared` |
| `10-dmz-lan.link`, `10-dmz-lan.network` | first LAN zone (`.link` only if matched) |
| `10-dmz-lan-<zone>.link`, `10-dmz-lan-<zone>.network` | LAN zone 2..n, `<zone>` = its zone name (`.link` only if matched) |
| `10-dmz-ha.link`, `10-dmz-ha.network` | HA on (`.link` only if matched) |
| `05-dmz-link-<n>.netdev`, `10-dmz-link-<n>.link`, `10-dmz-link-<n>.network`, `10-dmz-member-<m>-<i>.network` | section 2.1 |
| `05-dmz-tunnel-he-<wan>.netdev`, `10-dmz-tunnel-he-<wan>.network` | 6in4 (ipv6.md) |

Each file's first line is `# dmzd (<label>).` with label `wan`, `wan underlay`, `lan`, `lan-<zone>`, `ha`, `link <n>`, `<m> member <i>`.
The shared device's file has its own first line (golden gateway-ha-shared-wan).

## 4. Interface entries

### 4.1 WAN (not shared)

**R-NET-3** (built; goldens gateway-standalone (static), gateway-6in4 (DHCP), gateway-ipv6 (static v6), rig-gateway-hosta) `10-dmz-wan.network`: `[Match] Name=<wan interface name>`, then `[Network]` with, in order:

| Line | Condition |
|---|---|
| `DHCP=ipv4` | `wan.address: dhcp` (and nothing of the next three rows) |
| `Address=<wan.address>` | static |
| `Address=<s>` per `wan.secondary` entry, in order | static only (with DHCP the key validates but renders nothing here: see report) |
| `Gateway=<wan.gateway>` | static and `wan.mode: gateway` (validation requires `gateway` then) |
| `Address=<v6>` `Gateway=<v6 gw>` | `wan.ipv6.mode: static` (ipv6.md R-V6-3) |
| `LinkLocalAddressing=ipv6` | `wan.ipv6.mode` static or slaac; else `LinkLocalAddressing=no` (also with a tunnel) |
| `IPv6AcceptRA=yes` | `wan.ipv6.mode: slaac`; else `IPv6AcceptRA=no` |
| `VLAN=<child>`... and `[BridgeVLAN]` sections | the WAN is carried by a declared link that has VLAN children (R-LINK-8) |

Then, when DHCP: `[DHCPv4]` `UseDNS=no` `UseNTP=no` `UseHostname=no`. When SLAAC: `[IPv6AcceptRA]` `UseDNS=no`. Last: `[Link]` `RequiredForOnline=routable`.
`wan.mode: bird` with a static address renders the address only, no `Gateway=` (BIRD owns the routes, [bird.md](bird.md)). No route metric, `RouteMetric=`, LLMNR,
MulticastDNS or DHCP client identifier option is rendered for the WAN. `wan.dns` is not used by networkd (the resolver, [dns.md](dns.md), and resolv.conf, apply.md).
**`wan.dhcp_servers`** has no effect on the networkd files: it pins the firewall's DHCP-client rule ([firewall.md](firewall.md)) and, with a shared WAN, dhcpcd's
`whitelist` ([shared-wan.md](shared-wan.md)). `10-dmz-wan.link` exists only for a matched WAN (R-LINK-1).

### 4.2 WAN with `ha.wan.shared`

**R-NET-4** (built; goldens gateway-ha-shared-wan, gateway-ha-shared-wan-lab) With `ha.wan.shared` the WAN files shall be (R-SW-3):
- `10-dmz-wan.link`: the WAN's match, `Name=<underlay>`, label `wan underlay`.
- `10-dmz-wan.network`: `[Match] Name=<underlay>`; `[Network]`: `Address=<ha.wan.underlay_address>` when set, then `LinkLocalAddressing=no`, `IPv6AcceptRA=no`,
  `LLDP=no`, `EmitLLDP=no`, `ConfigureWithoutCarrier=yes`; when `underlay_gateway` is set: `[Route]` `Gateway=<g>` `Metric=1000`, then per `underlay_routes`
  entry, in order, `[Route]` `Destination=<r>` `Gateway=<g>` (no metric); last `[Link]` `RequiredForOnline=no`. Never DHCP.
- `10-dmz-wan-shared.network`: `[Match] Name=<wan.name>` `[Link] Unmanaged=yes`.
The WAN's default route over the shared device comes from dhcpcd with metric 10 (R-SW-19, [shared-wan.md](shared-wan.md)), not from networkd.
`wan.secondary` and `wan.ipv6` are refused with a shared WAN (R-SW-1).

### 4.3 LAN zones (multi-LAN addressing)

**R-NET-5** (built; goldens gateway-standalone, gateway-multi-lan, gateway-vlan, gateway-ipv6; rig phase V `.zones`) For each LAN zone
in file order (index 0 is "the LAN" that HA, VPN and BIRD refer to), `10-dmz-lan<sfx>.network` with `<sfx>` = `""` for index 0 and `-<zone>` otherwise
(the v1 file names stay for the first zone): `[Match] Name=<interface name>`, then `[Network]`:

| Line | Condition |
|---|---|
| `Address=<lan.address>` | always (this node's own address; under HA the VIP is added by keepalived, [ha.md](ha.md)) |
| `Address=<s>` per `secondary` entry, in order | an alias when inside the primary network, else an extra routed network of the zone; both render the same |
| `Address=<ipv6 address>` | `ipv6` set (ipv6.md R-V6-5) |
| `ConfigureWithoutCarrier=yes` | always |
| `LinkLocalAddressing=ipv6` / `=no` | `ipv6` set / not |
| `IPv6AcceptRA=no` | always |
| `IPv6SendRA=yes` | `ipv6` set, `ipv6.ra` true and HA off (ipv6.md R-V6-6) |
| `VLAN=`... and `[BridgeVLAN]` sections | carried by a link with VLAN children (R-LINK-8) |

Then, with `IPv6SendRA=yes`, the `[IPv6SendRA]` and `[IPv6Prefix]` sections (ipv6.md). Last `[Link]` `RequiredForOnline=no`. A matched zone also gets
`10-dmz-lan<sfx>.link` (R-LINK-1). The zone's networks (primary and every secondary network, without duplicates) are what the firewall's `lan_nets` and the
zone sets contain ([firewall.md](firewall.md)); Kea serves only the primary network ([dhcp.md](dhcp.md) R-DHCP-4). Was SPEC 3.2 "Secondary addresses render as extra `Address=` lines", R-2.6 (addressing part).

### 4.4 HA link

**R-NET-6** (built; goldens gateway-ha-vpn, gateway-ha-6in4) With HA on, `10-dmz-ha.network`: `[Match] Name=<ha interface name>`; `[Network]` `Address=<ha.interface.address>`,
`ConfigureWithoutCarrier=yes` (the heartbeat is not tied to link flaps), `LinkLocalAddressing=no`, `IPv6AcceptRA=no`, then the `VLAN=` lines and `[BridgeVLAN]`
sections when carried (R-LINK-8); last `[Link]` `RequiredForOnline=no`. A matched HA interface also gets `10-dmz-ha.link`. The HA interface may be carried by a VLAN
(then no `10-dmz-link-<vlan>.network`).

## 5. sysctl

**R-NET-7** (built; every golden `etc__sysctl.d__90-dmz.conf`; rig D6) The file
`/etc/sysctl.d/90-dmz.conf` (mode 0644, component `network`, notify `reload sysctl` = `sysctl -e -p /etc/sysctl.d/90-dmz.conf`, owned) shall contain, in this order, the blocks below.
A leading `-` means "ignore a failure to set the key" (sysctl.d syntax) and is part of the content. Comment lines: as in the goldens. *bird* = `wan.mode: bird`,
or any LAN zone `mode: bird`, or any VPN peer `routing: bird`.

| Block | Condition | Lines (value) |
|---|---|---|
| header | always | `# dmzd.` |
| base | always | `net.ipv4.ip_forward = 1`; `net.ipv4.conf.all.rp_filter` and `net.ipv4.conf.default.rp_filter` = `2` with bird, else `1`; `net.ipv4.conf.all.accept_redirects = 0`; `net.ipv4.conf.default.accept_redirects = 0`; `net.ipv4.conf.all.send_redirects = 0`; `net.ipv4.conf.all.accept_source_route = 0`; `net.ipv4.icmp_echo_ignore_broadcasts = 1`; `net.ipv4.tcp_syncookies = 1` |
| IPv6 on | any zone has IPv6 (`wan.ipv6` or any `lan[].ipv6`) | 3 comment lines; `net.ipv6.conf.all.disable_ipv6 = 0`, `net.ipv6.conf.default.disable_ipv6 = 0`, `net.ipv6.conf.all.forwarding = 1`, `net.ipv6.conf.default.accept_ra = 0`, `net.ipv6.conf.all.accept_redirects = 0`, `net.ipv6.conf.default.accept_redirects = 0`, `net.ipv6.conf.all.use_tempaddr = 0`, `net.ipv6.conf.default.use_tempaddr = 0` |
| IPv6 off | otherwise | 1 comment line; `net.ipv6.conf.all.disable_ipv6 = 1`, `net.ipv6.conf.default.disable_ipv6 = 1` |
| accounting | always | 2 comment lines; `-net.netfilter.nf_conntrack_acct = <d>`, `-net.netfilter.nf_conntrack_timestamp = <d>`, `<d>` = 1 with `monitor.detail: true`, else 0 |
| throughput | always | 1 comment line; `net.core.netdev_max_backlog = 5000`, `net.core.netdev_budget = 600`, `net.core.netdev_budget_usecs = 8000`, `net.netfilter.nf_conntrack_max = <performance.conntrack_max>` (default 262144) |
| no pickup | HA off | 1 comment line; `-net.netfilter.nf_conntrack_tcp_loose = 0` |
| HA | HA on | `net.ipv4.ip_nonlocal_bind = 0`, `net.ipv6.ip_nonlocal_bind = 0` (explicit zeros, SR-017: nothing binds a VIP globally); 2 comment lines; `-net.netfilter.nf_conntrack_tcp_be_liberal = 1`; 2 comment lines; `-net.netfilter.nf_conntrack_tcp_loose = 1` |
| shared WAN | `ha.wan.shared` | 1 comment line; `-net.ipv6.conf.<underlay>.disable_ipv6 = 1`, `-net.ipv6.conf.<wan.name>.disable_ipv6 = 1`; then for `<d>` in (underlay, `wan.name`): `-net.ipv4.conf.<d>.arp_ignore = 1`, `-net.ipv4.conf.<d>.arp_announce = 2`, `-net.ipv4.conf.<d>.arp_filter = 1` (R-SW-3, R-SW-16) |

Why the explicit values: `sysctl --system` never undoes a key a previous config set, so the file sets both states explicitly (a node that ran a v4-only or
single-node config otherwise keeps `disable_ipv6 = 1` or `tcp_loose = 0` until reboot; with `tcp_loose = 0` conntrackd's start-up flush turns every flow INVALID,
rig run 99). The run-time `dmzctl monitor on` changes accounting until the next apply or reboot ([logging.md](logging.md)). The IPv6 keys that disable IPv6 are absent
whenever any zone uses IPv6. Was SPEC 4.1 (sysctl paragraph), 3.2 (performance), R-3.5 (sysctl part), 9.9.3.4.

**R-NET-8** (built) The sysctl renderer shall also add the packages `wireguard-tools` (always: `dmzctl vpn` and `dmz-client` use `wg`) and `conntrack-tools`
(always: `dmzctl conn`).

## 6. Modules

**R-NET-9** (built; goldens `etc__modules-load.d__dmz.conf`; rig D7) `/etc/modules-load.d/dmz.conf` (mode 0644, component `network`, owned, **no** notify: it
takes effect at boot) shall contain `# dmzd.` and one module per line: `nf_conntrack`, `nf_nat`, `nft_log`, `nfnetlink_log`; then `wireguard`,
`veth` when any VPN tunnel is configured; then `sit`, `tunnel4` when `wan.ipv6.mode: tunnel`.

## 7. NIC tuning: `dmz-nic-tune.service`

**R-NET-10** (built; goldens `etc__systemd__system__dmz-nic-tune.service`; rig D8; TestNicTune_RNET10_Uplinks) The unit
`/etc/systemd/system/dmz-nic-tune.service` (mode 0644, component `network`, notify `daemon-reload` and `restart dmz-nic-tune`, owned, enabled and started; package
`ethtool`) shall be a oneshot over the device list *D* = [the WAN interface name, or the underlay with `ha.wan.shared` (the shared device does not exist at boot)]
followed by every LAN zone's interface name in file order, then every uplink's (R-MWAN-1) in file order (the HA interface and plain interfaces, R-NET-17, are not tuned):
- `[Unit]`: `Description=dmz NIC tuning (queues, features, rings)`, `Before=network.target`, `After=` and `Wants=` each listing
  `sys-subsystem-net-devices-<d>.device` for every `d` in *D*, space-separated.
- `[Service]`: `Type=oneshot`, `RemainAfterExit=yes`, `NoNewPrivileges=yes`, `ProtectHome=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes` (SR-027), then per
  device in order: `ExecStart=-/usr/bin/ethtool -L <d> combined <performance.queues>` when `performance.queues` is set, then
  `ExecStart=-/usr/bin/dmzctl ifconfig tune <d> <settings>` (R-NET-16; without a `nic:` block the settings are `rx-udp-gro-forwarding=on`).
- `[Install]` `WantedBy=multi-user.target`.
Every command is best effort (`-`): a NIC without the feature or with fewer queues keeps working untuned. Exact bytes: golden gateway-standalone; the `-L` lines: no golden.
Was SPEC 3.2 (performance).

**R-NET-16** (built; [Q-LINK-5](../decision/Q-LINK-5.md); golden gateway-dns-site; TestNicTune_RNET16_Features, TestTune_RNET16_ParsesEthtool,
TestTune_RNET16_SetsAndRestores, TestTune_RNET16_Settings, TestValidate_RNET16_NICBlock, TestTune_RNET16_EveryConfiguredSettingHasAnOutcome,
TestCheckNICTune_RNET16_RefusalsAreAlerted) **NIC hardware features.** A `nic:` block, on a declared
`ethernet` link (beside `mtu`) and under `performance` (the default of every device R-NET-10 tunes), takes the fixed list `gro`, `gso`, `tso`, `lro`,
`rx_checksum`, `tx_checksum`, `rx_vlan`, `tx_vlan`, `rx_udp_gro_forwarding`, each `true` or `false`, and `ring: {rx, tx}`, integers 1-65536; any other
key, a non-boolean feature or a ring out of range is refused at validation. An absent key is not set by dmzd. The tuned devices are R-NET-10's list,
then every declared `ethernet` link with its own block that is not in it (a bond member, a spare port), in declaration order. Each device's settings
are `performance.nic` with the link's own block on top: the features in the list's order as `<ethtool -K name>=on|off` (`gro`, `gso`, `tso`, `lro`,
`rx`, `tx`, `rxvlan`, `txvlan`, `rx-udp-gro-forwarding`; `rx-udp-gro-forwarding=on` unless set `false`, as dmzd always did), then `ring-rx=N`,
`ring-tx=N`. `dmzctl ifconfig tune DEV SETTING...` (root) records the device's own values (`ethtool -k`, `ethtool -g`: the listed features, which
are `[fixed]`, and the current rings) in `/var/lib/dmz/nic-defaults/DEV.json` the first time it meets the device (a device whose MAC differs from
the record is met again), then sets each listed feature to its setting or, when no setting names it, back to the recorded value, and each ring
likewise; a `[fixed]` or unreported feature is left alone, each change is one `ethtool` call, a refused one is reported and the rest go on, and the
command exits 0. So a key removed, or an apply rolled back (R-APPLY-53 restores the unit and restarts it), gives the NIC back what it had before dmzd
touched it (the owner's reason for B). A feature change can reset the link on some drivers, once per change.
**What a NIC cannot do** (owner, 2026-12-16: "Not all NICs support all fatures ... we should be sure that failure from the attempted setting neither
causes a software fault nor a silent failre"): every configured setting gets an outcome, and none of them stops the others or the unit.
Before any change the command reads what the NIC can do: a configured feature the driver has `[fixed]` at the other value, a feature the NIC does
not report, a ring above the NIC's maximum (`ethtool -g`, `Pre-set maximums`) or a ring on a NIC without settable rings is **refused** with that
reason and nothing is run for it (a `[fixed]` feature already at the value is **already**); after the changes it reads the NIC again, so a change
`ethtool` refused is **failed** with its message and one it accepted that the NIC did not keep is **not-applied**; the rest are **applied** or
**already**. The outcomes go to the unit's output (a line ending `(AL-NET-10)` for each problem) and to `/run/dmz/nic-tune/DEV.json`, which
`dmzctl doctor` reads: a device with a refused, failed or not-applied setting is the warning AL-NET-10 (`nic.tune DEV`), naming each setting and
reason. `dmzctl ifconfig features [NIC...]` (no root) shows, for every physical NIC or the ones named, each listed feature's value and whether it
can be changed, is fixed by the driver or is not on the NIC, and the rings with their maximums.

## 8. Conflicting network managers

**R-NET-11** (built; rig D9) Before any network file is installed, the apply shall refuse when `NetworkManager.service` is active or any unit matching
`netctl@*.service` or `netctl-auto@*.service` is active, with the text `Another network manager is active (NetworkManager.service or netctl). It would fight
systemd-networkd over the same links. Stop and disable it first (systemctl disable --now NetworkManager), then re-run.` (apply.md owns the step order).

## Deviations from earlier documents

- SPEC 4.1 names the files `10-wan.link`, `10-wan.network`, `10-lan.*`, `10-ha.*`; they are `10-dmz-wan.*`, `10-dmz-lan.*`, `10-dmz-ha.*` (and `10-dmz-lan-<zone>.*` for further zones).
- SPEC 4.1: "WAN `mode: bird` -> address only, `[Network] IPv4Forwarding=yes`". No `IPv4Forwarding=` is rendered; forwarding comes from `net.ipv4.ip_forward = 1`.
- SPEC 4.1 lists "IPv6 disabled" unconditionally; the disable keys are rendered only when no zone uses IPv6, otherwise explicit enable/forwarding keys (R-NET-7).
- R-3.5 says `accept_ra=2` on SLAAC WANs. The sysctl file sets only `net.ipv6.conf.default.accept_ra = 0`; a SLAAC WAN gets its router advertisements through
  networkd (`IPv6AcceptRA=yes`), which handles them in user space.
- R-1.2 says bond members are matched "by MAC or name"; as built a MAC member is matched by `PermanentMACAddress=` (R-LINK-2), and `primary` only works for a member
  given as a declared link (a NIC matched in place cannot be primary).
- R-1.6 "the apply shall not take down a link that is carrying the management session unless ... `--force-network`" is the teardown step of apply.md; the rename
  step (R-LINK-5) has no such guard, it is opt-in instead.
- The expected-NIC list (R-LINK-4) covers only the first LAN zone: a matched second LAN zone gets its `.link` file but is neither checked nor renamed live. Recorded
  as built; a reimplementation should include every matched LAN zone (reported as a code bug).
- The brief's "WAN route metric" and "LLMNR off on wan" are not networkd settings: the only metrics are the underlay's `Metric=1000` (R-NET-4) and
  the shared WAN's dhcpcd metric 10 (R-SW-19); LLMNR/mDNS silence on a shared WAN is done by `resolvectl` in the HA scripts and the firewall's `wan_mcast` drop (R-SW-17).
- The NIC tuning runs on the WAN (or underlay) and every LAN zone, never on the HA link.

### WAN shaping (CAKE; F-1, Q-NET-5)

**R-NET-12** (built, gap; TestShaping_RNET12_Golden, TestShaping_RNET12_Commands, TestShaping_RNET12_OffByDefault, TestShaping_RNET12_StandaloneServiceAndPackage, TestShaping_RNET12_ShapedInterface, TestDecode_RNET12_DefaultsAndArgs, test data `internal/render/testdata/shaping-standalone`, `shaping-vip-ha`, `shaping-shared-ha` (the `reference/` examples set no `wan.shaping`); Q-NET-5) **Optional CAKE shaping of the WAN.**
A schema 2 document with `wan.shaping: {down, up}` (R-CFG-50) shall render the files below; a document without it renders none of them, no service and no owned glob, so every existing golden is unchanged.
- `/usr/lib/dmz/shaping.sh` (0755, component `network`, notify `apply shaping`): `shaping.sh up | down | role MASTER|BACKUP|FAULT|STOP | reapply`, idempotent (`tc qdisc replace`). `up` creates the IFB device `ifb-<if>` (`ip link add ... type ifb`) and sets it up; puts CAKE on `<if>` as root qdisc at `up` (`bandwidth <up> <overhead> nat|nonat dual-srchost [ack-filter]`); puts CAKE on the IFB at `down` (`bandwidth <down> <overhead> nat|nonat dual-dsthost ingress`, never `ack-filter`); adds an `ingress` qdisc to `<if>` and a `matchall` filter with `mirred egress redirect dev ifb-<if>`; starts `dmz-shaping-sample.timer`. `down` stops the timer, deletes the root and ingress qdiscs of `<if>` and the IFB device. The overhead is CAKE's keyword (default `ethernet`) or `overhead <n>`.
- `<if>` is the WAN interface (`wan.name`, or the declared link), and with `ha.wan.shared` the **physical underlay** (`ha.wan.underlay_name`, default `<wan.name>p`): the macvlan of the shared WAN exists only on the active node and is made and removed by the HA scripts, the underlay is always there. The IFB name is `ifb-<if>`, at most 15 characters (validation, R-VAL-440).
- Without HA, `/etc/systemd/system/dmz-shaping.service` (oneshot, `RemainAfterExit`, `ExecStart=shaping.sh up`, `ExecStop=shaping.sh down`, after the WAN device, enabled and started in `network`) shapes from boot. With HA no boot unit exists: the role-change path decides (R-HA-40).
- `/etc/systemd/system/dmz-shaping-sample.service` and `.timer` (every 60 s, started and stopped by the script, not enabled): `dmzctl shaping sample` (R-CLI-50).
- Package `iproute2` (tc). The four files are owned (stale removal); R-APPLY-60 removes the shaper itself when the key goes.

Why a script and a unit and not systemd-networkd: networkd's `[CAKE]`/`[QDisc]` sections set a bandwidth and byte overheads but not the ACK filter, and cannot install the ingress `mirred` redirect to an IFB device at all; and networkd files are static, so they would shape the HA standby too. **Gap:** the rendered `tc` lines were not run against a kernel in the unit tests (no `sch_cake` here); the rig block SHP (tests/rig/SHAPING-BLOCK.md: SHP1 hostc, SHP2 the VIP pair, SHP3 the shared-WAN pair) is written, not run.

### NICs the configuration does not name (Q-NET-7)

**R-NET-13** (built; TestUnusedNICs_RNET13_ANICNamedNowLosesItsFileBeforeTheReload, TestUnusedNICs_RNET13_OnlyIdleUnnamedNICsGetTheFile, TestUnusedNICs_RNET13_FilesFollowTheConfiguration, TestUnusedNICs_RNET13_PlanLeavesTheInputAlone, TestUnusedNICs_RNET13_ANICDmzdUsedBeforeIsReleasedInOneApply, TestNetworkdReleases_RNET13_OnlyLeftoversOnManagedLinks, TestNetworkdView_RNET13_SaysWhatTheVerdictRead,
TestUnusedNICs_RNET13_AForeignLeftoverIsReleasedInOneApply,
TestNICOutside_RNET13_OneAlertPerNIC, TestNICRule_RNET13_LiveLinksRaiseAndClear;
Q-NET-7, rig runs 921 and 912; rig: E and Z boot scans, `online` within 15 s on every topology, open) **The boot never waits for a NIC dmzd does not use.** The owner: "We want
dmzd to take firm control of the box and boot speed is a critical factor." `systemd-networkd-wait-online` waits for every link networkd manages, and a NIC that gateway.yml
does not name still gets the first `.network` file that matches it (the Arch installer's catch-all `20-ethernet.network`: DHCP on every `en*`), so with no DHCP server on it
the boot waited the full 120 s. At every apply that converges the network (not a `--tags` run without `network`, not a scratch root), before the stale files are computed, the
engine reads `ip -j -d addr show` and adds to the plan, for every physical ethernet NIC (link type `ether`, no `linkinfo`, not a member of a bond or bridge) that the
configuration does not name (by name, by match name, or by the MAC of a configured link that is not renamed yet; a virtual link's parent counts as named),
`/etc/systemd/network/05-dmz-unused-<nic>.network` (0644, component `network`, notify `reload networkd`): `[Match] Name=<nic>` and `[Link] Unmanaged=yes`,
`RequiredForOnline=no`, nothing else. `05` sorts it before any catch-all, so that file no longer matches the NIC (it also stops the catch-all's DHCP on it: a NIC dmzd does not
name carries nothing). Unmanaged: networkd leaves the link as it is (a NIC that was down stays down) and the online wait ignores it; a file with only `RequiredForOnline=no`
let networkd bring the link up, and a NIC that is up cannot be renamed to a zone added later without `dmz_rename_links` (R-APPLY-21; KVM bed V14 on 2.0.22).
**A NIC outside dmzd's control** (owner, 2026-11-27: "Interfaces outside of dmzd's control should produce non-fatal errors and a persistent alert"): a NIC the configuration
does not name that holds a global address now is left alone, because something else configures it, perhaps for the admin's session, and taking it would cut that (the lock-out
rule of R-CLI-52). An address that one of dmzd's own `.network` files gave the NIC (a `[Match]` of a `*-dmz-*` file on disk names it, by name or MAC) is not something else's: the configuration stopped using the NIC, that file goes as stale in the same apply, so the NIC is unused, gets its file at once, and the apply flushes its global addresses after the networkd reload, because networkd need not remove the addresses of a link it stops managing (rig run 955: hostb's HA link, from vip-ha to single, was reported outside, then changed at the second apply). The same holds for an address that networkd did not set on a link networkd manages (`networkctl status <nic> --json=short`: `AdministrativeState` not `unmanaged`, the address's `ConfigSource` `foreign`): networkd removes it itself at the next reconfigure, so it is a leftover, not something else's (rig run 959: hosta's ens20 kept 10.254.0.1 after the rig's rollback had removed dmzd's file). So is a static address set by a `.network` file that is no longer on disk: networkd still names the file it loaded until the reload, then drops the address (rig run 970: the rig removed its own ens20 file just before the apply). An address networkd set from another file that is still on disk (static or DHCP), a DHCP address of a removed file (the catch-all can lease it again), or any address on a link networkd does not manage, stays outside; the apply says networkd's view of it (state, file, the source of each address) beside the error. The apply reports it as a non-fatal error, `ERROR (non-fatal): <nic> is not in the configuration but holds <addresses>: it is outside dmzd's control ...
(AL-NET-8)` (the report's `non_fatal` list, printed by `dmzctl apply` on stderr; fact `nic-outside:<nic>`; never a change and never a failure), and the daemon raises
AL-NET-8 (problem, warning, 60 s hold, subject the NIC) from the live links on every alert collection, so the alert holds for as long as the NIC stays outside and clears when
it is named or loses its addresses. The engine owns the files
(`05-dmz-unused-*.network`): a NIC the configuration starts to name, or that is gone, loses its file at the next such apply, removed at the network step before networkd reloads (an `Unmanaged=yes` file still there at the reload keeps the NIC unmanaged and a VLAN put on it is never made, report-135), and a run that did not look keeps them. The plan
shows the files (R-APPLY-50) without changing the caller's input.

**R-NET-14** (planned; [Q-NET-9](../decision/Q-NET-9.md)) **Endpoints: named per-node addresses for management and services, never forwarded.** `endpoint` is a list in `node.yml` (the address is the node's own; R-CFG-58), each entry `{name, interface, address, gateway?}`: `name` is a lowercase label like a zone name, unique on the node; `interface` any interface the node has (a NIC, a VLAN, the WAN); `address` a list of one IPv4 and, by default, one IPv6 interface address (dual stack is the default); `gateway` the endpoint's own default route, optional. dmzd renders each as a macvlan on its interface with the addresses and a source policy route (`ip rule from <address>` to a table of its own with its gateway), so the node's main table never points at it (mechanism A; a namespace, mechanism B, when an endpoint needs it, with the same configuration). No packet is ever forwarded to or from an endpoint, and there is no key to allow it. An endpoint offers nothing but ping until a `firewall.ports` entry names it (R-FW-46). Its networks count as configured ranges for the hold (R-FW-42), so ssh from them works before the first apply and in strict mode. The metrics listener may bind an endpoint when one exists.


**R-NET-15** (built; TestAnnounce_RNET15_OnlyTheAddressesThisApplyAdded, TestAnnounce_RNET15_NothingToAnnounceNeverLooks, TestAnnounceAddrs_RNET15_StaticWanOnly, TestFrames_RNET15_RequestAndReplyForms, TestAnnounce_RNET15_ThreeRoundsASecondApart, TestWatch_RNET15_AnnouncesAtCarrierUp, TestWanGarp_RNET15_SuppressGarpIsABooleanOfSchema2; [Q-NET-10](../decision/Q-NET-10.md), report-55) **The static WAN addresses are announced.** Linux sends no gratuitous ARP when an address is added, so a router that cached a WAN address at another box's MAC (an OPNsense cutover, a replaced box, a secondary moved between boxes) keeps sending to that MAC until its entry fails. dmzd shall announce the static WAN IPv4 address and each `wan.secondary` with gratuitous ARP, both forms (request and reply), three rounds one second apart: (a) each address an apply adds, once networkd has put it on the WAN (the apply waits up to 5 s for it; one that does not appear is named and not announced); (b) every address when the WAN's carrier comes up (the daemon reads the carrier once a second) and when the daemon starts with the carrier up. A send that fails is a note, never the apply's failure. Not announced: a DHCP WAN (dhcpcd announces its lease), a shared WAN (the pivot announces, R-SW-11), a split pair (the slices' VIPs are the elector's), and any WAN with `wan.suppress_garp: true` (schema 2, default false; owner: "admins in control"). The frames are those of the HA VIPs (`internal/garp`).

**R-NET-17** (built; TestInterfaces_RNET17_Validation, TestNetwork_RNET17_PlainInterfaceFiles, TestSchemaV2_RNET17_Interfaces, TestInterfaces_QNET12_DummyAndBGPSource, TestNetwork_QNET12_DummyInterfaceFiles, TestNetwork_Report167_InterfaceIPv6TurnsIPv6On; [Q-NET-12](../decision/Q-NET-12.md); report-167; bed V31 10/10, 2026-12-19; [Q-NET-11](../decision/Q-NET-11.md) A; owner, 2026-12-18: "dmzctl ifconfig set is fine as you reocmmend") **Plain interfaces.** `interfaces` (schema 2, node.yml, R-CFG-58) is a list of NICs that carry addresses and no role: each a mapping with the closed key set `name` (IFNAME, not RESERVED, unique among every interface name of the document; required with `match`, refused with `link`), `match` (`{mac: MAC}`) or `link` (a declared link's name, which names the interface; exactly one of the two), `addresses` (1 to 8 entries, each a CIDR4 or CIDR6 with host bits, no two in one network; required) and `routes` (optional, 0 to 16 entries `{to: NET, via: IP}`: `to` a NET4 or NET6 that is not a default route, `via` inside one of the interface's own networks, of the same family). Validation shall refuse: `interfaces` in a schema 1 document; a NIC (by MAC or link) that another role holds (the WAN, a zone, an uplink, the HA link); an address whose network overlaps the WAN's, an uplink's, a zone's, the HA link's or another interface's; a route whose `to` overlaps a zone's network; an address that is the network or broadcast address of an IPv4 network of /30 or larger. The apply renders, per entry, `/etc/systemd/network/10-dmz-if-<name>.network` (`[Match] Name=<name>`; `[Network]` one `Address=` per address, `DHCP=no`, `IPv6AcceptRA=no`, `LinkLocalAddressing=no`, `ConfigureWithoutCarrier=yes`; one `[Route]` per route) and, for a `match` entry, the `.link` file that names the NIC as the other roles' do; the NIC is an expected NIC (named, renamed, never "unused"). An entry removed from the document has its files removed by the next apply. The firewall treats the interface as R-FW-51 says. An IPv6 address on an entry turns IPv6 on for the box as one on the WAN or a zone does (report-167): the sysctl file keeps IPv6 enabled and the input chain admits neighbour discovery and ICMPv6 errors on every interface. **A dummy interface** (Q-NET-12): an entry with `kind: dummy` (the only kind) has neither `match` nor `link`; it is a device dmzd creates, a loopback address of the node (never shared in a pair: each node has its own in its node.yml). The apply renders `10-dmz-if-<name>.netdev` (`[NetDev] Name=<name>`, `Kind=dummy`) and the `.network` above without LLDP lines, and no `.link`; it names no NIC. Its addresses are the box's own: the input chain matches by arrival interface, so `self` and the BGP admission rule (R-RTG-5) cover them; nothing arrives on the dummy itself. A BGP neighbour's `source` may name it (R-RTG-5).
