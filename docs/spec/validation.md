# VALIDATION: Validation

Imported on 2026-11-09 from the earlier spec of this area (docs/spec/README.md). Status and evidence name dmzd's tests and the rig. Differences from the inherited goldens are folded in below and listed in [../DEVIATIONS.md](../dev/DEVIATIONS.md).

Status: as built 2026-10-27. Evidence for every catalogue row: the error golden
named in its Case column (`reference/golden_errors/<case>.yml` in, `reference/golden_errors/<case>.errors` out; TestGoldenErrors in `internal/golden`). Every row of section 3 is built and exercised by at least one case. The keys themselves (types,
defaults, meaning) are in [config.md](config.md); this file is only about what is refused and how it is reported.

## 1. The contract

**R-VAL-1** (built) `validate(document)` shall return a list of error strings; an empty list means valid. Each error is one line
`<path>: <text>` (a few rules print a fixed prefix in place of the path, as listed). The list, its order and every character of every string are the contract:
for every `tests/golden_errors/<case>.yml` a reimplementation shall return exactly the lines of `<case>.errors`, in order.

**R-VAL-2** (built; Q-CFG-1) Validation runs on the document as PyYAML `safe_load` (YAML 1.1) produces it, and a reimplementation shall load with the same scalar rules:
`yes no on off true false` in lower, Capitalised or UPPER case are booleans, so `dnssec: off` unquoted is `false` and refused (R-VAL-406); `~`/`null`/empty are null;
integers include `0x..`, `0o..`/leading-zero octal, `_` separators and base-60 (`1:20` is 80; an unquoted all-digit MAC such as `11:22:33:44:55:66` is an
integer); `2026-10-27` is a date. `dmzctl` replaces an empty document by `{}`; the role's render module and `dmz-setup --validate` do not (an empty file gives
R-VAL-17 there).

**R-VAL-3** (built) Notation used in section 3:

| Notation | Meaning |
|---|---|
| `<i>`, `<j>`, `<k>` in a path | list index (decimal) or mapping key as written |
| `<v>` | the offending value printed as Python `str()`: strings as is, `None`, `True`/`False`, integers in decimal, floats as Python prints them, lists/mappings in Python repr (`['a', 1]`, `{'a': 1}`) |
| `<ip>`, `<net>`, `<a>` and similar | the parsed value in canonical form: IPv4 dotted quad; IPv6 RFC 5952 (lower case, `::` compressed); networks `addr/len`; an interface (address with prefix) `addr/len` keeping the host address |
| `<ex>` | the parser's message, one of the P-texts in 2.2 |
| truthy / falsy | Python truthiness of the YAML value: null, `false`, `0`, `0.0`, `""`, `[]`, `{}` are falsy; everything else is truthy (also the string `"no"`) |
| "integer" | a YAML integer that is not a boolean; floats and numeric strings are not integers unless the row says otherwise |
| "present" | the key exists in the mapping, whatever its value (also null) |
| "iterated" | the value is walked as a sequence: a list by its entries; also a string by its characters and a mapping by its keys, as built (a number crashes, 6.2) |

## 2. Shared definitions

### 2.1 Patterns and fixed sets

**R-VAL-4** (built; SR-005) Every pattern is anchored at both ends and a trailing newline does not match (Python `\Z`).

| Name | Pattern / set |
|---|---|
| HOSTNAME | one label of 1 to 63 characters: lower-case letters, digits and hyphens, starting and ending with a letter or digit |
| DOMAIN | such labels joined by dots (lower case only, no trailing dot) |
| IFNAME | `^[a-z][a-z0-9_-]{0,14}$` (max 15 characters) |
| NS | `^[a-z][a-z0-9-]{0,11}$` (max 12: the veth is `vh-<ns>`) |
| RETAIN | `^[1-9][0-9]{0,3}[dh]$` |
| MAC (after normalisation) | `^([0-9a-f]{2}:){5}[0-9a-f]{2}$` |
| WINDOW | `^([01][0-9]\|2[0-3]):([0-5][0-9])-([01][0-9]\|2[0-3]):([0-5][0-9])$` |
| RESERVED | `lan wan ha main local internet default` |

### 2.2 Parsers and their messages

**R-VAL-5** (built) A field "does not parse" when its parser fails; the error is `<path>: <ex>` with the parser's message. Parsing first converts the value
with `str()` and strips surrounding whitespace (null is tried as `"None"`; a string key given a number or boolean is refused first with `must be a string`, Q-CFG-3, report-01: `<path>: must be a string` for the parsed keys, the key's usual error for the name, hostname, domain, path and retention keys; goldens `hostname-int`, `lan-domain-int`, `reservation-hostname-int`, `wan-address-int`, `wan-gateway-int`, `wan-mac-int`, `wan-match-name-int`, `wan-dns-entry-int`, `vpn-peer-name-int`, `ha-auth-pass-file-int`). Accepted syntax is Python `ipaddress`'s: IPv4 dotted quad,
four decimal octets 0-255 without leading zeros; IPv6 per RFC 4291 (embedded IPv4 and a `%scope` suffix accepted); a prefix length or, for IPv4, a netmask
or host mask after `/` (`10.0.0.1/255.255.0.0` is `/16`; `/08` is `/8`).

| ID | Parser | Accepts | Messages (`<s>` = the stripped string in Python repr: single quotes, unless it contains `'` and no `"`) |
|---|---|---|---|
| P-IFACE4 | IPv4 interface | `a.b.c.d/len` | no `/` in the string: `expected address with prefix, e.g. 10.0.0.1/24`; unparsable: `<s> does not appear to be an IPv4 or IPv6 interface`; a valid IPv6 interface: `IPv4 only in v1` |
| P-IFACE6 | IPv6 interface | `addr6/len` | no `/`: `expected address with prefix, e.g. 2001:db8:1::1/64`; unparsable: `<s> does not appear to be an IPv4 or IPv6 interface`; a valid IPv4 interface: `expected an IPv6 address` |
| P-IP4 | IPv4 address | `a.b.c.d` | `<s> does not appear to be an IPv4 or IPv6 address`; a valid IPv6 address: `IPv4 only in v1` |
| P-IP6 | IPv6 address | `addr6` | `<s> does not appear to be an IPv4 or IPv6 address`; a valid IPv4 address: `expected an IPv6 address` |
| P-ADDR | IPv4 or IPv6 address | either | `<s> does not appear to be an IPv4 or IPv6 address` |
| P-NET4 | IPv4 network, host bits clear | `a.b.c.d/len` (no `/` = /32) | `<s> does not appear to be an IPv4 or IPv6 network`; host bits set: `<addr>/<len> has host bits set` (no quotes, prefix length normalised); a valid IPv6 network: `IPv4 only in v1` |
| P-NET6 | IPv6 network, host bits clear | `addr6/len` | `<s> does not appear to be an IPv4 or IPv6 network`; `<addr>/<len> has host bits set`; a valid IPv4 network: `expected an IPv6 prefix` |
| P-RANGE | DHCP range | `first - last` (split on `-`; parts stripped; each P-IP4) | not exactly two parts: `expected 'first - last'`; a part fails: its P-IP4 message (the part in repr); first > last: `range start is after range end` |
| P-MAC | MAC | 6 hex pairs; lower-cased, `-` turned into `:` | `expected MAC like aa:bb:cc:dd:ee:ff` |
| P-WGKEY | WireGuard key | 44 characters, strict base64 of 32 bytes | `not a WireGuard key (44-character base64)` |
| P-ENDPOINT | `host:port` | split at the last `:`; host an IPv4 address or a DOMAIN name (case-insensitive) that is not all digits and dots | no `:` or empty host: `expected host:port`; port not digits or not 1..65535: `port must be 1-65535`; bad host: `invalid host '<host>' (IPv4 address or hostname)` (host as written) |
| P-PORTS | port list | non-empty list of integers or `"lo-hi"` strings (`^\d+-\d+$`), 1 <= lo <= hi <= 65535 | not a non-empty list: `must be a non-empty list of ports or 'low-high' ranges`; a bool or other type: `bad port <r>`; out of range or lo > hi: `port <r> out of range 1-65535` (`<r>` = the entry in Python repr: `0`, `'5-1'`, `True`) |

### 2.3 Section checks and key sets

**R-VAL-6** (built; Q-VAL-5) A *section check* on a mapping-valued key emits R-VAL-18 when the value is present, not null and not a mapping (the section then counts as
`{}`), else R-VAL-19 once per unknown key in document order. Null and absent are the same as `{}`. Section checks and where they run:

| Section | Keys | Runs at | Case |
|---|---|---|---|
| (top level) | `hostname links wan lan ha bird firewall monitor performance vpn dns schema_version admin ipv6_pd sysctl routes routing` | 3.1, first | entry-top |
| `wan` | `match link name mode address gateway dns secondary ipv6 dhcp_servers` | 3.1 | entry-top |
| `lan` | `match link name mode address domain dhcp dns secondary to_wan to_local ipv6` | 3.1 (per zone on the multi-LAN path) | entry-top |
| `ha` | `enabled role interface peer vip vrid auth_pass_file preempt wan peer_lan witness takeback sync_port sync_key_file link peer_key damping` | 3.1 | entry-top |
| `wan.ipv6` | `mode address gateway tunnel` | 3.5 | wan6-static-bad |
| `wan.ipv6.tunnel` | `type server_ipv4 client_ipv6 server_ipv6 local_ipv4 mtu ttl update` | 3.5 (mode tunnel; not-a-mapping is R-VAL-92) | wan6-tunnel-bad |
| `wan.ipv6.tunnel.update` | `tunnel_id username password_file url` | 3.5 | wan6-tunnel-bad, wan6-tunnel-parse |
| `lan.dhcp` | `enabled range lease_time reservations` | 3.6 | dhcp-range |
| `lan.dns` | `enabled forwarders query_log query_log_retain policy register_leases advertise_peer` | 3.6 | misc |
| `lan.ipv6` | `prefix address ra dns` | 3.6 | lan-ipv6-b |
| `ha.vip` | `wan lan lan6 secondary` | 3.7 | ha-fields |
| `ha.interface` | `match link name address` | 3.7 | ha-fields |
| `ha.wan` | `shared mac underlay_name underlay_address underlay_gateway underlay_routes` | 3.8 | sw-wan-not-mapping |
| `ha.takeback` | `mode delay window max period` | 3.8 (shared only) | sw-underlay |
| `monitor` | `nflog_group detail nflog_rate` | 3.12 | misc |
| `performance` | `flowtable rule_counters tunnel_counters conntrack_max queues` | 3.12 | misc |
| `bird` | `router_id config_file local_asn` | 3.16 | bird-unused |
| `firewall` | `lan_to_wan wan_to_local lan_to_local port_forwards snat allow_lockout zones inbound hold_ssh between_zones` | 3.17 | fw-basic |

Other mappings (links, members, VPN, policies, rules, reservations, forwards, SNAT, pinholes, zone rules, `dns`) check their keys in place, with the texts of the
rows in section 3. Rows below that say "unknown key" without a key set use R-VAL-19's text.

## 3. Catalogue

**R-VAL-7** (built) Within one validation run the errors appear in the order of the subsections 3.1 to 3.17, and within a subsection in
row order, except where a row says otherwise. Lists are walked in index order and mappings in document order; for each list entry or mapping key all rows that
apply to it are evaluated before the next entry. A row's check that depends on a parsed value is skipped when that value did not parse. 3.18 (several LAN
zones) wraps this order (4.3) and 3.19 (`dns:`) always comes last.

### 3.1 Entry point and top level

`validate` runs on the loaded document. A document that is not a mapping yields exactly one error and nothing else runs (the box-wide
`dns:` check of 3.19 is skipped too). `dmzctl` turns an empty file into `{}` first (so an empty file gives R-VAL-20, R-VAL-21 and R-VAL-22); the role's
render module does not, and an empty file there yields R-VAL-17.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-17** | (none) | `config must be a YAML mapping` | the document is not a mapping (null, a list, a scalar). The whole line is the error; it has no `path: ` prefix | entry-not-mapping |
| **R-VAL-18** | `<section>` | `must be a mapping` | generic (key-set table in 3.1): the value of a section key is present, not null, and not a mapping. The section then counts as `{}` | entry-top, sw-wan-not-mapping |
| **R-VAL-19** | `<section>.<k>` | `unknown key` | generic (key-set table in 3.1): a key of a section mapping is not in the section's key set; one error per key in document order. For the top level the path is just `<k>` | bird-unused, dhcp-range |
| **R-VAL-20** | `hostname` | `required, lowercase letters/digits/hyphens` | `hostname` absent/null, or not a string of HOSTNAME labels joined by dots (one label, or a full name such as `gw1.example.net`, Q-CFG-16), or longer than 63 characters (the kernel's hostname limit) (a YAML integer is refused, so a numeric name such as `123` or `007` is written quoted, Q-CFG-8) | entry-empty, entry-top |
| **R-VAL-21** | `wan` | `required` | `wan` is Python-falsy (absent, null, `{}`, `[]`, `""`, `false`, `0`). Evaluated after the `wan`, `lan`, `ha` section checks | entry-empty, entry-falsy (Q-VAL-1) |
| **R-VAL-22** | `lan` | `required` | `lan` is Python-falsy (single-LAN path; `lan: []` takes the multi-LAN path, R-VAL-389) | entry-empty, entry-falsy (Q-VAL-1) |

### 3.2 links

`links:` is checked as a whole before any interface reference. Pass 1 walks the list in order and declares names; pass 2 runs the per-kind checks
in declaration order (first occurrence of each name); then VLAN id uniqueness, cycles and MTU, each over the declared links in declaration order. An entry
rejected in pass 1 (bad kind, bad name, duplicate name) is not declared and gets no further checks. `<i>` is the index in the list.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-23** | `links` | `must be a list` | `links` present, not null and not a list. Nothing else is checked under `links` | links-not-list |
| **R-VAL-24** | `links[<i>]` | `must be a mapping` | entry not a mapping | links-entries |
| **R-VAL-25** | `links[<i>].kind` | `must be one of ethernet, bond, bridge, vlan` | `kind` (default `ethernet` when the entry has a `match` key, else none) not one of the four | links-entries |
| **R-VAL-26** | `links[<i>].<k>` | `unknown key for kind '<kind>'` | key not in the kind's key set: ethernet `name kind match mtu`; bond `name kind mode lacp_rate hash miimon primary members mtu`; bridge `name kind members stp vlan_filtering mtu`; vlan `name kind parent id mtu`. Pass 1, before the name check | links-entries |
| **R-VAL-27** | `links[<i>].name` | `invalid interface name '<v>'` | `str(name)` does not match IFNAME, or is a RESERVED name. The entry is not declared | links-entries |
| **R-VAL-28** | `links[<i>].name` | `'<v>' is already declared` | an earlier entry declared the same name. The entry is not declared | links-entries |
| **R-VAL-29** | `links[<i>].mtu` | `must be an integer 68-9216` | `mtu` present and not an integer (bool refused) in 68..9216 (pass 2, first check of every kind) | links-entries |
| **R-VAL-30** | `links[<i>].match` | `required ({mac: ...} or {name: ...})` | ethernet: `match` not a non-empty mapping. No further ethernet checks for the entry | links-entries |
| **R-VAL-31** | `links[<i>].match.<k>` | `unknown key` | ethernet: a `match` key other than `mac`, `name` | links-entries |
| **R-VAL-32** | `links[<i>].match.mac` | `<ex>` | ethernet: `match.mac` does not parse as a MAC (P-MAC). `match.name`: R-SEC-57 | links-entries |
| **R-VAL-33** | `links[<i>].parent` | `'<v>' is not a declared link` | vlan: `parent` is not a declared name (null prints `None`) | links-vlan, sw-links |
| **R-VAL-34** | `links[<i>].parent` | `'<v>' is a vlan; stacking VLANs (QinQ) is not supported` | vlan: `parent` is a vlan | links-vlan |
| **R-VAL-35** | `links[<i>].id` | `required, an integer 1-4094` | vlan: `id` not an integer (bool refused) 1..4094 | links-vlan |
| **R-VAL-36** | `links[<i>].members` | `required, a non-empty list` | bond/bridge: `members` not a non-empty list. No further checks for the entry (mode, hash, stp ... are skipped) | links-members |
| **R-VAL-37** | `links[<i>].members[<j>]` | `must be a link name or a mapping` | member neither a string nor a mapping. A string member `x` is treated as `{link: x}` | links-members |
| **R-VAL-38** | `links[<i>].members[<j>].<k>` | `unknown key for a <kind> member` | member key not in: bond `match link`; bridge `match link vlans pvid untagged`. `<kind>` is `bond` or `bridge` | links-members |
| **R-VAL-39** | `links[<i>].members[<j>]` | `exactly one of 'match' or 'link' is required` | the member has both or neither of `match`, `link`. Next member | links-members |
| **R-VAL-40** | `links[<i>].members[<j>].link` | `'<v>' is not a declared link` | `link` names no declared link. Next member | links-members, sw-links |
| **R-VAL-41** | `links[<i>].members[<j>].link` | `'<v>' is a <refkind>; a <kind> takes <allowed> members` | the referenced link's kind is not allowed: bond takes `ethernet`; bridge takes `ethernet or bond` (that exact text). Checking continues with this member | links-cycle, links-members |
| **R-VAL-42** | `links[<i>].members[<j>].match` | `use {mac: ...} or {name: ...}` | `match` not a non-empty mapping, or has a key other than `mac`, `name`. Next member | links-members |
| **R-VAL-43** | `links[<i>].members[<j>].match.mac` | `<ex>` | `match.mac` does not parse (P-MAC). Next member | links-members |
| **R-VAL-44** | `links[<i>].members[<j>]` | `member listed twice` | the member's identity was seen earlier in the same entry. Identity: `(link, name)` for `link:`; `(mac, normalised mac)` when `match` has `mac`; else `(name, str(match.name))` | links-members |
| **R-VAL-45** | `links[<i>].members[<j>]` | `already a member of '<v>'; a device is a member of at most one bond or bridge` | the same identity is a member of another, earlier-checked bond/bridge | links-members |
| **R-VAL-46** | `links[<i>].members[<j>].<x>` | `only with vlan_filtering: true on the bridge` | the member has any of `vlans pvid untagged` and the entry's `vlan_filtering` is not truthy; `<x>` is the first present in that order. Also fires on bond members (with R-VAL-38) | links-members |
| **R-VAL-47** | `links[<i>].members[<j>].<x>` | `a list of VLAN ids 1-4094` | `<x>` (`vlans`, then `untagged`) present and not a list of integers 1..4094 (bool refused) | links-members |
| **R-VAL-48** | `links[<i>].members[<j>].pvid` | `a VLAN id 1-4094` | `pvid` present and not an integer 1..4094 | links-members |
| **R-VAL-49** | `links[<i>].mode` | `must be one of 802.3ad, active-backup, balance-xor` | bond: `mode` (default `802.3ad`) not one of the three | links-members |
| **R-VAL-50** | `links[<i>].lacp_rate` | `'fast' or 'slow', only with mode 802.3ad` | bond: `lacp_rate` present and (mode is not 802.3ad, or the value is not `fast`/`slow`) | links-bond-ok-options, links-members |
| **R-VAL-51** | `links[<i>].hash` | `one of layer2, layer2+3, layer3+4, not with active-backup` | bond: `hash` present and (mode is active-backup, or the value is not one of the three) | links-bond-ok-options, links-members |
| **R-VAL-52** | `links[<i>].miimon` | `milliseconds, 1-60000` | bond: `miimon` present and not an integer 1..60000 | links-members |
| **R-VAL-53** | `links[<i>].primary` | `a member link name, only with mode active-backup` | bond: `primary` present and (mode is not active-backup, or `primary` is not equal to a member given as a string or as `{link: ...}`) | links-bond-ok-options, links-members |
| **R-VAL-54** | `links[<i>].<k>` | `must be true or false` | bridge: `stp` / `vlan_filtering` (in that order) present and not a boolean | links-members |
| **R-VAL-55** | `links[<i>].id` | `VLAN <id> on '<parent>' is already used by '<name>'` | a vlan with a declared parent and a valid id repeats a (parent, id) pair of an earlier vlan, named `<name>` | links-vlan |
| **R-VAL-56** | `links` | `cycle through <a> -> <b> -> ... -> <a>` | a cycle in the graph vlan -> parent, bond/bridge -> member link (string or `link:`). Depth-first from each declared link in order, children in list order; reported when a node on the current path is reached; the text lists the path from the first node of the walk to the repeated node. Only possible together with R-VAL-34 or R-VAL-41 errors | links-cycle |
| **R-VAL-57** | `links[<i>].mtu` | `<mtu> exceeds the parent '<p>' (<pmtu>)` | vlan with a valid `mtu` greater than the parent's effective MTU (its valid `mtu`, else 1500) | links-vlan |
| **R-VAL-58** | `links[<i>].mtu` | `<mtu> exceeds the member '<m>' (<mmtu>)` | bond/bridge with a valid `mtu` greater than a declared member's effective MTU; one error per such member, in member order | links-members |

### 3.3 Interface reference (wan, lan, ha.interface)

One routine checks how `wan`, `lan` and `ha.interface` name their device. `<p>` is `wan`, `lan` or `ha.interface`; the checks run at the start
of 3.4 (wan), 3.6 (lan) and inside 3.7 (ha.interface). With `link:` the device name is the link; else it is `name` (default `wan0`, `lan0`, `ha0`).

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-59** | `<p>` | `exactly one of 'match' or 'link' is allowed` | both `link` and `match` are present | iface-link |
| **R-VAL-60** | `<p>.name` | `not allowed with 'link' (the interface is named by the link)` | `link` and `name` are present and `<p>` is not `lan` (for a LAN, `name` with `link` names the zone) | iface-link |
| **R-VAL-61** | `<p>.link` | `'<v>' is not a declared link (links:)` | `link` names no declared link. Nothing else is checked for `<p>` | iface-link |
| **R-VAL-62** | `<p>.match` | `required ({mac: ...} or {name: ...})` | no `link` and `match` is not a non-empty mapping | iface-match |
| **R-VAL-63** | `<p>.match.<k>` | `unknown key` | a `match` key other than `mac`, `name` (in document order) | iface-match |
| **R-VAL-64** | `<p>.match.mac` | `<ex>` | `match.mac` does not parse (P-MAC) | iface-match |
| **R-VAL-65** | `<p>.name` | `invalid interface name '<v>'` | no `link`; `str(name)` (default applied) does not match IFNAME. RESERVED names are not refused here | iface-match, multi-zones |

### 3.4 WAN

Runs only when `wan` is truthy. Order: the section checks (with the `lan` and `ha` ones, 3.1), interface reference (3.3), then:

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-66** | `wan.mode` | `must be 'gateway' or 'bird'` | `mode` (default `gateway`) not one of the two | wan-mode |
| **R-VAL-67** | `wan.address` | `'dhcp' cannot be combined with mode 'bird'` | `address` is `dhcp` and mode is `bird` | sw-mode, wan-dhcp-bird |
| **R-VAL-68** | `wan.gateway` | `not allowed with address 'dhcp'` | `address` is `dhcp` and `gateway` is truthy | wan-dhcp-bird |
| **R-VAL-69** | `wan.address` | `required (CIDR or 'dhcp')` | `address` absent or null | wan-address-missing |
| **R-VAL-70** | `wan.address` | `<ex>` | `address` is not `dhcp` and does not parse as an IPv4 interface (P-IFACE4) | wan-address-parse |
| **R-VAL-71** | `wan.address` | `prefix must be /30 or larger` | parsed and the prefix length is > 30 | wan-mode |
| **R-VAL-72** | `wan.address` | `is the network/broadcast address` | parsed and the host address is the network or broadcast address of its network (also for /31 and /32, where this is always true) | wan-mode |
| **R-VAL-73** | `wan.gateway` | `required when mode is 'gateway' with a static address` | mode `gateway`, `address` is not `dhcp` (absent and invalid included), `gateway` falsy | wan-address-missing |
| **R-VAL-74** | `wan.gateway` | `not allowed when mode is 'bird'` | mode `bird` and `gateway` truthy | wan-dhcp-bird |
| **R-VAL-75** | `wan.gateway` | `<ex>` | `gateway` truthy and does not parse as an IPv4 address (P-IP4). Also after R-VAL-68 / R-VAL-74 | wan-dhcp-bird |
| **R-VAL-76** | `wan.gateway` | `<g> is outside <net>` | gateway parsed, address parsed, gateway not inside the address's network | wan-mode |
| **R-VAL-77** | `wan.gateway` | `same as the WAN address` | gateway equals the WAN host address | lan-fields |
| **R-VAL-78** | `wan.dns[<i>]` | `<ex>` | each entry of `wan.dns` (iterated if truthy; a string iterates its characters) that does not parse as an IPv4 address (P-IP4) | wan-mode |
| **R-VAL-79** | `wan.dhcp_servers` | `only with address 'dhcp'` | `dhcp_servers` present (not null) and `address` is not `dhcp` | wan-mode |
| **R-VAL-80** | `wan.dhcp_servers` | `must be a non-empty list of addresses` | `address` is `dhcp` and `dhcp_servers` is not a non-empty list | wan-dhcp-bird |
| **R-VAL-81** | `wan.dhcp_servers[<i>]` | `<ex>` | an entry that does not parse as an IPv4 address (P-IP4) | wan-dhcp-servers |

### 3.5 WAN IPv6 and the 6in4 tunnel

The `wan.ipv6` section check (R-VAL-18, R-VAL-19) runs always (with `wan` missing it sees nothing); the rest runs when `wan.ipv6` is not null and `wan` is
truthy. The tunnel checks (`check_tunnel`) run for mode `tunnel`.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-82** | `wan.ipv6.mode` | `must be one of slaac, static, tunnel (dhcpv6 and dhcpv6-pd are not supported yet)` | `mode` absent or not one of the three. Nothing else is checked under `wan.ipv6` | wan6-mode |
| **R-VAL-83** | `wan.ipv6.address` | `required for mode static` | static: `address` falsy | wan6-static-missing |
| **R-VAL-84** | `wan.ipv6.address` | `<ex>` | static: `address` does not parse as an IPv6 interface (P-IFACE6) | wan6-static-parse |
| **R-VAL-85** | `wan.ipv6.address` | `prefix must be /126 or larger` | static: prefix length > 126 | wan6-static-bad |
| **R-VAL-86** | `wan.ipv6.address` | `must be a global or unique-local address` | static: the address is link-local (fe80::/10), multicast or loopback | wan6-static-bad |
| **R-VAL-87** | `wan.ipv6.gateway` | `required for mode static` | static: `gateway` falsy | wan6-static-missing |
| **R-VAL-88** | `wan.ipv6.gateway` | `<ex>` | static: `gateway` does not parse as an IPv6 address (P-IP6) | wan6-static-parse |
| **R-VAL-89** | `wan.ipv6.gateway` | `<gw> must be link-local or inside <net>` | static: both parsed; the gateway is neither link-local nor inside the address's network | wan6-static-bad |
| **R-VAL-90** | `wan.ipv6.<k>` | `not used with mode slaac` | slaac: for `address`, `gateway`, `tunnel` in that order, when the key is present (null too) | wan6-slaac-extra |
| **R-VAL-91** | `wan.ipv6.<k>` | `not used with mode tunnel (the tunnel block carries the addresses)` | tunnel: for `address`, `gateway` in that order, when present | wan6-tunnel-missing |
| **R-VAL-92** | `wan.ipv6.tunnel` | `required for mode tunnel (type, server_ipv4, client_ipv6, server_ipv6)` | tunnel: `tunnel` is not a mapping (absent included). No further tunnel checks | wan6-tunnel-missing |
| **R-VAL-93** | `wan.ipv6.tunnel.type` | `must be one of he, 6in4` | `type` absent or not `he`/`6in4` | wan6-tunnel-bad, wan6-tunnel-required |
| **R-VAL-94** | `wan.ipv6.tunnel.server_ipv4` | `required` | `server_ipv4` falsy | wan6-tunnel-required |
| **R-VAL-95** | `wan.ipv6.tunnel.server_ipv4` | `<ex>` | does not parse as an IPv4 address (P-IP4) | wan6-tunnel-parse |
| **R-VAL-96** | `wan.ipv6.tunnel.server_ipv4` | `must be a unicast address` | parsed and multicast, loopback, unspecified (0.0.0.0) or link-local (169.254/16) | wan6-tunnel-bad |
| **R-VAL-97** | `wan.ipv6.tunnel.client_ipv6` | `required, with prefix (the tunnel /64)` | `client_ipv6` falsy | wan6-tunnel-required |
| **R-VAL-98** | `wan.ipv6.tunnel.client_ipv6` | `<ex>` | does not parse as an IPv6 interface (P-IFACE6) | wan6-tunnel-parse |
| **R-VAL-99** | `wan.ipv6.tunnel.server_ipv6` | `required (the default next hop)` | `server_ipv6` falsy (emitted before R-VAL-101) | wan6-tunnel-required |
| **R-VAL-100** | `wan.ipv6.tunnel.server_ipv6` | `<ex>` | does not parse as an IPv6 address (P-IP6) | wan6-tunnel-parse |
| **R-VAL-101** | `wan.ipv6.tunnel.client_ipv6` | `prefix must be /126 or larger (the broker gives a /64)` | client parsed, prefix length > 126 | wan6-tunnel-bad |
| **R-VAL-102** | `wan.ipv6.tunnel.server_ipv6` | `<sv6> must be inside <net>` | both parsed, server not inside the client's network | wan6-tunnel-bad |
| **R-VAL-103** | `wan.ipv6.tunnel.server_ipv6` | `must differ from client_ipv6` | both parsed and equal (checked independently of R-VAL-102) | wan6-tunnel-same |
| **R-VAL-104** | `wan.ipv6.tunnel.local_ipv4` | `<ex>` | `local_ipv4` (default `auto`) is not `auto` and does not parse as an IPv4 address (P-IP4). A parsed one is checked by R-VAL-457 | wan6-tunnel-bad |
| **R-VAL-105** | `wan.ipv6.tunnel.mtu` | `an integer 1280-1480` | `mtu` (default 1480) not an integer (bool refused) 1280..1480 | wan6-tunnel-bad |
| **R-VAL-106** | `wan.ipv6.tunnel.ttl` | `an integer 1-255` | `ttl` (default 255) not an integer 1..255 | wan6-tunnel-bad |
| **R-VAL-107** | `wan.ipv6.tunnel.update` | `required when the WAN address is dhcp and local_ipv4 is auto (the broker has to learn the new address)` | `update` absent/null, `wan.address` is `dhcp` and `local_ipv4` is `auto`. With `update` null nothing below runs | wan6-tunnel-required |
| **R-VAL-108** | `wan.ipv6.tunnel.update.tunnel_id` | `required, numeric` | `tunnel_id` neither an integer > 0 (bool refused) nor a string of decimal digits (`"0"` passes) | wan6-tunnel-bad, wan6-tunnel-parse |
| **R-VAL-109** | `wan.ipv6.tunnel.update.username` | `required` | `username` falsy or not a string | wan6-tunnel-bad, wan6-tunnel-parse |
| **R-VAL-110** | `wan.ipv6.tunnel.update.password_file` | `required, an absolute path (mode 0600; the password never goes in gateway.yml)` | `password_file` falsy or `str()` of it does not start with `/` (the directory: R-VAL-433) | wan6-tunnel-bad, wan6-tunnel-parse |
| **R-VAL-111** | `wan.ipv6.tunnel.update.url` | `an https:// URL (the update key is sent with it, so plain http is refused; default https://ipv4.tunnelbroker.net/nic/update)` | `url` present and `str(url)` does not start with `https://` | wan6-tunnel-bad |

### 3.6 LAN

Runs for the (single) LAN mapping. Order: interface reference (3.3) for `lan` when `lan` is truthy, then the `lan.dhcp` and `lan.dns` section
checks (always), then the rows below when `lan` is truthy.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-112** | `lan.mode` | `must be 'flat' or 'bird'` | `mode` (default `flat`) not one of the two | lan-fields |
| **R-VAL-113** | `lan.address` | `required` | `address` falsy | lan-address-missing |
| **R-VAL-114** | `lan.address` | `<ex>` | does not parse as an IPv4 interface (P-IFACE4) | lan-address-parse |
| **R-VAL-115** | `lan.address` | `prefix must be /29 or larger` | prefix length > 29 | lan-fields |
| **R-VAL-116** | `lan.address` | `is the network/broadcast address` | the host address is the network or broadcast address | lan-fields |
| **R-VAL-117** | `lan.domain` | `invalid domain '<v>'` | `domain` not null and `str(domain)` does not match DOMAIN (lower case only) | lan-fields |
| **R-VAL-118** | `lan.dhcp.enabled` | `must be true or false` | `dhcp.enabled` (default true) not a boolean. DHCP checks (3.10) then do not run | lan-fields |
| **R-VAL-119** | `lan.dns.enabled` | `must be true or false` | `dns.enabled` (default true) not a boolean | lan-fields |
| **R-VAL-120** | `lan.dns.forwarders[<i>]` | `<ex>` | an entry of `dns.forwarders` (iterated if truthy) that does not parse as an IPv4 address (P-IP4) | lan-fields |
| **R-VAL-121** | `lan.ipv6.prefix` | `required (an explicit /64, e.g. 2001:db8:1::/64 or fd00:20::/64)` | `lan.ipv6` not null and `prefix` falsy (the `lan.ipv6` section check runs first) | lan-ipv6-c |
| **R-VAL-122** | `lan.ipv6.prefix` | `<ex>` | does not parse as an IPv6 network, host bits clear (P-NET6) | lan-ipv6-d |
| **R-VAL-123** | `lan.ipv6.prefix` | `<pre> must be a /64 (router advertisements and SLAAC need it)` | prefix length is not 64 | lan-ipv6-a |
| **R-VAL-124** | `lan.ipv6.prefix` | `must be a global or unique-local prefix` | the network is link-local, multicast or loopback | lan-ipv6-b |
| **R-VAL-125** | `lan.ipv6.address` | `<ex>` | `address` not null and does not parse as an IPv6 interface (P-IFACE6) | lan-ipv6-b |
| **R-VAL-126** | `lan.ipv6.address` | `<v> must be a host address inside <pre>` | both parsed and (the address's network differs from the prefix, or the address is the prefix's network address). `<v>` is the value as written | lan-ipv6-a |
| **R-VAL-127** | `lan.ipv6.ra` | `must be true or false` | `ra` (default true) not a boolean | lan-ipv6-a |
| **R-VAL-128** | `lan.ipv6.dns` | `'auto', false, or a list of IPv6 addresses` | `dns` (default `auto`) is not `auto`, not `false`, and not a non-empty list | lan-ipv6-a |
| **R-VAL-129** | `lan.ipv6.dns[<i>]` | `<ex>` | a list entry that does not parse as an IPv6 address (P-IP6) | lan-ipv6-b |
| **R-VAL-130** | `lan.to_wan` | `must be 'allow' or 'deny'` | `to_wan` present and not one of the two | lan-address-missing |
| **R-VAL-131** | `lan.to_local` | `must be a list` | `to_local` present and not a list | lan-address-missing |
| **R-VAL-132** | `lan.to_local` | `unknown service '<v>' (allowed: api, dhcp, dns, icmp, ssh)` | an entry not in `ssh dhcp dns icmp api`; one error per entry | lan-fields, multi-zones |
| **R-VAL-133** | `lan.dns.enabled is false and wan.dns is empty` | `DHCP would hand clients no DNS server` | `dhcp.enabled` is true (default), `dns.enabled` is false, `wan.dns` falsy. The whole prefix before `: ` is fixed text, not a path | lan-ipv6-c |

### 3.7 HA

Runs when `ha` is truthy and `ha.enabled` is truthy (Python truthiness: `enabled: "no"` turns HA on). The `ha.vip` and `ha.interface` section checks
run first.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-134** | `ha.role` | `must be 'primary' or 'secondary'` | `role` not one of the two | ha-missing |
| **R-VAL-135** | `ha.interface` | `required` | `interface` falsy. Otherwise the interface reference (3.3, `<p>` = `ha.interface`, default name `ha0`) runs, then R-VAL-136 to R-VAL-138 | ha-missing |
| **R-VAL-136** | `ha.interface.address` | `required` | `interface.address` falsy | ha-iface |
| **R-VAL-137** | `ha.interface.address` | `<ex>` | does not parse as an IPv4 interface (P-IFACE4) | ha-parse |
| **R-VAL-138** | `ha.interface.address` | `prefix must be /30 or larger` | prefix length > 30 | ha-fields |
| **R-VAL-139** | `ha.peer` | `required` | `peer` falsy | ha-missing |
| **R-VAL-140** | `ha.peer` | `<ex>` | does not parse as an IPv4 address (P-IP4) | ha-parse |
| **R-VAL-141** | `ha.peer` | `<peer> is outside <net>` | peer and HA address parsed, peer not in the HA network | ha-fields |
| **R-VAL-142** | `ha.peer` | `same as this node's HA address` | peer equals the HA host address (independent of R-VAL-141) | ha-same |
| **R-VAL-143** | `ha.vrid` | `must be an integer 1-255` | `vrid` (default 10) not an integer (bool refused) 1..255 | ha-fields |
| **R-VAL-144** | `ha.auth_pass_file` | `required` | `auth_pass_file` falsy (no absolute-path check; the role checks the file, 3.20) | ha-missing |
| **R-VAL-145** | `ha.preempt` | `must be true or false` | `preempt` (default true) not a boolean | ha-fields |
| **R-VAL-146** | `ha.vip.lan` | `required` | `vip.lan` falsy | ha-missing |
| **R-VAL-147** | `ha.vip.lan` | `<ex>` | does not parse as an IPv4 interface (P-IFACE4) | ha-parse |
| **R-VAL-148** | `ha.vip.lan` | `<vip> must be in <net> with the same prefix` | VIP and `lan.address` parsed and their networks differ | ha-fields |
| **R-VAL-149** | `ha.vip.lan` | `must differ from lan.address` | same host address as `lan.address` | ha-same |

### 3.8 Shared WAN port (ha.wan)

Runs inside the HA block, after R-VAL-149 (moving to [shared-wan.md](shared-wan.md); this table is the complete list, in
evaluation order). "Shared" means `ha.wan` is a mapping with `shared: true` (the boolean). When `ha.wan` is present but not a mapping, the
`ha.wan: must be a mapping` error (R-VAL-18) is the only one from this block: R-VAL-152 is skipped too.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-150** | `ha.wan.shared` | `must be true or false` | `ha.wan` is a mapping and `shared` is present and not a boolean | sw-not-shared |
| **R-VAL-151** | `ha.wan.<k>` | `only with ha.wan.shared: true` | not shared: every key of `ha.wan` other than `shared` (unknown keys too), in document order | sw-not-shared |
| **R-VAL-152** | `ha.<k>` | `only with ha.wan.shared: true` | not shared: each of `peer_lan witness takeback sync_port sync_key_file` (this order) present under `ha` (null counts). Nothing below runs | sw-not-shared |
| **R-VAL-153** | `ha.wan.shared` | `needs wan.mode 'gateway'` | shared; `wan.mode` (default gateway) is not `gateway` | sw-mode |
| **R-VAL-154** | `ha.wan.shared` | `needs wan.address: dhcp (the DHCP address is the shared address)` | shared; `wan.address` is not `dhcp` | sw-conflicts |
| **R-VAL-155** | `ha.vip.wan` | `not allowed with ha.wan.shared (the DHCP address is the shared WAN address)` | shared; `ha.vip.wan` truthy | sw-conflicts |
| **R-VAL-156** | `wan.link` | `not allowed with ha.wan.shared (the WAN is matched by wan.match; the physical NIC becomes the underlay)` | shared; `wan` has a `link` key | sw-conflicts |
| **R-VAL-157** | `wan.secondary` | `not allowed with ha.wan.shared` | shared; `wan.secondary` truthy | sw-conflicts |
| **R-VAL-158** | `wan.ipv6` | `not allowed with ha.wan.shared yet (no IPv6 on the shared WAN, SPEC 9.9 non-goals)` | shared; `wan.ipv6` not null | sw-conflicts |
| **R-VAL-159** | `ha.vip.secondary[<i>]` | `<v> is not on the LAN; WAN-side shared addresses are not allowed with ha.wan.shared` | shared; `lan.address` parsed; an entry of `ha.vip.secondary` (iterated if truthy) parses and its network is not the LAN network. `<v>` as written. Unparsable entries are left to R-VAL-227 | sw-conflicts |
| **R-VAL-160** | `ha.wan.underlay_name` | `invalid interface name '<v>' (at most 15 characters; the default is wan.name plus 'p')` | shared; `underlay_name` (default `<wan device name>p`; when falsy the default applies) does not match IFNAME | sw-underlay |
| **R-VAL-161** | `ha.wan.underlay_name` | `must differ from wan.name` | shared; equals the WAN device name | sw-underlay2 |
| **R-VAL-162** | `ha.wan.underlay_address` | `<ex>` | shared; `underlay_address` not null and does not parse (P-IFACE4). A parsed one joins the subnet overlap check as `underlay` | sw-underlay |
| **R-VAL-163** | `ha.wan.underlay_gateway` | `needs ha.wan.underlay_address` | shared; `underlay_gateway` not null, `underlay_address` null | sw-underlay5 |
| **R-VAL-164** | `ha.wan.underlay_gateway` | `<ex>` | shared; does not parse (P-IP4) | sw-underlay |
| **R-VAL-165** | `ha.wan.underlay_gateway` | `<g> is outside <net>` | shared; both parsed, gateway outside the underlay network | sw-underlay2 |
| **R-VAL-166** | `ha.wan.underlay_gateway` | `same as ha.wan.underlay_address` | shared; equal to the underlay host address | sw-underlay4 |
| **R-VAL-167** | `ha.wan.underlay_routes` | `needs ha.wan.underlay_gateway` | shared; `underlay_routes` not null, `underlay_gateway` null | sw-underlay3 |
| **R-VAL-168** | `ha.wan.underlay_routes` | `must be a non-empty list of CIDRs` | shared; not a non-empty list | sw-underlay |
| **R-VAL-169** | `ha.wan.underlay_routes[<i>]` | `<ex>` | shared; an entry that does not parse as an IPv4 or IPv6 network, host bits clear (R-VPN-32) | sw-underlay2 |
| **R-VAL-170** | `ha.wan.underlay_routes[<i>]` | `not the default route (the shared WAN carries it)` | shared; an entry with prefix length 0 | sw-underlay2 |
| **R-VAL-171** | `ha.wan.mac` | `<ex>` | shared; `mac` not null and does not parse (P-MAC) | sw-underlay5 |
| **R-VAL-172** | `ha.wan.mac` | `<mac> is a multicast address; it must be a unicast MAC` | shared; the low bit of the first octet is set (normalised MAC printed) | sw-underlay |
| **R-VAL-173** | `ha.wan.mac` | `all zeros` | shared; `00:00:00:00:00:00` | sw-underlay2 |
| **R-VAL-174** | `ha.sync_key_file` | `required with ha.wan.shared (HMAC key of the guard's sync channel, at least 32 bytes, mode 0600; not the VRRP secret)` | shared; `sync_key_file` falsy | sw-underlay3 |
| **R-VAL-175** | `ha.sync_key_file` | `must be an absolute path` | shared; not a string starting with `/` | sw-underlay |
| **R-VAL-176** | `ha.sync_key_file` | `must be a different file than ha.auth_pass_file (the VRRP password is at most 8 characters)` | shared; equal (string compare) to `auth_pass_file` | sw-underlay2 |
| **R-VAL-177** | `ha.peer_lan` | `required with ha.wan.shared (the peer's own LAN address, the second heartbeat path)` | shared; `peer_lan` falsy | sw-underlay3 |
| **R-VAL-178** | `ha.peer_lan` | `<ex>` | shared; does not parse (P-IP4) | sw-underlay |
| **R-VAL-179** | `ha.peer_lan` | `<p> is outside the LAN <net>` | shared; parsed, `lan.address` parsed, outside the LAN network | sw-underlay2 |
| **R-VAL-180** | `ha.peer_lan` | `same as this node's lan.address (it is the peer's address)` | shared; equals the `lan.address` host address | sw-underlay4 |
| **R-VAL-181** | `ha.peer_lan` | `same as ha.vip.lan (it is the peer's own address, not the shared one)` | shared; equals the `ha.vip.lan` host address | sw-conflicts |
| **R-VAL-182** | `ha.witness` | `<ex>` | shared; `witness` not null and does not parse (P-IP4) | sw-underlay |
| **R-VAL-183** | `ha.witness` | `<w> is outside the LAN <net>` | shared; parsed, `lan.address` parsed, outside the LAN network | sw-underlay2 |
| **R-VAL-184** | `ha.witness` | `must be a third host, not this node, the peer or the VIP` | shared; equals the `lan.address` host, the parsed `peer_lan`, or the `ha.vip.lan` host | sw-underlay4 |
| **R-VAL-185** | `ha.takeback.mode` | `must be one of delay, manual, window` | shared; `mode` (default `delay`) not one of the three (the `ha.takeback` section check runs first) | sw-underlay |
| **R-VAL-186** | `ha.takeback.<k>` | `integer, at least <lo>` | shared; for `delay` (default 300, lo 30), `max` (3, 1), `period` (3600, 60), in that order: not an integer (bool refused) or below lo | sw-underlay |
| **R-VAL-187** | `ha.takeback.window` | `required with mode 'window' (HH:MM-HH:MM, local time, may wrap midnight)` | shared; mode `window` and `window` absent/null | sw-underlay2 |
| **R-VAL-188** | `ha.takeback.window` | `'<v>' is not HH:MM-HH:MM` | shared; mode `window` or `window` present: `str(window)` does not match WINDOW | sw-underlay3 |
| **R-VAL-189** | `ha.takeback.window` | `start and end are the same` | shared; matches and start == end | sw-underlay4 |
| **R-VAL-190** | `ha.takeback.window` | `only with mode 'window'` | shared; `window` present and mode is not `window` (after the format checks above) | sw-underlay4 |
| **R-VAL-191** | `ha.sync_port` | `integer 1024-65535` | shared; `sync_port` (default 7307) not an integer (bool refused) 1024..65535 | sw-underlay |
| **R-VAL-192** | `ha.sync_port` | `<port> is used by another service` | shared; one of 22, 53, 67, 3780, 8000 (only reachable for values >= 1024: 3780, 8000) | sw-underlay2 |
| **R-VAL-193** | `links[<i>].parent` | `'<v>' is the shared WAN's NIC; a link cannot sit on it with ha.wan.shared` | shared; a declared vlan whose `parent` is the WAN device name or the underlay name (declared links in order; this row and the next are checked per link) | sw-links |
| **R-VAL-194** | `links[<i>].members[<j>]` | `is the shared WAN's NIC; a <kind> cannot take it with ha.wan.shared` | shared; a member of a declared bond/bridge that is (string or `link:`) the WAN device name or the underlay name, or whose `match.mac` normalises to the WAN's normalised `match.mac`, or whose `match.name` equals the WAN's truthy `match.name` | sw-links |

### 3.9 HA WAN VIP

Runs after 3.8 in the HA block.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-195** | `ha.vip.wan` | `not used when wan.mode is 'bird'` | `wan.mode` is `bird` and `vip.wan` truthy | ha-bird |
| **R-VAL-196** | `wan.address` | `HA needs a static WAN address (or wan.mode 'bird'; or ha.wan.shared: true for one shared DHCP address, SPEC 9.9)` | not bird, not shared, `wan.address` is `dhcp` | ha-iface |
| **R-VAL-197** | `ha.vip.wan` | `required for HA with a gateway-mode WAN` | not bird, not shared, `vip.wan` falsy (any mode other than `bird`, invalid modes included) | cross-ha-ipv6-tunnel2, ha-missing |
| **R-VAL-198** | `ha.vip.wan` | `<ex>` | not bird, not shared: does not parse (P-IFACE4) | ha-iface |
| **R-VAL-199** | `ha.vip.wan` | `<vip> must be in <net> with the same prefix` | parsed, `wan.address` parsed, networks differ | ha-fields |
| **R-VAL-200** | `ha.vip.wan` | `must differ from wan.address` | same host address as `wan.address` | ha-same |
| **R-VAL-201** | `ha.vip.wan` | `same as wan.gateway` | `wan.gateway` truthy and `str()` of the VIP host address equals `str(wan.gateway)` | ha-parse |
| **R-VAL-202** | `ha.enabled` | `must be true or false (or remove the ha block)` | `ha` truthy and `ha.enabled` absent or null (HA off; `enabled: false` is fine) | entry-top, ha-enabled-null |

### 3.10 DHCP

Runs when `lan` is truthy, `lan.dhcp.enabled` is `true` (default) and `lan.address` parsed.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-203** | `lan.dhcp.range` | `required when DHCP is enabled` | `range` falsy | lan-ipv6-a |
| **R-VAL-204** | `lan.dhcp.range` | `<ex>` | does not parse (P-RANGE) | dhcp-range |
| **R-VAL-205** | `lan.dhcp.range` | `<lo> - <hi> is outside <net>` | either end outside the LAN network | dhcp-range-outside |
| **R-VAL-206** | `lan.dhcp.range` | `includes the network/broadcast address` | inside, and lo is the network address or hi the broadcast address | dhcp-range-contains |
| **R-VAL-207** | `lan.dhcp.range` | `contains <what> (<ip>)` | parsed and lo <= ip <= hi, for `lan.address` then `ha.vip.lan` (when parsed); `<what>` is that literal name | dhcp-range-contains, multi-link-zones |
| **R-VAL-208** | `lan.dhcp.lease_time` | `integer seconds, at least 60` | `lease_time` (default 3600) not an integer (bool refused) or < 60 | dhcp-range |
| **R-VAL-209** | `lan.dhcp.reservations[<i>]` | `must be a mapping` | a reservation (iterated if truthy; a mapping iterates its keys) that is not a mapping. Next reservation | dhcp-range |
| **R-VAL-210** | `lan.dhcp.reservations[<i>].<k>` | `unknown key` | a key other than `hostname mac ip` | dhcp-range |
| **R-VAL-211** | `lan.dhcp.reservations[<i>].mac` | `<ex>` | `mac` (absent = empty string) does not parse (P-MAC): a missing MAC gives the P-MAC text | dhcp-range |
| **R-VAL-212** | `lan.dhcp.reservations[<i>].ip` | `<ex>` | `ip` (absent = empty string) does not parse (P-IP4) | dhcp-range |
| **R-VAL-213** | `lan.dhcp.reservations[<i>].hostname` | `invalid hostname '<v>'` | `hostname` not null and `str()` does not match HOSTNAME | dhcp-range |
| **R-VAL-214** | `lan.dhcp.reservations[<i>].ip` | `<ip> is outside <net>` | outside the LAN network (only the primary network; secondaries do not count) and outside every relay subnet of the zone (R-VAL-453) | dhcp-range-outside |
| **R-VAL-215** | `lan.dhcp.reservations[<i>].ip` | `<ip> is the network/broadcast address` | the network or broadcast address | dhcp-range-outside |
| **R-VAL-216** | `lan.dhcp.reservations[<i>].ip` | `<ip> collides with the gateway address` | equals the `lan.address` or `ha.vip.lan` host address | dhcp-range-outside |
| **R-VAL-217** | `lan.dhcp.reservations[<i>].ip` | `<ip> already used by reservation <j>` | an earlier reservation (index `<j>`) has the same IP | dhcp-range-outside |
| **R-VAL-218** | `lan.dhcp.reservations[<i>].mac` | `<mac> already used by reservation <j>` | an earlier reservation has the same normalised MAC | dhcp-range-outside |
| **R-VAL-219** | `lan.dhcp.reservations[<i>].hostname` | `'<v>' already used by reservation <j>` | `hostname` truthy and an earlier reservation has the same value | dhcp-range-outside |
| **R-VAL-220** | `lan.dhcp.reservations[<i>].ip` | (removed, Q-DHCP-6) | none: a reservation inside the dynamic range is accepted (R-DHCP-14); the formula refused it with `<ip> is inside the dynamic range; reservations must be outside it` | dhcp-range-contains (that line removed) |

### 3.11 Secondary addresses

`wan.secondary`, then `lan.secondary`, then `ha.vip.secondary` (HA on only). Every secondary host address must be unique against the primary
and shared addresses (`wan.address`, `lan.address`, `ha.interface.address`, `ha.vip.lan`, `ha.vip.wan`, those that parsed) and against earlier secondaries.
A secondary in a network other than its zone's primary network becomes a subnet claim (3.15, label `wan.secondary` / `lan.secondary`, once per network).
`<zone>` is `wan` or `lan`.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-221** | `<zone>.secondary` | `must be a list of CIDRs` | present, not null, not a list | sec-basic |
| **R-VAL-222** | `<zone>.secondary[<i>]` | `<ex>` | does not parse (P-IFACE4) | sec-basic |
| **R-VAL-223** | `<zone>.secondary[<i>]` | `prefix must be /<n> or larger` | prefix length > n; n is 30 for wan, 29 for lan | sec-basic |
| **R-VAL-224** | `<zone>.secondary[<i>]` | `is the network/broadcast address` | host is the network or broadcast address | sec-basic |
| **R-VAL-225** | `<label>` | `<ip> is already used by <owner>` | the host address is already owned. `<label>` is the secondary's path; `<owner>` is the earlier secondary's path, or `a primary/shared address`. Applies to wan/lan secondaries and to `ha.vip.secondary[<i>]` | sec-basic |
| **R-VAL-226** | `ha.vip.secondary` | `must be a list of CIDRs` | HA on, `ha.vip.secondary` not null and not a list | sec-ha-notlist |
| **R-VAL-227** | `ha.vip.secondary[<i>]` | `<ex>` | HA on, does not parse (P-IFACE4) | sec-ha |
| **R-VAL-228** | `ha.vip.secondary[<i>]` | `<a> is not in any LAN/WAN network configured on this box` | HA on; the entry's network is not the network of `wan.address`, `lan.address`, a wan/lan secondary, or (multi-LAN, first zone's run) another zone's network. `<a>` is the interface `ip/len` | sec-ha |
| **R-VAL-229** | `ha.vip.secondary[<i>]` | `is the network/broadcast address` | HA on; host is the network or broadcast address | sec-ha |
| **R-VAL-230** | `ha.vip.secondary` | `HA needs a shared address in <net> (the extra <ZONE> network from <zone>.secondary)` | HA on; for each extra network of `lan.secondary` then `wan.secondary` (networks other than the zone's primary) with no `ha.vip.secondary` entry in it. `<ZONE>` is `LAN`/`WAN` | cross-subnets, sec-ha |

### 3.12 monitor, performance, LAN DNS options

Section checks for `monitor` and `performance` run here (always).

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-231** | `monitor.nflog_group` | `must be an integer 0-65535` | `nflog_group` (default 1) not an integer (bool refused) 0..65535 | misc |
| **R-VAL-232** | `monitor.detail` | `must be true or false` | `detail` (default false) not a boolean | misc |
| **R-VAL-233** | `monitor.nflog_rate` | `must be a whole number of packets per second (default 100, 0 = unlimited)` | `nflog_rate` not null and not an integer >= 0 | misc |
| **R-VAL-234** | `performance.<k>` | `must be true or false` | `flowtable`, then `rule_counters` (defaults: flowtable false, rule_counters true): not a boolean | misc |
| **R-VAL-235** | `performance.conntrack_max` | `must be an integer 1024-16777216` | not null and not an integer 1024..16777216 | misc |
| **R-VAL-236** | `performance.queues` | `must be an integer 1-64 (NIC queue pairs)` | not null and not an integer 1..64 | misc |
| **R-VAL-237** | `performance.flowtable` | `cannot be combined with ha (offloaded flows are not kept in sync by conntrackd)` | `flowtable` is `true` and HA is on | misc-flowtable-ha |
| **R-VAL-238** | `lan.dns.query_log` | `must be true or false` | `lan` truthy; `query_log` (default false) not a boolean | misc |
| **R-VAL-239** | `lan.dns.policy` | `must be 'full' or 'local'` | `policy` (default `full`) not one of the two | misc |
| **R-VAL-240** | `lan.dns.register_leases` | `must be true or false` | `register_leases` (default false) not a boolean | misc |
| **R-VAL-241** | `lan.dns.register_leases` | `needs lan.domain (the zone the names are registered in)` | `register_leases` truthy and `lan.domain` falsy | misc |
| **R-VAL-242** | `lan.dns.query_log_retain` | `use a number of days or hours, e.g. 14d or 48h` | `str(query_log_retain)` (default `14d`) does not match RETAIN | misc |

### 3.13 VPN structure

`vpn:` maps namespace names to definitions. Pass 1 walks namespaces in document order, tunnels and peers in list order. Namespace names
(including the derived `<ns>-<tunnel>` of an isolated tunnel) and tunnel names share one name space for uniqueness. After a valid tunnel `name`
the tunnel path is `vpn.<ns>.tunnels[<name>]` (written `<T>` below), otherwise `vpn.<ns>.tunnels[<i>]`; after a valid peer `name` the peer path is
`<T>.peers[<name>]` (written `<P>`), otherwise `<T>.peers[<j>]`.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-243** | `vpn` | `must be a mapping of namespace name -> definition` | `vpn` not null and not a mapping. Nothing else in 3.13/3.14 runs | vpn-not-mapping |
| **R-VAL-244** | `vpn.<ns>` | `invalid namespace name '<ns>' (lowercase letters/digits/hyphen, max 12 chars, not a reserved word)` | the key does not match NS or is RESERVED (checking of the namespace continues) | vpn-ns |
| **R-VAL-245** | `vpn.<ns>` | `namespace name '<ns>' is already in use` | the name was taken earlier (only possible through a derived isolate namespace) | vpn-isolate |
| **R-VAL-246** | `vpn.<ns>` | `must be a mapping` | definition not a mapping | vpn-ns |
| **R-VAL-247** | `vpn.<ns>.<k>` | `unknown key` | a key other than `transit tunnels` | vpn-ns |
| **R-VAL-248** | `vpn.<ns>.tunnels` | `must be a list` | `tunnels` truthy and not a list (treated as empty) | vpn-ns |
| **R-VAL-249** | `vpn.<ns>.transit` | `<ex>` | `transit` not null and does not parse (P-NET4) | vpn-ns |
| **R-VAL-250** | `vpn.<ns>.transit` | `must be a /30 (host .1, namespace .2)` | parsed, prefix length not 30. Valid transits are subnet claims `vpn.<ns>.transit` | vpn-ns |
| **R-VAL-251** | `vpn.<ns>.transit` | `required (a /30 between the host and the namespace)` | `transit` null/absent and not (at least one tunnel and every tunnel a mapping with `isolate: true`) | vpn-isolate, vpn-ns |
| **R-VAL-252** | `vpn.<ns>.tunnels[<i>]` | `must be a mapping` | tunnel entry not a mapping | vpn-tunnels |
| **R-VAL-253** | `vpn.<ns>.tunnels[<i>].<k>` | `unknown key` | a key not in `name listen_port address endpoint dns client_isolation isolate transit policy peers` | vpn-tunnels |
| **R-VAL-254** | `vpn.<ns>.tunnels[<i>].name` | `required, valid interface name, not a reserved word` | `name` falsy, `str()` not IFNAME, or RESERVED. Next tunnel | vpn-tunnels |
| **R-VAL-255** | `<T>.name` | `'<name>' is already used by another tunnel or namespace` | an earlier tunnel or a namespace (also a derived one) has this name. Next tunnel | vpn-tunnels |
| **R-VAL-256** | `<T>.<k>` | `must be true or false` | `isolate` (default false), then `client_isolation` (default true): not a boolean | vpn-isolate, vpn-tunnels |
| **R-VAL-257** | `<T>.isolate (namespace '<ns>-<name>')` | `invalid namespace name '<ns>-<name>' (lowercase letters/digits/hyphen, max 12 chars, not a reserved word)` | `isolate` truthy and the derived name does not match NS (too long, typically) | vpn-isolate |
| **R-VAL-258** | `<T>.isolate (namespace '<ns>-<name>')` | `namespace name '<ns>-<name>' is already in use` | `isolate` truthy and the derived name is taken | vpn-isolate |
| **R-VAL-259** | `<T>.transit` | `required when isolate is true (its own /30)` | `isolate` truthy and `transit` null | vpn-isolate |
| **R-VAL-260** | `<T>.transit` | `<ex>` | `isolate` truthy, does not parse (P-NET4) | vpn-isolate |
| **R-VAL-261** | `<T>.transit` | `must be a /30 (host .1, namespace .2)` | `isolate` truthy, prefix length not 30. A valid one is a claim `<T>.transit` | vpn-isolate |
| **R-VAL-262** | `<T>.transit` | `only used when isolate is true` | `isolate` falsy and `transit` not null | vpn-tunnels |
| **R-VAL-263** | `<T>.listen_port` | `required, integer 1-65535` | not an integer (bool refused) 1..65535 | vpn-tunnels |
| **R-VAL-264** | `<T>.listen_port` | `<port> already used by tunnel <name>` | an earlier tunnel (any namespace) uses the port | vpn-tunnels |
| **R-VAL-265** | `<T>.address` | `required (CIDR, this end of the tunnel)` | `address` null/absent | vpn-tunnels |
| **R-VAL-266** | `<T>.address` | `<ex>` | does not parse (P-IFACE4) | vpn-tunnels |
| **R-VAL-267** | `<T>.address` | `prefix must be /30 or larger` | prefix length > 30 | vpn-tunnels |
| **R-VAL-268** | `<T>.address` | `is the network/broadcast address` | host is the network or broadcast address. A parsed address is a claim `vpn tunnel <name>` | vpn-tunnels |
| **R-VAL-269** | `<T>.endpoint` | `<ex>` | `endpoint` not null and does not parse (P-ENDPOINT) | vpn-tunnels |
| **R-VAL-270** | `<T>.dns[<i>]` | `<ex>` | an entry of `dns` (iterated if truthy) that does not parse (P-IP4) | vpn-tunnels |
| **R-VAL-271** | `<T>.peers` | `must be a list` | `peers` truthy and not a list. Next tunnel | vpn-tunnels |
| **R-VAL-272** | `<T>.peers[<j>]` | `must be a mapping` | peer not a mapping | vpn-peers |
| **R-VAL-273** | `<T>.peers[<j>].<k>` | `unknown key` | a key not in `name ip public_key endpoint remote_prefixes policy routing bgp_asn bgp_source` (path before the name check) | vpn-peers |
| **R-VAL-274** | `<T>.peers[<j>].name` | `required, lowercase letters/digits/hyphens` | `name` falsy or `str()` not HOSTNAME | vpn-peers |
| **R-VAL-275** | `<P>.name` | `already used in tunnel <tunnel>` | an earlier peer (any tunnel) has the same name | vpn-peers |
| **R-VAL-276** | `<P>.public_key` | `required` | `public_key` null/absent | vpn-peers |
| **R-VAL-277** | `<P>.public_key` | `<ex>` | not a WireGuard key (P-WGKEY) | vpn-peers |
| **R-VAL-278** | `<P>.public_key` | `same key as peer <name>` | an earlier peer has the same key (`<name>` is its name, or its path when it had no valid name) | vpn-peers |
| **R-VAL-279** | `<P>.endpoint` | `<ex>` | `endpoint` not null and does not parse (P-ENDPOINT) | vpn-peers |
| **R-VAL-280** | `<P>.routing` | `must be 'static' or 'bird'` | `routing` (default `static`) not one of the two | vpn-peers |
| **R-VAL-281** | `<P>.remote_prefixes` | `must be a non-empty list of CIDRs` | `remote_prefixes` not null and not a non-empty list | vpn-peers |
| **R-VAL-282** | `<P>.remote_prefixes[<k>]` | `<ex>` | does not parse as an IPv4 or IPv6 network, host bits clear (R-VPN-32) | vpn-peers |
| **R-VAL-283** | `<P>.remote_prefixes[<k>]` | `0.0.0.0/0 is not allowed (internet access is a policy rule)` (`::/0` for IPv6) | prefix length 0. Others are claims `vpn peer <name> prefix` (`<name>` printed with Python str, `None` without a name) | vpn-peers |
| **R-VAL-449** | `<P>.remote_prefixes[<k>]` | `IPv6 prefix <net> is not supported with routing 'bird' (BGP over IPv6 is not built; use routing: static, R-VPN-32)` | an IPv6 prefix on a peer with routing `bird` | TestVPN_RVPN32_Validation |
| **R-VAL-450** | `ipv6` | `<a> <na> overlaps vpn peer <P> prefix <net>` | an IPv6 `remote_prefixes` network of a site peer overlaps the static WAN network, the 6in4 tunnel's /64, the LAN prefix (explicit or resolved from `assign`) or another zone's prefix; two peer networks overlapping each other stay the `subnets` error (R-VAL-338) | TestVPN_RVAL450_RemotePrefixesIPv6Overlap |
| **R-VAL-284** | `<P>.ip` | `<ex>` | `ip` not null and does not parse (P-IP4) | vpn-peers |
| **R-VAL-285** | `<P>.ip` | `<ip> is outside the tunnel subnet <net>` | ip and tunnel address parsed; not inside | vpn-peers |
| **R-VAL-286** | `<P>.ip` | `same as the gateway end of the tunnel` | equals the tunnel's host address | vpn-peers |
| **R-VAL-287** | `<P>.ip` | `is the network/broadcast address` | the tunnel network's network or broadcast address (the three above are exclusive, in this order) | vpn-peers |
| **R-VAL-288** | `<P>.ip` | `<ip> already used by peer <name>` | an earlier peer of the same tunnel has the IP (checked whenever the tunnel address parsed) | vpn-peers |
| **R-VAL-289** | `<P>.ip` | `required for BGP/bird peers` | no `ip`, `remote_prefixes` given and routing is `bird` | vpn-bird |
| **R-VAL-290** | `<P>.ip` | `required for clients` | no `ip` and no `remote_prefixes` | vpn-bird, vpn-peers |
| **R-VAL-291** | `<P>.routing` | `'bird' needs remote_prefixes (used as the import filter)` | routing `bird` without `remote_prefixes` | vpn-bird |
| **R-VAL-292** | `<P>.bgp_asn` | `required, integer 1-4294967295` | routing `bird`; `bgp_asn` not an integer (bool refused) 1..4294967295 | vpn-bird |
| **R-VAL-293** | `<P>.bgp_source` | `<ex>` | routing `bird`; `bgp_source` not null and does not parse (P-IP4) | vpn-bird |
| **R-VAL-294** | `<P>.bgp_source` | `<src> is outside the transit subnet <net>` | routing `bird`; the effective transit (the tunnel's own when isolated, else the namespace's) parsed and does not contain it | vpn-bird |
| **R-VAL-295** | `<P>.bgp_source` | `<src> is the namespace end; use the host end <h>` | equals the transit's second host (.2) | vpn-bird |
| **R-VAL-296** | `<P>.bgp_source` | `<src> is the network/broadcast address` | inside, not a host address | vpn-bird |
| **R-VAL-297** | `<P>.<k>` | `only valid with routing: bird` | routing not `bird` (invalid included): for `bgp_asn` then `bgp_source` when present | vpn-peers |

### 3.14 VPN policies

Pass 2 (after pass 1 of every namespace) checks each `policy` in the order found: a tunnel's policy before its peers' policies. `<pol>` is
`<T>.policy` or `<P>.policy`. A rule's target field is `to` in `<pol>.rules` and `from` in `<pol>.inbound.rules` (`<f>` below). `<RL>` is `<pol>.rules` or `<pol>.inbound.rules`; `<R>` is an entry of either, `<RL>[<i>]`. Tunnel names are
all valid tunnels; isolated tunnels are those with `isolate` truthy.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-298** | `<pol>` | `must be a mapping` | policy not a mapping | vpn-policy |
| **R-VAL-299** | `<pol>.<k>` | `unknown key` | a key not in `default rules inbound egress_ip internet_allow_private` | vpn-policy |
| **R-VAL-300** | `<pol>.default` | `must be 'allow' or 'deny'` | `default` (default `deny`) not one of the two | vpn-policy |
| **R-VAL-301** | `<pol>.internet_allow_private` | `must be true or false` | not a boolean (default false) | vpn-policy |
| **R-VAL-302** | `<RL>` | `must be a list` | `rules` not null and not a list | vpn-policy |
| **R-VAL-303** | `<R>` | `must be a mapping` | rule not a mapping | vpn-policy |
| **R-VAL-304** | `<R>.<k>` | `unknown key` | rules: key not in `action to proto ports`; inbound rules: not in `action from proto ports` | vpn-policy |
| **R-VAL-305** | `<R>.action` | `must be 'permit' or 'deny'` | `action` absent or not one of the two | vpn-policy |
| **R-VAL-306** | `<R>.proto` | `must be tcp, udp or icmp` | `proto` not null and not one of the three | vpn-policy |
| **R-VAL-307** | `<R>.ports` | `needs proto tcp or udp` | `ports` present and proto is not tcp/udp | vpn-policy |
| **R-VAL-308** | `<R>.ports` | `<ex>` | `ports` present and not a valid port list (P-PORTS) | vpn-policy |
| **R-VAL-309** | `<R>.<f>` | `required` | the target field null/absent. Next rule | vpn-policy |
| **R-VAL-310** | `<pol>.inbound.rules[<i>].from` | `'internet' is not valid for inbound rules` | inbound rule `from: internet` | vpn-policy |
| **R-VAL-311** | `<R>.<f>` | `'<t>' is this tunnel; use client_isolation to control peer-to-peer` | the target names the policy's own tunnel | vpn-policy |
| **R-VAL-312** | `<R>.<f>` | `'<t>' cannot be used: isolated tunnels never exchange traffic with other tunnels` | the target is another tunnel and either tunnel is isolated | vpn-policy |
| **R-VAL-313** | `<pol>.rules[<i>].to` | `unknown '<t>' (CIDR, 'lan', 'internet', a tunnel name)` | rules: target is not `internet`, `lan`, a tunnel name or an IPv4 network (host bits allowed). Next rule | vpn-policy |
| **R-VAL-314** | `<pol>.inbound.rules[<i>].from` | `unknown '<t>' (CIDR, 'lan')` | inbound rules: same condition. Next rule | vpn-policy |
| **R-VAL-315** | `<R>.<f>` | `0.0.0.0/0 is ambiguous; use 'internet'` | the target network has prefix length 0 | vpn-policy |
| **R-VAL-316** | `<pol>.inbound` | `must be a mapping` | `inbound` not null and not a mapping (after the `rules` checks) | vpn-policy |
| **R-VAL-317** | `<pol>.inbound.<k>` | `unknown key` | a key other than `default rules` | vpn-policy |
| **R-VAL-318** | `<pol>.inbound.default` | `must be 'allow' or 'deny'` | `default` (default `deny`) not one of the two | vpn-policy |
| **R-VAL-319** | `<pol>.egress_ip` | `<ex>` | `egress_ip` not null and does not parse (P-IP4) | vpn-policy |
| **R-VAL-320** | `<pol>.egress_ip` | `<ip> is not a shared (ha.vip) WAN address (have: <list>)` | HA on and the shared WAN set (`ha.vip.wan` host plus `ha.vip.secondary` hosts in a WAN network) is non-empty, and the IP is not in it. `(have: ...)`: the set, sorted as strings, `, `-joined | vpn-policy-ha |
| **R-VAL-321** | `<pol>.egress_ip` | `<ip> is not a configured WAN address[ (have: <list>)]` | otherwise: not in the WAN set (`wan.address` host plus `wan.secondary` hosts); ` (have: ...)` only when the set is non-empty | vpn-policy |
| **R-VAL-322** | `<pol>.egress_ip` | `set but there is no 'permit to: internet' rule to use it` | emitted after all policies, in order: a peer policy whose own rules have no `permit` to `internet`; a tunnel policy whose rules have none and none of whose peers' policies has one | vpn-policy |

### 3.15 Cross checks: devices, MACs, IPv6, members, subnets

Run after the VPN checks.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-323** | `interfaces` | `wan/lan/ha names must be distinct` | the device names of wan, lan, ha.interface (when set) and, with HA on and `ha.wan.shared: true`, the underlay name are not all distinct | cross-names-macs, sw-underlay2 |
| **R-VAL-324** | `interfaces` | `two interfaces share the same MAC` | the normalised `match.mac` values of wan, lan, ha.interface (HA on), every declared ethernet link and every bond/bridge member `match` have a duplicate (invalid MACs skipped) | cross-names-macs, sw-links |
| **R-VAL-325** | `ha.wan.mac` | `<mac> is the MAC of one of this node's NICs; the shared MAC must be its own` | HA on, `ha.wan` a mapping with a truthy valid `mac` (shared or not) equal to one of those MACs | sw-underlay3 |
| **R-VAL-326** | `<p>.name` | `'<n>' is also declared in links; use 'link: <n>' instead of 'match'` | for wan, lan, ha.interface in that order: matched with `match` and its device name is a declared link | cross-names-macs |
| **R-VAL-327** | `ipv6` | `<a> <na> overlaps <b> <nb>` | two IPv6 networks overlap, pairwise in order: `wan.ipv6` (static address network), `wan.ipv6.tunnel` (client network), `lan.ipv6` (prefix), then `lan zone <z> ipv6` for other zones | cross-ipv6-overlap, multi-zones |
| **R-VAL-328** | `wan.ipv6` | `with ha only mode 'tunnel' is supported (a static or SLAAC WAN address is per node; no shared v6 WAN address yet)` | HA on, the IPv6 list above is non-empty, `wan.ipv6` a mapping with mode other than `tunnel` (rows R-VAL-328 to R-VAL-335 run only under these first two conditions) | cross-ha-ipv6 (Q-VAL-4) |
| **R-VAL-329** | `wan.ipv6.tunnel` | `with ha the tunnel's local address is the shared WAN address, so ha.vip.wan is required` | mode tunnel and `ha.vip.wan` falsy | cross-ha-ipv6-tunnel2 |
| **R-VAL-330** | `wan.ipv6.tunnel.local_ipv4` | `with ha it must be the shared WAN address <ip> (or auto)` | mode tunnel; `local_ipv4` (default auto) is neither `auto` nor the text of `ha.vip.wan` before `/` | cross-ha-ipv6-tunnel |
| **R-VAL-331** | `lan.ipv6.address` | `required with ha (this node's own address; the shared gateway is ha.vip.lan6)` | `lan.ipv6` a mapping and `address` falsy | cross-ha-ipv6 |
| **R-VAL-332** | `ha.vip.lan6` | `required with ha when the LAN has ipv6 (the shared gateway address, e.g. the prefix's ::1/64)` | `lan.ipv6` a mapping and `ha.vip.lan6` falsy | cross-ha-ipv6 |
| **R-VAL-333** | `ha.vip.lan6` | `<v> must be inside <pre>` | `lan6` parses (P-IFACE6), `lan.ipv6.prefix` parses, and the networks differ. `<v>` as written | cross-ha-ipv6-tunnel |
| **R-VAL-334** | `ha.vip.lan6` | `must differ from lan.ipv6.address` | same host as `lan.ipv6.address` | cross-ha-ipv6-tunnel2 |
| **R-VAL-335** | `ha.vip.lan6` | `<ex>` | `lan6`, `lan.ipv6.prefix` or `lan.ipv6.address` raises a parse error in this check (the text of whichever failed first; the path is always `ha.vip.lan6`) | cross-ha-ipv6-parse |
| **R-VAL-336** | `<p>.link` | `'<ref>' is a member of '<m>' and cannot carry an address; use '<m>'` | wan/lan/ha.interface (in the order they were resolved) uses `link:` naming a bond/bridge member (string or `link:` member) | cross-members |
| **R-VAL-337** | `links[<i>].parent` | `'<p>' is a member of '<m>'; put the VLAN on '<m>'` | a declared vlan's parent is a bond/bridge member | cross-members |
| **R-VAL-338** | `subnets` | `<a> <na> overlaps <b> <nb>` | two IPv4 networks overlap, pairwise in this order: `wan`, `lan`, `ha`, `underlay` (as present, in that order), then the claims in order: `wan.secondary`, `lan.secondary` (extra networks), `lan zone <z>` (other zones' networks, multi-LAN first run), `vpn.<ns>.transit`, `<T>.transit`, `vpn tunnel <name>`, `vpn peer <name> prefix` | cross-subnets, multi-zones |

### 3.16 bird

The `bird` section check runs first. "Uses bird": `wan.mode` is `bird`, `lan.mode` is `bird`, or a peer has `routing: bird` with `remote_prefixes`.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-339** | `bird.router_id` | `required when wan, lan or a vpn peer uses 'bird'` | uses bird, `router_id` falsy | vpn-bird, wan-dhcp-bird |
| **R-VAL-340** | `bird.router_id` | `<ex>` | uses bird, does not parse (P-IP4) | bird-wan |
| **R-VAL-341** | `bird.local_asn` | `required (integer) when a vpn peer uses 'bird'` | a peer uses bird and `local_asn` not an integer 1..4294967295 | vpn-bird |
| **R-VAL-342** | `bird.local_asn` | `must be an integer 1-4294967295` | uses bird, no peer uses bird, `local_asn` not null and invalid | bird-wan |
| **R-VAL-343** | `bird.config_file` | `required when wan, lan or a vpn peer uses 'bird'` | uses bird, `config_file` falsy | vpn-bird, wan-dhcp-bird |
| **R-VAL-344** | `bird.config_file` | `must be an absolute path` | `str()` does not start with `/` (a path that is not plain file names: R-SEC-57) | bird-wan |
| **R-VAL-345** | `bird` | `block present but nothing (wan, lan, vpn peers) uses 'bird'` | `bird` truthy and nothing uses bird | bird-unused |

### 3.17 firewall

The `firewall` section check runs first.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-346** | `firewall.lan_to_wan` | `must be 'allow' or 'deny'` | default `allow` | fw-basic |
| **R-VAL-347** | `firewall.between_zones` | `must be 'allow' or 'deny' (what happens between LAN zones that firewall.zones does not mention)` | default `deny` | fw-basic |
| **R-VAL-348** | `firewall.hold_ssh` | `must be one of all, lan, none (who may reach ssh while the hold ruleset is the only one loaded)` | default `lan` | fw-basic |
| **R-VAL-349** | `firewall.<key>` | `must be a list` | `wan_to_local`, then `lan_to_local`: present and not a list; a present null is refused like any other non-list (Q-CFG-2, report-03) | fw-inbound, fw-wan-to-local-null, fw-lan-to-local-null |
| **R-VAL-350** | `firewall.wan_to_local` | `unknown service '<v>' (allowed: icmp, ssh)` | an entry not in `icmp ssh` | fw-basic |
| **R-VAL-351** | `firewall.lan_to_local` | `unknown service '<v>' (allowed: api, dhcp, dns, icmp, ssh)` | an entry not in `ssh dhcp dns icmp api` | fw-forwards |
| **R-VAL-352** | `firewall.zones` | `must be a list of {from, to, action}` | `zones` not null and not a list | fw-inbound |
| **R-VAL-353** | `firewall.zones[<i>]` | `must be a mapping` | entry not a mapping | fw-basic |
| **R-VAL-354** | `firewall.zones[<i>].<k>` | `unknown key` | a key other than `from to action` | fw-basic |
| **R-VAL-355** | `firewall.zones[<i>].<k>` | `'<v>' is not a LAN zone (zones: <zones>)` | `from`, then `to`: not a zone name. `<zones>`: all zone names in config order, `, `-joined (absent prints `None`) | fw-basic |
| **R-VAL-356** | `firewall.zones[<i>]` | `from and to are the same zone` | `from` equals `to` (two absent values are equal) | fw-basic |
| **R-VAL-357** | `firewall.zones[<i>].action` | `must be 'allow' or 'deny'` | `action` absent or not one of the two | fw-basic |
| **R-VAL-358** | `firewall.inbound` | `must be a list of {to, proto, ports, from}` | `inbound` not null and not a list | fw-basic |
| **R-VAL-359** | `firewall.inbound[<i>]` | `must be a mapping` | entry not a mapping | fw-inbound |
| **R-VAL-360** | `firewall.inbound[<i>].<k>` | `unknown key` | a key other than `to proto ports from` | fw-inbound |
| **R-VAL-361** | `firewall.inbound[<i>].to` | `required (an IPv6 address)` | `to` falsy | fw-inbound |
| **R-VAL-362** | `firewall.inbound[<i>].to` | `<ex>` | does not parse (P-IP6) | fw-inbound |
| **R-VAL-363** | `firewall.inbound[<i>].proto` | `must be tcp, udp or icmp` | `proto` absent or not one of the three | fw-inbound |
| **R-VAL-364** | `firewall.inbound[<i>].ports` | `<ex>` | proto tcp/udp and `ports` (absent = null) not a valid port list (P-PORTS) | fw-inbound |
| **R-VAL-365** | `firewall.inbound[<i>].ports` | `only with tcp or udp` | proto not tcp/udp and `ports` present | fw-inbound |
| **R-VAL-366** | `firewall.inbound[<i>].from` | `must be 'wan' or 'any' (a LAN or VPN source needs no pinhole)` | `from` (default `wan`) not one of the two | fw-inbound |
| **R-VAL-367** | `firewall.inbound[<i>].to` | `<ip> is not inside any LAN's ipv6.prefix` | `to` parsed and not inside the `ipv6.prefix` of any LAN zone (Q-VAL-3, Q-VAL-10; `TestVal_RVAL367_PinholeIntoAnyZone`) | fw-inbound |
| **R-VAL-368** | `firewall.lan_to_local` | `no 'ssh'; this could lock you out (set firewall.allow_lockout: true to accept)` | `lan_to_local` truthy without `ssh` and `allow_lockout` falsy (an empty list counts as the default `[ssh]`) | fw-basic, fw-inbound |
| **R-VAL-369** | `firewall.port_forwards[<i>]` | `must be a mapping` | entry (iterated if truthy) not a mapping | fw-forwards |
| **R-VAL-370** | `firewall.port_forwards[<i>].<k>` | `unknown key` | a key other than `proto port to to_port wan_ip` | fw-forwards |
| **R-VAL-371** | `firewall.port_forwards[<i>].proto` | `must be 'tcp' or 'udp'` | `proto` absent or not one of the two | fw-forwards |
| **R-VAL-372** | `firewall.port_forwards[<i>].<k>` | `must be an integer 1-65535` | `port`, then `to_port` (default: `port`): not an integer (bool refused) 1..65535. A bad `port` without `to_port` gives both | fw-forwards |
| **R-VAL-373** | `firewall.port_forwards[<i>].to` | `<ex>` | `to` (absent = empty string) does not parse (P-IP4) | fw-forwards |
| **R-VAL-374** | `firewall.port_forwards[<i>].to` | `<ip> is outside the LAN <net>` | `lan.address` parsed and `to` is in none of the LAN networks (primary, lan secondaries, other zones); `<net>` is the primary LAN network | fw-forwards |
| **R-VAL-375** | `firewall.port_forwards[<i>].wan_ip` | `<ex>` | `wan_ip` not null and does not parse (P-IP4) | fw-forwards |
| **R-VAL-376** | `firewall.port_forwards[<i>].wan_ip` | `<ip> is not a shared (ha.vip) WAN address (have: <list>)` | as R-VAL-320 | fw-forwards-ha |
| **R-VAL-377** | `firewall.port_forwards[<i>].wan_ip` | `<ip> is not a configured WAN address[ (have: <list>)]` | as R-VAL-321 | fw-forwards-dhcp, fw-forwards |
| **R-VAL-378** | `firewall.port_forwards[<i>]` | `forwarding tcp/22 on every WAN address would hijack SSH to this firewall (wan_to_local has 'ssh'); set wan_ip to a spare WAN address or firewall.allow_lockout: true` | proto tcp, `port` 22, no valid `wan_ip`, `ssh` in `wan_to_local` (falsy = `[icmp]`), `allow_lockout` falsy | fw-forwards |
| **R-VAL-379** | `firewall.port_forwards[<i>]` | `duplicate forward for <proto>/<port>[ on <wan_ip>]` | an earlier forward has the same (proto, port, parsed wan_ip or none). Values printed with Python str (absent = `None`) | fw-forwards |
| **R-VAL-380** | `firewall.snat` | `must be a list` | `snat` not null and not a list | fw-inbound |
| **R-VAL-381** | `firewall.snat[<i>]` | `must be a mapping` | entry not a mapping | fw-forwards |
| **R-VAL-382** | `firewall.snat[<i>].<k>` | `unknown key` | a key other than `from wan_ip` | fw-forwards |
| **R-VAL-383** | `firewall.snat[<i>].from` | `<ex>` | `from` (absent = empty string) does not parse (P-NET4, host bits clear) | fw-forwards |
| **R-VAL-384** | `firewall.snat[<i>].from` | `<net> is not inside a LAN network (<nets>)` | `lan.address` parsed and `from` is a subnet of none of the LAN networks; `<nets>` all of them sorted as strings, `, `-joined | fw-forwards |
| **R-VAL-385** | `firewall.snat[<i>].from` | `<net> is already pinned` | an earlier entry has the same network | fw-forwards |
| **R-VAL-386** | `firewall.snat[<i>].wan_ip` | `<ex>` | `wan_ip` (absent = empty string) does not parse (P-IP4) | fw-forwards |
| **R-VAL-387** | `firewall.snat[<i>].wan_ip` | `<ip> is not a shared (ha.vip) WAN address (have: <list>)` | as R-VAL-320 | vpn-policy-ha |
| **R-VAL-388** | `firewall.snat[<i>].wan_ip` | `<ip> is not a configured WAN address[ (have: <list>)]` | as R-VAL-321 | fw-forwards |

### 3.18 Several LAN zones (lan: as a list)

These rules exist only on the multi-LAN path (4.3). Paths are as printed.

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-389** | `lan` | `needs at least one entry` | `lan: []`: the result is the single-LAN validation with `lan` null (which already says `lan: required`) plus this line, unchanged and not de-duplicated | multi-empty |
| **R-VAL-390** | `lan` | `every entry must be a mapping` | an entry is not a mapping: this is the only error of the multi-LAN part (3.19 still follows) | multi-not-mapping |
| **R-VAL-391** | `lan[<i>].name` | `invalid zone name '<z>'` | a zone name does not match IFNAME or is RESERVED (zone name: `name`, else `link`, else `lan0`) | multi-zones |
| **R-VAL-392** | `lan` | `zone names must be unique (<zones>)` | duplicate zone names; `<zones>` all names in order, `, `-joined | multi-zones |
| **R-VAL-393** | `ha` | `several LAN zones with HA are not supported yet (ha.vip.lan is one address)` | `ha` a mapping with truthy `enabled`, more than one zone, and a zone after the first without an entry in `ha.vip.zones` (R-VAL-444) | multi-ha |
| **R-VAL-394** | `lan.mode` | `'bird' is only supported with a single LAN` | more than one zone and any zone has `mode: bird` (the path is not indexed) | multi-zones |
| **R-VAL-395** | `lan` | `two zones use the same interface (<names>)` | device names (`link`, else `name`, else `lan0`) repeat; all in order, `, `-joined | multi-zones |
| **R-VAL-396** | `lan` | `interface '<w>' is also the WAN` | a zone's device name equals the WAN's (`wan.link`, else `wan.name`, else `wan0`) | multi-zones |
| **R-VAL-397** | `lan` | `no zone allows ssh to the box (to_local / firewall.lan_to_local); this could lock you out (set firewall.allow_lockout: true to accept)` | `allow_lockout` falsy and no zone's effective services contain `ssh` (zone `to_local` when a list, else `firewall.lan_to_local` when truthy, else `[ssh]`) | multi-zones |

### 3.19 Box-wide dns

`check_dns` runs after everything else for any mapping document, on the raw config. When `dns` is not a mapping its only error is R-VAL-398.
A sub-mapping check ("`<path>: must be a mapping`", "`<path>.<k>: unknown key`") applies to `dns`, `dns.upstream`, `dns.log`, `dns.overrides` and every
zone and host entry; a non-mapping is then treated as `{}`. A falsy `upstream`, `log` or `overrides` is treated as `{}`. Zone overrides are checked before
host overrides. Zone names are those of the LAN zones (3.18); tunnels and the networks behind them are taken from `vpn` (peer `ip`/32 and `remote_prefixes`).

| ID | Path | Error text | Condition | Case |
|---|---|---|---|---|
| **R-VAL-398** | `dns` | `must be a mapping` | `dns` not null and not a mapping | dns-not-mapping |
| **R-VAL-399** | `dns.<sub>` | `must be a mapping` | `dns`, `dns.upstream`, `dns.log`, `dns.overrides`, `dns.overrides.zones[<i>]`, `dns.overrides.hosts[<i>]`: not a mapping | dns-hosts, dns-upstream |
| **R-VAL-400** | `dns.<sub>.<k>` | `unknown key` | key sets: dns `upstream overrides log`; upstream `mode servers dnssec`; overrides `hosts zones`; log `retain`; zone entry `zone forward via source action address only on_failure`; host entry `name address only` | dns-hosts, dns-upstream |
| **R-VAL-401** | `dns.upstream.mode` | `must be 'recurse' or 'forward'` | default `recurse` | dns-upstream |
| **R-VAL-402** | `dns.upstream.servers` | `must be a list of addresses` | `servers` truthy and not a list | dns-upstream |
| **R-VAL-403** | `dns.upstream.servers[<i>]` | `<ex>` | does not parse as an IPv4 or IPv6 address (P-ADDR) | dns-upstream3 |
| **R-VAL-404** | `dns.upstream.servers` | `needed with mode forward` | mode `forward` and no servers | dns-upstream2 |
| **R-VAL-405** | `dns.upstream.servers` | `only used with mode forward` | servers given and mode (default recurse) is not `forward` | dns-upstream3 |
| **R-VAL-406** | `dns.upstream.dnssec` | `must be 'validate' or 'off'` | default `validate`. Note YAML 1.1: unquoted `off` is the boolean false and is refused | dns-upstream |
| **R-VAL-407** | `dns.log.retain` | `use a number of days or hours, e.g. 14d or 48h` | `retain` present and `str()` does not match RETAIN | dns-upstream |
| **R-VAL-408** | `dns.overrides.hosts` | `must be a list` | `hosts` truthy and not a list | dns-upstream3 |
| **R-VAL-409** | `dns.overrides.zones` | `must be a list` | `zones` truthy and not a list | dns-upstream3 |
| **R-VAL-410** | `dns.overrides.zones[<i>].zone` | `required` | no `zone` key. Next entry | dns-zones |
| **R-VAL-411** | `dns.overrides.zones[<i>].zone` | `invalid domain name '<v>'` | `str(zone)` with trailing dots removed, lower-cased, does not match DOMAIN; `<v>` is that form | dns-zones |
| **R-VAL-412** | `dns.overrides.zones[<i>].zone` | `'<z>.' is listed twice` | the normalised name (lower case, one trailing dot) repeats an earlier zone entry | dns-zones |
| **R-VAL-413** | `dns.overrides.zones[<i>]` | `exactly one of forward and action` | both or neither of `forward`, `action` present (both: checked as forward; neither: checked as action) | dns-zones |
| **R-VAL-414** | `dns.overrides.zones[<i>].forward` | `a list of server addresses` | forward: not a non-empty list | dns-zones |
| **R-VAL-415** | `dns.overrides.zones[<i>].forward[<j>]` | `<ex>` | forward: an entry that does not parse (P-ADDR) | dns-zones |
| **R-VAL-416** | `dns.overrides.zones[<i>].via` | `no tunnel '<v>'` | forward: `via` present and not a tunnel name | dns-zones |
| **R-VAL-417** | `dns.overrides.zones[<i>].forward[<j>]` | `<a> is not behind tunnel '<via>' (a peer address or one of its remote_prefixes)` | forward with a known `via` and a list: an entry that parses and lies in none of the tunnel's networks. `<a>` as written | dns-zones |
| **R-VAL-418** | `dns.overrides.zones[<i>].source` | `only with via` | forward: `source` present without `via` | dns-zones |
| **R-VAL-419** | `dns.overrides.zones[<i>].source` | `<ex>` | forward: `source` does not parse (P-ADDR) | dns-zones |
| **R-VAL-420** | `dns.overrides.zones[<i>].on_failure` | `must be 'servfail' or 'recurse'` | forward: default `servfail` | dns-zones |
| **R-VAL-421** | `dns.overrides.zones[<i>].address` | `only with action address` | forward with `address`; or action other than `address` with `address` | dns-zones |
| **R-VAL-422** | `dns.overrides.zones[<i>].action` | `one of nxdomain, refuse, address` | action branch: `action` absent or not one of the three | dns-zones |
| **R-VAL-423** | `dns.overrides.zones[<i>].address` | `<ex>` | action `address`: `address` (absent prints `None`) does not parse (P-ADDR) | dns-zones |
| **R-VAL-424** | `dns.overrides.zones[<i>].<k>` | `only with forward` | action branch: for `via`, `on_failure`, `source` in that order, when present | dns-zones |
| **R-VAL-425** | `dns.overrides.<kind>[<i>].only` | `a list of LAN zone names` | `only` not null and not a non-empty list (zones and hosts) | dns-hosts, dns-zones |
| **R-VAL-426** | `dns.overrides.<kind>[<i>].only` | `no LAN zone '<z>' (zones: <zones>)` | an entry that is not a zone name; `<zones>` sorted, `, `-joined | dns-zones |
| **R-VAL-427** | `dns.overrides.hosts[<i>].name` | `required` | no `name` key. Next entry | dns-hosts |
| **R-VAL-428** | `dns.overrides.hosts[<i>].name` | `invalid domain name '<v>'` | as R-VAL-411 | dns-hosts |
| **R-VAL-429** | `dns.overrides.hosts[<i>].address` | `required` | `address` absent or null | dns-hosts |
| **R-VAL-430** | `dns.overrides.hosts[<i>].address` | `<ex>` | `address` (a scalar or a list; null list entries skipped) with an entry that does not parse (P-ADDR); one error per entry | dns-hosts |
| **R-VAL-431** | `dns.overrides.hosts[<i>].name` | `'<n>.' is listed twice (give one entry several addresses)` | the normalised name repeats an earlier host entry | dns-hosts |
| **R-VAL-432** | `dns.overrides.hosts[<i>].name` | `'<n>.' lies under a blocked zone` | the name equals or is under a zone with action `nxdomain` or `refuse` | dns-hosts |
| **R-VAL-433** | `ha.auth_pass_file`, `ha.sync_key_file`, `wan.ipv6.tunnel.update.password_file`, `admin.peer.api_token_file`, `routing.ospf.areas[<i>].interfaces[<j>].auth.key_file` | `must be a file directly in <dir>/ (no subdirectory, no ..)` | R-SEC-41 (Q-SEC-3), after the absolute-path check of the key: the value is not a file directly in the directory of its kind (`/etc/dmz/ha`, `/etc/dmz/he`, `/etc/dmz/peer`, `/etc/dmz/ospf`); the directory is the one the message names. Not an error case of `reference/golden_errors`: tests TestConfine_RSEC41, TestSecretFileConfinement_RSEC41 |
| **R-VAL-434** | the same keys | `must be a cleaned path (no .., no repeated or trailing slash): <clean>` | R-SEC-41: an absolute value that differs from `path.Clean` of itself (the cleaned form is printed) | TestSecretFileConfinement_RSEC41 |
| **R-VAL-435** | the same keys | `is the file of <key>: a secret file is used by one key only` | R-SEC-41: the value is the default file of another key (`ha/vrrp.secret`, `ha/sync.key`, `he/update.secret`, `peer/api.token`) and is in the directory of this one; for `ha.sync_key_file` equal to `ha.auth_pass_file` R-VAL-176 answers first | TestConfine_RSEC41 |

**R-VAL-436** (built; TestSchemaVersion_RVAL436; A-5) The validator shall decide the schema version of a document in one place (`internal/validate/normalize.go`): `schemaVersionOK` (absent, or an integer from 1 to `config.SchemaLatest`, 3 since R-CFG-68; a newer number is `schema_version: N is the schema of a newer dmzd; this one reads up to 3: upgrade dmzd`, anything else `schema_version: must be 1, 2 or 3`, reported once) and `isV2` (the integer 2 or a later schema: every schema from 2 on has the schema 2 features, R-CFG-68). Every schema 2 gate (`ha.link`, `ha.peer_key`, `ipv6_pd`, `routes`, `routing`, `sysctl`, `admin`, the NAT keys, `advertise_peer`, the HA schema checks) asks `isV2`; none reads `schema_version` itself, so a section cannot disagree with another about which schema the document is. This is the part of A-5's "one v1 to v2 step" that is safe: the validator still has two behaviours (a v1 document refuses a schema 2 key with `needs schema_version: 2`, in text that is golden_errors content, and v1 HA is refused as a whole, R-HA-32), so a document is not rewritten to v2 before validation. What remains of the step is in docs/dev/REMEDIATION_PLAN.md (A-5).

## 4. Composition: the full error list

### 4.1 Single LAN

**R-VAL-8** (built) With `lan` not a list, the result is the errors of 3.1 to 3.17 in order, followed by the errors of 3.19. Nothing is de-duplicated (the same
line can appear twice, e.g. a repeated unknown service: case lan-fields).

### 4.2 Errors that stop early

**R-VAL-9** (built) A non-mapping document yields only R-VAL-17. On the multi-LAN path, `lan: []` and a non-mapping zone end the zone part early
(R-VAL-389, R-VAL-390); 3.19 still follows for a mapping document.

### 4.3 Several LAN zones (`lan:` is a list)

**R-VAL-10** (built; cases multi-*) The multi-LAN result is built in this order:

1. `lan: []`: the single-LAN validation of the document with `lan` null, then R-VAL-389; stop (then 3.19).
2. Any zone not a mapping: R-VAL-390 only; stop (then 3.19).
3. Zone names (`name`, else `link`, else `lan0`, each `str()`): R-VAL-391 per zone in order, R-VAL-392, then R-VAL-393, then R-VAL-394.
4. Zone 0: the single-LAN validation (3.1 to 3.17) of the document with `lan` replaced by zone 0, where a zone with `link` loses its `name` key (the name
   is the zone name only) and with these additions: every other zone's networks (its `address` and `secondary` entries that parse) are LAN networks
   (subnet claims `lan zone <name>`, and they count for `ha.vip.secondary`, port-forward and SNAT targets); every other zone's `ipv6.prefix` that parses joins the
   IPv6 overlap check as `lan zone <name> ipv6`; `firewall.zones` sees all zone names. Every error is rewritten (step 7).
5. Zones 1..n in order: the single-LAN validation of a document holding only `hostname`, `links`, `wan` (when present) and that zone (same `name`
   removal). Only errors whose text starts with `lan` are kept (note: this keeps `lan.`, `lan:`, and the fixed-prefix `lan.dns.enabled is false ...`
   line; `links...` does not start with `lan`). Each is rewritten.
6. R-VAL-395, R-VAL-396, R-VAL-397.
7. Rewriting (steps 4 and 5) of an error from zone `i`: a leading `lan.` becomes `lan[i].`, a leading `lan:` becomes `lan[i]:`; anything else is unchanged
   (`ha.vip.lan: must differ from lan.address` keeps its text; R-VAL-394 is emitted as `lan.mode`).
8. De-duplication: exact duplicate lines are dropped from the list of steps 3 to 6, keeping the first occurrence and the order (case multi-zones). The
   results of steps 1 and 2 and the 3.19 errors are not de-duplicated.

Consequences as built (they are part of the goldens): errors that do not start with `lan` from zones 1..n (`bird.router_id: ...` for a bird zone, `subnets:`,
`interfaces:`) are dropped, which is why overlaps between zones are reported from zone 0's run as `lan zone <name>` claims. The pinhole check (R-VAL-367) runs in zone 0's pass and sees every zone's `ipv6.prefix` (Q-VAL-10).

### 4.4 Who calls validation and what they print

**R-VAL-11** (built) `dmzctl validate [FILE]` (default the configured `gateway.yml`): an unreadable file prints `dmzctl: cannot read <path>:
<strerror>` and invalid YAML `dmzctl: <path>: invalid YAML: <parser message>`, both on stderr, exit 1. With errors: stderr `<path>: <n> problem(s):` then one line
`  - <error>` per error in order, exit 1. Valid: stdout `<path>: OK`, then the zone matrix lines (R-VAL-12), then one `warning: <text>` line per warning (R-VAL-13),
exit 0. Warnings never change the exit status.

**R-VAL-12** (built) Zone matrix, only with two or more LAN zones: the line `zone matrix (who may start connections to whom; firewall.zones, default
firewall.between_zones: <allow|deny>):`, then for every ordered pair of distinct zones (outer loop zones in order, inner loop zones in order) the line
`  <a right-aligned to 12> -> <b left-aligned to 12> <allow|deny>` followed by `  (default)` when no `firewall.zones` rule names the pair. The action is the
pair's rule (the last rule for a pair wins) or `between_zones`.

**R-VAL-13** (built) Warnings for a valid config, in this order (all are one line, after `warning: `):

| Condition | Text |
|---|---|
| two or more zones; per zone (in order) that no `firewall.zones` rule names as `from` or `to` | `zone '<z>' has no firewall.zones rule: it is <between_zones> to and from every other zone (firewall.between_zones)` |
| per zone (in order) with DHCP enabled that Kea does not serve (`dhcp` not in its effective `to_local`) | `zone '<z>': dhcp is enabled but 'dhcp' is not in its to_local services, so Kea does not answer there` |
| per zone (in order; the two rows of a zone together): DNS enabled and `dns` not in its effective `to_local` (zone `to_local`, else `firewall.lan_to_local`) | `zone '<z>': dns is enabled but 'dns' is not in its to_local services, so its clients cannot reach the resolver (they would be handed its address by DHCP)` |
| same zone: `register_leases` on and Kea does not serve the zone | `zone '<z>': register_leases is on but Kea does not answer there (dhcp disabled or not in to_local): no names to register` |
| `ssh` in `firewall.wan_to_local` | `firewall.wan_to_local has ssh: reachable from the internet; new connections are rate limited per source, but nothing here hardens sshd (key-only login is yours to set)` |
| HA on | `ha: the HA link <ha device> must be a direct cable or a VLAN used by nothing else; the peer is trusted for vrrp, conntrackd, the Kea HA API and ssh only` |
| HA with `ha.wan.shared` and `underlay_address` | `ha.wan.underlay_address <a/len> puts an address on the physical WAN NIC <underlay>: that is a second identity (MAC and IP) towards the ISP, which breaks the one-MAC rule of a shared WAN port; use it in a lab or for management only` |
| per zone (in order, after the HA rows): HA on, Kea serves the zone and it has `dhcp.relay_subnets` | `zone '<z>': dhcp relay_subnets on an HA pair: point each relay at both nodes' own addresses, never at the VIP (Kea's raw sockets never see a packet sent to the VIP, R-DHCP-10)` (Q-DHCP-4; test `TestWarnings_RVAL13`) |
| `admin.enabled: false` and other `admin` keys (R-VAL-454) | `admin.enabled is false: <keys> are not used (no overlay, no peer sync, no key sync)` (test `TestWarnings_RVAL454_DisabledAdminKeysWarn`) |

**R-VAL-14** (built) Other callers print the same list: commands that need a valid config (status, explain, ...) fail with `dmzctl: <path> is invalid:` and one
`  - <error>` line per error (exit 1); commands that edit `gateway.yml` validate the result first and refuse with stderr `change rejected, config would be
invalid:` plus `  - <error>` lines (exit 1; the file is not written); `dmzctl vpn approve` raises `cannot approve, config would be invalid:` with the same
lines; `dmz-setup --validate FILE` prints `\n<n> problem(s):` and `  - <error>` lines on stderr (exit 1), `<FILE>: OK` (exit 0), or `cannot read <FILE>:
<message>` (exit 2); the role's render module fails the play with `<config> is invalid:\n  - <error>...` (and the list as `errors`), `cannot read <config>:
<strerror> (run dmz-setup first)` or `<config>: invalid YAML: <message>`.

## 5. Checks outside the schema (role preflight)

**R-VAL-15** (built) The role runs these checks after rendering and before changing anything. They are not part of `validate` (no
golden; the texts are the play's failure messages, whitespace of the folded YAML collapsed to single spaces):

| Item | When | Check | Failure text |
|---|---|---|---|
| a | HA on (a rendered file carries the VRRP secret placeholder) | `ha.auth_pass_file` exists under the root; a missing one (and a missing `ha.sync_key_file`) holds HA and is not a failure (R-APPLY-10) | ``HA secret file <file> is missing, or is a symbolic link or not a regular file (<error>). On the primary `dmzctl bootstrap` makes it; on the secondary <the join hint of R-APPLY-10>.`` |
| b | same | its mode has no group or other bits (`0600`, `0400`, `0700` pass) and its owner is root (owner skipped under a test root) | `HA secret file <file> must be owned by root with mode 0600 (chown root: <file>; chmod 600 <file>); the VRRP password is in it.` |
| c | same | the content, surrounding whitespace removed, is 1 to 8 characters | `The HA secret in <file> must be 1 to 8 characters (the VRRP PASS limit; keepalived rejects a longer one and the install step then fails with a bare "failed to validate").` |
| d | `ha.wan.shared` | `ha.sync_key_file` exists, mode exactly `0600` or `0400`, owner root (skipped under a test root) | `HA sync key file <file> is missing, or is not owned by root with mode 0600 (or 0400). Both nodes need the same content, at least 32 bytes (umask 077; head -c 48 /dev/urandom \| base64 -w0 > <file>; copy it to the peer).` |
| e | same | the content, whitespace-stripped, is at least 32 bytes | `The HA sync key in <file> must be at least 32 bytes (the HMAC key of the guard's channel; the VRRP secret is too short for that).` |
| f | network step, not in check mode | after the optional rename (`-e dmz_rename_links=true`), every planned link name exists | `These interfaces are not named as configured yet:` then one line `  <name>  (MAC <mac or n/a>)` per missing link, then the reboot / `dmz_rename_links` advice (roles/dmz/tasks/links.yml) |
| g | `dmz_manage_packages` | the host is a family of the distribution table (Arch Linux, Fedora; R-APPLY-3) | `dmz supports Arch Linux and Fedora only (set dmz_manage_packages=false to skip this check).` |
| h | network step | no other network manager (NetworkManager and the like, or netctl) is active | `Another network manager is active (<units> or netctl). It would fight systemd-networkd over the same links. Stop and disable it first (systemctl disable --now NetworkManager), then re-run.` |
| i | tools installed from a checkout, not under a test root | the checkout's `dmz/` is root-owned and not group/other writable (SR-028), unless `dmz_allow_foreign_checkout` | `<lib>/dmz is owned by <owner> or writable by group/others, and root would install and run what is in it (SR-028). ...` |

The items a to i are parts of R-VAL-15, not requirements of their own. The HA guard checks the sync key again at start and on
reload (`dmz-ha-guard: <file> is missing or shorter than 32 bytes`, exit 1; on reload `dmz-ha-guard: reload refused, <file> is missing or shorter than 32
bytes`): see [shared-wan.md](shared-wan.md).

## 6. Built behaviour a reimplementation must know about

### 6.1 Quirks that are in the goldens

- A multi-LAN pinhole (`firewall.inbound[].to`) is checked against every zone's prefix (R-VAL-367, Q-VAL-3, carried out by Q-VAL-10).
- `ha.wan` that is not a mapping suppresses R-VAL-152 (case sw-wan-not-mapping).
- `ha.enabled` is tested for truthiness, not for a boolean: `enabled: "no"` turns HA on; only absent/null gives R-VAL-202.
- `firewall.lan_to_local: []` counts as `[ssh]` for the lock-out check (R-VAL-368) and for R-VAL-397.
- A bad `port` on a port forward without `to_port` is reported twice (`.port` and `.to_port`).
- R-VAL-356 compares `from` and `to` even when both are missing (`None == None`).
- `wan.dns`, `lan.dns.forwarders`, a tunnel's `dns`, `lan.dhcp.reservations` and `firewall.port_forwards` are "iterated": a string is checked character by
  character, a mapping by its keys.
- HA with `wan.ipv6: {mode: slaac}` and no LAN `ipv6` validates, although R-VAL-328 says SLAAC is unsupported with HA: R-VAL-328 runs only when the IPv6
  network list of R-VAL-327 is non-empty, and a SLAAC WAN adds nothing to that list.
- The `lan.dns.enabled is false and wan.dns is empty: ...` error (R-VAL-133) has fixed text where other errors have a path.

### 6.2 Inputs that once raised instead of reporting

**R-VAL-16** (built; Q-VAL-2) `validate` never raises. Until 2026-10-27 it raised a Python exception for the inputs below. Now an iterated key
(`wan.dns`, `lan.dns.forwarders`, a tunnel's `dns`, `firewall.port_forwards`, `lan.dhcp.reservations`) given a number or boolean (also `0`/`false`) is `<path>: must be a list`
(goldens `wan-dns-number`, `wan-dns-bool`, `lan-forwarders-number`, `fw-port-forwards-number`, `dhcp-reservations-number`, `vpn-tunnel-dns-number`); `ha.vip.secondary` keeps its
own text `must be a list of CIDRs` (`ha-vip-secondary-number`); an unhashable value (list or mapping) where a name is looked up reports that name as not declared / unknown;
and the `dns:` check skips what the vpn check reports. A reimplementation shall return at least one error for them and never fail with an internal error. Former failures:

| Input | Exception |
|---|---|
| `wan.dns`, `lan.dns.forwarders`, a tunnel's `dns`, `firewall.port_forwards`, `lan.dhcp.reservations`, `ha.vip.secondary` (shared WAN) given as a number | `TypeError: 'int' object is not iterable` |
| a list or mapping as an entry of `lan.to_local` / `firewall.*_to_local`, as a `links` vlan `parent`, a member `link`, or `wan.link`/`lan.link` | `TypeError: unhashable type` |
| with a `dns:` section: a VPN peer that is not a mapping, or `peers` given as a mapping | `AttributeError: 'str' object has no attribute 'get'` (in the `dns:` check's tunnel scan) |

## Deviations from earlier documents

- The earlier shared-WAN validation text gave text fragments and said a reimplementation "should use these texts"; this file makes the full texts
  normative (R-VAL-1) and adds what it did not say: `ha.wan` not a mapping hides R-VAL-152, the evaluation order, the `ha.vip.secondary` parse errors left to
  R-VAL-227, and that `takeback.window` is checked for format even with another mode before R-VAL-190. its window pattern used `\d`; the code uses `[0-9]`.
- SPEC 3.1 item 7 ("exactly one of each [role] in the pair"): not validated (a node sees only its own config).
- SPEC 3.1 item 8 ("if1/if2/if3 must resolve to three different links"): the code checks that the device names are distinct and that no two `match.mac`
  values are equal (R-VAL-323, R-VAL-324); two `match.name` values naming the same NIC are not detected.
- SPEC 3.2 says `monitor.nflog_rate` defaults to unlimited; the code's default is 100 (the error text R-VAL-233 says so; 0 = unlimited).
- SPEC R-1.8 (MTU of a VLAN or bridge cannot exceed its parent's): also bonds (R-VAL-58), and the check uses the members' configured MTU, default 1500.
- SPEC R-2.8 ("DHCP-WANs (several) are allowed standalone"): there is one WAN; not built.
- SPEC R-3.10: the PD-hint and "RA settings consistent" checks are not built (no DHCPv6-PD); `wan.ipv6.mode` refuses `dhcpv6`/`dhcpv6-pd` (R-VAL-82).
- SPEC R-4.7: `local_ipv4` is checked for unicast and, on a static WAN without HA, for being a WAN address (R-VAL-457, Q-VAL-6); `client_ipv6` must have a prefix of /126 or
  shorter, not exactly the tunnel /64 (R-VAL-101); `routed` prefixes are built (R-VAL-445 to R-VAL-448).
- CLI_GUIDE "a `wan_ip` that is not a configured WAN address": with HA and shared WAN addresses the allowed set is the shared ones only (R-VAL-320).
- SR-005 of the security review (regexes accept a trailing newline): fixed; every pattern is end-anchored without a trailing newline (R-VAL-4).

**R-VAL-440** (built; TestShaping_RVAL440_Section, TestShaping_RVAL440_InTheFullList, TestValidRate_RVAL440; Q-NET-5) **`wan.shaping`.** Present only with `schema_version: 2` (`wan.shaping: needs schema_version: 2 (Q-NET-5)` otherwise; `shaping` is a known key of `wan`, so schema 1 gets that one error). It shall be a mapping with the keys `down`, `up`, `overhead`, `nat`, `ack_filter` (`wan.shaping.<key>: unknown key`); `down` and `up` are both required (`wan.shaping.<key>: required, down and up both`) and each is a rate with a unit, lower case, `bit`, `kbit`, `mbit` or `gbit` (`450mbit`, `38.5mbit`; a bare number, zero, another unit or `450Mbit` is refused); `overhead` is a CAKE keyword (`ethernet` default, `ether-vlan`, `docsis`, `pppoe-ptm`, `bridged-ptm`, `pppoa-vcmux`, `pppoa-llc`, `pppoe-vcmux`, `pppoe-llcsnap`, `bridged-vcmux`, `bridged-llcsnap`, `ipoa-vcmux`, `ipoa-llcsnap`, `conservative`) or an integer from -64 to 256; `nat` (default true) and `ack_filter` (default false) are booleans; the ingress device name `ifb-<if>` (R-NET-12) shall fit 15 characters.

**R-VAL-441** (built; TestSyncKey_RVAL441_RequiredInEverySchema2Pair, TestSyncKey_QHA18_VipPairV2; Q-HA-27) `ha.sync_key_file` is required in every schema 2 HA pair, VIP or shared WAN: an absolute path in the HA key directory (R-SEC-41), the HMAC key of the guard's channel and of the pairing hello (R-SW-38, R-HA-33). A pair without it is refused at validation; there is no default path (Q-HA-27, owner 2026-11-13, option B). `dmzctl bootstrap` makes the file on the primary for either kind of pair; `dmz-setup` and `dmzctl migrate opnsense` write the key into the HA section they produce.

**R-VAL-442** (built; TestRelay_RVAL442_Section, TestRelay_RVAL442_CountLimit, TestRelay_RVAL442_EveryZoneIsChecked; Q-DHCP-2, Q-DHCP-7) **`lan[].dhcp.relay_subnets`.** Present only with `schema_version: 2` (`lan.dhcp.relay_subnets: needs schema_version: 2 (R-DHCP-10)`), and only with `lan.dhcp.enabled` (`needs lan.dhcp.enabled`). Errors carry the zone's path (`lan[1].dhcp.relay_subnets[0].subnet: ...`). Every entry shall be a mapping with the keys of R-CFG-52 (`<path>.<key>: unknown key`). `subnet` is required and a canonical IPv4 network (host bits are refused) of /8 to /30, outside 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 and 224.0.0.0/4 up. It shall overlap none of: any LAN zone's network (address and `secondary`, every zone of the document), the WAN address and its `secondary`, the HA addresses (`ha.interface.address`, `ha.vip.wan`, `ha.vip.lan`, `ha.wan.underlay_address`), or an earlier relay subnet (`<path>.subnet: 10.200.0.0/16 overlaps lan.dhcp.relay_subnets[0] (10.200.1.0/24)`). It is not compared with `routes:` (Q-DHCP-7): only the same prefix as a route's `to` is refused (`<path>.subnet: 10.200.1.0/24 is also the destination of routes[0]: one of the two routes must go`). `range` is required, inside the subnet, without the network and broadcast address, the first not after the last. `gateway`, when given, is inside the subnet, not the network or broadcast address, and outside the range; when it is the default (the subnet's first address) the range shall not contain it (`range: contains 10.200.1.1, the default gateway ...: name a gateway or move the range`). `via` is required, an IPv4 address inside the entry's own zone's networks, and not one of this node's addresses on it (the zone address, the VIP). `options` keys are `dns_servers`, `ntp_servers` (non-empty lists of IPv4 addresses), `domain` (a lower-case domain name), `tftp_server` and `boot_file` (R-DHCP-16). A document shall carry at most 4096 relay subnets in all (`lan.dhcp.relay_subnets: 4097 relay subnets in all, at most 4096 (R-VAL-442)`): Kea reads them all at start and each is a route. `reference/golden_errors` is the owner's directory, so these messages are tested in Go tables, not as golden_errors cases.

**R-VAL-443** (built; TestRemoteNetworks_RVAL443_Section, TestRemoteNetworks_RVAL443_CountLimit, TestRemoteNetworks_QRTG9_EnvelopeOverTheZone; Q-FW-13, Q-RTG-9) **`lan[].remote_networks`.** Present only with `schema_version: 2` (`lan.remote_networks: needs schema_version: 2 (R-NAT-7)`); a non-empty list of strings (`must be a non-empty list of IPv4 networks`, `<path>[i]: must be an IPv4 network such as 10.40.0.0/16`). Each is a canonical IPv4 network (host bits are refused) of /8 to /32, outside 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 and 224.0.0.0/4 up, and shall overlap none of: any LAN zone's network, the WAN address and its `secondary`, the HA addresses, the `to` of any `routes:` entry, any relay subnet, or an earlier remote network (`lan.remote_networks[1]: 10.40.9.0/24 overlaps lan.remote_networks[0] (10.40.0.0/16)`). **The envelope** ([Q-RTG-9](../decision/Q-RTG-9.md)): an entry may hold (be wider than) any of these but an earlier remote network; what it holds is carved out of the zone's client networks (R-CFG-53). An entry inside or equal to one of them is still an overlap (`lan.remote_networks[0]: 10.10.0.0/25 overlaps the LAN zone lan0 (10.10.0.0/24)`). **One exception** ([Q-VAL-11](../decision/Q-VAL-11.md)): an entry equal to a relay subnet of the same zone is accepted, and every rendered list names that network once (TestRemoteNetworks_QVAL11_EqualToARelaySubnetIsListedOnce); a wider, narrower or other zone's relay subnet is still an overlap. A document shall carry at most 256 in all (`lan.remote_networks: 257 remote networks in all, at most 256 (R-VAL-443)`). A `port_forwards[].to` and a `firewall.snat[].from` may lie inside a route destination, a remote network or a relay subnet (R-NAT-7).

**R-VAL-444** (built; TestHAZones_RVAL444_Section; Q-HA-30) **`ha.vip.zones`.** A mapping (`ha.vip.zones: must be a mapping`), only with `schema_version: 2` and with `ha.enabled` (`ha.vip.zones: needs schema_version: 2 (R-CFG-54)`). Each key names a zone after the first (`ha.vip.zones.<z>: no such zone, or the first zone (its VIP is ha.vip.lan)`); each value is a non-empty list of CIDR4 (`ha.vip.zones.<z>: needs at least one VIP`), each in a network of that zone (`ha.vip.zones.<z>[i]: <cidr> is not in a network of zone <z>`), not an address a node has there (`ha.vip.zones.<z>[i]: <addr> is the node's own address in the zone`) and not repeated anywhere in `ha.vip` (`ha.vip.zones.<z>[i]: <addr> is a VIP twice`). With HA and several zones, a zone after the first with no entry is R-VAL-393.

**R-VAL-445** (built; TestRouted_RVAL445to448; Q-V6-4) **`wan.ipv6.tunnel.routed`.** When present: a non-empty list (`wan.ipv6.tunnel.routed: must be a non-empty list of IPv6 prefixes`). Each entry is a canonical IPv6 prefix (the NET6 parse errors, as `wan.ipv6.tunnel.routed[i]: <text>`), `/16` to `/64` (`wan.ipv6.tunnel.routed[i]: <p> must be a /64 or shorter, at least a /16 (a /48 or a /64 from the broker)`), global or unique-local (`wan.ipv6.tunnel.routed[i]: must be a global or unique-local prefix`), not overlapping an earlier entry (`wan.ipv6.tunnel.routed[i]: <p> overlaps wan.ipv6.tunnel.routed[j] <q>`) and not overlapping `client_ipv6` (`wan.ipv6.tunnel.routed[i]: <p> overlaps wan.ipv6.tunnel.client_ipv6 <net> (the tunnel's own /64 is not routed space)`).

**R-VAL-446** (built; TestRouted_RVAL445to448, TestSlotPrefix_RV613; Q-V6-5) **`lan[].ipv6.assign`.** An integer 0-65535 (`<lan>.ipv6.assign: an integer 0-65535`; a boolean or a string is refused). With `prefix` too: `<lan>.ipv6.assign: use prefix or assign, not both`. Without `wan.ipv6.tunnel.routed`: `<lan>.ipv6.assign: needs wan.ipv6.tunnel.routed (the /64 is the n-th of the routed prefixes)`. Past the routed space: `<lan>.ipv6.assign: <n> is beyond wan.ipv6.tunnel.routed (<total> /64 slots, 0-<total-1>)`. `<lan>` is `lan` for the mapping form and `lan[i]` in a list. `prefix: auto` is the ordinary `prefix` parse error.

**R-VAL-447** (built; TestRouted_RVAL445to448; Q-V6-4, Q-V6-5) **A LAN prefix with `routed`.** With `routed` set, a LAN `ipv6` with neither `prefix` nor `assign`: `<lan>.ipv6.prefix: required (an explicit /64 inside wan.ipv6.tunnel.routed, or assign: <n>)`; an explicit `prefix` outside every entry: `<lan>.ipv6.prefix: <p> is not inside wan.ipv6.tunnel.routed (<entries, comma separated>)`. Without `routed` the old text of R-VAL-3x applies unchanged and nothing is checked against a routed space.

**R-VAL-448** (built; TestRoutedMulti_RVAL448; Q-V6-5) **An assigned slot overlaps nothing.** `<lan>.ipv6.assign: <n> (<p>) overlaps <lan[j]>.ipv6.assign|prefix <q>` for another LAN's prefix (assigned or explicit; an explicit prefix is listed first, then slots in file order), and `<lan>.ipv6.assign: <n> (<p>) overlaps routes[j].to <q>` for an IPv6 route destination. An error, never a silent skip. The tunnel's own /64 cannot be assigned: R-VAL-445 keeps it out of the routed space.

**R-VAL-451** (built; TestRemoteNetworksPlaced_RVAL451_RVAL452; owner, 2026-11-24: "hopefully the next version will give a clear error about remote_networks in the wrong place") **A zone key inside a zone's section.** A key of the zone (`lan` in [config.md](config.md)) written inside one of its sections (`dhcp`, `dns`, `ipv6`, ...) shall be reported as `<lan>.<section>.<key>: unknown key here: <key> is a key of the zone, one level up (beside address)`; any other unknown key keeps `unknown key`.

**R-VAL-452** (built; TestRemoteNetworksPlaced_RVAL451_RVAL452; owner, 2026-11-24) **Hints after the errors.** `dmzctl validate` shall print, after its errors, one `hint:` line per kind of error it can explain (`validate.Hints`); the errors themselves are unchanged. Today: a port-forward target outside the LAN names the three ways it becomes valid (a static route, a relay subnet, a zone's `remote_networks`).

**R-VAL-453** (built; TestRelay_RVAL453_ReservationInARelaySubnet; Q-DHCP-5, Q-DHCP-6, R-DHCP-13) **A reservation in a relay subnet.** A `lan.dhcp.reservations[<i>].ip` outside the zone's network but inside one of the zone's `dhcp.relay_subnets` is accepted (R-VAL-214 does not apply) unless it is that subnet's network or broadcast address (`<ip> is the network/broadcast address of relay subnet <net>`), or its gateway, named or the default first address (`<ip> collides with the gateway of relay subnet <net>`). Inside its range is accepted (Q-DHCP-6, R-DHCP-14). The duplicate checks R-VAL-217 to R-VAL-219 apply as to every reservation. Relay entries that do not parse are R-VAL-442's errors and hold no reservations.

**R-VAL-454** (built; TestCheckAdmin_RVAL454_KeysWithoutEnabledAreRefused, TestCheckAdmin_RVAL454_EnabledFalseAloneIsFine, TestWarnings_RVAL454_DisabledAdminKeysWarn; report-78) **An `admin` block is on or off on purpose.** As R-VAL-202 does for `ha`: an `admin` mapping with any key other than `enabled`, whose `enabled` is absent or null, shall be refused with `admin.enabled: must be true or false (or remove the admin block)` (the overlay, peer sync and key sync are off, so the other keys would be ignored without a word). `admin.enabled: false` stays valid; with other keys it shall add the last warning of R-VAL-13, `admin.enabled is false: <keys> are not used (no overlay, no peer sync, no key sync)`, where `<keys>` are the other keys in document order, each as `admin.<key>`, joined by `, `. A lone `enabled: null` keeps `admin.enabled: must be true or false`; an empty block is accepted. Not an error case of `reference/golden_errors` (no example has an `admin` block). Upgrade: a document with a hand-written `admin` block without `enabled` is invalid from 2.0.35 on.

**R-VAL-455** (built; TestTwice_RVAL455_RVAL456, TestTwice_RVAL455_NoExampleListsTwice; Q-VAL-8) **A service listed twice.** A known service that appears more than once in `firewall.wan_to_local`, `firewall.lan_to_local` or a zone's `to_local` shall be refused with `<path>: '<service>' is listed twice` (one error per repeat; an unknown service is already refused as unknown and is not counted): the ruleset would carry the rule twice.

**R-VAL-456** (built; TestTwice_RVAL455_RVAL456; Q-VAL-9) **Names that meet in the ruleset or exceed an interface name.** Two WireGuard tunnels whose names are equal once every `-` is `_` (`wg-r0`, `wg_r0`) shall be refused on the later one with `vpn.<ns>.tunnels[<name>].name: '<name>' and '<other>' both become the firewall set name src_<normalised>; rename one`, because the ruleset names a tunnel's sets that way and nft refuses one set twice. With a 6in4 tunnel, a WAN interface name (`wan.link`, else `wan.name`, else `wan0`) longer than 12 characters shall be refused with `wan.ipv6.tunnel: the tunnel interface he-<name> is longer than 15 characters; shorten wan.name to 12 characters at most`. BIRD peer names cannot meet this way: a peer name has only lowercase letters, digits and hyphens, and is unique across tunnels, so `-` to `_` keeps them apart.

**R-VAL-457** (built; TestTunnelLocal_RVAL457; Q-VAL-6) **The tunnel's local address belongs to the WAN.** A `wan.ipv6.tunnel.local_ipv4` that parses (R-VAL-104) shall be refused with `<path>: <ip> must be a unicast address` when it is not a global unicast address (loopback, multicast, link-local, unspecified, broadcast); and, on a static WAN without `ha`, with `<path>: <ip> is not an address of the WAN (wan.address <a> or a wan.secondary)` when it is neither. With `ha` the shared WAN address is required instead (cross check, `with ha it must be the shared WAN address`); on a DHCP WAN the address is not known and only the unicast rule applies.

**R-VAL-458** (built; TestUntagged_RVAL458; Q-NET-3) **An untagged VLAN the member carries.** A valid `links[<i>].members[<j>].untagged` (R-VAL-47) whose VLAN is neither in the member's `vlans` nor its `pvid` shall be refused with `links[<i>].members[<j>].untagged: VLAN <id> is in neither vlans nor pvid of this member, so it would render nothing` (one error per such VLAN).

**R-VAL-459** (built; TestPublish_RFW47_Validation; Q-FW-20) **`firewall.publish`.** Refused: schema 1; a `wan_ip` that is no WAN address of the firewall (as R-VAL-376, R-VAL-377) or is in two entries; a port outside 1-65535, 22, 80 or twice; no hosts; a name that is neither a DNS name of two labels or more nor `*.` and one, or is twice on an address (case ignored); a `to` outside the LAN (as R-VAL-374) or that is an address of the firewall (R-FW-50); a `to_port` or `acme_port` outside 1-65535; and a tcp port forward on the same address (or on every address) that covers a published port, 80 included when a host has `acme_port`, because the forward would take its traffic.

