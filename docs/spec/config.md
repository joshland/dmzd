# CONFIGURATION: Configuration

Imported on 2026-11-09 from the earlier spec of this area (docs/spec/README.md). Status and evidence name dmzd's tests and the rig. Differences from the inherited goldens are folded in below and listed in [../DEVIATIONS.md](../dev/DEVIATIONS.md).

Status: written 2026-10-27 (what is accepted, the defaults and derived values of `internal/model` `resolve`, the paths) and kept to the
examples. The JSON Schema of the same input is [gateway.schema.json](../../reference/gateway.schema.json).
Validation rules that relate keys to each other, and every error text, are in the validation area (R-VAL); what a key *does* is in
the feature file named in each table. This file says which keys exist, their types, allowed values and defaults, and every name or value
`resolve` derives from them.

Column **Spec** names the file that specifies the key's behaviour. Column **St** is the status: every key below is **built** (accepted by
`schema.py` and used by the renderers) unless marked otherwise. Keys that earlier documents describe and dmzd does not accept (for example a
`wan:` list, `weight`, `wan_policy`, `lan.ipv6.prefix: auto`) are in the list of keys that are not built (R-NB); dmzd rejects them as unknown keys.

Notation: *CIDR4* is an IPv4 address with a prefix length (`10.0.0.1/24`, host bits allowed, IPv4 only); *IP4* an IPv4 address; *NET4* an IPv4
network (host bits must be zero, unless stated); *CIDR6*, *IP6*, *NET6* the same for IPv6; *IP* either family. *IFNAME* matches
`^[a-z][a-z0-9_-]{0,14}$`; *HOSTNAME* one label of 1 to 63 characters: lower-case letters, digits and hyphens, starting and ending with a letter or digit; *DOMAIN* such labels joined by dots;
*RETAIN* `^[1-9][0-9]{0,3}[dh]$`. Regexes are anchored at both ends (Python `\Z`: no trailing newline is accepted). Reserved words (`RESERVED`):
`lan wan ha main local internet default`.

## 1. The file

**R-CFG-1** (built) The configuration shall be read from `/etc/dmz/gateway.yml`. The environment variable `DMZ_CONFIG`, when
set, replaces the whole path; otherwise `DMZ_ROOT`, when set, is prefixed to it (`DMZ_ROOT=/tmp/x` gives `/tmp/x/etc/dmz/gateway.yml`). The optional
top-level key `schema_version` selects the shape: absent or 1 is "schema v1" as described here; 2 (the standard, Q-CFG-5) adds the sections and keys that
the v2 requirements name (R-RT-4, R-OVL-1, R-SW-35, R-VAL-433) and that a v1 document refuses with `needs schema_version: 2`. Both are read. The document shall be a YAML mapping; anything else (including an empty file,
which loads as null) is the single error `config must be a YAML mapping` (02).

**R-CFG-55** (built; TestSetup_RCFG55_EveryFileIsSchema2, TestAdopt_RCFG55_DraftIsSchema2; owner, 2026-11-23: "We also should just assume schema v2 for all installs") Every tool that writes a new `gateway.yml` shall write `schema_version: 2`, for a single box as for a pair: `dmzctl setup` (a file without the key gets it as the first key, a `schema_version: 1` is raised to 2 in place), the `dmzctl host adopt` draft, the fast takeover, the webbs draft and bootstrap document, `dmzctl migrate opnsense` and `dmzctl ha convert`. The reader still accepts a schema 1 document (R-CFG-1); the guides in `docs/install/` describe schema 2 only.

**R-CFG-56** (built, gap; TestFormat_RCFG56_Cases, TestFormat_RCFG56_RefusesWhatItCannotRead, TestFormat_RCFG56_ExamplesKeepTheirMeaning, TestUnified_RCFG56_Diff, TestFmtCmd_RCFG56_ShowsAndDoesNotWrite, TestFmtCmd_RCFG56_CheckExitCode, TestFmtCmd_RCFG56_WriteKeepsABackupAndTheMeaning, TestFmtCmd_RCFG56_RefusesABrokenFile; Q-CFG-10; owner, 2026-12-03: "we want the fmt command ... fmt should expand anchors and merge keys, but if we're doing that, we need to present a meaningful diff to show the changes") **`dmzctl fmt [FILE] [--write] [--check]`.** It rewrites a `gateway.yml` into the standard shape: every alias is replaced by a copy of what it names, every anchor removed, every `<<` merge key expanded with the loader's precedence (an own key wins over a merged one, an earlier merged mapping over a later one), a plain `yes`, `no`, `on` or `off` in a value written as `true` or `false`, two-space indent, comments kept. A key that YAML 1.1 reads as a boolean (`on:`) is reported and not changed. It prints the changes that are not layout, one line each (an expanded alias or merge names the anchor and its line; a merge lists the keys it took and the keys that were the zone's own), then a unified diff; without `--write` nothing is written. `--check` prints nothing and exits 1 when the file would change. `--write` keeps the old file as `FILE.bak` and replaces the file by a rename, with its mode. The rewrite is refused (the file untouched, an error) unless the new file loads, with the loader that refuses anchors (R-CFG-48), to exactly the value the old file loads to with anchors allowed; a file that does not parse, has two documents, or expands past the budget of R-CFG-47 is refused. A second pass changes nothing. Gap: the key order of the standard shape (the schema's order) is not applied yet, only the admin's order is kept.

**R-CFG-57** (built, gap; TestToJSON_RCFG57_Cases, TestToJSON_RCFG57_ExamplesRoundTrip, TestWrite_RCFG57_DerivedJSONBesideTheRecord; Q-CFG-10, owner 2026-12-03: "Option B best") **The derived JSON document.** Every confirmed apply (the in-process apply and the daemon's confirm, R-CLI-61) writes `/var/lib/dmz/config.json` beside `applied.json`: the loaded `gateway.yml` as strict JSON, keys sorted, two-space indent, every YAML 1.1 value already resolved (`yes` is `true`), nothing added (no defaults), a final newline, by a temporary file and a rename. It is derived and never edited; it can always be rebuilt from the YAML (`config.YAMLToJSON`). A document JSON cannot say (a date, a non-string key) has none, and its record is still written. Gap: nothing reads it yet: the services, the HA sync and the plan hash still read the YAML; the JSON Schema check of Q-CFG-10 (the schema applied to this document) is not made on it.

**R-CFG-2** (built; no golden) The file shall be loaded with YAML 1.1 scalar resolution as PyYAML `safe_load` does it. A Go YAML 1.2 parser differs,
and dmzd shall reproduce the 1.1 results:

| Written | Loads as | Consequence |
|---|---|---|
| `yes`, `no`, `on`, `off`, `true`, `false` (any case: `Yes`, `OFF`, ...) | boolean | `enabled: yes` is true; `to_wan: no` is the boolean false and fails the `allow`/`deny` enum |
| `y`, `n` | string | |
| `10:20:30:40:50:59`, `12:34` (digits and colons, each group after the first 0-59) | integer (base 60) | an unquoted all-digit MAC is an integer and fails the MAC check; quote MACs |
| `0644`, `0x1f`, `1_000` | integer 420, 31, 1000 | |
| `~`, `null`, empty value | null | see R-CFG-3 |
| `14d`, `03:00-04:00`, `10.0.0.1`, `2001:db8::1`, `10.0.0.100 - 10.0.0.250` | string | |

A key repeated in one mapping is not an error: the last occurrence wins.

**R-CFG-3** (built; no golden; Q-CFG-2, Q-CFG-6) A key present with the value null is **not** the same as an absent key in dmzd. Its behaviour:

- a key with a default or an enum (every boolean, `mode`, `default`, `policy`, `vrid`, `lease_time`, `mtu`, `nflog_group`, `takeback.*`, `sync_port`,
  `query_log_retain`, `dns.log.retain`, `wan.name`, `lan.name`, `ha.interface.name`, `lan.ipv6.dns`, `lan.to_local`, `links[].kind` and the
  per-kind link keys, rule `ports`, ...) is refused with that key's type or enum error, exactly as for any other wrong value;
- an optional key without a default that dmzd reads with "is it set" (`wan.ipv6`, `wan.secondary`, `wan.dns`, `lan.secondary`,
  `lan.dhcp.reservations`, `lan.ipv6.address`, `ha.vip.secondary`, `ha.witness`, `ha.wan.mac`, `ha.wan.underlay_*`, `peers`, `remote_prefixes`,
  `policy`, `egress_ip`, `endpoint`, `monitor.nflog_rate`, `performance.queues`, `performance.conntrack_max`, every section mapping such as
  `firewall:`, `monitor:`, `dns:`) is treated as absent (exceptions: `firewall.wan_to_local` and `firewall.lan_to_local`, where a present null is refused with `must be a list`, Q-CFG-2, report-03);
- a required string read through `str()` accepts null as the text `None` where the text passes the check: `dns.overrides.hosts[].name: null` and
  `dns.overrides.zones[].zone: null` validate and resolve to the name `none.`; `match: {name: null}` validates and matches nothing (bug, see the
  report); elsewhere `'None'` fails the check with that key's usual error (`'None' does not appear to be an IPv4 or IPv6 address`).

The JSON Schema refuses null for every key (decided: Q-CFG-2, reaffirmed Q-CFG-6; null is an error at every key).

**R-CFG-4** (built; Q-CFG-8) Types:

- A boolean key accepts only a YAML boolean. Exception: `ha.enabled` is read as Python truthiness (`bool(v)`): any non-empty string or non-zero number
  turns HA on, only an absent/null `enabled` with a non-empty `ha:` block is an error.
- An integer key accepts only a YAML integer; a boolean is not an integer (`vrid: true` is refused). Floats are refused.
- An address, network, MAC, name or path key accepts only a string (Q-CFG-3, report-01): a YAML number or boolean is refused (`hostname: 123`, `lan.domain: 123`, a peer
  `name: 123`, a reservation `hostname: 7`), with `<path>: must be a string` for the parsed keys and the key's usual error for name, hostname, domain, path and
  retention keys. A name made of digits is a valid hostname, hostname label or peer name when it is a string: it is written quoted (`hostname: "123"`, `name: "007"`), which also keeps a leading zero (Q-CFG-8). `str()` remains only for parsing a string. Null keeps its own rules (R-CFG-3). The JSON Schema requires strings.
- A list key given a scalar or mapping is refused; the error differs per key (`must be a list`, or for some keys one parse error per character
  of a string, e.g. `wan.dns: "9.9.9.9"`); the texts are in 02.

## 2. Unknown keys

**R-CFG-5** (built) An unknown key shall be an error `<path>.<key>: unknown key` (for a link,
`<path>.<key>: unknown key for kind '<kind>'`; for a bond/bridge member, `<path>.<key>: unknown key for a <kind> member`; a member `match` with any
key other than `mac`/`name` gives `<path>.match: use {mac: ...} or {name: ...}`). Every mapping in the file has a closed key set, but some key
sets are checked only in some states. The complete list of conditional checks:

| Mapping | Key set checked only when |
|---|---|
| `ha.interface`, `ha.vip`, `ha.wan` | `ha.enabled` is true |
| `ha.takeback` | `ha.enabled` is true and `ha.wan.shared` is `true` |
| `wan.ipv6.tunnel`, `wan.ipv6.tunnel.update` | `wan.ipv6.mode` is `tunnel` |
| `lan.dhcp.reservations[]` | `lan.dhcp.enabled` is `true` or absent, and `lan.address` parses |
| `wan.match`, `lan.match`, `ha.interface.match` | the entry has no `link` (with both, only `exactly one of 'match' or 'link'` is reported) |
| `lan[i]` for i > 0 | always, but of the errors of such an entry only those whose path starts with `lan` are kept (02) |

Every other mapping (the top level, `links[]` per kind, `wan`, `wan.ipv6`, `lan`, `lan.dhcp`, `lan.dns`, `lan.ipv6`, `ha`, `bird`, `firewall` and
its list items, `monitor`, `performance`, `vpn.<ns>`, tunnels, peers, policies and rules, `dns` and everything under it) is checked always. The JSON
Schema expresses the same conditions (`unevaluatedProperties: false` inside `if`/`then`); the last-row filter is not expressible and does not matter
for the key sets.

## 3. Keys

### 3.1 Top level

**R-CFG-6** (built; every golden) The top-level keys:

| Key | Type | Allowed / default | Spec | Notes |
|---|---|---|---|---|
| `hostname` | string | HOSTNAME; required | 03 | the box's host name |
| `links` | list of link mappings (3.2) | default `[]` | 03 | declared layer-2 devices |
| `wan` | mapping (3.3) | required (non-empty) | 03, 04 | exactly one WAN; a list is not accepted |
| `lan` | mapping or non-empty list of mappings (3.4) | required (non-empty) | 03-06 | |
| `ha` | mapping (3.5) | default: no HA | 10, 11 | |
| `bird` | mapping (3.6) | default: no BIRD | 09 | only when something uses `bird` |
| `firewall` | mapping (3.7) | defaults per key | 04 | |
| `monitor` | mapping (3.8) | defaults per key | 14 | |
| `logging` | mapping (R-LOG-13) | default: absent, no shipping | 14 | `ship.loki`, `journal.ram`, `storage`; the validator refuses unknown keys under it |
| `lldp` | mapping `{enabled, advertise}` (R-LINK-14) | schema 2 only; default off (no `LLDP=` line) | network.md | the default for every physical NIC; `wan`, each `lan` zone and `ha.interface` take the same mapping and override it; `advertise` is refused on the WAN |
| `performance` | mapping (3.8) | defaults per key | 03, 04 | |
| `vpn` | mapping namespace name -> namespace (3.9) | default `{}` | 08 | |
| `dns` | mapping (3.10) | defaults per key | 06 | |
| `time` | mapping | schema 2 only; `servers`: list of host names, addresses or `{host, pool, nts}` (default: a pool and `time.cloudflare.com` with NTS); no `enabled` | time.md | the time service cannot be disabled (R-TIME-1, R-TIME-2) |

### 3.2 `links[]`

**R-CFG-7** (built; goldens gateway-vlan, gateway-bond-bridge, gateway-multi-lan, gateway-dns) Each entry is a mapping whose key
set depends on `kind` (`schema.LINK_KEYS`). `kind` defaults to `ethernet` when `match` is present; without `match` it is required. Behaviour: 03 (R-LINK).

| Key | Kinds | Type | Allowed / default | Notes |
|---|---|---|---|---|
| `name` | all | string | IFNAME, not RESERVED, unique; required | the kernel name |
| `kind` | all | enum | `ethernet` `bond` `bridge` `vlan` | see above |
| `mtu` | all | integer | 68-9216; default: none (1500 is used for the parent/member comparison) | |
| `match` | ethernet | mapping (R-CFG-8) | required | |
| `mode` | bond | enum | `802.3ad` (default) `active-backup` `balance-xor` | |
| `lacp_rate` | bond | enum | `fast` `slow`; mode 802.3ad only; default none | |
| `hash` | bond | enum | `layer2` `layer2+3` `layer3+4`; not with active-backup; default none | |
| `miimon` | bond | integer | 1-60000 ms; default 100 (model) | |
| `primary` | bond | string | a member link name; active-backup only | |
| `members` | bond, bridge | non-empty list | each a link name (string) or a member mapping | a string `x` is read as `{link: x}` |
| `stp` | bridge | boolean | default false | |
| `vlan_filtering` | bridge | boolean | default false | |
| `parent` | vlan | string | a declared ethernet, bond or bridge link; required | |
| `id` | vlan | integer | 1-4094; required | |

Member mapping (`schema.MEMBER_KEYS`): exactly one of `match` (R-CFG-8) or `link` (string: a declared `ethernet` link for a bond; `ethernet` or `bond`
for a bridge). Bridge members also take `vlans` (list of integers 1-4094), `pvid` (integer 1-4094) and `untagged` (list of integers 1-4094), only with
`vlan_filtering: true`. Defaults in the model: `vlans` `[]`, `pvid` none, `untagged` `[]`.

**R-CFG-8** (built) A `match` mapping (`schema.MATCH_KEYS`) is non-empty and has `mac` (string, normalised by R-CFG-30) and/or `name` (string: the
kernel name). Used by `wan`, `lan`, `ha.interface`, ethernet links and members. When both are given, the model keeps both (`mac` and `match_name`);
03 says which one the rendered `.link` file uses.

### 3.3 `wan`

**R-CFG-9** (built; every golden) `wan` (`schema.KEYS["wan"]`):

| Key | Type | Allowed / default | Spec | Notes |
|---|---|---|---|---|
| `match` | mapping (R-CFG-8) | exactly one of `match` and `link` | 03 | |
| `link` | string | a declared link | 03 | then the interface is that link; refused with `ha.wan.shared` |
| `name` | string | IFNAME; default `wan0`; not with `link` | 03 | the name given to the matched NIC |
| `mode` | enum | `gateway` (default) `bird` | 03, 09 | `bird`: no `gateway`, routes from BIRD |
| `address` | string | CIDR4 (prefix /30 or larger) or `dhcp`; required | 03 | `dhcp` not with mode `bird` |
| `gateway` | string | IP4 in the address's network; required for mode `gateway` with a static address; not with `dhcp` or `bird` | 03 | |
| `dns` | list of IP4 | default `[]` | 05 | handed to DHCP clients of a LAN zone whose DNS is off (Kea `domain-name-servers`) |
| `secondary` | list of CIDR4 | prefix /30 or larger; default `[]` | 03, 04 | extra WAN addresses; refused with `ha.wan.shared` |
| `suppress_garp` | bool | schema 2; default false | | true: dmzd does not announce the static WAN addresses with gratuitous ARP (R-NET-15) |
| `ipv6` | mapping (R-CFG-10) | default: no IPv6 on the WAN | 07 | refused with `ha.wan.shared` |
| `dhcp_servers` | non-empty list of IP4 | only with `address: dhcp`; default `[]` (any server) | 04, 11 | pins the DHCP servers accepted |

**R-CFG-10** (built; goldens gateway-ipv6, gateway-ipv6-slaac, gateway-6in4, gateway-ha-6in4) `wan.ipv6`:

| Key | Type | Allowed / default | Notes |
|---|---|---|---|
| `mode` | enum | `slaac` `static` `tunnel`; required | `dhcpv6`, `dhcpv6-pd` are not built (17) |
| `address` | string | mode `static` only, required there: CIDR6, prefix /126 or larger, global or ULA | |
| `gateway` | string | mode `static` only, required there: IP6, link-local or inside the address's network | |
| `tunnel` | mapping (R-CFG-11) | mode `tunnel` only, required there | |

With `ha`, only mode `tunnel` is accepted (07).

**R-CFG-11** (built; goldens gateway-6in4, gateway-ha-6in4; TestRouted_RVAL445to448, TestAssign_RV615_RendersAsTheExplicitPrefix) `wan.ipv6.tunnel` (07 R-HE):

| Key | Type | Allowed / default | Notes |
|---|---|---|---|
| `enabled` | boolean | default `true` | `false`: the settings stay and are validated; no tunnel, protocol-41 rule, update timer or LAN router advertisement is rendered (R-HE-7, Q-MIG-5) |
| `type` | enum | `he` `6in4`; required | |
| `server_ipv4` | string | IP4, unicast; required | |
| `client_ipv6` | string | CIDR6, prefix /126 or larger; required | |
| `server_ipv6` | string | IP6 inside `client_ipv6`'s network, not equal to it; required | |
| `local_ipv4` | string | `auto` (default) or IP4 | under HA: `auto` or the address of `ha.vip.wan` |
| `mtu` | integer | 1280-1480; default 1480 | |
| `ttl` | integer | 1-255; default 255 | |
| `update` | mapping | required when `wan.address` is `dhcp` and `local_ipv4` is `auto` | |
| `routed` | list of NET6 | optional, non-empty; each a /64 or shorter (at least /16), global or ULA, not overlapping each other or `client_ipv6` | the site's IPv6 space the broker routes to the tunnel (a /48 and/or /64s). A LAN's `ipv6.assign` is the n-th /64 of it; with `routed` set an explicit `lan.ipv6.prefix` must lie inside one entry (R-V6-13, R-VAL-445 to R-VAL-448; Q-V6-4, Q-V6-5) |

`update`: `tunnel_id` (integer > 0 or a string of digits; required; the model keeps it as a string), `username` (non-empty string; required),
`password_file` (absolute path, a file directly in `/etc/dmz/he/`: R-SEC-41; required), `url` (string starting `https://`; default `https://ipv4.tunnelbroker.net/nic/update`).

### 3.4 `lan`

**R-CFG-12** (built, gap; earlier status: built; goldens gateway-standalone (mapping), gateway-multi-lan and gateway-dns (list)) `lan`
is either one mapping (the v1 form) or a non-empty list of the same mappings, one per **LAN zone**, in file order. The mapping form is exactly a
list of one entry with the same content: it validates and renders the same (goldens). The first entry is "the LAN" for everything that names one:
`ha.vip.lan`, `lan.mode: bird`, the DNS `via` source address (06), the error paths of 02 for a single LAN. With a list, error paths are `lan[i].<key>`
(02). Entries with `mode: bird`, or more than one entry together with `ha.enabled`, are refused (02).

**R-CFG-13** (built) A LAN entry (`schema.KEYS["lan"]`):

| Key | Type | Allowed / default | Spec | Notes |
|---|---|---|---|---|
| `match` | mapping (R-CFG-8) | exactly one of `match` and `link` | 03 | |
| `link` | string | a declared link | 03 | the interface is that link |
| `name` | string | with `match`: IFNAME, default `lan0`, the interface name (and the zone name); with `link`: the zone name, default the link's name | 03, 04 | in a list every zone name is IFNAME and not RESERVED; with the single-mapping `link` form the zone name is not checked (bug) |
| `mode` | enum | `flat` (default) `bird` | 03, 09 | `bird` only with one LAN |
| `address` | string | CIDR4, prefix /29 or larger; required | 03 | this node's own address under HA |
| `domain` | string | DOMAIN (lower case, no trailing dot); default none | 05, 06 | DHCP `domain-name`, reservation and lease names |
| `dhcp` | mapping (R-CFG-14) | defaults per key | 05 | |
| `dns` | mapping (R-CFG-15) | defaults per key | 06 | |
| `secondary` | list of CIDR4 | prefix /29 or larger; default `[]` | 03, 04 | same subnet as `address` = alias; other subnet = an extra network of the zone |
| `to_wan` | enum | `allow` `deny`; default: `firewall.lan_to_wan` | 04 | per-zone override |
| `to_local` | list of enum | `ssh` `dhcp` `dns` `icmp`; default: `firewall.lan_to_local` | 04, 05 | per-zone override; `[]` is a valid override |
| `ipv6` | mapping (R-CFG-16) | default: no IPv6 in the zone | 07 | |
| `remote_networks` | list of IPv4 networks | schema 2 only; non-empty when given; at most 256 in the document; default: none | networks behind a router on the zone, declared, never learned (R-CFG-53, R-NAT-7) |
| `ntp` | mapping | schema 2 only; `enabled` boolean, default true: the host serves NTP to the zone | time.md | R-TIME-5; off: no UDP 123 rule, no generated option 42 |

**R-CFG-14** (built) `lan.dhcp` (05):

| Key | Type | Allowed / default | Notes |
|---|---|---|---|
| `enabled` | boolean | default true | DHCP is served only if also `dhcp` is in the zone's effective `to_local` (R-CFG-44) |
| `range` | string | `"<IP4> - <IP4>"` (R-CFG-31), inside the LAN network; required when enabled | ignored by the model when `enabled` is false |
| `lease_time` | integer | seconds, at least 60; default 3600 | |
| `reservations` | list of mappings | default `[]` | keys `hostname` (HOSTNAME, optional), `mac` (required), `ip` (IP4, required), `options` (this host's own DHCP options, R-DHCP-16) |
| `options` | mapping | default: none | `dns_servers`, `tftp_server`, `boot_file`: the zone's own options 6, 66 and 67 (R-DHCP-16) |
| `ntp_servers` | list of IP4 | schema 2 only; non-empty when given; default: none | the zone's own DHCP option 42, always handed out (R-TIME-8) |
| `relay_subnets` | list of mappings | schema 2 only; non-empty when given; at most 4096 in the document; default: none | remote subnets served through a DHCP relay (R-CFG-52, R-DHCP-10) |

**R-CFG-15** (built; goldens gateway-dns, gateway-dns-site) `lan.dns` (06):

| Key | Type | Allowed / default | Notes |
|---|---|---|---|
| `enabled` | boolean | default true | the box answers DNS for the zone |
| `forwarders` | list of IP4 | default `[]` | legacy; read as the upstream when `dns.upstream` is absent (R-CFG-41) |
| `query_log` | boolean | default **false** | per-zone query log (14) |
| `query_log_retain` | string | RETAIN; default `14d` | feeds the default of `dns.log.retain` (R-CFG-34) |
| `policy` | enum | `full` (default) `local` | |
| `register_leases` | boolean | default false; needs `lan.domain` | lease names under the domain |

**R-CFG-16** (built; goldens gateway-ipv6, gateway-ipv6-slaac, gateway-ha-6in4) `lan.ipv6` (07):

| Key | Type | Allowed / default | Notes |
|---|---|---|---|
| `prefix` | string | NET6, exactly /64, global or ULA; exactly one of `prefix` or `assign` | no `prefix: auto` |
| `assign` | integer | 0-65535; needs `wan.ipv6.tunnel.routed` | instead of `prefix`: the n-th /64 of the routed space, counting from 0 over the entries in order (R-V6-13, R-VAL-446) |
| `address` | string | CIDR6, a host address inside `prefix` (prefix length must be 64); default `<prefix>::1/64` (R-CFG-36) | required with HA |
| `ra` | boolean | default true | router advertisements |
| `dns` | `auto`, `false`, or a non-empty list of IP6 | default `auto` | RDNSS; R-CFG-36 |

### 3.5 `ha`

**R-CFG-17** (built; goldens gateway-ha-vpn, gateway-bird-ha, gateway-ha-6in4, gateway-ha-shared-wan*, rig/gateway-hosta) `ha` (`schema.KEYS["ha"]`; 10).
An empty `ha: {}` or `ha.enabled` false means standalone; then only the `ha` key set itself is checked.

| Key | Type | Allowed / default | Spec | Notes |
|---|---|---|---|---|
| `enabled` | boolean (truthiness, R-CFG-4) | required when the block is non-empty | 10 | |
| `role` | enum | `primary` `secondary`; required | 10 | |
| `interface` | mapping | required | 10 | keys `match`, `link`, `name` (IFNAME, default `ha0`, not with `link`), `address` (CIDR4, prefix /30 or larger, required) |
| `peer` | string | IP4 in the HA network, not this node's; required | 10 | |
| `vip` | mapping | `lan` required | 10 | keys below; `zones` (R-CFG-54): the VIPs of the zones after the first |
| `vrid` | integer | 1-255; default 10 | 10, 11 | |
| `auth_pass_file` | string | non-empty; required; a file directly in `/etc/dmz/ha/` (R-SEC-41) | 10 | path of the VRRP password file (`/etc/dmz/ha/vrrp.secret`) |
| `preempt` | boolean | default true | 10 | |
| `wan` | mapping (R-CFG-19) | default: not shared | 11 | |
| `peer_lan` | string | IP4, the peer's own LAN address; required with `ha.wan.shared`; schema 2 also takes it on a VIP pair, where `lan.dns.advertise_peer` and `firewall.publish` require it (R-DNSN-6, R-FW-50) | 11 | |
| `witness` | string | IP4; only with `ha.wan.shared`; default none | 11 | |
| `witness_lease` | mapping `{address, port, key_file, on_unreachable, revert_after}` | schema 2 only; needs `ha.enabled`, `ha.wan.shared`; `address` an IPv4 or IPv6 unicast address, `port` 1024-65535 (default 7947), `key_file` the witness's own key in /etc/dmz/ha (default `/etc/dmz/ha/witness.key`, a common secret, R-SEC-47), `on_unreachable` `block` (default) or `revert`, `revert_after` a duration from 1m to 24h (default 10m, only with `revert`: after that long without an answer the pair takes the faulted path, cause `unreachable-timeout`); R-SW-29 (the lease witness, `dmzd-witness`; the guard does not use it yet) | 11 | |
| `takeback` | mapping (R-CFG-19) | only with `ha.wan.shared` | 11 | |
| `sync_port` | integer | 1024-65535, not 22 53 67 3780 8000; default 7307; only with `ha.wan.shared` | 11 | |
| `sync_key_file` | string | absolute path, not `auth_pass_file`; a file directly in `/etc/dmz/ha/` (R-SEC-41); only and required with `ha.wan.shared` | 11 | `/etc/dmz/ha/sync.key` |

**R-CFG-18** (built) `ha.vip` (10): `lan` (CIDR4, same network and prefix as `lan.address`, a different address; required), `wan` (CIDR4, same network
and prefix as `wan.address`; required for a `gateway`-mode WAN unless shared; refused with `wan.mode: bird` and with `ha.wan.shared`), `lan6` (CIDR6
inside `lan.ipv6.prefix`; required when the LAN has `ipv6`), `secondary` (list of CIDR4, each in a configured LAN or WAN network; default `[]`).

**R-CFG-19** (built) `ha.wan` and `ha.takeback` (11):

| Key | Type | Allowed / default | Notes |
|---|---|---|---|
| `ha.wan.shared` | boolean | default false | every other `ha.wan` key and `peer_lan` (schema 1), `witness`, `takeback`, `sync_port`, `sync_key_file` need it true |
| `ha.wan.mac` | string | unicast, not all zeros, not a NIC's MAC; default `02:dd:7a:00:<vrid>:01` (R-CFG-38) | |
| `ha.wan.underlay_name` | string | IFNAME, not `wan.name`; default `<wan.name>p` | |
| `ha.wan.underlay_address` | string | CIDR4; default none | lab/management only |
| `ha.wan.underlay_gateway` | string | IP4 inside `underlay_address`'s network; needs `underlay_address` | lab/management only |
| `ha.wan.underlay_routes` | non-empty list of NET4 | not /0; needs `underlay_gateway`; default `[]` | lab/management only |
| `ha.takeback.mode` | enum | `delay` (default) `manual` `window` | |
| `ha.takeback.delay` | integer | at least 30; default 300 | seconds |
| `ha.takeback.window` | string | `HH:MM-HH:MM` (`^([01][0-9]\|2[0-3]):([0-5][0-9])-([01][0-9]\|2[0-3]):([0-5][0-9])$`), start != end; required with and only with mode `window` | local time, may wrap midnight; quote it in YAML |
| `ha.takeback.max` | integer | at least 1; default 3 | |
| `ha.takeback.period` | integer | at least 60; default 3600 | seconds |

### 3.6 `bird`

**R-CFG-20** (built; goldens gateway-bird-ha, gateway-ha-vpn) `bird` (09): `router_id` (IP4; required), `config_file` (absolute path; required),
`local_asn` (integer 1-4294967295; required when a VPN peer has `routing: bird`; default none). The block is refused when nothing uses BIRD (`wan.mode`,
`lan.mode` or a peer `routing` of `bird`), and required (`router_id`, `config_file`) when something does.

### 3.7 `firewall`

**R-CFG-21** (built; every golden) `firewall` (04):

| Key | Type | Allowed / default | Notes |
|---|---|---|---|
| `lan_to_wan` | enum | `allow` (default) `deny` | masqueraded LAN to WAN forwarding |
| `wan_to_local` | list of enum | `icmp` `ssh`; default `[icmp]` | |
| `lan_to_local` | list of enum | `ssh` `dhcp` `dns` `icmp`; default `[ssh, dhcp, dns, icmp]` | lock-out guard in 02 |
| `local_ports` | list of mapping | default `[]`; keys `proto` (`tcp` `udp`), `port` (1-65535 or `low-high`), `from` (IPv4 networks), `zones` (LAN zone names), `comment` | R-FW-41; ports on the LAN interfaces of the box |
| `publish` | list of mapping | default `[]`; schema 2 only; keys `wan_ip` (a WAN address; under HA a shared one), `ports` (TLS ports, default `[443]`), `hosts` (non-empty list of `{name, to, to_port, acme_port, proxy_protocol}`) | R-FW-47; TLS by name to LAN servers |
| `port_forwards` | list | default `[]` | R-CFG-22 |
| `aliases` | list of mapping | default `[]`; schema 2 only; keys `name`, `type` (`host` `network` `port`), `items`, `comment` | R-FW-52 |
| `groups` | mapping | default `{}`; schema 2 only; group name to a list of 2 to 32 interface names | R-FW-53 |
| `rules` | list of mapping | default `[]`; schema 2 only; keys `id`, `interface`, `action`, `proto`, `from`, `to`, `ports`, `from_ports`, `log`, `enabled`, `comment` | R-FW-54 |
| `snat` | list | default `[]` | R-CFG-22 |
| `allow_lockout` | boolean (truthiness) | default false | |
| `zones` | list | default `[]` | R-CFG-22 |
| `inbound` | list | default `[]` | R-CFG-22; IPv6 pinholes (07) |
| `hold_ssh` | enum | `all` `lan` (default) `none` | ssh while only the hold ruleset is loaded |
| `hold_strict` | bool | `false` (default) | the hold admits ssh only from the configured LAN networks (R-FW-42; schema 2) |
| `between_zones` | enum | `deny` (default) `allow` | LAN zone pairs no `zones` rule mentions |

**R-CFG-22** (built) List items (all closed key sets):

| List | Keys | Defaults |
|---|---|---|
| `port_forwards[]` | `proto` (`tcp` `udp`, required), `port` (integer 1-65535, required), `to` (IP4 in a LAN network, required), `to_port` (integer 1-65535), `wan_ip` (IP4, a WAN address) | `to_port` = `port`; `wan_ip` none = every WAN address |
| `snat[]` | `from` (NET4, strict: host bits zero; inside a LAN network; required), `wan_ip` (IP4, a WAN address; required) | |
| `zones[]` | `from`, `to` (LAN zone names, different; required), `action` (`allow` `deny`; required) | |
| `inbound[]` | `to` (IP6 inside a LAN's `ipv6.prefix`; required), `proto` (`tcp` `udp` `icmp`; required), `ports` (port list, R-CFG-33; required with tcp/udp, refused with icmp), `from` (`wan` `any`) | `from` = `wan` |

### 3.8 `monitor`, `performance`

**R-CFG-23** (built) `monitor` (14): `nflog_group` (integer 0-65535; default 1), `detail` (boolean; default false),
`nflog_rate` (integer >= 0; default **100**; 0 or null = unlimited; packets per second on the nflog copy of drops).

**R-CFG-24** (built) `performance` (03, 04): `flowtable` (boolean; default false; refused with HA), `rule_counters`
(boolean; default **true**), `conntrack_max` (integer 1024-16777216; default 262144), `queues` (integer 1-64; default none = leave the NIC alone).

### 3.9 `vpn`

**R-CFG-25** (built; goldens gateway-ha-vpn, gateway-vpn-policy, gateway-dns-site) `vpn` maps a namespace name to a
namespace (08). The name matches `^[a-z][a-z0-9-]{0,11}$` (at most 12 characters, so the host veth `vh-<ns>` fits 15) and is not RESERVED.
Namespace keys: `transit` (NET4 /30; required unless the namespace has at least one tunnel and every tunnel has `isolate: true`), `tunnels` (list;
default `[]`). Tunnel keys:

| Key | Type | Allowed / default | Notes |
|---|---|---|---|
| `name` | string | IFNAME, not RESERVED, unique among tunnels and namespace names; required | the WireGuard interface |
| `listen_port` | integer | 1-65535, unique; required | |
| `address` | string | CIDR4, prefix /30 or larger; required | this end |
| `endpoint` | string | `host:port` (R-CFG-32); default none | shown to clients |
| `dns` | list of IP4 | default `[]` | |
| `client_isolation` | boolean | default true | |
| `isolate` | boolean | default false | own namespace `<ns>-<name>` (R-CFG-40) |
| `transit` | string | NET4 /30; required with and only with `isolate: true` | |
| `policy` | mapping (R-CFG-27) | default: the empty policy | |
| `peers` | list (R-CFG-26) | default `[]` | |

**R-CFG-26** (built) Peer keys: `name` (HOSTNAME, unique box-wide; required), `public_key` (44-character base64 that decodes to 32 bytes, unique;
required), `ip` (IP4 in the tunnel network, not the network/broadcast/gateway address; required unless the peer has `remote_prefixes` and
`routing: static`), `endpoint` (`host:port`), `remote_prefixes` (non-empty list of NET4, not /0; default `[]`), `routing` (`static` (default) `bird`;
`bird` needs `remote_prefixes`), `bgp_asn` (integer 1-4294967295; required with and only with `bird`), `bgp_source` (IP4, the host end of the
namespace's transit; only with `bird`; default R-CFG-40), `policy` (R-CFG-27; default: the tunnel's).

**R-CFG-27** (built) Policy keys: `default` (`allow` `deny`; default `deny`), `rules` (list; default `[]`), `inbound` (mapping
with `default` (`allow` `deny`; default `deny`) and `rules` (list; default `[]`)), `egress_ip` (IP4, a WAN address (a shared one under HA); needs a
`permit` to `internet` rule; default none), `internet_allow_private` (boolean; default false). Rule keys: `action` (`permit` `deny`; required), `to`
(outbound rules) or `from` (inbound rules) (required: a NET4 with host bits allowed, not /0; `lan`; a tunnel name; `internet` in `to` only), `proto`
(`tcp` `udp` `icmp`; default any), `ports` (port list, R-CFG-33; needs `tcp` or `udp`).

### 3.10 `dns`

**R-CFG-28** (built; goldens gateway-dns, gateway-dns-site; was DNS-DESIGN section 3) `dns` (06):

| Key | Type | Allowed / default | Notes |
|---|---|---|---|
| `upstream.mode` | enum | `recurse` (default) `forward` | |
| `upstream.servers` | list of IP | required with and only with `forward`; default `[]` | |
| `upstream.dnssec` | enum | `validate` (default) `off` | model: boolean `dnssec = (value == validate)` |
| `overrides.hosts[]` | mapping | keys `name` (DOMAIN after R-CFG-35; required), `address` (IP or non-empty list of IP; required), `only` (non-empty list of LAN zone names; default all) | |
| `overrides.zones[]` | mapping | keys `zone` (required), exactly one of `forward` (non-empty list of IP) and `action` (`nxdomain` `refuse` `address`); `address` (IP; with and only with `action: address`); `via` (a tunnel name; forward only); `source` (IP; only with `via`); `on_failure` (`servfail` (default) `recurse`; forward only); `only` (as for hosts) | |
| `log.retain` | string | RETAIN; default R-CFG-34 | journal retention of the query log |

## 4. The derived model

`model.resolve` runs only on a config that validates. Everything below shall be computed identically; renderers use only these values.

**R-CFG-29** (built) Interface and zone names:

| Value | Rule |
|---|---|
| WAN interface | `wan.link` if present, else `wan.name`, else `wan0` |
| LAN interface (per entry) | `link` if present, else `name`, else `lan0` |
| LAN zone name (per entry) | with `link`: `name` if present, else the link; with `match`: the interface name |
| HA interface | `ha.interface.link` if present, else `ha.interface.name`, else `ha0` |
| `via` | the link name an interface sits on (`link`), else none; then `mac` and `match_name` are empty |
| shared WAN underlay | `ha.wan.underlay_name`, else `<WAN interface>p` |
| 6in4 device | `he-<WAN interface>` (no length check: a WAN name longer than 12 characters gives an over-long device name; bug, see the report) |
| VPN namespaces | R-CFG-40 |

**R-CFG-30** (built) MAC normalisation (`norm_mac`): `str(v)`, strip surrounding whitespace, lower-case, replace every `-` with `:`, then the result
must match `^([0-9a-f]{2}:){5}[0-9a-f]{2}$`. Mixed separators are accepted (`AA-bb:CC-dd:ee:FF`). Every MAC in the model (`wan.mac`, `lan.mac`,
`ha.link.mac`, link and member MACs, reservations, the shared MAC) is the normalised form; MAC comparisons (duplicates, the shared MAC check) use it.

**R-CFG-31** (built) Address parsing (each strips surrounding whitespace of `str(v)`; Python `ipaddress` semantics, for example no leading zeros in
IPv4 octets):

| Parser | Accepts | Notes |
|---|---|---|
| CIDR4 (`parse_iface`) | `a.b.c.d/len` with host bits allowed | must contain `/`; IPv4 only |
| CIDR6 (`parse_iface6`) | IPv6 with `/len` | |
| IP4 (`parse_ip`), IP6 (`parse_ip6`), IP (`parse_addr`) | a bare address | no prefix |
| NET4 (`parse_net`) | strict network (host bits zero), or a bare address as /32 | the policy rule `to`/`from` uses non-strict: host bits are masked |
| NET6 (`parse_net6`) | strict IPv6 network | |
| range (`parse_range`) | `"<IP4> - <IP4>"`: split on every `-`, exactly two parts, each stripped, first <= last | spaces around `-` optional |

**R-CFG-32** (built) Endpoint parsing (`parse_endpoint`): split `str(v)` at the **last** `:` into host and port. Both
parts are required; the port is all digits and 1-65535; the host is an IPv4 address, or else a hostname that matches DOMAIN after lower-casing
and is not made only of digits and dots. An IPv6 endpoint (with or without brackets) is refused. The model keeps the original string.

**R-CFG-33** (built) A port list (`ports`) is a non-empty list of integers 1-65535 (not booleans) or strings `"<lo>-<hi>"` (digits, no spaces) with
1 <= lo <= hi <= 65535. The model turns it into ordered (lo, hi) pairs: an integer `p` is `(p, p)`. Text form (used by `vpn explain` and the access
row, 08): pairs joined by `,`, a pair with lo == hi as `lo`, else `lo-hi`; a rule reads `<action> <target>[ <proto>[/<ports>]]`.

**R-CFG-34** (built) Retention strings (RETAIN) are hours: `<n>d` is n x 24, `<n>h` is n. The effective query log retention is
`dns.log.retain` if set, else the largest `query_log_retain` among LAN zones with `dns.enabled` and `query_log` true, else `14d` (336 hours); it is
rendered as `MaxRetentionSec=<hours>h` (14).

**R-CFG-35** (built) DNS names in `dns.overrides` (`name`, `zone`): `str(v)`, trailing dots removed, lower-cased, then one trailing dot added
(`Nas.Example.NET.` -> `nas.example.net.`). The check against DOMAIN runs on the form without the dot. Duplicates are compared in this form.

**R-CFG-36** (built; goldens gateway-ipv6, gateway-ha-6in4) LAN values:

- `service_ip` (router and DNS server handed to clients): `ha.vip.lan`'s address on the first LAN when HA is on, else the zone's `address`.
  Only the first LAN gets the VIP.
- `networks`: the network of `address`, then the network of each `secondary` in order, without duplicates. `lan_networks` (box-wide): the zones'
  `networks` in zone order, without duplicates.
- `to_wan`: none when absent (use `firewall.lan_to_wan`), else `value == allow`. `to_local`: none when absent, else the list.
- IPv6: `address` defaults to the prefix's network address + 1 with length 64 (`2001:db8:1::/64` -> `2001:db8:1::1/64`). `dns: auto` is
  `[that address]` when `lan.dns.enabled`, else `[]`; `dns: false` is `[]`; a list is used as given. With HA and `ha.vip.lan6`: the zone's `vip` is
  that address, and every entry of `dns` equal to the node's own address is replaced by the VIP's address.
- DHCP: `range` is parsed only when `enabled`; reservation MACs normalised.

**R-CFG-37** (built) WAN values: `dhcp` = (`address == "dhcp"`), then `addr` is none; `wan_addresses` = the primary address (if static) then every
`secondary` address, in order; NAT source (`nat_source`) = the address of `ha.vip.wan` under HA, else none (plain masquerade). 6in4 `local`: none
for `auto`, except under HA with `ha.vip.wan`, where `auto` becomes the address of `ha.vip.wan`. `ipv6_on` (box-wide) = the WAN or any LAN has `ipv6`.

**R-CFG-38** (built) Shared WAN defaults (`SharedWan`): `mac` = `ha.wan.mac` normalised, else
`02:dd:7a:00:<vrid>:01` with vrid as two lower-case hex digits (`vrid` 10 -> `02:dd:7a:00:0a:01`, 255 -> `02:dd:7a:00:ff:01`); `underlay` R-CFG-29;
`takeback_mode` `delay`, `takeback_delay` 300, `takeback_window` none, `takeback_max` 3, `takeback_period` 3600, `sync_port` 7307; `witness`,
`underlay_addr`, `underlay_gateway` none; `underlay_routes` `[]`. Without `ha.wan.shared: true` there is no `SharedWan`.

**R-CFG-39** (built) HA values: `vrid` 10, `preempt` true, `vip_secondary` `[]`, `vip_wan` none when absent; the model exists only when
`ha.enabled` is truthy.

**R-CFG-40** (built) VPN namespaces, in this order: for each `vpn` key in file order, for each of its
tunnels in order: an isolated tunnel creates the namespace `<ns>-<tunnel>` (with the tunnel's own `transit`) at that position; the first
non-isolated tunnel creates the namespace `<ns>` (with the group's `transit`) at that position, and later non-isolated tunnels join it. A group
with no tunnels creates `<ns>` after its (empty) loop. A group whose tunnels are all isolated creates no `<ns>` namespace, even when `transit` is
given (it is still claimed for the overlap check, 02). The derived name `<ns>-<tunnel>` shall match the namespace rule (`^[a-z][a-z0-9-]{0,11}$`,
not RESERVED, not taken): a 12-character limit on the combination. Per namespace: `host_ip` = the transit's first host (`.1` of the /30), `ns_ip` =
the second (`.2`), host veth `vh-<ns>`, namespace end `host0`, unit `dmz-vpn@<ns>.service`; per tunnel: key directory `/etc/dmz/wg/<tunnel>`,
`group` = the `vpn` key, `policy` = its policy or the empty policy (`default deny`, no rules, inbound `deny`, no rules). Per peer: `policy` none
when absent, and the effective policy is the peer's, else the tunnel's (no merging); `bgp_source` defaults to the `host_ip` of the tunnel's
namespace (the isolated one for an isolated tunnel); `networks` = `<ip>/32` (if `ip`) then the `remote_prefixes`. Policy rules resolve their target
as `lan`, `internet`, a tunnel name (when it is one) or a network. `internet` excludes `PRIVATE_NETS` unless `internet_allow_private` (08).

**R-CFG-41** (built) DNS values: `mode`, `servers` from `dns.upstream`; when the `dns` mapping has no `upstream` key at all, the
first LAN zone (in order) with `dns.enabled` and a non-empty `forwarders` list sets `servers` to those forwarders and `mode` to `forward`. Host and
zone names per R-CFG-35; a host `address` scalar becomes a one-entry list; `on_failure` `servfail`; `source` none (06: the node's first LAN
address is used).

**R-CFG-42** (built) Link values: `kind` per R-CFG-7; bond `mode` `802.3ad`, `miimon` 100; bridge `stp`, `vlan_filtering` false; a member string is
`{link: <string>}`; VLAN `vid` = `id`.

**R-CFG-43** (built) Monitor and performance values: `nflog_group` 1, `monitor_detail` false, `nflog_rate` 100 (an explicit `0` or null renders no
`limit rate`); `flowtable` false, `rule_counters` true, `conntrack_max` 262144, `queues` none, `nic` none (R-NET-16).

**R-CFG-44** (built) The DHCP zones (`dhcp_lans`) are the zones with `dhcp.enabled` and `dhcp` in their effective
service list (`to_local` if set, else `firewall.lan_to_local` with its default).

**R-CFG-45** (built) Firewall values: `lan_to_wan` = (`value == allow`), `wan_to_local` default `[icmp]`, `lan_to_local` default
`[ssh, dhcp, dns, icmp]`, `allow_lockout` false, `hold_ssh` `lan`, `between_zones` `deny`, port forward `to_port` = `port`, pinhole `from` `wan`,
SNAT `from` as a strict NET4.

**R-CFG-46** (built) [gateway.schema.json](../../reference/gateway.schema.json) (JSON Schema 2020-12) is part of this contract for key
sets, types, enums, simple ranges, patterns and defaults. It is stricter than the config reader in one point only: null (R-CFG-3; non-string scalars
are refused by both since report-01, R-CFG-4). `TestExamplesValidate_RCFG46` and `TestSchemaRefuses_RCFG46` (`internal/config`) check that every example validates under the schema and that structural negatives fail under it; the validator's key sets (R-VAL-6) are checked against the examples by TestExamplesValid_RVAL1.

## 5. Constants

| Name | Value | Where |
|---|---|---|
| config path | `/etc/dmz/gateway.yml` (`DMZ_CONFIG`, `DMZ_ROOT`) | paths.py |
| default interface names | `wan0`, `lan0`, `ha0` | model |
| `DEFAULT_MTU` | 1500 (link MTU comparisons) | schema |
| `SYNC_PORT_DEFAULT` / taken | 7307 / 22, 53, 67, 3780, 8000 | schema |
| default shared MAC | `02:dd:7a:00:<vrid:02x>:01` | model |
| default 6in4 MTU / TTL / update URL | 1480 / 255 / `https://ipv4.tunnelbroker.net/nic/update` | model |
| `PRIVATE_NETS` | 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 127.0.0.0/8 | model (08) |
| WireGuard key directory | `/etc/dmz/wg/<tunnel>` | model, paths.py |
| prefix limits | WAN, HA, tunnel address /30 or larger; LAN /29 or larger; WAN secondary /30; LAN secondary /29; transit exactly /30 | schema |

## Deviations from earlier documents

- SPEC.md section 3 line 123 says `wan.dns` are "upstream resolvers for Knot". The resolver never uses them: the upstream is `dns.upstream` (or the
  legacy `lan.dns.forwarders`, R-CFG-41); `wan.dns` is only the DHCP DNS option of a zone whose DNS is off (R-CFG-9).
- SPEC.md section 3 line 144: `lan.dns.forwarders` "empty = full recursion; else forward to these IPs". Now: read only when `dns:` has no `upstream`
  key, and only from the first DNS-enabled zone with forwarders (R-CFG-41).
- SPEC.md section 3.2 line 220 shows `dns: { query_log: true, query_log_retain: 14d }   # defaults`. The default of `query_log` is **false**
  (model.py:774, SR-019); `14d` is right.
- SPEC.md section 3.2 line 226: `nflog_rate` "default unlimited". The default is **100** packets/s (model.py:452, 699); 0 or null is unlimited.
- SPEC.md section 3 line 108: "Unknown keys are an error." True, but some key sets are checked only in some states (R-CFG-5 table).
- SPEC.md section 3.1 rule 7: "`ha.enabled: true` requires `ha.interface`, `peer`, `vip.lan`, and `vip.wan`". Also `role` and `auth_pass_file`;
  `vip.wan` is refused with `ha.wan.shared` and with `wan.mode: bird`. `ha.enabled` is read as truthiness, not as a strict boolean (R-CFG-4).
- SPEC.md section 9.2 (lines 786-797, `wan_policy` line 792): `wan:` accepts a list, entries have `weight`/`priority`, `wan_policy`. Not accepted (17); `wan` is one mapping.
  The default zone names "`wan0`, `lan0`, ..." apply per entry: two `match` LAN entries without `name` both default to `lan0` and collide.
- SPEC.md section 9.3 (line 843) shows `lan.ipv6: { prefix: auto, ra: true, dhcpv6: false, dns: auto }`; `prefix: auto` and `dhcpv6` are not
  accepted; `prefix` is an explicit /64, or `assign` names a slot of `routed` (Q-V6-5: `assign` replaces `auto`).
- SPEC.md section 9.4 (lines 926-929): `routed:` under `wan.ipv6.tunnel` is built (Q-V6-4, R-V6-13). R-4.7 "`password_file` exists with mode 0600" is not a
  schema check (the role checks files, 12).
- SPEC.md section 9.9.1: matches the code, except that the `ha.wan` and `ha.takeback` key sets are checked only with `ha.enabled` (and, for
  `takeback`, `ha.wan.shared`) true.
- SPEC.md section 4.9 (line 445): the isolated namespace is "`s2s-<name>`" for the default group: generally `<group>-<tunnel>`, limited to 12
  characters in total (R-CFG-40).
- DNS-DESIGN.md section 3 (line 93): "`via` names a tunnel that exists and is not isolated". The code checks only that the tunnel exists
  (schema.py check_dns, `via`); see 06.
- DNS-DESIGN.md section 12: "`dns.log.retain` (default: the longest `query_log_retain` of a zone that logs, else 14 d)": a zone counts only when its
  `dns.enabled` is also true (R-CFG-34).

**R-CFG-47** (built; TestParse_RCFG47_AliasBombIsRefusedUnderTheBudget; S-5) **A document has a node budget.** Loading shall count every node the constructor visits, an aliased or merged node once per use, and refuse the document past 100 000 nodes with `line L, column C: document too large after expanding aliases and merges (more than 100000 nodes)`, so that an alias bomb costs neither time nor memory. (Q-CFG-7 = A refuses aliases first, R-CFG-48; the budget stays as a second guard for the constructor.)

**R-CFG-48** (built; TestParse_RCFG48_AnchorsAliasesAndMergesAreRefused, golden_errors `yaml-alias`; Q-CFG-7, S-5) **No anchors, aliases or merge keys.** Loading shall refuse the first anchor (`&name`), alias (`*name`) or `<<` merge key in document order with `line L, column C: YAML anchors, aliases and merge keys are not allowed; write the value where it applies (anchor &name)` (or `merge key <<`), before any value is built, so that every value is written where it applies and an alias bomb never expands. A quoted `"<<"` key or a `&` inside a scalar is not one. The golden_errors case `yaml-alias` (owner, 2026-11-13: "4. ok, let's do it") holds the text; a document the loader refuses has the loader's line as its one error (`internal/golden/wire_test.go`), and `GOLDEN_UPDATE_ERRORS=1 go test -run TestGoldenErrors ./internal/golden/` writes the `.errors` of a case that has none.

**R-CFG-50** (built; TestSchemaV2_RCFG50_WanShaping, TestSchemaFragment_RCFG50, TestDecode_RNET12_DefaultsAndArgs; Q-NET-5) **`wan.shaping` (schema 2).** `wan.shaping: {down, up, overhead, nat, ack_filter}` enables CAKE shaping of the WAN (R-NET-12); absent means no shaping, and nothing about shaping is rendered. `down` and `up` are rates with units (`450mbit`), a little under the real line rates; `overhead` defaults to `ethernet`; `nat` defaults to true (per-host fairness behind NAT); `ack_filter` defaults to false and applies to the upstream only. There is no `percent` key: the config holds the final numbers (Q-NET-5). The JSON Schema of the keys is in `internal/config/schema_v2.json` (generated with the other schema 2 keys by `go test ./internal/sysctl -run Generated -update`); the v1 reference schema is the owner's and does not know them. The model carries it as `Wan.Shaping`.

**R-CFG-49** (built; TestGoldenErrorsSchema_RCFG49; A-5) **Every golden_errors case also runs through `reference/gateway.schema.json`.** The validator is the contract; the schema is a second, independent statement of the structural part of it, and the two shall not drift. Each case is loaded and validated as before and then converted to JSON and checked against the schema. A case the validator accepts shall pass the schema. A case both refuse shall be refused at related places (the same path, or one inside the other; a list entry compares as `[]`, since the validator names a tunnel or a peer by name and the schema by index). A case only the validator refuses is listed in `schemaAllow` (`internal/validate/schema_diff_test.go`) with one of four reasons, and a new case that is not listed, or a listed case the schema now refuses, fails the test. What the schema cannot say, and so what the list holds today (35 of 113 loadable cases; `yaml-alias` is refused by the loader before either):
- *cross-field*: a rule that compares two values or a value with the computed state of the document (subnet and range containment, overlap, duplicate names or MACs, link membership, `ha.vip.*` against the WAN and LAN addresses, a forward `wan_ip` that is not a configured address, `flowtable` with `ha`);
- *value format*: an address, prefix or range is a string for the schema; the validator parses it (R-VAL-5, Python `ipaddress`: host bits, `expected address with prefix`), and no pattern says that;
- *conditional*: required or allowed by a sibling's value (`ha.vip.wan` with `wan.mode: bird`, `wan.ipv6.address` for mode `static`, `lacp_rate` with `802.3ad`, `ha.wan.shared` with `wan.address: dhcp`), which `if`/`then` could say and the reference schema does not;
- *schema version*: a v1 document that enables HA (`ha-schema1`, Q-HA-23) is valid for the schema, which describes the structure of both.

The schema 2 keys (sections `admin`, `ipv6_pd`, `sysctl`, `routes`, `routing`, `ha.link`, `ha.peer_key`, `ha.witness_lease`, the NAT and DNS additions) are outside the reference schema; the sysctl and HA-link fragments live in `internal/config/schema_v2.json` (generated from the catalogue, `internal/sysctl`) and the rest has no schema; no golden_errors case uses them. The schema is stricter than the reader about null (R-CFG-46), which no golden_errors case exercises.

**R-CFG-51** (built; FuzzValidateImpliesSchema_RCFG51; A-5) **A differential fuzz: validate accepts, so the schema accepts.** For a document in the reference schema's scope (schema 1, no null anywhere, every top-level key one the schema knows, JSON-expressible), `validate.Validate` returning no error shall imply that `reference/gateway.schema.json` accepts it; the converse is false by R-CFG-49. The checker is `github.com/santhosh-tekuri/jsonschema/v6`, already a dependency (docs/dev/DEPS.md); Python `jsonschema` is not used. The seeds are every example and golden_errors case, so plain `go test` runs them; `go test ./internal/validate -run '^$' -fuzz FuzzValidateImpliesSchema_RCFG50 -fuzztime 1m` explores. A failure is a validator laxer than the schema (a defect in dmzd, or a schema too strict) and gets a bug report. Two minutes of byte-level fuzzing (about 1M executions, 2026-11-13) found none; byte mutation seldom produces a document that validate accepts, so the seed corpus carries most of the coverage.

**R-CFG-52** (built; TestRelay_RVAL442_Section, TestRelay_RDHCP10_KeaSubnets, TestRelay_RDHCP10_Golden; Q-DHCP-2, Q-DHCP-5) `lan[].dhcp.relay_subnets` (schema 2 only) is a non-empty list of mappings, one per remote subnet whose clients reach Kea through a DHCP relay on the zone's network. Keys: `subnet` (required: a canonical IPv4 network, /8 to /30), `range` (required: `"<IP4> - <IP4>"` inside the subnet, R-CFG-31), `via` (required: the relay's address on the zone's network, the next hop of the route back, R-DHCP-11), `gateway` (IP4 inside the subnet and outside the range; the router handed to the clients, option 3; default: the subnet's first address, so a relay at `x.x.x.1` is the default), `options` (mapping: `dns_servers` and `ntp_servers`, non-empty lists of IP4, `domain`, a name, `tftp_server` and `boot_file` (R-DHCP-16); each replaces the zone's own value of option 6, 42, 15, 66 and 67 for this subnet). There is no `lease_time`, no `reservations` key and no per-subnet `enabled`: a relay subnet has its zone's lease time, its reservations are entries of the zone's `dhcp.reservations` whose address is inside it (R-DHCP-13, Q-DHCP-5), and it is served exactly when its zone is (R-DHCP-1). The whole key is documented in `internal/config/schema_v2.json` (generated, R-CFG-49).

**R-CFG-53** (built; TestRemoteNetworks_RVAL443_Section, TestRemoteNetworks_RNAT7_TheClientsBehindARouterAreTranslatedAndServed, TestRemoteEnvelope_QRTG9_CarvedClientNetsAndTheWideImport; Q-FW-13, Q-RTG-9) `lan[].remote_networks` (schema 2 only) is a non-empty list of canonical IPv4 networks (R-VAL-443): the networks behind a router on the zone, declared and never learned. They are client networks of the zone (R-NAT-7): translated to the WAN, served by the resolver and the time service, legal sources on the zone, and named by a port forward or a SNAT. A remote network may be an envelope over the box's own networks (Q-RTG-9, R-VAL-443): the zone's client networks are then the envelope with every LAN zone's network, the WAN's networks, the HA link's network and the other zones' routes, relay subnets and remote networks carved out, as the fewest disjoint prefixes (`model.ClientNets`); the BGP import keeps the envelope as written, behind the guards that refuse the box's own networks (R-RTG-12, R-RTG-15).

**R-CFG-54** (built; TestHAZones_RCFG54_ParsedIntoTheModel; Q-HA-30) `ha.vip.zones` (schema 2): a mapping from the name of a LAN zone after the first to a non-empty list of CIDR4, each the VIP of that zone's network (R-VAL-444). Model: `ha.vip_zones`, zone name to the list of interfaces (address and network), in the order written. Absent: `{}`.


**R-CFG-58** (built; TestPath_RCFG58_IsDmzdYmlWhenNodeYmlExists, TestSplit_RCFG58_EachKeyGoesToItsFileWithItsComments, TestSplit_RCFG58_QCFG17_LinksGoToNodeYml, TestMerge_RCFG58_QCFG17_LegacyLinksInDmzdYml; Q-CFG-11, Q-CFG-17, owner 2026-12-03, 2026-12-05 and 2026-12-23) **Two files.** A box's configuration is `/etc/dmz/node.yml` (what is true of this node only: the top-level keys `hostname`, `prompt`, `links` (R-LINK, [Q-CFG-17](../decision/Q-CFG-17.md)), `wan`, `uplinks` (R-MWAN-1), `interfaces` (R-NET-17), `lan` and `ha`) and `/etc/dmz/dmzd.yml` (everything else: `firewall`, `vpn`, `dns`, `monitor`, `performance`, `time`, `api`, `ipsec`, `routing` and the rest, the same text on both nodes of a pair). Both carry `schema_version: 2`; a document that has a key the other file owns is refused (`node.yml has the key firewall: it belongs in dmzd.yml`), and a key in both files is refused. **`links` written before 2.5.31 (Q-CFG-17):** a `links` in dmzd.yml is still read while node.yml has none, with the warning `dmzd.yml has the key links: it belongs in node.yml since 2.5.31 (Q-CFG-17); the next write of the configuration moves it`; in both files it is refused like any other key. The next write of the configuration of any kind (R-CFG-60) writes it to node.yml and leaves it out of dmzd.yml. The split layout is in force when `node.yml` exists. `config.Path` is then `/etc/dmz/dmzd.yml` (else the legacy `/etc/dmz/gateway.yml`), so every tool that is given the configuration path is given the main file. Gap: `ha convert`, `ha peer setup` and `bootstrap` do not yet pass the node permission; each zone's `dhcp` lives in `dmzd.yml` (R-CFG-62), the HA timing in `ha_timing` (R-CFG-63) and the pair's shared HA keys in `ha_shared` (R-CFG-66); the other per-zone keys that are shared in a pair (`domain`, `dns`, `to_local`, `to_wan`, `ipv6.ra`) stay inside `lan` in `node.yml` (Q-CFG-12, option C).

**R-CFG-59** (built; TestMerge_RCFG59_RefusesTheWrongFileAndDuplicates, TestRoundTrip_RCFG59_SplitThenMergeIsTheSameDocument, TestReadFile_RCFG59_MergesWhenTheSplitLayoutIsInForce, TestReadFile_QCFG13_GatewayYmlBesideNodeYml, TestCheckZones_QCFG13_LegacyRow; Q-CFG-11, Q-CFG-13) **Reading.** Reading the configuration through `config.ReadFile(path)` (the daemon, `dmzctl` and every tool) returns, when `path` is a `dmzd.yml` with a `node.yml` beside it, one document: `schema_version`, then `node.yml`'s keys, then `dmzd.yml`'s, any other path (a legacy `gateway.yml`, an explicit `-c FILE` that is not named `dmzd.yml`) is read as one file, as before. A `gateway.yml` is still read for one more release. With the split layout in force a `gateway.yml` beside `node.yml` is never read (Q-CFG-13, option C): while it is newer than `node.yml` (an edit made after the split) reading the configuration fails with a message that names both files and the way out, so every apply refuses and the doctor shows the defect `config.legacy`; while it is older (a leftover) the split files are read and `dmzctl apply` and the doctor warn (`config.legacy`).

**R-CFG-60** (built; TestWriteFile_RCFG60_NodeYmlOnlyWhenTheCallerMay, TestWriteFile_RCFG60_QCFG17_TheNextWriteMovesLegacyLinks, TestWriteFile_RCFG60_QCFG17_AChangedLegacyLinksNeedsThePermission, TestAddRm_RCFG60_SplitBoxWritesNodeYml, TestApply_RCFG60_NodeWritableOnlyFromRootOnTheBox, TestTrustScopeHeader_RCFG60_LocalRootOnlyWithoutTheProxyHeader; Q-CFG-11, Q-CFG-14 A, owner 2026-12-05: "node.yml can be written as soon as we have takeover event"; "automatic with a backup") **Writing.** `config.WriteFile(path, data, mode)` writes a whole document back to the files that own its keys: `dmzd.yml` always (a temporary file and a rename), `node.yml` only when its part changed and only when the caller says the node file may change (a change confined to the zone's settings of a `lan` entry (R-CFG-67: `dhcp`, `domain`, `dns`, `to_local`, `to_wan`, `ntp`, `remote_networks`, `mode` and `ipv6.ra`), rewrites it without that permission, and so does the move of a `links` that dmzd.yml still carried (Q-CFG-17), when the links themselves do not change) (`config.NodeWritable`: the takeover and `setup`, `dmzctl edit node`, `ha add` (and its peer setup), `dmzctl restore`, and `dmzctl addr add|rm`; `ha convert` writes two new whole documents beside the configuration and leaves the live files alone, and `dmzctl upgrade` changes one line of the file it is given, so neither writes node.yml (Q-CFG-14, owner 2026-12-06: "option a"): through the daemon its apply request carries `node_writable`, accepted only from root on the box over the unix socket without the SSH proxy's scope header, or from the webbs unit's provisioning token on 127.0.0.1:8443 (R-SEC-48, Q-WEB-11), and node.yml is written at the confirm with the rest, so a rolled-back address change leaves it as it was; from anywhere else `node_writable` is refused with 403); an apply, a sync and an edit of `dmzd.yml` never rewrite `node.yml`. An interrupted write therefore leaves either the old or the new file, and never loses the interface identities with a rewrite of the shared part. From the network (a web user, a token, the SSH proxy) the keys of R-API-28 with their scope may also be written (owner, 2026-12-15, Q-WEB-16): the hostname with `apply`, the WAN and the VIPs with `admin`.

**R-CFG-61** (built; TestApply_RCFG61_TheFirstApplySplitsAOneFileBox, TestService_RCFG59_FollowsTheSplitMadeWhileRunning, TestSplit_RCFG61_SplitsKeepsABackupAndTheMergeIsTheOriginal, TestSplit_RCFG61_DryRunAndRefusalsChangeNothing, TestUpgrade_RCFG61_SplitsAndChecksTheMerge; Q-CFG-11, owner 2026-12-05) **`dmzctl upgrade` splits.** `dmzctl migrate split` (`migrate upgrade` raises schema 1 to 2) on a box with a `gateway.yml` and no `node.yml` writes `node.yml` and `dmzd.yml` from it (comments kept, each top-level key to its file), keeps the old file as `gateway.yml.bak-<date>` after a restore point (R-CLI-55), checks that the merged result equals the original document, and removes the live `gateway.yml` only after both new files have been written and validated; `--dry-run` prints the two files and changes nothing. The next `dmzctl apply` after an upgrade of the package on a box that still has only `gateway.yml` does this by itself (once, with the backup) and says so; a running daemon started without `--config` reads the split files from the next request on, without a restart (TestService_RCFG59_FollowsTheSplitMadeWhileRunning, report-117). A failed step leaves `gateway.yml` as it was.

**R-CFG-62** (built; rig I4.dhcp-shared (tests/rig/suite_i.py, a pair with the two files); TestSplit_RCFG62_DhcpGoesToZonesInDmzdYml, TestRoundTrip_RCFG62_SplitThenMergeKeepsDhcpInItsZone, TestMerge_RCFG62_ZonesRules, TestWriteFile_RCFG62_MovesTheNodeCopyWithoutTheNodePermission, TestCheckZones_RCFG62_DhcpInBothFilesIsAWarning, TestPush_RCFG62_ZoneDhcpTravelsBetweenSplitNodes; Q-CFG-12, owner 2026-12-05) **DHCP is shared.** Every zone's whole `dhcp` (pools, reservations, options, relay) lives in `dmzd.yml` under the top-level `zones:` mapping, keyed by the zone name (the `lan` entry's `name`, else its `link`, else `lan0`): `zones: {lan: {dhcp: {...}}}`. A `zones` entry holds the zone's settings, `dhcp` among them (R-CFG-67, Q-CFG-20, which widened this from `dhcp` alone). The merge (R-CFG-59) puts each entry's `dhcp` into its `lan` entry, so the merged document and everything after it are unchanged; the split (R-CFG-58, R-CFG-61) moves each `lan[].dhcp` there, comments kept. A `dhcp` still inside `node.yml`'s `lan` is read as before when `dmzd.yml` has none for that zone; when both have one, `dmzd.yml`'s is used and a warning names the zone and both files (`dmzctl apply` on stderr, the doctor's `config.zones` row). The next write of the configuration (`dmzctl edit`, the API and webbs, the pair sync, a restore) moves a `node.yml` copy to `dmzd.yml` without the node permission; a plain `dmzctl apply` writes neither file.

**R-CFG-63** (built, gap; TestSplit_RCFG63_TimingGoesToHATiming, TestMerge_RCFG63_HATimingRules, TestWriteFile_RCFG63_MovesTheNodeCopyWithoutTheNodePermission, TestCheckZones_RCFG63_HATimingInBothFilesIsAWarning, TestSnippets_RCFG63_HATimingValidates; [Q-CFG-15](../decision/Q-CFG-15.md), owner 2026-12-06: "A: ha_timing: (Recommended)", and "HA timing entries belong in dmzd.yaml, but we should not supply them. Put an example in snippets if people really want to tinker with them.") **HA timing is shared.** The pair's HA timing values live in `dmzd.yml` under the top-level `ha_timing:` mapping: `ha_timing.damping` (the whole of `ha.damping`, R-HA-25) and `ha_timing.takeback.delay` and `.period` (R-SW-21, R-SW-22). Another key is refused (`ha_timing.advert: only damping and takeback (delay, period) belong in ha_timing`; `ha_timing.takeback.mode: only delay and period belong in dmzd.yml`), as is an `ha_timing` when `node.yml` has no `ha`, and a file that has `ha_timing` (or `zones`, or any key) twice. The merge (R-CFG-59) puts the values into `ha`, so the merged document and everything after it are unchanged; the split moves them there, comments kept, and leaves the rest of `ha` (with `takeback.mode` and `.max`) in `node.yml`. dmzd writes no `ha_timing` by default; [docs/snippets/ha-timing.yml](../snippets/ha-timing.yml) shows every value with its default. A value still under `ha` in `node.yml` is read as before; when both files have one, `dmzd.yml`'s is used and a warning names it and both files (`dmzctl apply` on stderr, the doctor's `config.ha_timing` row). The next write moves a `node.yml` copy to `dmzd.yml` without the node permission (a change confined to the timing values is a shared change); a plain `dmzctl apply` writes neither file. **Gap:** the pair sync (R-HA-9 sections, Q-HA-11 zones) does not carry `ha_timing`: each node's is its own until the sync learns it.

**R-CFG-66** (built; TestSplit_RCFG66_SharedHAGoesToHAShared, TestMerge_RCFG66_HASharedRules, TestWriteFile_RCFG66_MovesTheNodeCopyWithoutTheNodePermission, TestResplit_RCFG66_MovesTheSharedHAPartOnASplitBox, TestCheckZones_RCFG66_HASharedInBothFilesIsAWarning, TestNodeChanges_RAPI28_KeysAndTheirScope, TestSnippets_RCFG63_AllValidate; [Q-CFG-18](../decision/Q-CFG-18.md), owner 2026-12-30: "Links, node-specific addresses, etc belongs in node.yml." and "yes, and if you have the answers you need, build.") **The pair's shared HA keys are shared.** `ha.vip` (whole: `wan`, `lan`, `lan6`, `secondary`, `zones`), `ha.vrid`, `ha.auth_pass_file`, `ha.sync_key_file` and `ha.sync_port` live in `dmzd.yml` under the top-level `ha_shared:` mapping, the same text on both nodes; `node.yml`'s `ha` keeps the node's own side (`enabled`, `role`, `interface`, `peer` and every other key). Another key under `ha_shared` is refused (`ha_shared.peer: only vip, vrid, auth_pass_file, sync_key_file and sync_port belong in ha_shared`), as is an `ha_shared` when `node.yml` has no `ha` (the message names `dmzctl links role LINK ha`), `ha_shared` in `node.yml`, and `ha_shared` twice. The merge (R-CFG-59) puts the keys into `ha`, so the merged document, validation and every rendered file are unchanged; the split moves them there, comments kept. A key still under `ha` in `node.yml` is read as before; when both files have one, `dmzd.yml`'s is used with a warning naming it and both files (the doctor's `config.ha_shared` row). The next write moves a `node.yml` copy without the node permission (a shared change); on a box already split, `dmzctl migrate split` splits node.yml and dmzd.yml again (the merged document checked unchanged, both old files kept as `FILE.bak-DATE`, a second run moves nothing, a `links:` in dmzd.yml refused: `dmzctl links legacy` first, R-CLI-123). A VIP change is no node key for the API (R-API-28); R-API-30 still applies it on both nodes, comparing the merged documents' `ha.vip`. **Gap:** the pair sync does not carry `ha_shared` yet (as `ha_timing`).

**R-CFG-67** (built, gap; TestSplit_RCFG62_DhcpGoesToZonesInDmzdYml, TestMerge_RCFG62_ZonesRules, TestWriteFile_RCFG60_NodeYmlOnlyWhenTheCallerMay, TestResplit_RCFG66_MovesTheSharedHAPartOnASplitBox, TestHome_RAPI26_SectionsEditedInPlace, TestPush_RCFG62_ZoneDhcpTravelsBetweenSplitNodes, TestSnippets_RCFG63_AllValidate; [Q-CFG-20](../decision/Q-CFG-20.md), owner 2026-12-30: "1. Option A from cliff's proposal sounds good.  I think that I agree with all of your other concerns.") **The zone is defined in dmzd.yml; node.yml attaches to it.** `dmzd.yml`'s `zones.<zone>` holds the zone's settings: `domain`, `dns`, `to_local`, `to_wan`, `ntp`, `remote_networks`, `mode`, `ipv6.ra` and `dhcp` (R-CFG-62). `node.yml`'s `lan` entry of the same name (its `name`, else its `link`, else `lan0`, as R-CFG-62) is this node's attachment: `match`, `link`, `name`, `address`, `network`, `secondary`, `lldp` and the rest of `ipv6` (`address`, `prefix`, `dns`). Another key in a zone is refused (`zones.lan.address: not a zone setting`; `zones.lan.ipv6.address: only ra belongs to the zone`). The merge (R-CFG-59) puts each zone's settings into its `lan` entry (`ipv6.ra` into its `ipv6`), so the merged document, validation and every rendered file are unchanged; the split moves them there, comments kept. A zone that no `lan` entry attaches is refused on a node with `ha.enabled` (both nodes of a pair serve every zone: `zone guest is defined in zones but this node has no lan entry named guest`) and on a single box is a warning, its settings unused (the page may define a zone before binding it). A setting still in `node.yml`'s `lan` is read as before; in both files `dmzd.yml`'s is used with a warning naming the zone, the key and both files (the doctor's `config.zones` row). The next write moves a `node.yml` copy without the node permission; on a split box `dmzctl migrate split` moves them (R-CFG-66), and keeps the comment lines that open each file. **Gap:** the pair's zone sync (Q-HA-11, internal/api `ZoneKeys`) still compares `dhcp`, `domain`, `dns`, `to_local`, `to_wan` and `ipv6.ra` only; `ntp`, `remote_networks` and `mode` are not synced yet; a zone named apart from its attachment (`zone: NAME` in a `lan` entry) and `dmzctl links role LINK zone NAME` are not built.

**R-CFG-68** (built; TestSchemaVersion_RVAL436, TestCheckAdmin, TestUpgradeBox_RMIG28_TheStepsInOrder, TestFastTakeover_RCLI101_WritesTheTwoFiles, TestMerge_RCFG68_TwoSchemasFromTwoOnAreReadAtTheLower, TestLinks_RCFG68_NodeYmlFollowsThePairsSchema, TestPush_RCFG68_ASchemaSkewPausesTheSync, TestReceiver_RCFG68_RefusesASenderOnAnotherSchema; [Q-CFG-19](../decision/Q-CFG-19.md), owner 2026-12-30: "We have a master schema verison '2', we could serialize that into a general schema versioning." and "yes, ...") **`schema_version` is a running serial of the layout.** 1 is the one-file `gateway.yml`, 2 the two files (R-CFG-58), 3 the layout of Q-CFG-18 and Q-CFG-20 (the pair's shared HA keys in `ha_shared`, R-CFG-66; the zones defined in `dmzd.yml`, R-CFG-67; `links` in `node.yml`, Q-CFG-17). `config.SchemaLatest` is the newest this dmzd reads; a later layout change takes the next number with a migration step (R-MIG-28). Every schema from 2 on has the schema 2 features (the validator's `isV2`, the model's `V2`). A number newer than `SchemaLatest` is refused before anything is read or applied: `schema_version: 4 is the schema of a newer dmzd; this one reads up to 3: upgrade dmzd`; any other non-number is `must be 1, 2 or 3`. A file at an older schema is read as before, its keys wherever they are (R-CFG-62, R-CFG-63, R-CFG-66, R-CFG-67), and the doctor warns (`config.upgrade`). The two files carry the same number; two numbers from 2 on (a migration not run yet, a `dmzd.yml` copied from a node at the other number) are read at the lower one with a warning naming `dmzctl migrate upgrade` (the doctor's `config.upgrade`), and 1 against a later number is refused. `dmzctl links role` starts a new `node.yml` at `dmzd.yml`'s number, else the newest, and raises a `node.yml` at 2 or later to a later `dmzd.yml`'s. `config.WritePair` (the takeover, `host adopt --write`) writes a whole document of schema 2 or later at `SchemaLatest`, since its split is the newest layout; an edit (`config.WriteFile`) keeps the number it found. A setup that raises a file to schema 2 leaves a later number alone. **The pair (Q-CFG-19 point 4).** Two nodes whose configurations are at different numbers do not sync: the push and the receiver refuse with "schema skew: ..." naming the node to migrate, the status shows both numbers, AL-HA-16 (subject `schema`) is raised and the drift alarm held back, until both are the same; a rolling upgrade (the standby first, then the active node, each migrated by its package) pauses the sync between the two upgrades only. The contract is in docs/contracts/peer-sync.md (Versioning).


**R-CFG-64** (built, gap; TestHostname_RCFG64_FilesAndHandler, TestHostname_RCFG64_HandlerSetsTheName, TestHostname_RCFG64_ReviewSaysTheNewName, TestHosts_RCFG64_KeepsTheAdminsEntries, TestHosts_RCFG64_AnUnreadableFileIsNotReplaced, TestHostname_RVAL20_FullName; [Q-CFG-16](../decision/Q-CFG-16.md); owner, 2026-12-15: "We should cause dmzd to manage the hostname - on debian, fedora, and arch". Gap: not yet run on a Debian or a Fedora box) **The system hostname.** Every node, schema 1 and 2, renders `/etc/hostname` as `hostname:` is written (one label or a full name, R-VAL-20) and `/etc/hosts` with `127.0.0.1 localhost`, `127.0.1.1 <hostname> <first label>` (the first label only when it differs) and `::1 localhost ip6-localhost ip6-loopback`; dmzd owns `/etc/hostname` whole. Of `/etc/hosts` it owns those lines only (`keep_lines` in plan.json; report-143): they come first, and the apply keeps every other line of the present file in its order, so an entry an admin wrote stays. Not kept: a line of `127.0.1.1` (the box's old name) and a line that says nothing beyond dmzd's for its address. A present file that cannot be read fails the apply and is not replaced. Names for the networks go in `dns.overrides`. A change of `/etc/hostname` notifies the handler `set hostname`, which runs `hostnamectl set-hostname <the file's name>` (systemd-hostnamed sets the static and the kernel's name: dmzd.service has `ProtectHostname`); it has impact `none`. Both files are component `other` (R-APPLY-23), which is converged after `firewall`: systemd-resolved announces a new name on every link, and only the main ruleset keeps the WAN silent (R-SW-17, report-144). The same on Debian, Fedora and Arch: all three keep the static name in `/etc/hostname` and run systemd-hostnamed. The box's name on each LAN stays its first label in that LAN's domain (R-DNSN).

**R-CFG-65** (built, gap; TestHostname_RCFG64_FilesAndHandler, TestPrompt_RCFG65_Values; [Q-CFG-16](../decision/Q-CFG-16.md) point 3; owner, 2026-12-15: "we my want the cli prompt to optionally include the whole name", the key per node. Gap: not yet seen in a login on each distribution) **The login prompt.** The node key `prompt` (node.yml, R-CFG-58; schema 2; `short` or `full`, default `short`) chooses what a bash login prompt shows of the hostname. `short` renders nothing: the distribution's prompt shows `\h`, the first label. `full` renders `/etc/profile.d/20-prompt.sh`, which (bash only) adds a `PROMPT_COMMAND` step that turns `\h` into `\H` in the prompt the distribution sets, so it works after Debian's `~/.bashrc`, Fedora's `/etc/bashrc` and Arch's `/etc/bash.bashrc` set `PS1`; another shell keeps its prompt.
**R-CLI-101** (built, gap; TestAdopt_RCLI101_WritesThePair, TestBootstrap_QCLI12_MissingConfigWritesADraftAndStops, TestFastTakeover_RCLI101_WritesTheTwoFiles, TestFastTakeover_RCLI101_AFailedTakeoverRemovesThePair; Q-CLI-21, Q-CFG-11; Q-CLI-12) **The takeover writes the two files.** `dmzctl takeover` writes `node.yml` (hostname, `wan`, the management `lan`) and a minimal `dmzd.yml` (`firewall`), not a `gateway.yml`; `dmzctl host adopt --write` writes the same pair; the help text and every guide name `node.yml` and `dmzd.yml`. `dmzctl bootstrap`'s draft is the same pair. Gap: the guides and the help texts still say `gateway.yml`; `ha convert` writes two complete standalone documents.
