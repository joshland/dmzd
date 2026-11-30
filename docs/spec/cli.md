# CLI: cli

Imported on 2026-11-09 from the earlier spec of this area (docs/spec/README.md). Status and evidence name dmzd's tests and the rig. Differences from the inherited goldens are folded in below and listed in [../DEVIATIONS.md](../dev/DEVIATIONS.md).

The programs an operator, a script or a client machine runs: `dmzctl` (operate and inspect), `dmz-client` (enrol a client machine into the VPN),
`dmz-vpn` (run by `dmz-vpn@.service`), `dmz-ha-guard` (run by `dmz-ha-guard.service`; only its CLI and control-socket side here, behaviour in
[shared-wan.md](shared-wan.md)) and `dmz-setup` (interactive builder of `gateway.yml`). In the Go reimplementation `dmzctl` keeps its name and becomes an
API client of `dmzd`, and `dmz-client` is ported to Go; both shall stay compatible with what users and scripts see today: command names, flags, output
formats, exit codes and wire formats. Evidence: Rig phases use `dmzctl` throughout (e.g. C.K1 to C.K13 for `vpn`). CLI_GUIDE.md was checked
against `--help`. No golden covers CLI output; the formats below are the contract.

## 13.1 Programs, environment, conventions

**R-CLI-1** (built) Installation: the programs are installed to `/usr/bin` ([apply.md](apply.md)).

**R-CLI-2** (built) Environment:

| Variable | Effect |
|---|---|
| `DMZ_CONFIG` | path of `gateway.yml` (default `/etc/dmz/gateway.yml`); `dmzctl -c/--config FILE` overrides it for one command |
| `DMZ_ROOT` | prefix for the paths the tools read and write (`/etc/dmz/gateway.yml` becomes `$DMZ_ROOT/etc/dmz/gateway.yml`; also `/etc/dmz/wg`, `/var/lib/dmz/vpn/requests`, `/var/lib/dmz/he-update.json`, `/run/dmz/*`, the Kea socket, `/proc/sys/net/netfilter/*`, `/etc/dmz/vpn` for `dmz-vpn --state-dir`); for tests and dry runs. Not applied to: the dnsdist data/lease files and console client (`/etc/dmz/dns-*.lua`), `dmz-setup --output`, `vpn ns`/`status` commands that call `ip`/`wg` |
| `SHELL` | `dmzctl vpn ns shell` (default `/bin/sh`) |
| `XDG_CONFIG_HOME` | `dmz-client` state directory for a non-root user |
| `NOTIFY_SOCKET` | `dmz-ha-guard` readiness (`READY=1`) |

**R-CLI-3** (built) `dmzctl` exit status:

| Status | When |
|---|---|
| 0 | success; also a closed stdout pipe (`dmzctl ... | head`) |
| 1 | a user error: `dmzctl: <message>` on stderr, no traceback; a rejected config edit; a command-specific failure noted below |
| 2 | usage error (usage on stderr); `dmzctl` or a command group without a subcommand prints its help on stdout and exits 2 |
| 3 | `dmzctl vpn explain` verdict DENY |
| 130 | interrupted (Ctrl-C) |
| other | passed through: `apply` (the apply engine's status), `vpn ping`/`trace` (the tool's status) |

Messages that span lines (`<config> is invalid:` followed by `\n  - <error>` lines) keep that form. A Go implementation shall print to the same
stream (stdout or stderr) as listed per command.

**R-CLI-4** (built) Argument parsing follows the usual long-option conventions: `-h/--help` on every level prints help and exits 0; long options may be abbreviated
to any unique prefix (`--dry` for `--dry-run`); `--opt=value` and `--opt value` are both accepted; options may follow positionals; `choices` errors and
missing required options exit 2 with `<prog> <path>: error: <text>`. Integer options (`--port`, `-n`, `--count`, `--wait`, `--limit`, `--asn`,
`--position`, `--del-rule`, `--del-inbound-rule`) reject non-integers with exit 2.

**R-CLI-5** (built) Shared formats:
- *Table*: a header row and data rows; every cell is `str()`'d (None as empty) and made terminal-safe (below); columns are left-justified to the
  widest cell of the column (header included), separated by two spaces, trailing spaces stripped from each line. No row separators.
- *Terminal-safe text* (`safe`): every non-printable character (not printable in the Unicode sense) becomes `\xNN` (code point < 256, two lower-case hex digits) or
  `\uNNNN` (four lower-case hex digits). Applied to table cells and to network-sourced text (DHCP host names, DNS names, a broker's answer, request comments).
- *Bytes* (`human_bytes`, base 1024): below 1024 `<n>B` (no decimals); else one decimal and a unit `K M G T` (`1.5K`, `3.0M`; T is the largest).
- *Age* (`human_age`, integer seconds): `<s>s` below 60; `<m>m<ss>s` below 3600; `<h>h<mm>m` below 86400; else `<d>d<hh>h` (two-digit zero-padded second field).
- *Duration argument* (`--since`): `^(\d+)([smhdw])$` (s, m, h, d, w = 604800 s); else `bad duration '<v>' (use e.g. 90s, 15m, 1h, 2d)`. Passed to
  journalctl as `--since "<seconds> seconds ago"`.
- *Journal reads*: `journalctl --no-pager -o cat <args>`; the commands below add `-o short-iso` (the later `-o` wins); blank lines dropped.
- *Commands run*: a missing binary is `<cmd>: command not found (is the package installed?)`; a timeout (default 30 s) is `<cmd line>: timed out after <n>s`.

## 13.2 The config-edit pipeline

**R-CLI-6** (built; tests test_ctl_vpn.Misc.test_every_mutation_leaves_valid_yaml_and_backup, AddrHA, DhcpTests, FwTests)
Every command that changes `gateway.yml` (`addr add|rm`, `dhcp reserve`, `fw forward add|rm`, `fw snat add|rm`, `monitor on|off --persist`, `dns override
host|zone add|rm`, `vpn init`, `vpn request approve`, `vpn client rm|rotate`, `vpn site add|rm`, `vpn policy set`) does, in order:

1. Load the YAML (`cannot read <path>: <strerror>`, `<path>: invalid YAML: <error>`); an empty file is `{}`.
2. Apply the change to a deep copy (a refusal is a user error, exit 1).
3. Validate ([validation.md](validation.md)). Errors: stderr `change rejected, config would be invalid:` then `  - <error>` per error; exit 1.
4. Unchanged result: stdout `no change`; exit 0 (no apply).
5. SR-007: render the main ruleset for the new config and run `nft -c -f -` on it. A failure (other than `Operation not permitted`, and except when
   nft cannot be run at all) is stderr `change rejected, the ruleset it renders does not load:` and `  <first stderr line>`; exit 1.
6. `--dry-run`: print a unified diff (`--- current`, `+++ proposed`, 3 lines of context) of the two YAML dumps to stdout; exit 0. Nothing is written.
7. Write `<path>.bak` (mode 0600, the previous file byte for byte) and then `<path>` (mode 0644), each atomically (temporary file in the same directory,
   chmod, rename). The new file is `# Managed by dmz-setup / dmzctl. Comments are not preserved on rewrite.\n` followed by a block-style YAML dump with
   keys in insertion order (comments and formatting of a hand-edited file are lost). Write failure: `cannot write <path>: <strerror>`.
8. Print the command's summary line (stdout).
9. `--no-apply`: stdout `not applied (--no-apply); run `dmzctl apply` when ready`; exit 0. Else apply: the full `dmzctl apply` (13.4) and its exit
   status; the `dns override` commands instead apply live (13.8) when no daemon runs; with the daemon they go through it like every other edit (R-APPLY-49).

Under HA an edit applies to the node it runs on only.

## 13.3 Input formats the commands parse

**R-CLI-7** (built; tests ConnParse) A `conntrack -L` / `conntrack -E -o timestamp` line: leading tokens in `[...]`
are dropped (an `[NEW]`/`[UPDATE]`/`[DESTROY]` token, case-insensitive, sets the event; timestamps are ignored); an `ipv4 2`/`ipv6 10` prefix (2 tokens)
is skipped; then `<proto> <protonum>` (protonum digits, else the line is ignored), an optional TTL (digits), an optional state (a token without `=` and
not starting with `[`), then `key=value` tokens: the first `src=` starts the original tuple, the second the reply tuple; `src dst sport dport type code id
packets bytes` go into the current tuple (before any `src=` they are ignored); other keys (`mark`, `delta-time`, `zone`, `use`) are kept as extras;
`[FLAG]` tokens (`UNREPLIED`, `ASSURED`) are flags. Age = `delta-time` when it is digits. A line without an original `src` is ignored.

**R-CLI-8** (built; parse_drop; tests ConnParse.test_parse_drop) A kernel log line (`journalctl -k -o short-iso`) is a drop when it contains
`dmz-drop:` (the log prefix of the `drop_log` chain, 04). Timestamp = the line's leading `YYYY-MM-DDTHH:MM:SS` shown as `YYYY-MM-DD HH:MM:SS` (zone
dropped). After the prefix: `KEY=VALUE` tokens (`IN OUT SRC DST PROTO SPT DPT LEN ...`; `SPT`, `DPT`, `LEN` as integers when digits) and the bare flags
`SYN ACK FIN RST PSH URG ECE CWR DF MF`. No `SRC` -> not a drop.

**R-CLI-9** (built; tests DnsTests) A DNS query log line (journal namespace `dmz-dns`, identifier `dmz-dns`, written by dnsdist,
[dns.md](dns.md)) contains `client=<ip> qname=<name> qtype=<TYPE> rcode=<RCODE>` (whitespace-separated, rcode `[A-Z0-9]+`), anywhere in the line;
timestamp as in R-CLI-8. A name filter matches the name itself or any name below it (case-insensitive, trailing dot ignored).

**R-CLI-10** (built; tests DhcpTests.test_client_*; the client is `internal/kea`) Kea control socket (`/run/kea/kea4-ctrl-socket`, unix stream): send
`{"command": "<cmd>", "service": ["dhcp4"][, "arguments": {...}]}` (JSON, no newline), read until the bytes received parse as JSON (5 s timeout per read),
close. A list reply (kea-ctrl-agent style) uses its first element. `result` 0: the `arguments` object; 3 ("not found"): empty; other: `Kea <cmd>: <text>`.
Errors: `Kea control socket <path> not found (is kea-dhcp4 running?)`, `no permission on <path> (run as root)`, `Kea control socket <path>: <error>`,
`Kea returned an empty or unreadable response`. Commands used: `status-get`, `statistic-get-all`, `lease4-get-all`, `lease4-del`.
A lease is a `lease4-get-all` object: `ip-address`, `hw-address`, `hostname`, `cltt`, `valid-lft`, `state`. Expiry = `cltt + valid-lft`. Status:
`state` 1 = `declined`; `state` 2 or expiry <= now = `expired`; else `active`. (There is no lease-file parser; leases come from the socket.)

**R-CLI-11** (built; parse_history; tests DhcpTests.test_parse_history) Kea journal (`journalctl -u kea-dhcp4 -o short-iso`), first matching pattern wins:

| Event | Pattern |
|---|---|
| ALLOC | `DHCP4_LEASE_ALLOC.*?lease (\d+\.\d+\.\d+\.\d+) has been allocated` |
| REUSE | `DHCP4_LEASE_REUSE.*?lease (\d+\.\d+\.\d+\.\d+)` |
| OFFER | `DHCP4_LEASE_ADVERT.*?lease (\d+\.\d+\.\d+\.\d+) will be advertised` |
| RELEASE | `DHCP4_RELEASE\b.*?address (\d+\.\d+\.\d+\.\d+) was released` |
| DECLINE | `DHCP4_DECLINE_LEASE.*?[Aa]ddr(?:ess)? (\d+\.\d+\.\d+\.\d+)` |

MAC from `\[hwtype=\d+ ([0-9a-fA-F:]+)\]`, lower-cased; timestamp as in R-CLI-8.

**R-CLI-12** (built; tests Allocation.test_parse_wg_dump, StatusTests.test_wg_dump_parser) WireGuard dumps, tab-separated:
- `wg show <if> dump` (`vpn status`): line 1 = interface `private-key public-key listen-port fwmark`; each further line with at least 8 fields = peer
  `public-key preshared-key endpoint allowed-ips latest-handshake rx tx keepalive` (`(none)` endpoint = none; empty numbers = 0).
- `wg show all dump` (`dmzctl status`): every line starts with the interface name; 5 fields = interface, 9 fields = a peer of an interface already seen;
  non-digit numbers = 0.
- A peer counts as **connected** in `dmzctl status` when its latest handshake is non-zero and at most **180 s** old.

**R-CLI-13** (built; tests FwTests) `nft -j list table inet dmz`: every `rule` object that has a `counter` expression gives a
row `{chain, handle, packets, bytes, text}`; text = the rule's `comment` when present, else a description built from its `match` expressions
(`<left> <op if not ==> <right>`, payload as `<protocol> <field>`, meta key, `ct <key>`, sets `{a,b}`, prefixes `addr/len`, ranges `a-b`) and verdict
(`accept drop reject return masquerade jump <target> goto <target> snat dnat redirect log ['prefix'] queue continue`), or `(no match)`. A named `counter`
object gives a row with chain `-` and text `named counter <name>`. Sort: non-zero first, then packets descending, chain, handle.

**R-CLI-14** (built) Other inputs: `ip -j addr` (links and IPv4 `addr_info`), `systemctl is-active <units...>` (one word per unit, in order),
`systemctl show <unit> -p Result -p ExecMainStatus`, `conntrack -S` (per-CPU `key=value` tokens, summed, `cpu` ignored), `conntrack -C`,
`/proc/sys/net/netfilter/nf_conntrack_{count,max,acct,timestamp}`, `kresctl metrics` (JSON, flattened to `a.b.c` numeric leaves), the dnsdist console
(`dnsdist -C /etc/dmz/dns-client.lua -c -e <lua>`; `dumpStats()` read as `<name> <number>` pairs), `conntrackd -C /etc/conntrackd/conntrackd.conf -s`,
the HA files and guard socket (R-CLI-36).

## 13.4 `dmzctl` core: validate, apply, setup

**R-CLI-15** (built) `dmzctl [-c FILE] validate [FILE]`: validates FILE (default: the config). Errors: stderr `<path>: <n> problem(s):` and
`  - <error>` lines, exit 1. Valid: stdout `<path>: OK`, then (more than one LAN zone) the zone matrix: `zone matrix (who may start connections to whom;
firewall.zones, default firewall.between_zones: <deny|allow>):` and per ordered zone pair `  <src right-justified to 12> -> <dst left-justified to 12>
<allow|deny>` plus `  (default)` when no `firewall.zones` rule names the pair; then `warning: <text>` lines ([validation.md](validation.md) lists the
warnings). Exit 0.

**R-CLI-16** (built; TestApply_RAPPLY49_PlainApplyGoesThroughTheDaemon) `dmzctl apply [--check] [--tags T] [--force-network] [--confirm-now] [--window MIN]` goes through the daemon when it runs and nothing selects the in-process engine (R-APPLY-49, Q-APPLY-10); otherwise it runs the apply engine with check mode and diffs, the tags T and the
network-force switch as given; the exit status is the apply's. `dmzctl confirm` confirms the apply that waits (R-APPLY-53). Tags: `network,firewall,dhcp,dns,vpn,ha,bird`. The apply engine is [apply.md](apply.md).

**R-CLI-17** (built) `dmzctl setup [ARGS...]` runs `dmz-setup` (13.12) in-process with ARGS. Options for dmz-setup must follow `--`
(`dmzctl setup -- --validate FILE`); without it they are rejected as a usage error (exit 2).

## 13.5 `dmzctl status`

**R-CLI-18** (built; tests StatusTests, StatusOneshot) One screen, stdout, exit 0 always. An invalid config does not fail it:
`! config problem: <first line of the error>` and `  (showing what can be seen without it; run `dmzctl validate`)` and a blank line; then sections
without the config. Layout:

```
<hostname | (unknown host)>[   HA <role> / <state>[  MAINTENANCE]]
<blank>
Links
  <ifname, 10 wide> <operstate, 8 wide> <inet addr/prefix, ", "-joined | ->       wan, each LAN, the HA link, each vh-<ns>; absent = MISSING (all non-lo links without a config)
  shared addresses held here: <vip/prefix on dev, ", "-joined | none>         HA only
<blank>
Services
  <unit, 32 wide> <is-active state>[   <--]                                     "<--" unless active
  nftables.service                 active (oneshot, last run ok)                 inactive oneshot whose Result=success and ExecMainStatus=0
<blank>
Traffic
  conntrack   <count>[ / <max> (<pct, 1 decimal>%)] | n/a
  DHCP leases <n> active | n/a (Kea not reachable)                              when some LAN serves DHCP, or without a config
<blank>
VPN                                                                              when namespaces exist
  <ns>/<tunnel>: <k>/<n> peers connected
    <peer, 20 wide> handshake <age> ago  rx <bytes> tx <bytes>[ [INTERNET]]      one line per connected peer (R-CLI-12, 180 s)
  <ns>/<tunnel>: interface missing
  <ns>: n/a (namespace not running, or need root)
```
Units, in order: `systemd-networkd.service`, `nftables.service`, then `kea-dhcp4.service` (some LAN serves DHCP), `dnsdist.service` and
`knot-resolver.service` (some LAN has DNS), `keepalived.service` and `conntrackd.service` (HA), `bird.service`, `dmz-vpn@<ns>.service` per namespace.
HA state: the content of `/run/dmz/ha.state` upper-cased; without the file `MASTER` when every VIP is on a local interface, else `BACKUP`.

## 13.6 `dmzctl monitor`

**R-CLI-19** (built; tests MonitorMode) `monitor [status]`: stdout lines `monitor mode   on|off|n/a` (on only when accounting and
timestamps are both on), `  conntrack accounting   on|off|n/a`, `  conntrack timestamps   on|off|n/a`, with a valid config `  gateway.yml monitor.detail
true|false` (+ `   <-- differs from the running state (reboot/apply will reset it)`), `  rule counters          <n> rule(s) | n/a (need root?)` (counter rules
outside `drop_log`, + `   (performance.rule_counters: false)`), `  flowtable              active: ...` when `nft list flowtables` shows `flowtable ft`,
`  conntrack table        <count>[ / <max> (<pct>%)]`. Exit 0.

**R-CLI-20** (built) `monitor on|off [--persist [--dry-run] [--no-apply]]` writes `1`/`0` to `nf_conntrack_acct` and `nf_conntrack_timestamp` (error
`cannot set <path>: <strerror> (need root, and the nf_conntrack module loaded)`), prints `monitor mode on|off: conntrack accounting and timestamps
enabled|disabled (runtime; reset to the configured value on reboot or apply)` (without `--persist`; with it the text ends at `(runtime)`), and for `on`
a flowtable note and `try: dmzctl conn top | dmzctl conn list | dmzctl conn watch | dmzctl fw counters`. `--persist` then edits `monitor.detail`
(true; for off the key is removed and an empty `monitor:` too) through the pipeline, summary `monitor.detail enabled|disabled`.

## 13.7 `dmzctl conn`

**R-CLI-21** (built; tests ConnCommands) Filters (list, top, watch): `--src IP`, `--dst IP` (original direction, exact; `list` and
`watch` check them: `bad IP address '<v>'`), `--port N` (original sport or dport), `--proto P` (exact protocol name), `--state S` (case-insensitive).
Entries come from `conntrack -L` (60 s timeout; non-zero: `conntrack -L failed: <stderr | need root?>`).

| Command | Output (stdout) |
|---|---|
| `conn list [filters] [--limit N=200, 0 = all]` | table `PROTO STATE [AGE] TTL ORIGINAL REPLY [BYTES(o/r)]` (AGE when any entry has delta-time, BYTES when any has accounting); STATE = state, `-` for a stateless non-icmp entry, empty for icmp, `UNREPLIED` appended (space-separated) when flagged; ORIGINAL/REPLY `<src>[:<sport>] -> <dst>[:<dport>]`; BYTES `<orig>/<reply>`. Then a blank line and `<n> connection(s)[ (showing <k>)]` |
| `conn top [--by src|dst|port] [-n 10] [filters]` | table `<SRC|DST|PORT> CONNECTIONS [BYTES]`, count descending then key; port key `<proto>/<dport>` or `<proto>` |
| `conn watch [filters]` | streams `conntrack -E -o timestamp`; per matching event `<event or ?, 8 wide> <proto, 5 wide> <orig tuple>  <state>[ UNREPLIED]` (right-stripped), flushed; Ctrl-C prints a newline and exits 0 |
| `conn stats` | `table      <count> / <max> (<pct>% full)` or `table      <count> entries` or `table      unknown (conntrack module not loaded?)` (count from /proc, else `conntrack -C`); then from `conntrack -S` the keys `found invalid insert insert_failed drop early_drop error search_restart` present, as `<key, 14 wide> <n>` + `   <-- table full or clashing` for non-zero insert_failed/drop/early_drop. `conntrack -S` failure: user error |
| `conn kill [--src] [--dst] [--proto] [--port]` | `conntrack -D [-s SRC] [-d DST] [-p PROTO] [--dport PORT]`; `--port` matches the **destination** port only and needs `--proto` (`--port needs --proto (conntrack requires a protocol)`); no filter: `refusing to delete everything: give at least one of --src --dst --proto --port`. Prints conntrack's stderr (or stdout, or `done`); a non-zero exit is an error unless the text has `0 flow entries` |
| `conn drops [--since 1h] [-n 50, 0 = all] [--src IP] [--port N]` | from `journalctl -k --since ... -o short-iso` (R-CLI-8), filters on SRC and SPT/DPT; table `TIME IN OUT PROTO SRC SPORT DST DPORT FLAGS` of the last n (OUT `-` when empty); blank line; `<n> drop(s) in the last <since>[ (showing last <k>)]  [rate-limited log copy; counts are a lower bound]`; `top sources: <ip> (<n>), ...` (up to 5) |

## 13.8 `dmzctl dns`

**R-CLI-22** (built; tests DnsTests, test_ctl_dns) Query log commands read `journalctl --namespace=dmz-dns -t dmz-dns --since ... -o short-iso`
(120 s timeout). Common options: `--since` (default 1h), `--client IP`, `--name N`, `--failed` (rcode not NOERROR).

| Command | Output (stdout) |
|---|---|
| `dns history [common] [-n 50]` | table `TIME CLIENT NAME TYPE RCODE` of the last n; blank line; `<n> query|queries in the last <since>[ (showing last <k>)]` (singular for 1) |
| `dns top [common] [--by name|client] [-n 20]` | table `<NAME|CLIENT> QUERIES FAILED` (names normalised lower-case without trailing dot; FAILED empty when 0); blank line; `<n> queries in the last <since>` |
| `dns stats [--raw]` | `dnsdist (the front)` and `  <label padded> <value>` for the present counters of `queries self-answered responses frontend-nxdomain frontend-servfail rule-refused acl-drops downstream-timeouts` (labels as listed), then `resolver (Knot)`; or `dnsdist: no answer from its console`. Then `kresctl metrics` (failure: `kresctl metrics failed: <text>`, not JSON: `kresctl metrics did not return JSON`): `--raw` prints every numeric leaf `<a.b.c> <value>` sorted; else curated `<label padded> <value>` lines (cache hits, misses, hit ratio `<x.y>%`, requests, answers, NXDOMAIN, SERVFAIL, DNSSEC secure/bogus, queries to upstream; each the first sorted metric name containing the listed substrings); none found: `no recognisable counters; showing all (use --raw to see them unfiltered)` and the first 40 |
| `dns flush [NAME] [--exact]` | `kresctl cache clear [--exact-name] [NAME.]` (a trailing dot is added); `--exact` without NAME is an error; prints kresctl's stdout, or `cache cleared` when it is empty, plus ` (<NAME as given>)`; failure `kresctl cache clear failed: <text>` |
| `dns reload` | dnsdist console `dmzReload()`; output must start with `reloaded` (printed), else `dnsdist kept the previous table: <out>` |
| `dns leases [--sync]` | table `NAME ADDRESS ZONE` of the names active leases get (rules: [dns.md](dns.md)) or `no lease names (a zone needs dns.register_leases: true and a domain, and a client must send a hostname)`; `skipped <host> (<ip>): <reason>` lines; `--sync` writes `/etc/dmz/dns-leases.lua` (0644) and reloads |
| `dns override list` | table `KIND NAME ANSWER SEEN BY` from the raw config: hosts (`host`, name, addresses `, `-joined, `only` zones `,`-joined or `all`), zones (`zone`, zone, `forward <servers>[ via <tunnel>]` or `<action>[ <address>]`); empty: `no overrides (dns.overrides in gateway.yml)` |
| `dns override host add NAME ADDR... [--only ZONE...]` / `host rm NAME` | edits `dns.overrides.hosts` (name lower-cased without trailing dot; one address stored as a string, several as a list; an existing name is replaced in place); rm of an unknown name: `no host override '<name>' (dmzctl dns override list)`; an emptied list removes the key |
| `dns override zone add DOMAIN (--forward SERVER... [--via TUNNEL] [--on-failure servfail|recurse] | --block nxdomain|refuse | --address IP) [--only ZONE...]` / `zone rm DOMAIN` | edits `dns.overrides.zones` likewise; no action: `say what to do with the zone: --forward SERVER..., --block nxdomain|refuse or --address IP`; addresses parsed as IPv4 or IPv6 (`<v>: <error>`) |

Override edits use the pipeline (R-CLI-6, with `--dry-run`/`--no-apply`) but apply **live** instead of running the role: render the dnsdist data file
for the new config, write `/etc/dmz/dns-overrides.lua` (0644; `cannot write <path>: <strerror> (run as root)`), run `dmzReload()`; a refused reload
puts the previous file back and is an error. Under HA it prints `HA: copy gateway.yml to the other node and run `dmzctl dns reload` there after `dmzctl
apply --tags dns` (the two nodes do not sync overrides at run time)`. Summaries: `host override <name> -> <addrs>`, `removed host override <name>`,
`zone override <zone>`, `removed zone override <zone>`.

## 13.9 `dmzctl dhcp`

**R-CLI-23** (built; tests DhcpTests)

| Command | Behaviour and output (stdout) |
|---|---|
| `dhcp status` | with a valid config and no LAN serving DHCP: `DHCP is disabled in gateway.yml (lan.dhcp.enabled: false)`, exit 0. `status-get`: `kea-dhcp4   pid <pid>, up <age>, last reload <age> ago`; with Kea HA `HA          <role> state=<state>; peer <name> state=<last-state> in-touch=<bool>`; `statistic-get-all`: `pool        <assigned>/<total> addresses assigned (<pct, 0 decimals>%)[  range <first> - <last>]` (first `*.total-addresses` / `*.assigned-addresses` keys; range of the first served LAN), then `discover request ack sent nak sent offer sent declines` as `<label, 11 wide> <n>`; `warning     many NAKs: clients may be asking for addresses outside the pool` when naks > acks/2 |
| `dhcp leases [--active|--expired] [--mac M] [--ip I] [--host SUBSTR]` | `lease4-get-all`, filtered (MAC normalised, host case-insensitive substring), sorted by IP; table `IP MAC HOSTNAME STATE EXPIRES` (HOSTNAME `-` when empty; EXPIRES `in <age>` or `ago <age>`); blank line; `<n> lease(s)` |
| `dhcp history [--mac M] [--since 1d] [-n 50]` | R-CLI-11; table `TIME EVENT IP MAC`; blank line; `<n> event(s) in the last <since>  (ALLOC = grant or renewal, OFFER = answer to a discover)` |
| `dhcp release IP` | `lease4-del {"ip-address": IP}`; result 3: `no lease for <ip>`; else `released <ip>` |
| `dhcp reserve --host H --mac M --ip I [--dry-run] [--no-apply]` | appends `{hostname (lower-cased), mac (normalised), ip}` to `lan.dhcp.reservations` (pipeline); refuses a duplicate MAC (`MAC <mac> already reserved (<host> <ip>)`), IP (`IP <ip> already reserved for <host or mac>`) or hostname (`hostname '<h>' already reserved (<ip>)`); bad values `--mac: <error>`, `bad IPv4 address '<v>'`; summary `reserved <ip> for <host> (<mac>)`. Works on the mapping form of `lan:` only |

## 13.10 `dmzctl addr`, `dmzctl fw`

**R-CLI-24** (built; tests AddrHA, AddrStandalone)
- `addr list`: table `ZONE KIND ADDRESS INTERFACE`: `wan` primary (or `dhcp`), `lan` (or `lan <zone>` with several LANs) primary, secondaries; with HA
  `ha primary`, `wan vip`, `lan vip`, and each `ha.vip.secondary` as `vip-secondary` with zone `wan` when its network is a WAN network, else `lan`;
  INTERFACE `(shared)` for VIPs.
- `addr add wan|lan [CIDR] [--vip CIDR]`: CIDR and VIP are IPv4 with prefix (`'<v>' is not an IPv4 address with prefix (e.g. 10.10.1.1/24)`); none
  given: `give an address, and/or --vip with HA`; `--vip` without HA: `--vip needs HA enabled (ha.enabled: true)`; under HA a node address in another
  subnet than the primary needs `--vip`. Appends to `<zone>.secondary` and/or `ha.vip.secondary` (duplicates refused). Summary `added <cidr>[ and <vip>
  (shared)]`.
- `addr rm wan|lan CIDR [--vip CIDR]`: removes CIDR from `<zone>.secondary`, else from `ha.vip.secondary`; refuses to orphan a shared address whose
  network existed only because of CIDR (message names the `--vip` to add); empty lists are removed. Summary `removed <cidr>`.
- Both work on the mapping form of `wan:`/`lan:` only.

**R-CLI-25** (built; tests FwTests)
- `fw show [--all]`: stdout of `nft list table inet dmz` (failure: `nft list table inet dmz failed: <stderr | need root?> (the ruleset may not be
  loaded)`); `--all` also prints `nft list table ip dmz_nat` after a blank line when that succeeds (there is no such table; NAT is in `inet dmz`).
- `fw counters [--nonzero] [--chain C]`: R-CLI-13; table `CHAIN PACKETS BYTES RULE`.
- `fw forward list`: table `# PROTO WAN IP WAN PORT TO TO PORT` (WAN IP `any` when unset) or `no port forwards`.
- `fw forward add --proto tcp|udp --port P --to IP [--to-port P] [--wan-ip IP]`: appends `{proto, port, to, to_port, wan_ip?}` (`to_port` always written);
  a same proto/port/wan_ip forward is refused (`<proto>/<port>[ on <ip>] is already forwarded to <to>`). Summary `forward <proto>/<port>[ on <ip>] -> <to>:<to_port>`.
- `fw forward rm --proto --port [--wan-ip]`: without `--wan-ip` removes every forward of proto/port, refused when they differ in `wan_ip`; none: `no forward
  for <proto>/<port>[ on <ip>]`. Summary `removed forward ...`.
- `fw snat list|add --from HOST/NET --wan-ip IP|rm --from HOST/NET`: table `# LAN HOST/NETWORK OUTBOUND WAN IP` or `no pinned outbound addresses (LAN hosts use
  the default NAT source)`; add stores `from` without a `/32` suffix; summaries `pinned outbound <src> -> <ip>`, `unpinned <src>`.
- Ports `bad port '<v>'`, `port <n> out of range 1-65535`; addresses `bad IPv4 address '<v>'`, `bad address/network '<v>': <error>`.

## 13.11 `dmzctl ha`, `dmzctl ipv6`

**R-CLI-26** (built; tests HaTests, HaSharedTests)
- `ha status`: without HA `HA is not configured on this node (gateway.yml has no enabled ha: block)`, exit 0. Else `role         <role>`, `state        <state>[
  (inferred from addresses: no state file yet)]`, `maintenance  ON (...) | off`, `keepalived   <is-active>`, `peer         <ip> reachable|NOT reachable on
  <ha link>` (`ping -c1 -W1`), `shared addresses` and `  <label, 10 wide> <vip, 20 wide> held here on <dev> | not on this node`, conntrackd lines
  (`conntrackd -s` lines containing `current active connections`, `connections created`, `connections destroyed`, `failed`, `cache internal`, `cache
  external`) or `conntrackd   not available`. With `ha.wan.shared` the shared-WAN block of [shared-wan.md](shared-wan.md) 11.7.
- `ha maintenance on|off`: writes `1\n`/`0\n` to `/run/dmz/ha.maint` (`cannot write <path>: <strerror> (run as root)`); prints `maintenance <mode>:
  keepalived re-evaluates priority within a few seconds`.
- `ha failover [--wait 10]`: state BACKUP/FAULT: `this node is already <state>; nothing to fail over`, exit 0. Else maintenance on, poll the state file
  once a second for up to `--wait` s; `failover complete: this node is now <state>` (exit 0) or `still <state|unknown> after <n>s; check `dmzctl ha status`
  and the peer (it may be down or at lower priority)` (exit 1); always `maintenance remains ON; run `dmzctl ha maintenance off` to let this node take over again`.
- `ha takeback [--reset]`: needs `ha.wan.shared` (`takeback needs ha.wan.shared (an HA pair with one shared WAN port)`); one guard request (R-CLI-36);
  prints the answer's `message`; exit 0 when `ok`, else 1.
- `ha rate-reset`: works on **every HA node**, a VIP pair included (Q-HA-29, option A; before 1.40.28 it needed `ha.wan.shared` and a VIP pair could only wait out the 30 minute cool-down); without HA it fails with `rate-reset needs HA: this node has no ha: section`, with a guard that is not running it says so; one guard request `{"cmd": "ratelimit", "reset": true}` that clears the role-change limiter (R-HA-30); prints the
  answer's `message`; exit 0 when `ok`, else 1. `ha status` (shared block) prints, from the guard's `damping` object, one `path` line per observed path with
  raw and damped state, penalty, drops, `FLAPPING ... s to reuse` or `in hold-up`, a `fail-safe` line, the `role rate` line and one `ALARM` line per alarm (R-HA-25).
- `ha resync`: runs conntrackd's start-time role step by hand ([ha.md](ha.md) R-HA-35) and prints its lines; the standby asks the peer for its flows, the active node sends its own.
- Without HA, `maintenance`, `failover` and `resync` are `HA is not configured on this node`.

**R-CLI-27** (built) `ipv6 tunnel status|update [--if-changed]`: behaviour and output in
[ipv6.md](ipv6.md) (R-HE). Without a 6in4 tunnel: `no 6in4 tunnel configured (wan.ipv6.mode: tunnel)`. `update` prints `<ip>: <result>` on stdout (exit 0) or the failure on
stderr (exit 1); state file `/var/lib/dmz/he-update.json`. With HA on a node that is not MASTER: `this node is not the HA master (state <STATE|unknown>); the broker is
updated by the master only` on stdout, exit 0 (Q-V6-2).

## 13.12 `dmzctl vpn`

Model, policy and enrolment semantics are in [vpn.md](vpn.md). Config-changing subcommands take `--dry-run` and `--no-apply` (R-CLI-6).

**R-CLI-28** (built; tests test_ctl_vpn Commands) Inspection:

| Command | Output (stdout) |
|---|---|
| `vpn status [--ns NS]` | per tunnel `ip netns exec <ns> wg show <t> dump` (R-CLI-12); table `NS TUNNEL PEER ENDPOINT HANDSHAKE RX TX ADDRESS`: per peer name + ` [INTERNET]`, live endpoint else configured else `-`, `<age> ago` or `never`, bytes, peer ip or its prefixes `,`-joined; a tunnel whose dump fails: `(not running)` and empty cells; without peers `(no peers yet)`, `-` x4, the tunnel address. No tunnels: `no VPN tunnels configured` |
| `vpn ns list` | table `NAMESPACE KIND VETH TRANSIT TUNNELS STATE` (`isolated|shared`, `vh-<ns>`, transit, tunnels `,`-joined or `-`, `up` when `ip netns list` lists it else `down`); none: `no VPN namespaces configured` |
| `vpn ns shell NS` | replaces the process with `ip netns exec <ns> $SHELL` |
| `vpn ns exec NS [--] CMD...` | replaces the process with `ip netns exec <ns> CMD...` (a leading `--` is dropped; nothing left: `no command given (dmzctl vpn ns exec NS -- CMD ...)`) |
| `vpn ping NS HOST [-c 4]` | `ip netns exec <ns> ping -c <n> -- <host>`, output and exit status passed through |
| `vpn trace NS HOST` | the first of `traceroute -n`, `tracepath -n` that `which` finds, as `ip netns exec <ns> <tool> -n -- <host>`; neither: `neither traceroute nor tracepath is installed` |
| `vpn access [--internet]` | table `PEER (tunnel)`, `LAN <LAN networks ", "-joined>`, `INTERNET`, `OTHER TUNNELS`; rows `<peer> (<tunnel>)` and the access summary (08 R-VPN-24); `--internet` keeps peers with internet egress; empty: `no peers` / `no peer has internet access` |
| `vpn explain PEER --to IP [--proto tcp|udp|icmp] [--port N]` | 08 R-VPN-22; exit 0 ALLOW, 3 DENY |
| `vpn map [--format text|mermaid|dot]` | R-CLI-29 |

Unknown namespaces: `unknown namespace '<ns>' (have: <names | none>)`.

**R-CLI-29** (built; tests VpnViewCmds.test_map_formats) `vpn map` text format (box-drawing characters U+2514, U+2500, U+251C,
U+2502, arrow U+2192; only the first LAN and its primary and secondary addresses are drawn):

```
INTERNET
  └─ <wan> <addr | dhcp>[  (+<n> secondary)]
     main namespace  (nftables table inet dmz, bird: yes|no)
     ├─ <lan> <addr, secondaries ", "-joined>  [LAN]
     ├─ <ha link>  <addr>  [HA <role>, peer <peer>]                              HA only
     ├─ vh-<ns>  <host_ip>/<len>  → netns <ns>[  [isolated]]                     "└─" for the last namespace
     │     <tunnel>  udp/<port>  <address>  (client-isolated | clients may talk)  "   " instead of "│  " under the last namespace
     │        <client|site> <peer, 14 wide> <ip, 14 wide> LAN: <lan summary>[  [INTERNET]]
```
(two spaces between `<wan>` and its address.) `mermaid`: `graph LR`, `internet((Internet)) --- wan["<wan>"]`, `wan --- main{{"firewall<br/>nft inet dmz"}}`,
`main --- lan["<lan> <addr>"]`, `main --- ha["<link> HA <role>"]`, per namespace `main ---|vh-<ns>| ns_<ns>["netns <ns>"]`, per tunnel `ns_<ns> ---
t_<t>["<t> udp/<port>"]`, per peer `t_<t> --- p_<t>_<peer>["<peer>"]` and `p_... -.->|internet nat| internet` for internet peers (ids with `-` as `_`).
`dot`: `digraph dmz {`, `rankdir=LR;`, `internet [shape=cloud];`, the same graph as labelled edges, `}`. Exact strings are as shown above.

**R-CLI-30** (built; tests Requests, Approve; rig C.K7) Enrolment (store and rules: 08 R-ENR-7, R-ENR-8):

| Command | Output |
|---|---|
| `vpn request import FILE|-` | decode (`bad request: <error>`, `cannot read <path>: <strerror>`), store; stdout `stored request '<name>'  fingerprint <fp>` and `compare the fingerprint with the client, then: dmzctl vpn request approve <name>` |
| `vpn request add --name N --pubkey K [--tunnel T] [--comment C]` | the same, from a key typed in (phones); field errors as in 08 R-ENR-3 |
| `vpn request list` | table `NAME TUNNEL FINGERPRINT RECEIVED EXPIRES IN` (`<age> ago`, age of the time left), tunnel `-`; or `no pending requests` |
| `vpn request show NAME` | `name:        <n>`, `tunnel:      <t | (not specified)>`, `public key:  <k>`, `fingerprint: <fp>`, `received:    <YYYY-MM-DD HH:MM:SS local>`, `comment:     <safe comment | ->` |
| `vpn request approve NAME [--tunnel T] [--ip auto|IP] [--policy default:allow|default:deny] [--internet] [--psk] [--out FILE] [--yes] [--dry-run] [--no-apply]` | stdout `approving '<name>' into tunnel <t> as <ip>/<len>`, `fingerprint <fp>  (must match what the client read out)`, `effective access:`, the access lines (R-CLI-31), the pipeline output (summary `added peer '<name>' to <t>`), then the response blob after a blank line (or `response written to <file>`); stderr `server fingerprint (tell the client): <fp>` |
| `vpn request deny NAME` | removes the request (expired too); `denied and removed request '<name>'` |

**R-CLI-31** (built) Access lines (approve, `client show`, `site show`):
```
  default: <allow|deny>
  <i>. <rule label>                               per rule; "  (no rules)" when none
  INTERNET: yes, FULL routing; masqueraded to <egress_ip | HA WAN VIP | the WAN address>
  INTERNET: yes, restricted ports, routed fully through the tunnel; masqueraded to <...>
  internet: no
  inbound (LAN -> peer): default <d>, <n> rule(s)       only with inbound rules or inbound default allow
```

**R-CLI-32** (built; tests Commands, Sites, Policy, Keys) Clients, sites, policy, keys, init:

| Command | Output / summary |
|---|---|
| `vpn init NS [--transit CIDR] [--tunnel T] [--port N] [--address CIDR] [--endpoint H:P]` | adds `vpn.<NS>: {transit, tunnels: [...]}` (transit default: free /30, top down; with `--tunnel` a tunnel `{name, listen_port, address[, endpoint]}`, address default the first host of a free /24 in 10.99.0.0/16); `namespace '<ns>' already exists`, `tunnel '<t>' already exists`, `--address: '<v>' is not a CIDR`; summary `added VPN namespace '<ns>'` |
| `vpn client list` | table `CLIENT TUNNEL IP FINGERPRINT ACCESS POLICY` (ACCESS `[INTERNET]` or empty, POLICY `own|tunnel`); or `no clients` |
| `vpn client show NAME` | `client:      <n>`, `tunnel:      <t> (namespace <ns>)`, `address:     <ip>`, `public key:  <k>`, `fingerprint: <fp>`, `policy:      peer-specific|inherited from tunnel`, the access lines, `client routes: <allowed_ips ", "-joined>`; unknown: `no client named '<n>' (see `dmzctl vpn client list`)` |
| `vpn client rm NAME` / `vpn client rotate NAME --pubkey K` | summaries `removed client '<n>'`, `replaced the key of '<n>' (new fingerprint <fp>)`; `no client named '<n>'`; key errors `--pubkey: not a WireGuard key (44-character base64)` |
| `vpn site add NAME --endpoint H:P --pubkey K --remote CIDR[,...] [--tunnel T] [--ns G] [--isolate] [--bird --asn N] [--ip IP] [--address CIDR] [--port N]` | 08 R-VPN-29; summary `added site '<n>'`; errors `--remote needs at least one CIDR`, `--remote <p>: <error>`, `--bird needs --asn (the remote AS number)`, `--tunnel adds a peer to an existing tunnel; it cannot be combined with --ns/--isolate`, `a peer named '<n>' already exists`, `unknown tunnel '<t>'` |
| `vpn site list` | table `SITE TUNNEL NAMESPACE ENDPOINT PREFIXES ROUTING` (`static` or `bird AS<n>`); or `no sites` |
| `vpn site show NAME [--remote]` | `site:        <n>`, `tunnel:      <t> (namespace <ns>[, isolated])`, `address:     <ip>`, `endpoint:    <ep | ->`, `prefixes:    <", "-joined>`, `routing:     <static | bird (AS<n>, source <ip>)>`, `public key:  <k>`, `fingerprint: <fp>`, the access lines. `--remote`: R-CLI-33 |
| `vpn site rm NAME` | summary `removed site '<n>'`; `no site named '<n>'` |
| `vpn policy show TARGET [--peer]` | target: a tunnel (unless `--peer`), else a peer (`no tunnel or peer named '<n>'`). `policy of tunnel <t>` or `policy of peer <p>[ (inherited from the tunnel)]`, `  default: <d>`, rules `  <i>. <label>` or `  (no rules)`, `  inbound default: <d>`, `  in <i>. <action> from <lan | tunnel | cidr>[ <proto>]` (ports are not shown), `  egress_ip: <ip | ->   internet_allow_private: True|False` |
| `vpn policy set TARGET [--peer] [--default allow|deny] [--add-rule R]... [--position N] [--del-rule N]... [--inbound-default allow|deny] [--add-inbound-rule R]... [--del-inbound-rule N]... [--egress-ip IP|none] [--internet-allow-private true|false]` | R-CLI-34; summary `updated policy of '<target>'` |
| `vpn key show-public TUNNEL` | `<key>` and `fingerprint: <fp>`; `unknown tunnel '<t>' (have: <names | none>)`; `no key at <path>; run `dmzctl apply` first (the role creates it)` |
| `vpn key rotate TUNNEL [--force] [--no-apply] [--keep-old]` | 08 R-VPN-31: `new server key for <t>: <key>`, `fingerprint: <fp>`; stderr `every peer must be given the new server public key`; with `--no-apply` a hint line; after the apply `reloaded dmz-vpn@<ns>: <t> now uses the new key` and `removed <path>.prev`; a failed reload: stderr warning, exit 1 |

**R-CLI-33** (built; tests Sites.test_show_remote) `vpn site show NAME --remote`:

```
# --- WireGuard on the remote side ---
[Interface]
PrivateKey = <the remote's private key>
Address = <peer ip>/<tunnel prefix>
ListenPort = <port of the peer endpoint>                        only when the peer has an endpoint
<blank>
[Peer]
PublicKey = <our public key | <run `dmzctl apply` first, then `dmzctl vpn key show-public <t>`>>
Endpoint = <HA WAN VIP | static WAN address | <this firewall's WAN address>>:<listen_port>
AllowedIPs = <LAN networks>, <tunnel address>/32[, <bgp_source>/32]
PersistentKeepalive = 25
<blank>
# They announce/route these prefixes to us: <prefixes>
# They should reach (policy permitting): <LAN networks>
```
and for `routing: bird`, after a blank line: `# --- BGP ---`, `# neighbor (on the remote): <bgp_source>  remote AS <local_asn | ?>`, `# remote local
address: <peer ip>   local AS <bgp_asn>   multihop 2`, `# this side: local <bgp_source> as <local_asn>, neighbor <peer ip> as <bgp_asn>`, `# the remote
must route <bgp_source>/32 into the tunnel (it is in AllowedIPs above)`. No trailing blank line.

**R-CLI-34** (built; tests Policy, Allocation.test_parse_rule_text) `policy set`: no option: `nothing to change (see --help)`. A rule text is
`permit|deny TARGET [PROTO[/PORTS]]` split on whitespace (2 or 3 tokens: `rule '<text>': expected 'permit|deny TARGET [proto[/ports]]'`; `rule '<text>':
action must be permit or deny`; `rule '<text>': protocol must be tcp, udp or icmp`; ports `,`-separated, digits become integers, `a-b` stays a string,
else `rule '<text>': bad port '<x>'`), giving `{action, to|from: TARGET[, proto][, ports]}`; target validity is left to the validator. Order of edits on
the target's `policy` (created when missing; `rules: []` is always ensured): `--default`; `--del-rule` numbers (1-based, de-duplicated, highest first;
out of range: `--del-rule <n>: there are <k> rule(s)`); `--add-rule`s appended, or each inserted at index `--position - 1` (so several rules with one
`--position` end up in reverse order); the `inbound` block is created when any inbound option is given: `--inbound-default`, `--del-inbound-rule`
(`--del-inbound-rule <n>: there are <k> inbound rule(s)`), `--add-inbound-rule`s appended; `--egress-ip none` removes the key, another value sets it;
`--internet-allow-private` sets a boolean. Then the pipeline validates.

## 13.13 `dmz-client`

**R-CLI-35** (built; bin/dmz-client; tests test_vpn_enroll Client) `dmz-client [--dir DIR] <command>`; state directory and files: 08 R-ENR-10.
Errors: `dmz-client: <message>` on stderr, exit 1 (also any OS error); no command: help, exit 2; usage errors 2.

| Command | Behaviour and output |
|---|---|
| `init [--force]` | existing key without `--force`: stdout `key already exists in <dir> (use --force to replace it)` and, when `public.key` exists, `public key:  <k>`, `fingerprint: <fp>`; exit 0. Else `wg genkey`, `wg pubkey` (failures `wg genkey failed: <stderr>`), write the keys; stdout `created <dir>/private.key (0600)`, `public key:  <k>`, `fingerprint: <fp>` |
| `request --name N [--tunnel T] [--comment C] [--out FILE]` | needs `public.key` (`no key in <dir>: run `dmz-client init` first`); `created` = now; writes `pending/<N>.json`; the blob to stdout, or to FILE (0644, trailing newline) with stderr `request written to <file>`; stderr blank line, `fingerprint: <fp>`, `Send the blob to the firewall admin and read them the fingerprint.` |
| `import FILE|- [--yes] [--fingerprint FP]` | 08 R-ENR-10 checks; stdout `server fingerprint: <fp>`, `  endpoint:   <ep>`, `  address:    <addr>`, `  routes:     <allowed_ips>`, and `  NOTE: all your traffic will go through the firewall (full routing)` for 0.0.0.0/0. `--fingerprint FP` (case-insensitive, trimmed) must equal the server fingerprint (`fingerprint does not match the one you expected; NOT installing`); else without `--yes` ask `Does the fingerprint match what the admin told you? [y/N]` on a TTY (non-TTY or no: `not confirmed; use --yes or --fingerprint FP to proceed non-interactively`). Writes `<dir>/<tunnel>.conf`; stdout `wrote <path> (0600). Bring it up with: dmz-client up <tunnel>` |
| `up [TUNNEL]`, `down [TUNNEL]` | `wg-quick up|down <dir>/<tunnel>.conf`, output not captured, its exit status. Without TUNNEL the only `*.conf` in DIR (`give the tunnel name (<names | none configured>)`); a missing file `<path> does not exist` |
| `status [TUNNEL]` | `wg show [TUNNEL]`, its exit status |

Missing `wg`/`wg-quick`: `<cmd>: command not found (install wireguard-tools)`.

## 13.14 `dmz-vpn`, `dmz-ha-guard`

**R-CLI-36** (built; bin/dmz-vpn, bin/dmz-ha-guard) 
- `dmz-vpn up|reload|down NAMESPACE [--state-dir DIR]` (default `/etc/dmz/vpn` under `DMZ_ROOT`): 08 R-VPN-10. Progress lines on stderr (`creating
  namespace <ns>`, `creating veth vh-<ns> <-> host0`, `creating wireguard <t> in the main namespace, moving it into <ns>`, `removing stale tunnel <t>`,
  `removing stale route <dst>`, `deleting namespace <ns>`). Errors `dmz-vpn: <message>` (`cannot read <path>: <strerror>`, `<path>: invalid JSON: <error>`,
  command failures), exit 1. Not run by hand.
- `dmz-ha-guard` takes no arguments; it reads the config from `DMZ_CONFIG`/`DMZ_ROOT`; without `ha.wan.shared`: stderr `dmz-ha-guard: ha.wan.shared is not
  configured`, exit 1; a sync key shorter than the minimum: `dmz-ha-guard: <file> is missing or shorter than <n> bytes`, exit 1. SIGHUP reloads, SIGTERM stops.
- Guard control socket `/run/dmz/ha-guard.sock` (unix stream, mode 0600, root only): the client sends one JSON object and `\n`, reads one line of JSON
  (5 s timeout). Requests `{"cmd": "takeback", "reset": false|true}` -> `{"ok": bool, "message": str}`; `{"cmd": "status"}` -> `{"ok": true, "status":
  {...}}`; `{"cmd": "ratelimit", "reset": true}` -> `{"ok": true, "message": str}` (R-HA-30); anything else `{"ok": false, "message": "unknown command"}`; a malformed request `{"ok": false, "message": "<error>"}`. Client errors:
  `cannot reach the HA guard (<path>): <error>; is dmz-ha-guard.service running?`, `the HA guard sent an answer that is not understood`. The status file
  `/run/dmz/ha.guard` and the rest: [shared-wan.md](shared-wan.md) 11.10.

## 13.15 `dmz-setup`

**R-CLI-37** (built; bin/dmz-setup) `dmz-setup [--output FILE] [--validate FILE] [--dry-run] [--edit]`; `dmzctl setup -- ARGS`
runs it. Exit 0 ok, 1 validation failed (or the operator declined to re-enter answers), 2 usage/IO error, end of input, or a declined write.
- `--validate FILE`: load YAML (`cannot read <file>: <error>` on stderr, exit 2), validate; errors on stderr as a blank line, `<n> problem(s):`, `  - <error>`
  lines, exit 1; else stdout `<file>: OK`, exit 0.
- Interactive: asks identity (hostname, default the short host name), WAN (link chosen from `/sys/class/net` entries that have a `device` and are not
  bridges, stored by **MAC** plus a final name, default `wan0`; mode gateway|bird; address CIDR or `dhcp`; gateway, default the first host; upstream DNS,
  default `9.9.9.9, 149.112.112.112`), LAN (link, default name `lan0`; mode flat|bird; address, default `10.10.0.1/24`; domain, default
  `lan.example.net`; DHCP on/off, range `first - last` (default .100 to the second-last host on a /24), lease time 3600, reservations; DNS on/off and
  forwarders), optional HA (role, HA link with name `ha0` and a /30 address `192.168.255.1/30` or `.2/30`, peer, WAN VIP (gateway mode), LAN VIP
  (default the last host), vrid 10, secret, preempt), bird (when a side uses it: router id, config file `/etc/dmz/bird.conf`), firewall (lan_to_wan,
  wan_to_local from `icmp, ssh`, lan_to_local from `ssh, dhcp, dns, icmp`, port forwards). Each answer is checked on entry and re-asked on error; the
  whole config is then validated; on errors they are listed and the questions are asked again with the answers as defaults.
- HA secret: generated on the primary (8 characters of `token_urlsafe`, the VRRP PASS limit), printed once; entered (1-8 characters) on the secondary;
  written to `ha.auth_pass_file` = `/etc/dmz/ha/vrrp.secret` (0600).
- Output: `# Generated by dmz-setup. Safe to edit; re-run `dmz-setup --validate` after.\n` plus the YAML dump (insertion order), shown between two lines of
  60 `-`, then written atomically (0644) to `--output` (default `/etc/dmz/gateway.yml`) after a confirmation; `--dry-run` writes nothing. An existing
  output file needs confirmation unless `--edit`; writing the default path as non-root is refused (exit 2) after that confirmation and before the interview. Stdout `wrote <file>[ and
  /etc/dmz/ha/vrrp.secret (0600)]`.
- `--edit` loads `--output` as defaults; the keys it does not ask about that it keeps are `vpn`, `monitor`, `performance`, `wan.secondary`,
  `lan.secondary`, `lan.dns.query_log`, `lan.dns.query_log_retain`, `firewall.snat`, `ha.vip.secondary`, existing reservations and port forwards. It
  does not cover multi-LAN, `links`, `dns`, IPv6, shared-WAN HA or the other later keys; edit those by hand or with `dmzctl`.

## Deviations from earlier documents

- SPEC 4.8 listed `dmzctl status | setup | validate | apply [--check]`; `apply` also has `--tags` and `--force-network`, `setup` needs `--` before
  dmz-setup options (R-CLI-17), and `dmzctl validate [FILE]` prints the zone matrix and warnings (R-CLI-15).
- SPEC 4.8 `conn top [--by src|dst|port]`, `conn kill --src IP [...]`: as built `kill` takes `--src --dst --proto --port` and `--port` is the destination
  port only; CLI_GUIDE section 5 says "`--port` matches source or destination", which is wrong for `kill` (it is right for `list`, `top`, `watch`, `drops`).
- SPEC 4.8 `dns history ... [--since 1h]` read "a Knot Resolver Lua rule ... 14 days": the log is written by dnsdist into the journal namespace
  `dmz-dns` for zones with `dns.query_log: true`, retention by that namespace's journald config ([dns.md](dns.md)). `dns top [--by name|client]`,
  `dns stats` (dnsdist and Knot counters), `dns flush [name] [--exact]`; `dns flush` clears Knot's cache only (no dnsdist packet-cache expunge).
- SPEC 4.8 `dhcp leases [--active|--expired] [--mac|--ip|--host]`, `dhcp history [--mac M] [--since 1d]`: as built, plus `-n`; leases come from the Kea
  control socket (`lease4-get-all`), not a lease file.
- SPEC 4.8 `addr add wan|lan CIDR [--vip]`: CIDR is optional with `--vip CIDR` (a shared-only address), and `addr rm` takes `--vip` to remove a pair.
- SPEC 4.8 `fw show | counters | forward list|add|rm`: also `fw snat`; `fw show --all` names a table `ip dmz_nat` that does not exist.
- SPEC 4.8 `monitor on|off|status [--persist]`: `--persist` also takes `--dry-run`/`--no-apply`; plain `monitor` is `status`.
- SPEC 4.8 omitted `dmzctl ipv6`, `dmzctl dns override|reload|leases`, `dmzctl vpn` (in 4.9), `ha takeback` details; all are listed here.
- SPEC 4.8 "Rewriting drops YAML comments (... switch to `ruamel.yaml` if hand-commented files matter)": still the case; the rewritten file starts with
  `# Managed by dmz-setup / dmzctl. Comments are not preserved on rewrite.` and the previous file is kept as `gateway.yml.bak` (0600). Edits are also
  checked with `nft -c` before writing (SR-007), which 4.8 did not mention.
- SPEC 4.7 said `dmz-setup` validates "section 3.1 plus ...": it runs the full validator ([validation.md](validation.md)). It said the role runs
  `dmz-setup --validate` as a pre-task: the role validates through the same schema module ([apply.md](apply.md)). `--output FILE` was not listed.
- SPEC 4.9 `vpn policy show ... counters`: no counters are shown (R-CLI-32). `vpn site add ... --bird bgp`: `--bird` is a flag.
- CLI_GUIDE section 1 ("IPv4 only", "One WAN, one LAN", "VLANs, bonds, bridges ... not supported") predates v2; the CLI as built handles several LAN zones
  in `status`, `validate`, `addr list` and the VPN views, but `dhcp reserve` and `addr add|rm` work on a single mapping-form `lan:` only.

**R-CLI-38** (built; TestParseFor_RCLI38, TestStore_RCLI38_SurvivesAndDue, TestLoop_RCLI38, TestSwitchFor_RCLI38, TestRun_RCLI38_Monitor, TestRun_RCLI38_DNSHost, TestFor_RCLI38_Refusals; Q-APPLY-11) Expiry on runtime switches. `monitor on` and `dns override host add` / `dns override zone add` take an optional `--for <duration>` (a whole number and `m`, `h` or `d`, at most 30d; anything else is refused before anything changes): at the deadline the switch is reverted and the revert is logged. Without `--for` nothing expires, as before. Design: the deadline is a record in `/var/lib/dmz/expiry.json` (state directory, so it survives a restart of the daemon and a reboot; `internal/expiry`); the daemon looks at it at start and every 30 s and, when a deadline has passed, runs `dmzctl expire run`, which reverts each due switch with the command an admin would use (monitor: accounting and timestamps back to the configured `monitor.detail`, not blindly off; an override: `dns override host|zone rm`, so the file, the live table and the HA note behave as by hand) and prints one line per switch, which the daemon logs; the record goes only after a successful revert, a failed one stays and is tried again, and a switch that is already gone counts as reverted. Any other change of the same switch (`monitor on` or `off` without `--for`, `dns override host|zone add` without `--for`, `rm`) ends its pending expiry. `--for` with `--persist` (monitor) or `--dry-run` is refused: a persisted switch has no expiry. The pending expiry is shown by `monitor status` and `dns override list` (an `EXPIRES` column, present only while something is pending) and by `dmzctl expire [list]`. The pending expiries are metrics (`dmz_expiry_pending`, `dmz_expiry_seconds_left`, negative when overdue; TestExpiry_RCLI38_Metrics) and AL-EXP-1 (warning) fires for a switch over 2 minutes overdue (TestExpiryOverdue_ALEXP1); the overview dashboard lists them. The daemon runs `/usr/bin/dmzctl`, or `$DMZ_CTL` when set (the rig runs a staged build). Rig proof: phase T block `expiry`, ids `T.EXP.*` (written, first run pending); the daemon loop and the real `dmzctl` run are also covered by tests with a fake runner and a fake clock

**R-CLI-39** (built, gap; TestMaintenanceLongConds_RCLI39; Q-APPLY-11) Maintenance is never reverted by dmzd on its own, and never by `--for`. `ha maintenance on` that stays on longer than 4 hours (the age of `/run/dmz/ha.maint`) raises the alert AL-HA-17 (`alerts.MaintenanceLongConds`). An admin may instead schedule maintenance (R-CLI-40). Gaps: the limit is fixed at 4 h (a `ha.maintenance_alert` key would be a schema change, which is the owner's); `dmzctl ha status` does not show the age yet.

**R-CLI-40** (planned; Q-APPLY-11) Scheduled maintenance. `dmzctl ha maintenance schedule --start <time> --for <duration>` shall switch maintenance on at the start and off at the end. Proposed gates, to be confirmed before it is built: (1) the start is refused unless failover readiness (R-HA-27) is `ready` when the window opens, and the window does not open, with an alert, if it is not; (2) the end is refused, and the alert stays, while this node is the only one able to serve (the peer is not ready), so a window never ends into an outage; (3) one window at a time, with a maximum length (default 8h); (4) it needs the same confirmation as `ha failover`; (5) every start, end and refusal is an event (Q-LOG-1) with who set it. The schedule is stored under `/var/lib/dmz` and survives a restart.

**R-CLI-41** (built, gap; TestDiag_RCLI41_CollectsAndSurvivesMissing, TestDiag_RCLI41_SampleRates; Q-DIAG-1) `dmzctl diag [--sample SECONDS] [--out FILE]` shall collect, read-only, hardware and runtime detail into one archive: system and DMI, CPU and memory statistics, CPU timing history sampled each second, interrupts and their affinity, network device counters and ethtool detail, softnet statistics, PCI and modules, conntrack, routes, nft counters, the sysctls, and dmzd's own status, readiness verdict and role history. A manifest lists every item with its command, duration and failure; one failing or missing item never stops the report. The groups are in docs/dev/design/diag-report.md. Built: the command, the manifest, the per-device and sampled items (`report.json` holds per-CPU busy percent for every second, interrupt rates, softnet drops and squeezes, device rates). Rig block AQ (`tests/rig/suite_a.py`, phase A, `diag`; passed on hostc in runs 215 and 222) checks the archive on a real node, including that the anonymized one holds none of the node's own identifiers. Gap: the cpufreq, thermal and PCI items depend on what the hardware exposes; output is `.tar.gz` only; no size limit on `slabinfo`, `dmesg` or the journal tail.

**R-CLI-42** (built, gap; TestMAC_RCLI42, TestIPv4_RCLI42, TestIPv6_RCLI42, TestNotAnAddress_RCLI42, TestNames_RCLI42, TestLeakScan_RCLI42, TestRealisticDump_RCLI42, TestDiag_RCLI42_Anonymized, TestDiag_RCLI42_LeakStopsTheReport; Q-DIAG-1) `--anonymize` shall remove identities and keep relationships: MAC addresses keep the vendor prefix (not with `--strict`) and the rest is a keyed pseudonym; IP addresses are mapped prefix-preserving, with loopback, multicast and special ranges kept; hostnames, domains, DNS and DHCP names, machine ids, serials and UUIDs are replaced or dropped; secrets are always redacted as R-AI-2 and R-AI-3 say. The key is random per run and in memory; `--keep-map FILE` (mode 0600) is the only way back. Before writing, a leak scan checks the output for every raw identifier the collector saw, and a hit stops the report, naming the kind of value and never the value. Built: `internal/anon` (the mapping, the names, the leak scan). `dmzctl diag --anonymize [--strict] [--keep-map FILE]` runs it over every item, redacts secrets always (R-AI-2/3), drops serials and the machine id, and refuses to write when the leak scan finds a raw identifier. Gap: the hostnames it registers are the host name, its short form and the resolver's search domains, so a name that appears only inside a tool's output (a DHCP client name, a peer's name in a log line) is not replaced; the first octet of a public IPv4 address is mapped within the public first octets and is kept for 100, 169, 172 and 192, whose lower bits may land in a private-looking range.

**R-CLI-43** (planned; Q-DIAG-1, Q-LOG-2) The MCP tool `dmz_diag` (read scope) shall return the report anonymized, never raw.

**R-CLI-44** (built; TestHealthy_RCLI44_AllPass, TestSelectAndUnknown_RCLI44, TestBrokenConfig_RCLI44, TestReadOnlyAndLocalOnly_RCLI44, TestPrint_RCLI44, TestCommand_RCLI44_ExitCodes, TestIDsUnique_RCLI44; F-5) `dmzctl test [--json] [CHECK...]` is the self-test of a running box: it checks, from the box itself, that the box does what its configuration says. It **never changes state** (it runs only read-only commands: `nft -j list`, `systemctl is-active`, `ip -j route|addr|neigh show`, `ss -l`, `chronyc tracking`, one `ping`) and **never sends traffic to a third party** (no internet target; the sockets it opens are the box's own LAN addresses, its Kea and management sockets; the one packet that leaves the box is an ICMP echo to its own next hop, R-CLI-46). The doctor's MTU internet probe is not part of it. Each check has an id and `dmzctl test <id>...` runs only those (in table order; `config` always loads the model silently). An id that is not known exits 2 with `dmzctl test: unknown check "<id>" (known: ...)` on stderr. A config that does not load makes `config` fail and every other check skip (`needs a valid config`). Outcomes: `pass`, `fail`, `skip` (the check does not apply here, or its tool is not installed; never a failure). Exit status: 0 when no check failed, 1 when at least one failed, 2 for the unknown id (usage). Human output: `dmzctl test <version>`, one line `  <pass|FAIL|skip> <id, 16 wide> <text>` per check, a blank line and `<n> passed, <n> failed, <n> skipped`. `--json`: `{"version", "exit", "results": [{"id", "result", "text"}]}`. Code: `internal/ctl/selftest`; the check function is shared, so a caller other than the CLI gets the same results (R-CLI-47).

**R-CLI-45** (built; TestChecks_RCLI45_RCLI46_Outcomes) The data-path checks. `rules.rendered`: `/etc/dmz/nftables.nft` on disk equals what the config renders (a missing file or a difference fails; the message points to `dmzctl apply --check`). `rules.loaded`: `nft -j list table inet dmz` succeeds, every `chain` the rendered file declares is loaded and the table holds rules. `nat.loaded`: skip when the rendered ruleset has no `masquerade` or `snat`; otherwise the loaded ruleset must have such a rule. `services`: every unit of the config's service list (`dmzctl status`, R-CLI-18) is `active`; the failing ones are named with their state. `forward.sysctl`: `net.ipv4.ip_forward` is 1. `route.default`: an IPv4 default route exists, and when `wan.gateway` is configured one default route uses it.

**R-CLI-46** (built; TestChecks_RCLI45_RCLI46_Outcomes, TestAPILan_RCLI46, TestHA_RCLI46_RoleAndVIP, TestSharedStandbySkipsGateway_RCLI46) The service and pair checks. `wan.gateway`: one `ping -c 1 -W 2` to the configured WAN gateway (else the default route's); a gateway that drops ICMP still passes when the neighbour table has a resolved entry for it; skip on a shared-WAN standby (the port is not ours before takeover). `dns.answer`: for every LAN with `dns.enabled`, a UDP query for `localhost. A` to the LAN address, port 53 (the resolver answers it itself, so no upstream is asked); a response with code NOERROR or NXDOMAIN passes, no answer or another code fails. `dhcp.kea`: Kea answers `status-get` on its control socket; `dhcp.socket`: `ss` shows a UDP socket on port 67; both skip when no LAN has DHCP. `daemon.api`: dmzd answers `GET /v1/version` on its management socket (skip without one, as under a scratch `DMZ_ROOT`). `api.lan`: when `firewall.lan_to_local` lists `api`, a TCP connect (no request, no token) to the first LAN address, port 8443; else skip. `ha.state`: with HA, the VRRP state file says MASTER or BACKUP and the LAN VIP is on an interface exactly when the role is MASTER (FAULT, no file, a master without the VIP or a backup holding it fail); skip without HA. The pair's own checks (peer reachable, drift, version skew, the guard) are the doctor's: `doctor` runs `dmzctl doctor`'s findings without the lease-names reconcile trigger and fails on any defect (warnings pass and are counted). `time.sync`: `chronyc tracking` has leap status `Normal` and a system time offset of at most 1 s (skip without chronyc). Gaps: the nftables counters path (a probe packet that proves forward and NAT counters move) is not built, because every such probe needs a packet through the box from a second host; the rig does it (F-5 follow-up); `dns.answer` tests the resolver on the LAN address, not the path from a client.

**R-CLI-47** (built; TestSelfTest_RCLI47_Endpoint, TestDaemonHook_RCLI47, TestTools_RAI1_Transports, TestProxy_ScopeTable; Q-AI-1, F-5) The MCP tool `dmz_test` returns the results of R-CLI-44 (the same function, `selftest.Execute`). `dmz-mcp` runs as the user, usually on another machine, and reaches dmzd over the API with a plan token (R-AI-1), so it cannot read the box's sockets and tools itself: the daemon runs the checks. `GET /v1/test` (read scope, like `GET /v1/doctor`) answers `{"version", "exit", "results": [{"id", "result", "text"}]}`, the shape of `dmzctl test --json`; `?check=<id>` (repeatable) runs only those, an unknown id is a 400 with the list of known ids, and a build without the self-test answers 501. Inside the daemon the version check is the daemon's own. The tool takes an optional `checks` array. `dmzctl test` does not depend on it.

**R-CLI-50** (built, gap; TestStatus_RCLI50_Table, TestStatus_RCLI50_ReadOnly, TestSample_RCLI50_SeenUpTo, TestObserve_RCLI50_PeakIsADailyMaximum, TestSeen_RCLI50_RoundTrip; Q-NET-5) **`dmzctl shaping status | sample`.** `status` is read-only (it runs `tc qdisc show` and `tc filter show` only): it prints the configured rates, overhead, nat and ack-filter, the HA role (under HA), the egress qdisc on the WAN (or underlay), the CAKE qdisc on `ifb-<if>`, the ingress redirect, and a `seen up to` line, and exits 0 when the node is as it should be (shaping in place on a node that shapes, absent on a standby) and 1 when not (the line says what to run). Without `wan.shaping` it says so and notes a leftover qdisc. The `seen up to` value is the passive peak of the WAN's interface counters (`/sys/class/net/<if>/statistics/{rx,tx}_bytes`): `sample` (run every 60 s by `dmz-shaping-sample.timer` while the node shapes) folds the average rate between two reads into one maximum per day, kept 14 days in `/var/lib/dmz/shaping-seen.json`; a counter reset or a different interface starts over; the value is a lower bound of the line speed, because a link that was never saturated never shows its ceiling (Q-NET-5 item 2). **Not built, future improvements:** `dmzctl shaping measure` and `shaping setup` (F-15), continuous autorate (F-14), the doctor's `bufferbloat: shaping would help` finding and the overhead hint from the MTU sweep (Q-NET-4; with the doctor work). **Gap:** the counters are those of the physical WAN interface, so `down` is measured before the ingress shaper drops anything.

**R-CLI-51** (built; TestApply_RCLI51_LabelAndQuiet, TestEveryCommand_RCLI51_CallsTheLabel, TestProgram_RCLI51_Label; owner, 2026-11-18: "every command should give me a short label at the top with the tool and version, and a --quiet option which turns this off") Every program (`dmzd`, `dmzctl`, `dmz-client`, `dmz-setup`, `dmz-vpn`, `dmz-ha-guard`, `dmzd-witness`, `dmz-mcp`, `dmzd-webbs`) shall print one label line, `<tool> <version>` (for example `dmzctl 1.40.31`), as the first thing it does, on **stderr**, so that its output, a `--json` document or a pipe, is not changed. The label is shown when stderr is a terminal (a person is looking); `DMZD_BANNER=always` shows it also when piped or captured. The global option `--quiet` (anywhere before a lone `--`) and `DMZD_QUIET=1` switch it off; the program never sees `--quiet`. `--version` and `version` print the version themselves and get no second line. Scripts, systemd units, the Kea hook and the tools that capture a command's output therefore stay as they were.


**R-CLI-52** (built; rig 1b T1.* (written, not yet run); TestHostTakeover_RCLI52_StateMatrix, TestRollbackScript_RCLI52_RestoresOnlyWhatExists, TestConfirm_RCLI52_RefusesWithoutNetworkd, TestCheck_RCLI52_RequiredAndIgnored, TestUnreadableHint_RCLI52, TestTakeover_RCLI52_RefusesWhenNftablesKernelBroken, TestTakeover_RCLI52_RenameLinksHint, TestTakeover_RCLI52_RefusesAtF1WhenTheSyncKeyIsMissing, TestSaveBefore_RCLI52_RecordsTheFirewallAndSSHUnits, TestDropTables_RCLI52, TestTakeover_RCLI52_RecordsTheFirewallBeforeChangingAnything, TestCheck_RCLI52_SecretRows, TestCheck_RCLI52_OtherSecretsAreOnlyWarned, TestCheck_RCLI52_LockOutRow, TestTakeover_RCLI52_RefusesALockOut, TestTakeover_RCLI52_F2RollbackIsSynchronousAndVerified, TestTakeSnapshot_RCLI52_StaticAddressesAndDefaultRoute, TestRollbackScript_RCLI52_WholeScriptRunsEveryStageInOrder, TestRollbackScript_RCLI52_KernelSettingsAndBootFilesComeBack, TestTakeover_RCLI52_AdoptsOpenConnectionsBeforeTheApply; local KVM test 2026-11-22; owner field incident 2026-11-21 "tried to takeover on a new field unit, failed due to missing ha/sync.key, and it left me unable to connect"; TestAdopt_RCLI52_HostnameIsAValidLabel, TestAdopt_RCLI52_DraftOfAnFQDNBoxValidates; report-35, report-36, report-37, owner field test 2026-11-20: "Double check every step involved in host-related changes. Ensure that we have a clear failure path and known failure points. We should also have a regression test to know what we can ignore or require.") `dmzctl host` (check, takeover, confirm) shall have these failure points and no others, each with its stated outcome. **Required (host check says FIX, takeover refuses before it changes anything):** not Arch; NetworkManager active or enabled (check only: the takeover is what removes it); a netctl profile active; `nft`, `ip`, `wg`, `conntrack` or `ethtool` missing; an invalid gateway.yml; **a secret file the apply needs that is missing, empty, a symlink or readable by group or others** (`secret <path>`: the HA password `ha.auth_pass_file` and the sync key `ha.sync_key_file` when an HA pair is configured; the row names the file, why, and `dmzctl bootstrap` / `dmzctl secret generate PATH` / `dmzctl secret set PATH`; any other named secret, such as the HE update password, is only a warn, R-WEB-37); **the lock-out** (`lock-out`, only when `SSH_CONNECTION` is set, so never from the console): the interface that carries the admin's session (the local address of `SSH_CONNECTION`) becomes the WAN while `firewall.wan_to_local` has no `ssh`, or is named by no zone, no HA link and no declared link of the configuration; the row says to run the takeover from the console or to add `ssh` to `firewall.wan_to_local` (which opens ssh on the WAN, rate-limited). Also a FIX: the session arrives on the WAN and `firewall.hold_ssh` is not `all` even though `wan_to_local` has ssh (the hold ruleset admits ssh only on the other interfaces, so the apply cuts a WAN-side session), or `firewall.hold_ssh` is `none` (no ssh at all during the hold). A warn row of the same name: the interface keeps its zone but the session address is not one of the configuration's. There is no override flag. **Ignored (info or warn, never refuses):** systemd-networkd not running, port 53 in use while `dns` is off (with `dns` on it is R-CLI-67: the takeover suppresses the owner, R-CLI-68), docker running, an empty machine-id, no NetworkManager installed. **F1** the takeover runs the preflight first and, on any FIX other than NetworkManager, stops with the list and has changed nothing (no timer armed). **F2** after the dead-man timer is armed, a failing step (disabling NetworkManager, starting systemd-networkd, applying the configuration) names itself, runs the rollback at once and **synchronously**: the script file is run with `sh` and waited for (120 s; `systemctl start` of the transient unit returns when the process starts, not when it ends, and is not used), and only then the timer and its service are stopped (a retry is not refused as "already waiting", and the old timer cannot undo a later success). The way back is then **verified** against the snapshot taken before the takeover (kept in the process and copied to `/var/lib/dmz/takeover-snapshot.json`): the default route (a static one: same gateway and device) and each static address of the physical NICs must be present (a DHCP address or default route is left to its client and not checked; a device that no longer exists is skipped, as the script skips it). A mismatch, or a script that ended with an error, runs the live-restore part (`/usr/lib/dmz/takeover-live-restore.sh`, the same commands as the end of the script) once more and checks again; if it is still wrong the command prints the block `THE NETWORK WAS NOT RESTORED` with what is missing and the manual commands (`sh /usr/lib/dmz/takeover-rollback.sh`, the `ip addr add` and `ip route replace` lines), exits non-zero and sets the status file to `failed`; **ssh is left as it was** (owner, 2026-11-21: "if we have ssh allowed, and takeover fails, we should ensure that ssh is still allowed after a failed setup"): the apply enables `nftables.service` with a drop-in that loads the hold ruleset and rewrites `/etc/nftables.conf`, so before anything changes the takeover records, in `/var/lib/dmz/takeover-before/`, the live `nft list ruleset`, `/etc/nftables.conf` (or a marker that it did not exist), the enabled and active state of `nftables.service`, `sshd.service`, `sshd.socket`, `iptables.service`, `ip6tables.service`, `firewalld.service` and `ufw.service`, and the drop-ins of `nftables.service.d`; the rollback script removes the drop-ins the takeover created, restores or removes `nftables.conf`, sets `nftables.service` back to its recorded enabled state, runs `daemon-reload`, and reloads the recorded ruleset when the current one differs (a box that had none has none), and the verification checks that sshd (or its socket) is active as before, that something listens on tcp 22 and that no table with an input hook and policy drop exists that was not in the record; a failure is repaired (start sshd, delete the leftover table) and checked again before the loud block; success prints `verified: ...`. NetworkManager units that are not installed are not disabled (a box without NetworkManager is a normal case, not a failure). **F3** `host confirm` refuses, leaving the timer, while systemd-networkd is not running; it masks NetworkManager only when installed. After a confirm that worked it also schedules the removal of the installer and probe logins (R-SEC-44) and sets the status file to `confirmed` (R-CLI-54). **Rollback script** (one script for the timer and for F2; order since report-45: network manager, then the saved addresses and routes, then the suppressed services (started with `--no-block`), the firewall and the status, exit status of the address restore): removes dmzd's nft table and networkd files; puts back, before the network manager returns, each kernel key of dmzd's sysctl file to its value from before the takeover (`sysctl -a` recorded in `takeover-before/sysctl.txt`: forwarding off and IPv6 on again) and removes `/etc/sysctl.d/90-dmz.conf`, `/etc/modules-load.d/dmz.conf` and `dmz-nic-tune.service` unless they existed before (`host-files.txt`), stops and disables chronyd when it was neither active nor enabled before, and puts back `/etc/resolv.conf` (the symlink or the file recorded as `resolv.link` or `resolv.conf`) and systemd-resolved's enabled and active state, which the apply's R-APPLY-40 replaced and disabled (a local KVM test of 2026-11-22 found a rolled-back box forwarding with no firewall and without IPv6); stops systemd-networkd only when it was not running before the takeover; restores NetworkManager only when it is installed. **F4** a gateway.yml that exists but cannot be read says to use sudo, not "adopt first". **F6** (report-36) the kernel must be able to do the work, and `host check` says so as FIX before anything changes: `/lib/modules/$(uname -r)` exists (a kernel updated without a reboot has no modules for the running one), `modprobe -n nf_tables nf_conntrack` succeeds (builtin counts), and `nft list tables` answers (not checked without root). **F8** (report-47) before the apply the takeover loads the table `inet dmz-adopt`, which only makes conntrack track every packet (no drop rule), and waits 8 s while the kernel's loose pickup is still on, so the connections open now are adopted as established before the apply sets `nf_conntrack_tcp_loose = 0` and `ct state invalid drop` would drop them; the table is deleted after the apply and by the rollback script; a load failure is a note. **F7** (report-37) a NIC that has another name than the config's makes the apply stop (the .link files act at the next udev run); the takeover rolls back and names `sudo dmzctl host takeover --rename-links` (from the console: each link drops briefly; the dead-man timer protects the box) or a reboot; `dmzctl bootstrap --rename-links` passes it on. Proved only by unit tests of the decision (`renameHint`, `applyOptsFor`): the fake host never reaches the apply's link-name check; dmzd-0 is the proof. The assembled rollback script is run as a whole, with shims, by TestRollbackScript_RCLI52_WholeScriptRunsEveryStageInOrder (stages in order, status rewritten before the exit, exit 0). Gaps: the real systemd behaviour (the timer firing, networkd taking links) is proved only on a real box; the rig does not run the takeover; the cause of the 2026-11-21 lock-out is not proven (no unit logs), these checks close the causes the code showed.

## Recovery, emergency access and the console login (draft, 2026-11-21)

R-CLI-53 to R-CLI-64 are **planned**: from [Q-CLI-15](../decision/Q-CLI-15.md), [Q-WEB-3](../decision/Q-WEB-3.md), [Q-WEB-7](../decision/Q-WEB-7.md) and [Q-WEB-9](../decision/Q-WEB-9.md). Terraform
manages its own recovery: every requirement here that rewrites a box's configuration refuses on a Terraform-managed box (R-CLI-57), except where it says otherwise. The webbs requirements that use them are R-WEB-46 to R-WEB-64 in [webbs.md](webbs.md).

**R-CLI-53** (built, gap; TestRollbackNow_RCLI53_CancelsTheTimerAndRestores, TestRollbackNow_RCLI53_NothingToRollBack, TestRollbackNow_RCLI53_FailedRollbackPrintsTheManualCommand, TestRollbackNow_RCLI53_RefusesWhileTheApplyLockIsHeld, TestRollbackNow_RCLI53_RunsTheScriptSynchronouslyThenStopsTheTimer, TestRollbackNow_RCLI53_RetryRestoresTheMissingAddress, TestRollbackNow_RCLI53_StillMissingIsLoudAndFails, TestRollbackNow_RCLI53_VerifiesSSHAfterwards, TestRollbackNow_RCLI53_RepairsALeftoverHoldTableAndASilentSshd, TestRollbackNow_RCLI53_SSHStillCutIsLoud, TestBootstrapRollback_RCLI53_UndoesTheWaitingTakeoverNow, rig 1b T1.* (written, not yet run); Q-CLI-15; extends R-CLI-52) **Roll back now.** `dmzctl host rollback` and `dmzctl bootstrap rollback` shall undo a takeover or a failed bootstrap **at once**, without waiting for the dead-man timer: cancel the timer,
run the rollback of R-CLI-52 (including R-CLI-64) **synchronously and verified**, exactly as R-CLI-52 F2 says (the script is run with `sh` and waited for, then the timer is stopped; the default route and static addresses are verified against `/var/lib/dmz/takeover-snapshot.json`, one retry of the live restore, then the `THE NETWORK WAS NOT RESTORED` block, a non-zero exit and the state `failed`), say whether the rollback worked and print the manual command if it did not. With nothing to roll back they say so and exit 0. They need root on the box, hold the apply lock (R-APPLY-54) and are allowed on a
Terraform-managed box (they do not rewrite the managed document). A takeover that was already confirmed is not undone by them: `dmzctl restore` is (R-CLI-56, built).

**R-CLI-54** (built, gap; TestRollbackScript_RCLI54_RewritesTheStatusFile, TestTakeover_RCLI54_WrittenScriptRunsTheStatusRewriteBeforeItsFinalExit, TestConfirm_RCLI54_SetsConfirmedAndStatusPrintsTheStates, TestTakeover_RCLI54_RunsAsATransientUnit, TestTakeover_RCLI54_SSHWarnsAndProceeds, TestTakeover_RCLI54_StatusFileWhileRunningAndFailures, TestTakeover_RCLI54_InProcessStatusStates, TestHostStatus_RCLI54_PrintsTheFile, TestTakeover_RCLI54_InternalFlagIsHidden, TestManaged_RCLI54_NeedsAConfirmedTakeover, TestBootstrap_RCLI54_LinkpairNamesAMissingHALink; report-51; Q-WEB-3; Q-WEB-3) **A detached takeover.** `dmzctl host takeover` (and `bootstrap`) shall run, after the plan is shown and answered in the terminal, as a transient systemd unit with a log file and a **status file** (done, failed, rolled back; the new
addresses; the confirm deadline), so a dropped ssh connection does not stop it. `dmzctl host status` (and `bootstrap --status`) prints that file, which is how an admin reads the result after reconnecting on the new address. Over an ssh session the takeover is **not
refused**: it warns that the connection will be lost and that the box returns to its previous state unless `dmzctl host confirm` comes from a working session. The staged pivot (a secondary address, verified from the new address, then the old one removed) is not part of
this requirement; it follows once proven on a rig. Gap: the transient unit is faked in every test (no real systemd-run, no real ssh drop); proved only on a real box or a rig. The rollback script ends by setting the state of the status file to `rolled-back` and `finished` to the time (plain sh and sed, no jq, nothing when the file is absent), whoever starts it (the timer, `host rollback`, the failed-step path); `host confirm` sets `confirmed`; `host status` prints both states with a line saying what they mean. **The status file is the proof of a takeover** (report-51): `bootstrap` (its takeover step and the join's check), `host check --tf-ready` and `host status` count the box as managed by dmzd only when the state is `confirmed` and, as before, NetworkManager is neither active nor enabled and systemd-networkd is active; the units alone are not proof, since a fresh Arch install with systemd-networkd and no NetworkManager has them too. Bootstrap's `linkpair` step refuses, naming the interface and `--rename-links`, when the HA link interface does not exist, instead of running `dmzctl ha pair`.

**R-CLI-55** (built, gap; TestTake_RCLI55_ContentsAndManifest, TestTake_RCLI55_SecretsAreNeverCopied, TestTake_RCLI55_NoRecursion, TestPrune_RCLI55_Retention, TestPrune_RCLI55_AgeAndNewestConfirmSurvives, TestSafe_RCLI55_NeverFails, TestGet_RCLI55_Resolves, TestBackup_RCLI55_CreateListShowPrune, TestBackup_RCLI55_CreateFailsLoudly, TestApply_RCLI55_PointFailureNeverFailsTheApply, TestApply_RCLI55_PointsBeforeAndAfter, TestManager_RCLI55_PointsBeforeApplyAndAtConfirm, TestManager_RCLI55_RefusedApplyTakesNoPoint, TestTakeover_RCLI55_PointBeforeAndConfirmAfter, TestTakeover_RCLI55_PointFailureNeverStopsIt, TestAdopt_RCLI55_PointBeforeReplacing, TestInstall_RCLI55_TakesARestorePoint; Q-CLI-15) **Restore points.** dmzd shall take a restore point automatically before an install, an apply, a takeover and an upgrade, and at every confirm, so a last known good always exists. A point holds `gateway.yml`, the dmz state directories and
the network files the takeover replaces; **secret files are not copied**. `dmzctl backup create|list|show|prune` manages them (`create` takes a named point on demand); retention is a count and an age, kept by `prune` and after every new point.
Built (internal/restorepoint, internal/ctl/backup): a point is the directory `/var/lib/dmz/restore/<UTC stamp>-<reason>/` (mode 0700) with `manifest.json` `{time, reason, version, files: {path: sha256}, secrets_needed: [names]}` and the files below `files/`: `etc/dmz/gateway.yml`, every regular file of `/var/lib/dmz` except the restore directory itself, `etc/systemd/network/*-dmz-*`, and `extra/nm-units.txt` (the takeover's record of the NetworkManager unit states). A secret is recognised by the secret-file table (internal/secretfiles, the keys `gateway.yml` names) or by the extension `.key`, `.secret`, `.token`, `.pem` below `/var/lib/dmz`; it is **never copied**, its path goes into `secrets_needed`. Reasons: `install` (`dmzd-webbs install` over the node's gateway.yml; `dmzctl host adopt --write` over an existing one), `apply` (the in-process `dmzctl apply` and the daemon's apply), `takeover`, `confirm` (the daemon's confirm, `dmzctl host confirm`, and a successful in-process apply: the newest `confirm` point is the **last good**), `upgrade` (the package's pre-upgrade hook runs `dmzctl backup create --reason upgrade`, failure-tolerant), `pre-restore` and `manual`. Taking a point **never fails the action that triggered it** (one stderr line); only `dmzctl backup create` itself fails. Retention (constants `restorepoint.KeepCount` = 10 and `restorepoint.MaxAge` = 30 days): the newest 10 points are kept, older ones than 30 days are dropped, and the newest `confirm` point is never dropped; `prune` applies it and runs after every new point. **Gap:** the points of the daemon's apply go to `/var/lib/dmz/restore` of the real root only (no test of the daemon's `Points` hook against a real directory beyond the hook itself); the point is a plain copy, so a point of a box with a very large state directory is large (no size limit); the NetworkManager state is a unit-state list, not a copy of NetworkManager's connection profiles; no run on a rig.

**R-CLI-56** (built, gap; TestRestore_RCLI56_RefusesOnAManagedBox, TestRestore_RCLI56_RefusesAnInvalidPoint, TestRestore_RCLI56_ShowsAsksAppliesAndNamesSecrets, TestRestore_RCLI56_ListsMissingSecrets, TestRestore_RCLI56_RefusesWhileTheApplyLockIsHeld; Q-CLI-15) **Restore.** `dmzctl restore POINT` and `dmzctl restore --last-good` shall validate the point, show what changes, hold the apply lock, apply the point under the rollback window (R-APPLY-52) and report which secrets must be supplied again
(`dmzctl secret check`, R-API-12) instead of restoring them. A restore refuses on a Terraform-managed box and says that Terraform state is the recovery there (R-CLI-57).
Built (internal/ctl/backup): it validates the point's `gateway.yml` with the core validator (an invalid point changes nothing), prints the unified diff against `/etc/dmz/gateway.yml` and the `secrets_needed` that have no value now (the presence check of `dmzctl secret check`), asks `y/N` unless `--yes`, takes a point named `pre-restore` of the current state, then applies the point's `gateway.yml` through the normal apply (`cli.ApplyDocument`: through the daemon with its rollback window and the save at the confirm, else in-process with the old file written back when the apply fails) and prints which secrets to supply again. `--last-good` restores the newest `confirm` point and says so when there is none. **Gap:** the apply lock is held while the `pre-restore` point is taken and released before the apply, which takes it itself (the daemon or the engine; holding it across would block them), so a restore refuses while an apply runs but another apply can start between the two; the daemon path of a restore is not tested here (the apply through the daemon is, in the api tests); only `gateway.yml` is applied, the restored state files and network files of the point are not written back (the apply regenerates them from `gateway.yml`).

**R-CLI-57** (built, gap; TestMarker_RCLI57_RoundTrip, TestRefuse_RCLI57_NamesTheMarkerAndTheWayOut, TestRelease_RCLI57_RecordsAndAReadoptClears, TestManaged_RCLI57_WhichCommandsRefuse, TestUnmanage_RCLI57_ConfirmYesAndRelease, TestUnmanage_RCLI57_LogsAndNothingToDo, TestUnmanage_RCLI57_RefusesThroughTheRemoteTransport, TestUnmanage_RCLI57_NeedsRootOnARealRoot, TestApply_RCLI57_MarkerOnlyOnSuccessAndOnlyWithTheField, TestApplyRequest_RCLI57_ManagedByIsSentOnlyWhenSet, TestInstall_RCLI57_RefusesOnATerraformManagedBox, TestEdit_RCLI57_SaveRefusesOnATerraformManagedBox, TestDoctor_RCLI57_WarnsOfAReleasedBox; Q-WEB-7, Q-CLI-15; the restore refusal is built (TestRestore_RCLI56_RefusesOnAManagedBox); the doctor row is managed.released (warn) until R-DOC-7 is built; the marker is the file /var/lib/dmz/managed, written when the apply succeeds, by the request field managed_by (note under R-API-12); a new Terraform apply clears the release record) **Terraform owns the box it adopts.** The first successful `dmz_config` apply shall write `managed_by: terraform` to the node's state (not into `gateway.yml`). While it is set, `dmzctl` and `dmzd-webbs` refuse to install, edit, apply or restore the
configuration, naming the marker and the way out. The only release is `dmzctl unmanage`: root on the node, from the console or a local shell, logged and raised by doctor (R-DOC-7); it is not reachable through the API or webbs. A box that never adopted Terraform is local-managed and has no marker.

**R-CLI-58** (built, gap; Q-CLI-15, Q-CLI-17; TestResolve_RCLI58_Q_CLI17, TestStart_RCLI58_Q_CLI17_DefaultFromIsAllRFC1918, TestStart_RCLI58_Q_CLI17_DaemonRefusesWanSideWithoutFrom, TestNets_RCLI58_Q_CLI17_AcceptsOneString, TestListenOn_RCLI58_Q_CLI17_PrivateAddressNeedsNothingElse, TestListenOn_RCLI58_Q_CLI17_SeveralPrivateAddresses, TestListenOn_RCLI58_Q_CLI17_RepeatedFrom, TestListenOn_RCLI58_Q_CLI17_AddressNotOnTheInterface, TestValidate_RCLI58_Refusals, TestParseDuration_RCLI58, TestStart_RCLI58_RuleAddressListener, TestStart_RCLI58_AddressAlreadyThereIsNotAddedNorRemoved, TestStop_RCLI58_OffAndExpiryRevertEverything, TestStop_RCLI58_RemovesTheAddressItAdded, TestStart_RCLI58_FailureLeavesNothing, TestRecover_RCLI58_RemovesAnExpiredOrphan, TestRecover_RCLI58_ReestablishesForTheTimeLeft, TestRecover_RCLI58_ReinsertsAMissingRuleAndAddress, TestRecover_RCLI58_UnrestorableInterfaceCleansUp, TestRecover_RCLI58_ForeignAddressGoneCleansUp, TestRecover_RCLI58_BindFailureCleansUp, TestRecover_RSEC45_NoTokenNoListener, TestRecover_RCLI58_NoStateRevokesStrayToken, TestTick_RCLI58_ReinsertsTheRuleAfterAnApply, TestListenOn_RCLI58_RefusesBeforeAskingTheDaemon, TestOffAndStatus_RCLI58, TestNoDaemon_RCLI58, TestListenOn_RCLI58_Q_CLI17_MissingInterfaceListsTheInterfaces) **Emergency listener.** `dmzctl emergency listen-on INTERFACE [--address ADDR] [--from CIDR]... [--for DURATION]`, with `emergency off` and `emergency status`, root on the console. It shall: require the positional INTERFACE (a missing one is a usage error that prints the usage and lists the interfaces of the machine that have an address; there is no `--iface` flag) and refuse (changing nothing, exit non-zero) an interface with no address; without `--address` use the interface's one private (RFC1918) IPv4 address (several: refuse, list them, ask for `--address`); default `--from` to all of RFC1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) when the listener address is private and the interface is not WAN-side; require an explicit `--address` for a public address and `--from` for a public address, an IPv6 address or a WAN-side interface (R-API-8), before anything is done; accept `--from` more than once (one temporary rule with an anonymous set `ip saddr { a, b, c }`; the state and `emergency status` list them); add `--address` to IF only if IF lacks it (allowed only on an interface that already has an address) and remove it with the listener; render one temporary firewall
rule that admits only the source networks to the listener's port on IF; start the TLS listener (R-API-3) on the address; and mint a one-time token of scope `apply` that is printed on the console only (R-SEC-45). Everything is reverted when the time ends or on `off`, including after a restart of dmzd. A wildcard,
a name, `0.0.0.0/0` and `::/0` are refused, by dmzctl before the daemon is asked and again by the daemon, which resolves the defaults itself (the request carries `from` as a list, an old single string is read as one); dmzctl does not know the WAN side, so a WAN-side refusal comes from the daemon. The duration has a default and a hard maximum (details: Q-CLI-15, Q-CLI-17). It is allowed on a Terraform-managed box. The exception to R-API-3 and R-API-8 is R-API-13; the alert is R-DOC-7.
As built (decisions where the spec was silent): the interface is read with `ip -j addr show dev IF` (link-local IPv6 ignored); an interface with only a public IPv4 address and no `--address` is refused; a WAN-side interface is one with an address in the model\'s WAN-side set; the default lifetime is `DefaultSeconds` = 30 min and the hard maximum `MaxSeconds` = 60 min (`internal/emergency`), a longer `--for` is refused, not cut; the port is the API port of R-API-8 (the port of `--listen`, else 8443); the address is added as /32 (/128) and removed at the end only when dmzd added it; the rule is inserted at the top of the input chain of table `inet dmz` with the comment `dmzd-emergency` and removed by its handle; `dmzctl` asks the running dmzd over the root unix socket (`POST|GET|DELETE /v1/emergency`, scope admin, refused by every network listener before the token check); the state is `/run/dmz/emergency.json` (never the token). After a restart of dmzd (`Recover`) a listener whose expiry is still in the future is **re-established**: the same address and port, the same expiry and the same token (its hash is in `/run/dmz/emergency-tokens.json`; it is never minted again or printed), the rule kept when the live table still has one with the comment `dmzd-emergency` (a duplicate is removed) and inserted once when not, the address added again only when dmzd had added it; when the expiry has passed, or the interface, the address, the token file or the bind cannot be restored, rule, address, token and state are removed and the reason goes to the daemon log. Gaps: (1) an apply replaces table `inet dmz` and drops the temporary rule, so the daemon re-inserts it on its next tick (every 5 s), leaving a window of up to 5 s; (2) the rig has not exercised it on a real box (`nft` insert syntax is checked only against a fake runner).

**R-CLI-59** (built; TestHelp_RCLI59_NamedCommandsAreReal, TestHelp_RCLI59_TopicsAndList; Q-CLI-15) **Help topics.** `dmzctl help` with no argument lists topics; `dmzctl help bootstrap`, `dmzctl help dr` (backup, restore, rollback) and `dmzctl help emergency` print documentation embedded in the binary, so it works on a box with no docs. A test fails when a command named in a topic or a MOTD
line is not a real command. Commands that are planned and not registered yet (backup, restore, unmanage, emergency, webbs) are an explicit allow-list in that test, with the requirement ids; the list shrinks as they are built.

**R-CLI-60** (built, gap; TestMotd_RCLI60_Lines, TestMotd_RCLI60_WebbsAndPairingCodesAreSeparateLines, TestMotdProfile_RCLI60_ConsoleOnly; Q-CLI-15) **The console MOTD.** A direct console login shall show a short message (about eight lines, 80 columns, plain text) that names only the most important commands: how to bootstrap, how to add an emergency listener, and `dmzctl help`, plus the webbs code and the pairing
code on separate lines while webbs mode is on (R-WEB-59). It is rendered by `dmzctl motd` and is not shown on an ssh login (how the console-only rule is kept is a detail to check against the Arch defaults of sshd and login). Built as follows: `/etc/profile.d/dmz-motd.sh` (package dmzd-tools, packaging/arch/dmz-motd.sh) runs `dmzctl motd` for an interactive login shell with no `SSH_CONNECTION` or `SSH_TTY` whose tty is `/dev/tty[0-9]*` or `/dev/console`. The lines are: `dmzd gateway console`; `Not configured. Start:      dmzctl installer enable  (asks the network)` and `From a draft:               dmzctl host adopt --write (dmzctl help bootstrap)` (both dropped once a gateway.yml exists); `Emergency listener:         dmzctl emergency listen-on (dmzctl help emergency)`; `Backup, restore, rollback:  dmzctl help dr`; `All help topics:            dmzctl help`; then, from `/run/dmz/webbs-mode` (JSON `{"webbs_code","pairing_code","pairing"}`, written by dmzd-webbs; absent or unreadable means off), `webbs code:` and, only while `pairing` is true, `pairing code:` as two lines; then the R-CLI-61 warning. Only the Arch package installs the script so far (gap: the RPM and Debian packages do not).

**R-CLI-61** (built; TestMotd_RCLI61_ManagedBoxDriftWording, TestDoctor_RCLI61_ManagedBoxDriftWording, TestCheck_RCLI61_Drift, TestMotd_RCLI61_DriftWarning, TestDiagnose_RCLI61_ConfigChangedSinceApply, TestApplyConfirm_RAPPLY52_53, TestApplyRecap_RAPPLY47; owner, 2026-11-21: "Login should also check datestamp on gateway.yml and the last run of apply - if there are changes to gateway.yml, we should warn") **A changed gateway.yml is announced at login.** The login message and `dmzctl doctor` shall warn when `/etc/dmz/gateway.yml` is **newer than the last confirmed apply** and its content differs from what was applied (the hash of the applied document is
recorded at confirm; the modification time is the first test and the hash removes the false alarm of a `touch`). The warning says when the file changed, when the last apply was, and what to run (`dmzctl diff`, `dmzctl apply --check`, then `dmzctl apply`). On a Terraform-managed box the same finding is worded as drift (a hand edit that the next
plan will overwrite) and is a doctor warning. With no recorded apply the login says the configuration was never applied. The check reads two files and never fails a login. Built: `/var/lib/dmz/applied.json` `{"time":RFC3339,"sha256":...}` is written at `Manager.Confirm` and after a successful in-process `dmzctl apply`; `dmzctl motd` and `dmzctl doctor` (row `config.applied`, warn) read it. `dmzctl diff` does not exist, so the text says `dmzctl validate` first. On a Terraform-managed box (the marker of R-CLI-57; `managed.Read`) `dmzctl motd` and `dmzctl doctor` word the finding `gateway.yml was changed by hand on <date>; this box is Terraform-managed, so the next apply will overwrite it: change it in Terraform, or release the box with dmzctl unmanage`, with no `dmzctl apply` advice (`driftWording(managed, ...)` in internal/applied; both callers pass the marker).

**R-CLI-62** (built, gap; TestTFReady_RCLI62_AllOK, TestTFReady_RCLI62_EachRowFailsAlone, TestTFReady_RCLI62_NoConfigIsOneFix, TestTFReady_RCLI62_PairNeedsTheHALink, TestTFReady_RCLI62_ReadOnlyAndNoProbing; Q-WEB-7) **`dmzctl host check --tf-ready`.** The check of R-WEB-61: management address answers from the workstation's side (an address and the CIDR to test from), the `api` rule is rendered, the listener is up, the fingerprint is printed, a token of scope `apply` exists, `dmzd` runs, the takeover is confirmed and, for a pair, the HA link is up and both nodes were checked. Each line is OK or FIX
with the command that fixes it; exit 0 only when all are OK. Gap: the rendered nft rule is inferred from the model, not read from the rendered file; the listener address is the zone's address with port 8443 (the port of `selftest api.lan`), not read from the dmzd unit; the workstation's side is a check of the config's networks, not a probe; "both nodes were checked" of a pair is not done (run it on each node).

**R-CLI-63** (planned; Q-WEB-9) **The local-managed change path.** For a box that is not Terraform-managed the one supported path is edit `gateway.yml`, `dmzctl validate`, `dmzctl apply --check`, `dmzctl apply`, `dmzctl confirm`. The owner's field finding that hand edits did not take effect (2026-11-21) is a bug to reproduce and fix first: a report in `bug_reports/` and a test that edits the file and
sees the change reach the running box; this requirement is not built until that test passes. `dmzctl help dr` and the review of webbs name this path.

**R-CLI-64** (built, gap; TestLiveRestore_RCLI64_StaticIPv4NextToSLAACIsRestored, local KVM V6, report-44; TestRollbackScript_RCLI52_WholeScriptRunsEveryStageInOrder, TestRollbackNow_RCLI53_VerifiesSSHAfterwards, TestLiveRestore_RCLI64_StaticAddressesAndRoutesOnly, TestLiveRestore_RCLI64_HostileInputIsSkipped, TestRollbackScript_RCLI64_RenamesTheNICsBackFirst, TestTakeover_RCLI64_ScriptRestoresTheLiveAddresses; Q-WEB-9, report-39) **Live addresses come back.** The takeover shall save the live addresses and routes of every interface it touches before it changes anything, and a rollback (R-CLI-52, R-CLI-53) restores them. The output says whether the restore worked and prints the manual command when it did not. A box that had no network manager keeps its previous addresses after a rollback, not the migrated ones. Only the static addresses and routes of the physical NICs are saved: a NIC with a dynamic (DHCP) address is left to its client, kernel and dhcp routes are not restored, and a NIC renamed by `--rename-links` (which `dmzctl takeover` always uses) first gets its old name back: the script finds it by MAC, right after dmzd's `.link` files are removed and before the previous network manager returns, so that manager's configuration, its DHCP client and the address restore find the interface they name (a name already taken is left alone). **Gap:** no run on a rig or hardware yet; the output says that the restore ran through the script's exit status, not line by line. The same rollback also restores the firewall and the boot-time loading of the ruleset and verifies ssh (see R-CLI-52 F2, R-CLI-53), and its verification checks these saved addresses and the default route (`/var/lib/dmz/takeover-snapshot.json`).

**R-CLI-65** (built; TestShared_RCLI65_PrimaryAndSecondaryValidateAndResolve, TestShared_RCLI65_HABlockEqualsTheWebbsDraft, TestShared_RCLI65_OutsideTheLANIsReAsked, TestShared_RCLI65_StaticWANVIPShapeHasNoSharedKeys, TestShared_RCLI65_SharedOnStaticWANSwitchesOnYes, TestShared_RCLI65_SharedOnStaticWANNoFallsBackToVIP, TestShared_RCLI65_BirdWANRefusesShared, TestShared_RCLI37_RCLI65_StandaloneFileToSharedKeepsUnrelatedKeys, TestShared_RCLI65_VIPShapeStaysAvailableOnDHCP, TestShared_RCLI37_RCLI65_RerunKeepsValues, TestShared_RCLI65_StaticWANOnASharedFileSwitchesToDHCP, TestShared_RCLI65_NoHAKeepsTheSharedKeys; owner, 2026-11-21: "dmzctl setup seems to assume either standalone or vip-ha, and once we get to shared WAN address for shared-ha we have no path forward") **`dmz-setup` builds the shared-WAN pair.** After "configure an A/B failover pair" `dmz-setup` always asks the shape (default `vip`, or `shared` for a file that is a shared pair): `vip` (static addresses, the existing questions, unchanged) or `shared` (one WAN address held by the active node, R-SW-1, R-WEB-6). For `shared` it asks the role, the HA link and peer as for `vip`, then `peer_lan` (the other node's own LAN address; default the next host address after this node's own; must be inside the LAN), an optional `witness` (blank or `-` = none; inside the LAN), the takeback delay (integer seconds, at least 30, default 300; an existing takeback mode other than `delay` is kept and not asked), the shared LAN address, the VRRP id, the secret, `preempt`. It asks no shared WAN address and writes no `vip.wan`; it writes `ha.wan.shared: true`, `peer_lan`, `witness` (when given), `takeback {mode: delay, delay}`, `auth_pass_file` and `sync_key_file` (Q-HA-27), and the `ha:` block equals the one the page drafts (R-WEB-6) apart from `preempt`, which setup asks and the page does not write. `shared` on a WAN that is not on DHCP says plainly that the shape needs DHCP and asks "switch the WAN to DHCP" (default no; yes for a file that is a shared pair already); on yes the WAN address becomes `dhcp` and `wan.gateway` is dropped, on no the vip shape is configured with a message. A bird WAN refuses `shared` with the reason (R-HA-22) and continues with the vip shape. A re-run keeps the previous values as defaults and keeps unknown keys (R-CLI-37); answering no to HA keeps the shared keys (Q-CLI-5).

**R-CLI-66** (built, gap; TestConvert_RCLI66_VIPHappyPath, TestConvert_RCLI66_SharedHappyPathAndTheDraft, TestConvert_RCLI66_VIPHABlockEqualsTheDraft, TestConvert_RCLI66_PlaceholdersForUnknownMACs, TestConvert_RCLI66_HAVLAN, TestConvert_RCLI66_IPv6LANAndFurtherZones, TestConvert_RCLI66_Refusals, TestConvert_RCLI66_NoHALinkListsTheNICs, TestConvert_RCLI66_ExistingOutputNeedsForce, TestConvert_RCLI66_NoSecretAnywhere, TestConvert_RCLI66_NoPreempt, TestConvert_RCLI66_WANDHCPSwitchesAStaticWAN; owner, 2026-11-21: "I think that dmzctl ha convert --shape seems good -- let's use that to generate a gateway.yml for the backup firewall and create the changes made for the master. What happens if we change the master without the secondary being available? We can let the admin copy the gateway.yml to the backup and start it from the config. But, we need a written procedure.") **`dmzctl ha convert --shape vip|shared`.** From the standalone `gateway.yml` of this node (`-c FILE`; no `ha`, or `ha.enabled: false`) it writes two new files, `gateway.primary.yml` and `gateway.secondary.yml`, to `--out-dir` (default the directory of the config), never the live file, and refuses to overwrite either without `--force`. Comments of the source are not kept (the header says so). The HA link is `--ha-nic MAC` or `--ha-vlan ID` (a VLAN on the LAN NIC; the LAN moves to a `lantrunk` link), not both, one required; with neither the command lists this machine's NICs. Defaults: `--ha-net 192.168.255.0/30` (primary .1, secondary .2), `--vrid 10`, preempt on the primary (`--no-preempt`; the secondary never preempts), hostname `<hostname>-b`. The old LAN address becomes `ha.vip.lan`; each node's own LAN address is the next free host address above it (not in the DHCP range, not used anywhere else in the file) unless `--primary-lan`/`--secondary-lan` is given; an own address inside the DHCP range (checked with `webbs.DHCPOverlap`) or equal to a static address is refused with the finding. Shape `vip`: a static gateway WAN needs `--primary-wan` and `--secondary-wan` (the old WAN address becomes `ha.vip.wan`), else it is refused with the plain reason (three WAN addresses) and `shared` is suggested; a DHCP WAN is refused. Shape `shared`: the WAN must be DHCP; a static one is refused unless `--wan-dhcp`, which sets `address: dhcp`, drops `gateway` and says so; it writes `ha.wan.shared: true`, no `vip.wan`, `peer_lan` (the other node's own LAN address), an optional `--witness` inside the LAN and `--takeback-delay` (default 300, at least 30). A bird WAN or LAN, `performance.flowtable: true` and an existing HA block are refused (R-HA-2). A LAN with IPv6: its gateway address (`lan.ipv6.address`, else the prefix's `::1`) becomes `ha.vip.lan6` and each node gets the next free addresses of the prefix above it as its own `lan.ipv6.address` (R-VAL-331, R-VAL-332). Several LAN zones (agent, 2026-11-24, a gap found on the field file): every zone after the first keeps its old address as `ha.vip.zones.<zone>` (R-HA-19) and each node gets the next free host addresses above it, outside its DHCP range; IPv6 on a zone after the first and `--ha-vlan` with several zones are refused with the reason. The NIC the first zone sits on under `links:` (directly or as its VLAN's parent) takes `--secondary-lan-mac`. The `ha` block names `auth_pass_file` and `sync_key_file` as paths only (`/etc/dmz/ha/...`); no secret is made or printed (`dmzctl bootstrap` creates them, `bootstrap --join` fetches them), and the block equals the one the webbs draft writes for the same shape (preempt apart). A secondary MAC not given (`--secondary-wan-mac`, `--secondary-lan-mac`, `--secondary-ha-mac`) is written as `FILL-IN-MAC-OF-<dev>` (the migrator's spelling, R-MIG-3); the output says the file does not validate until they are filled, and everything else was validated with dummy MACs. Both files go through the core validator, `model.Resolve` and the zone cross-check (Q-HA-11). It prints the order of commands of [HA-CONVERT.md](../install/HA-CONVERT.md). A Terraform-managed box is not refused (nothing live is written); the procedure says Terraform must carry the change. Where the spec was silent the simplest reading was taken: the secondary is the same file with its own addresses and `preempt: false`. **Gap:** the procedure (docs/install/HA-CONVERT.md) has not been run on a rig, and the order of `bootstrap` against the first apply on a box that is taken over already is described from the docs, not shown.

**R-CLI-67** (built, gap; TestClassifyPort53_RCLI67, TestCheck_RCLI67_Port53Rows, TestTakeover_RCLI67_PassesWithDnsdistStubOrNone, TestTakeover_RCLI67_PostApplyCheckFailureRollsBack, TestTakeover_RCLI67_DnsOffSkipsTheChecks, TestCheck_RCLI68_RowsAreWarnNotFix, TestDiagnose_RCLI67_ResolvedStubWarns, rig 1b T1.* and T2.* (written, not yet run); report-40, Q-CLI-16; owner, 2026-11-21: "We know that port :53 being bound will cause a hard stop which prevents take over ... If the current process is already dnsdist, we don't care. If it's not, and we're using dns, then we care very much.") **Port 53.** With `dns` enabled in the config, `dmzctl host check` shall classify every listener on port 53 (`ss -H -lunpt 'sport = :53'` through the runner; process name, pid, local address): no listener, or only dnsdist -> `ok` (dnsdist already serves it); only the systemd-resolved stub (127.0.0.53 or .54, process systemd-resolve) -> `ok`, with the detail that the apply frees it (R-APPLY-39) and then stops resolved (R-APPLY-40); any other owner (another process, or resolved on a non-stub address) -> `warn` naming the process, pid and unit and saying the takeover will stop and disable it (R-CLI-68); an owner ss cannot name (not root) -> `info`; an owner the takeover never touches (the protected list of R-CLI-68) -> `FIX`, the takeover refuses at F1. With `dns` off, or when the config cannot be read (the row says the dns check was skipped), the row stays `info`/`ok` as before. After a successful apply, `host takeover` shall verify that port 53 is served by dnsdist (up to 5 looks, 1 s apart); if not, the takeover counts as a failed step named `DNS on port 53` and takes the F2 path (rollback now, timer cancelled). If systemd-resolved is still active after a successful apply it prints `note: systemd-resolved is still running (...)`, and `dmzctl doctor` warns (`dns.resolved`) when dns is on, resolved is active and /etc/resolv.conf is a symlink into /run/systemd/resolve. **Why not in `validate`:** `dmzctl validate` is a pure configuration check (it also runs on workstations, in CI and with `--host`) and cannot see the box; the host is looked at by `host check` and the takeover only. **Gap:** not run on a real Arch box or a rig; `ss`, `ps` and `systemctl` were faked.

**R-CLI-68** (built, gap; rig 1b T1.* and T2.* (written, not yet run); TestSuppress_RCLI68_ResolvedSocketsComeBeforeTheService, TestSuppress_RCLI68_TimeWaitSyncGoesWithTimesyncd; TestBootstrap_RCLI68_KeepPassesToTheTakeover, TestBootstrap_RCLI68_KeepFlagIsAccepted, TestSuppress_RCLI68_TableByFeature, TestSuppress_RCLI68_ProtectedListIsNeverTouched, TestTakeover_RCLI68_SuppressesBeforeTheApplyAndRecords, TestConfirm_RCLI68_MasksExactlyTheManifest, TestTakeover_RCLI68_KeepRefusesWhenTheUnitHoldsThePort, TestTakeover_RCLI68_ProcessWithoutUnitGetsTermThenKill, TestTakeover_RCLI68_InactiveDisabledUnitsAreLeftAlone, TestTakeover_RCLI68_FailedSuppressionRollsBackAtOnce, TestTakeover_RCLI68_SecondRunIsIdempotent; Q-CLI-16, report-40; owner, 2026-11-21: "Takeover should be a commanding process that ruthlessly suppresses non-dmzd services to the best of it's ability.") **The takeover suppresses what competes.** `dmzctl host takeover` shall, after the dead-man timer is armed and before the apply, stop and disable every unit of the exported table `Competitors` (internal/ctl/host/suppress.go: unit, why, feature) that is installed and active or enabled, for the features the configuration turns on: always network (connman, wicd) and firewall (firewalld, ufw, iptables.service, ip6tables.service, shorewall); `dns` on: systemd-resolved, dnsmasq, unbound, named, bind9, pdns, pdns-recursor, stubby; dhcp on: dhcpd4, dhcpd, isc-dhcp-server, dnsmasq; the time service on (schema 2): systemd-timesyncd, ntpd, ntp, openntpd, and systemd-time-wait-sync (it waits for timesyncd's signal, which never comes once chrony replaces it, so the boot would never reach time-sync.target and sshd would not start after a reboot: local KVM test 2026-11-22); routing on (bird): frr, quagga. NetworkManager keeps its own steps (R-CLI-52) and netctl stays a FIX row. A unit that is masked, or neither active nor enabled, is left alone (no output). Any other owner of a needed port (tcp and udp 53 with dns, udp 67 with dhcp, udp 123 with time, tcp 179 with routing) is found with `ss`, its unit from `ps -o unit= -p PID` and stopped and disabled through that unit; a process with no unit (or in a session scope) gets SIGTERM, up to 5 looks 1 s apart, then SIGKILL (`kill` through the runner) and is recorded as a process the rollback never restarts. Each action prints one line (`suppressed dnsmasq.service: it would hold port 53 (dns is on)`). **Never touched** (exported `ProtectedUnit`, `ProtectedProc`, tested; a table entry that matches is skipped): sshd and ssh (service, socket, instances), dmz-* and dmzd* units, systemd-networkd, systemd-journald, systemd-udevd, dnsdist, kea-*, knot-resolver, chrony, bird, keepalived, conntrackd, nftables.service, wg-quick@*, dbus, login session scopes, and the processes of the same names, plus pid 1, the takeover and its parent. What dmzd renders is a static list here, not read from the plan. `--keep UNIT` (repeatable; passed on by the detached run) exempts a unit; a kept unit (or a protected one) that still holds a needed port refuses the takeover at F1 with the reason, nothing changed. Everything planned is written first to `/var/lib/dmz/takeover-suppressed.json` (unit or process, was_active, was_enabled, was_masked, when, reason) and to `/var/lib/dmz/takeover-suppressed.units` (one line per unit for the rollback script), so a step that fails half way is still undone. A failing suppression step names itself and takes the F2 path (rollback at once). The rollback script (the timer, F2 and `host rollback` of R-CLI-53 all run it) reads the units file: it stops dnsdist, then per unit that still exists unmasks (if it was masked), re-enables (if it was enabled) and starts (if it was active), logs that it did so, and removes the file; processes are not restarted. `host confirm` masks exactly the units of the manifest (never one that was not suppressed), prints that, and removes the units file so that a later rollback does not restore a confirmed takeover; `bootstrap` inherits all of it (`bootstrap --keep UNIT`, repeatable, is passed to the takeover). systemd-resolved is stopped here before the apply: the box keeps resolving through a copy of resolved's upstream resolv.conf, as R-APPLY-39 does. **Gap:** not run on a real box or a rig; `systemctl`, `ss`, `ps` and `kill` were faked, and the restore part of the script is checked by its text, not by running it. **systemd-resolved is socket-activated:** its three sockets (`systemd-resolved-varlink.socket`, `systemd-resolved-monitor.socket`, `systemd-resolved.socket`) are in the table before the service, so each is stopped and disabled first, masked on confirm and started again by the rollback like any other unit (rig run 729: the same pid held the stub after only the service was stopped; not yet proven on a box that the sockets are what restarted it).

**R-CLI-69** (built, gap; TestScript_RCLI69_Synthetic, TestComplete_RCLI69_Cases, TestFromFlagSet_RCLI69, TestCollect_RCLI69_ReadsTheFlagsWhereTheCommandStops, TestBinaries_RCLI69_ScriptsParseAndComplete, TestBashCompletion_RCLI69_SyntheticSpec, TestCompletionCommand_RCLI69_PrintsTheScript, TestCompletion_RCLI69_RealTreeIsComplete, TestCompletion_RCLI69_Simulation, TestCompletion_RCLI69_ListenOnInterfaces, TestPKGBUILD_RCLI69_TheFirewallLoadsCompletion; owner, 2026-11-21: "We also need bash-autocompletion for dmzd-webbs and dmzctl and other cli utilities") **Bash completion for every command-line program.** `dmzctl`, `dmzd`, `dmzd-webbs`, `dmz-client`, `dmz-vpn`, `dmz-mcp`, `dmz-ha-guard` and `dmzd-witness` print a bash completion script with `<prog> completion bash` (`dmz-setup`, a command with no subcommands, with `dmz-setup --completion bash`), so `source <(dmzctl completion bash)` works. The script is generated, never written by hand: for the internal/cli programs from the live Spec tree (`cli.BashCompletion`: subcommands to any depth, options with their value kind, enum choices, the `help` topics, file options and file positionals, and a positional with a shell command (`Arg.CompleteCmd`: `dmzctl emergency listen-on` offers `ls /sys/class/net`); hidden options are left out), for the programs on the standard `flag` package from `flag.VisitAll` on each command's own FlagSet (each command calls `clicomplete.Stop(fs)` between defining and parsing its flags) plus a small subcommand table next to the dispatch in its main; one generator, internal/clicomplete, serves all. The script completes subcommand names, then the options of the current command, then enum values and files. It defines `_<prog>` (hyphens as underscores; `_dmzctl`) and registers it with `complete -F`; it uses `_init_completion` when bash-completion is installed and plain COMP_WORDS and compgen when not (both paths are tested). The packages install the scripts under `/usr/share/bash-completion/completions/<prog>`, generated at package time by the built binary (Arch PKGBUILD, Debian rules, RPM spec: dmzctl and dmz-mcp in dmzd-tools, dmzd-webbs in dmzd-webbs, the rest in dmzd). **Gaps:** bash only (no zsh or fish); for the flag-package programs a file value is recognised by the flag's name (config, out, dir, cert, socket and the like), since that package has no value kinds; `dmzd-webbs --workstation` is completed as root options (its `--socket` is offered at the top level); `dmzctl setup -- ...` does not complete dmz-setup's options; the Debian and RPM recipes were edited but not built here. **The loader comes with the firewall** (owner, 2026-11-25: "I want bash auto-complete to install with dmzd, particularly on the firewalls"): the scripts load only through the `bash-completion` package, which a stock Arch box lacks, so the `dmzd` package depends on it (a core row of packaging/deps.tsv, so the Debian and RPM metadata list it too) and `dmzd-tools` offers it; `sudo dmzctl <Tab>` completes through bash-completion's sudo handling. A shell opened before the install needs a new login to pick it up.

## Bootstrap provisioning: takeover first (Q-CLI-18, 2026-11-21)

The bring-up order is: approve the package keys, install `dmzd-all` (R-CLI-75), run `dmzctl takeover` at the console. The full configuration is then made in
webbs (or Terraform) and applied through the daemon. The setup-first order (`dmzctl setup`, then `host takeover`) remains possible but is no longer the
documented path.

**R-CLI-70** (built, gap; TestFastTakeover_RCLI70_StaticWANKeepsTheDNSBehindTheResolvedStub, TestFastTakeover_RCLI70_MinimalConfig, TestFastTakeover_RCLI70_Refusals, TestFastTakeover_RCLI70_ReplaceTakesARestorePoint, TestFastTakeover_RCLI70_DryRunChangesNothing, TestFastTakeover_RCLI70_PromptsAtATerminal; Q-CLI-18) **`dmzctl takeover`: the minimal configuration.** `dmzctl takeover` (root, on the box) shall refuse when The DNS servers of a static WAN are those of `/etc/resolv.conf`, or, when it names only the systemd-resolved stub, of resolved's own list `/run/systemd/resolve/resolv.conf` (local KVM test 2026-11-22: without them the box fell back to resolved's public servers and lost split-horizon names).
`/etc/dmz/gateway.yml` exists unless `--replace` is given (a restore point is taken before it is replaced; a box with a full configuration uses
`host takeover`). It discovers the NICs as `host adopt` does: the NIC of the default route is the WAN (`wan0`, matched by MAC), keeping its current static
address and gateway or DHCP. The management NIC and address are given by `--lan NIC` and `--address CIDR`, or prompted at a terminal (the NICs other than the
WAN, listed with their MACs; an address in CIDR form, refused when it overlaps the WAN's network). The hostname is the cleaned machine name (`--hostname`
overrides). It writes a minimal configuration: schema 2, the WAN and one LAN zone (`lan0`, matched by MAC) with that address, DHCP and DNS **off** (an old
firewall may still serve that LAN), `lan_to_local: [ssh, icmp, api]`, `wan_to_local: [icmp]` plus `ssh` and `hold_ssh: all` when the session arrives on the
WAN. The file validates before anything else happens; `--dry-run` prints it and changes nothing. Gap: no rig run yet; the detached unit, the real ip/ping/ss and systemd are faked in the tests.

**R-CLI-71** (built, gap; TestTakeover_RCLI71_ForegroundPrintsTheLogAfterTheUnitEnds, TestFastTakeover_RCLI71_AutoConfirmHappyPath, TestFastTakeover_RCLI71_DHCPWANNeedsALeaseGateway, TestFastTakeover_RCLI71_FailedCheckRollsBackAndNamesIt, TestFastTakeover_RCLI71_VerifyWaitsForTheLease, TestFastTakeover_RCLI71_StartsAStoppedSshd, TestFastTakeover_RCLI71_NoAutoConfirmLeavesTheConfirm, TestFastTakeover_RCLI71_ProvisioningFailureIsANote, TestTakeover_RCLI71_AutoConfirmReachesTheUnit; Q-CLI-18) **The fast takeover and its auto-confirm.** `dmzctl takeover` then runs `host takeover --rename-links` with that
configuration (the preflight, the suppression of R-CLI-68, the detached run of R-CLI-54 and the dead-man timer all as they are). After the apply, in the
detached run, it verifies the box: every configured address is on its interface, a default route exists, the gateway answers a ping (or, with a DHCP WAN,
the lease has a gateway), sshd is active (a stopped sshd is started once first: provisioning runs it) and listens on port 22. The checks are retried for up to 90 s (30 attempts, 3 s apart) before a failure counts: the network settles after the apply (a DHCP lease often arrives later). All pass: the takeover confirms itself (the confirm of `host confirm`, except that the
installer removal of R-SEC-44 is not scheduled: provisioning keeps the account until it ends, R-CLI-73). Any check fails: the rollback of R-CLI-52 F2
runs at once and the failed check is named. `--no-auto-confirm` leaves the confirm to a second session as `host takeover` does. Every step is a `step`
line in the operations journal (R-LOG-12), which `dmzctl takeover` switches on for its own run. Gap: no rig run yet; the detached unit, the real ip/ping/ss and systemd are faked in the tests.

**R-CLI-72** (built, gap; TestConfirm_RCLI72_EnablesDmzd, TestFastTakeover_RCLI71_AutoConfirmHappyPath; Q-CLI-18) **dmzd runs from the first confirm.** The auto-confirm (and `host confirm` after `dmzctl takeover --no-auto-confirm`)
shall enable and start `dmzd.service`, so that every later `dmzctl apply` goes through the daemon with its rollback timer and confirm. A failure to start it
is reported with `systemctl status dmzd` and does not undo the confirm. Gap: no rig run yet; the detached unit, the real ip/ping/ss and systemd are faked in the tests.

**R-CLI-73** (built, gap; Q-CLI-18; TestProvisionStart_RCLI73_CommandSequenceAndState, TestProvisionStart_RCLI73_SecondStartRefreshesTheWindow, TestProvisionStart_RCLI73_Refusals, TestProvisionStart_RCLI73_NonRootIsRefused, TestProvisionOff_RCLI73_UndoesEverythingAndIsIdempotent, TestProvisionStatus_RCLI73_OffAndExpired, TestDoctor_RCLI73_ProvisioningModeIsAWarning, TestProvisionReinsert_RCLI73_AfterARebootEverythingComesBackOrEnds; local KVM test 2026-11-22: start, apply, reinsert). **After a reboot** webbs and the expiry timers (transient units) are gone: `provision start` enables `dmz-provision-resume.service` (dmzd-tools; a oneshot after network-online and nftables, only while `/var/lib/dmz/provision.json` exists) and the end of provisioning disables it; its `dmzctl provision reinsert` puts back the opening, starts webbs and each expiry timer that is not running for the time that is left (the installer account's too, R-SEC-44), and after the window ends provisioning and removes the account. Gap: no rig run yet; the reboot resume is proved by the fake runner, not yet by a reboot; the daemon's confirm does not call `provision off` at the first confirmed full configuration (no hook built; the window, `provision off` and the expiry timer `dmz-provision-expire` end it) **Provisioning mode.** After the confirm `dmzctl takeover` runs `dmzctl provision start --address <management address>`,
which: enables and starts sshd; starts webbs mode (R-WEB-59) listening on `<management address>:8444` (R-WEB-65) for the provisioning window (default 24 h,
`--for`, at most 7 d); creates the installer account (R-SEC-46) for the same window; writes the provisioning state (`/var/lib/dmz/provision.json`: start,
expiry, address, URL). `dmzctl provision off` ends it (webbs off, the firewall opening removed, the installer account removed); it also ends by itself at expiry
and at the first confirmed apply of a configuration that is not the minimal one (the daemon's confirm calls it). `dmzctl doctor` warns while it is on.

**R-CLI-74** (built, gap; TestFromFile_RCLI74_TheProvidersForm, Q-CLI-18; TestProvisionStatus_RCLI74_CodesPinAndNoToken, TestProvisionTerraform_RCLI74_TokenFileAndDocument, TestMotd_RCLI74_ShowsTheProvisioningURL). Gap: no rig run yet; `provision terraform` writes the token (0600, `/var/lib/dmz/provision-terraform.token`) and prints the document but does not enable the API listener on the management address (it names the `dmzd serve --listen` drop-in to make); the pin is empty until the API certificate exists **`dmzctl provision status` and `provision terraform`.** `provision status` prints what a browser or workstation needs, and
never a secret beyond the one-time codes: on or off and the expiry, the webbs URL, the webbs login code and pairing code (R-WEB-59), the ssh host key
fingerprints (`ssh-keygen -lf` of the host's public keys), the API certificate pin when the API certificate exists (64 lowercase hex characters, the SHA-256 of the DER certificate: the form the Terraform provider and dmz-mcp compare; `host check --tf-ready` prints the same), and the installer account's state.
`--json` gives the same as one object. The console message (R-CLI-60) shows the URL and the codes while provisioning is on. `provision terraform` (root)
creates an apply-scope API token with `dmzd token`, enables the API listener on the management address, and prints the bootstrap document (endpoint, pin,
the path of the token file, mode 0600) for the Terraform path of R-WEB-62; it is never run unless asked.

**R-CLI-75** (built; TestPKGBUILD_RCLI75_DmzdAllDependsOnTheBoxPackages; Q-PKG-8) **The `dmzd-all` meta-package.** The packaging shall build `dmzd-all`, a package with no files that depends on `dmzd-tools`,
`dmzd`, `dmzd-features`, `dmzd-webbs` and `dmzd-keyring`, so that one name installs a whole box. It does not depend on the workstation packages
(`dmzd-admin`, `terraform-provider-dmz`).

## Adding the second node over ssh: `dmzctl ha add` (Q-HA-32, 2026-11-26)

`dmzctl ha add LOGIN@HOST`, run as root on a standalone box, makes it the primary of a shared-WAN pair and a fresh Arch box the secondary, over the
admin's own ssh. The interface between the two boxes is [ha-add.md](../contracts/ha-add.md); the admin's guide is
[HA-ADD.md](../install/HA-ADD.md); the manual path stays [HA-CONVERT.md](../install/HA-CONVERT.md). Version 1 is the shared-WAN shape with a dedicated
HA NIC; the VIP shape and an HA VLAN stay with `ha convert`. Proven on the local bed by V15 (end to end, 13 of 13, 2026-11-26), where the package
install is skipped (the base image has dmzd), and V16 (a refused takeover reverts the primary at once, its LAN address intact; 9 of 9). **Gap (all
five):** a rig 1b run from a pristine snapshot (the package install) and the dead-man after a killed run.

**R-CLI-76** (built, gap; TestTarget_RCLI76_LoginAndHost, TestFacts_RCLI76_ReadAndPreChecks, TestSameBox_RCLI76_TheTargetIsNotThisBox; Q-HA-32) **Connect and read.** `ha add` shall refuse
unless run as root on a valid standalone document (`this box is already part of a pair`), and shall run `ha convert`'s conversion with placeholders
before it touches the second box, so every refusal of R-CLI-66 comes first. It confirms the second box's ed25519 host key with the admin (the SHA256
fingerprint, y/N) and pins it for every later connection; ssh runs as the admin who ran sudo (`$SUDO_USER`), so their key, agent or password works,
over one multiplexed master connection per address. It then reads, without sudo: hostname, CPU architecture, pacman, `ip -j link` and `ip -j addr`,
the clock and NTP state, free space on `/`, whether `/etc/dmz/gateway.yml` exists and which dmzd is installed. It refuses a second box that has one of this box's MACs (it is this box itself), and (`FAIL` lines) a box without
pacman, of another architecture, with a gateway.yml (unless `--force`), with fewer than three Ethernet NICs, under 1 GB free, or a clock more than
30 s off (a warning from 5 s). The login is root, uses sudo without a password, or gives the sudo password once: it is read without echo, kept in memory
only and fed to `sudo -S`. Every command run on the second box is printed before it runs.

**R-CLI-77** (built, gap; TestRepo_RCLI77_SectionsCopied; Q-HA-32) **Install dmzd on the second box** (asked first). The second box gets this node's
`[dmzd...]` sections of `/etc/pacman.conf` and trusts the registry key `22D333108EE6BE1EA7A4A4214480564A7CB251A9` (exported from this node's keyring),
so later upgrades come from the same place; then `pacman -Syu`, then this node's exact dmzd package files from its pacman cache (`pacman -U`; every
installed `dmzd*` package except `dmzd-webbs` and `dmzd-witness`), or from the repository when the cache lacks one. The installed `dmzd` version shall
equal this node's (`upgrade this node first` otherwise). A second box that has this node's version already is left alone; one with another version is
refused.

**R-CLI-78** (built, gap; TestProbe_RCLI78_FrameRoundTrip, TestMatch_RCLI78_OneNICPerRole, TestNetCheck_RCLI78_SecondBoxMayHoldItsOwnAddress; Q-HA-32, report-74) **Match the NICs by the wire and check the
network.** This node's HA NIC is `--ha-nic MAC` or the only physical NIC the document does not use (more or none: refused with the list). The second
box runs `dmzctl ha add --listen` (its down Ethernet NICs brought up, then put back), while this node sends raw broadcast frames (EtherType 0x88B5,
`dmzd-ha-add/1 <nonce> <role>`) out of its WAN, LAN and HA NIC: each role shall be seen on exactly one NIC of the second box, and no NIC may see two
roles (each failure says what to cable). The matched NICs' MACs fill the secondary document; an MTU that differs is a warning; the secondary's planned
LAN address shall not answer `arping -D` on the LAN from any MAC but the second box's own NICs (a second box that already holds it passes, report-74). `ha add` prints, before the last question, what the admin must change outside the boxes: DHCP
relays point at both nodes' own LAN addresses (Q-DHCP-4), BGP and OSPF peers add both nodes' own addresses (R-CLI-83).

**R-CLI-79** (built, gap; TestReceive_RCLI79_DocAndSecretsIdentical, TestReceive_RCLI79_CarriesEveryCommonSecret, TestBringUp_RCLI80_FailureRevertsAndNeverConfirms, TestBringUp_QHA36_NoJournalLeavesBothAsTheyWere; Q-HA-32, Q-CLI-13, Q-HA-36, Q-HA-37, report-77) **The
session over the HA cable, the secrets and the pairing.** Both ends of the HA cable get their HA address of the converted documents (temporarily, until
the applies own them); the HA address of the second box shall answer, and every command after the last question runs over a second master connection
to it, whose addresses survive both nodes' NIC renames. The second box receives its document and the bundle of `bootstrap --join` (HA secret, sync key,
tunnel keys, and every common secret file the secondary's document names, R-SEC-47; never a per-node one) on the stdin of `dmzctl ha add --receive`, never on a command line or a screen; each file is compared by sha256 with the primary's, and the
join record is written as by `bootstrap --join`. The pairing runs `dmzctl ha pair` on both nodes at once and `ha add` compares the two codes itself:
both outputs reach it over channels the admin vouched for (this node, and the session whose host key the admin confirmed), which is what the comparison
of two consoles proves. Codes that differ stop the run with nothing confirmed. **The journal** (Q-HA-36): unless `--no-journal` is given, the primary
switches dmzctl's command journal (R-LOG-12) on at the start of the bring-up and records its own run, and `--receive` switches the second box's on
before its takeover; both stay on. **The hold** (Q-HA-37): `--receive` writes `1` to `/run/dmz/ha.maint` before the takeover starts keepalived, so the
second box stays in FAULT (the shared WAN's maintenance weight is 0) and takes no shared address until it is released.

**R-CLI-80** (built, gap; TestBringUp_RCLI80_SafeOrder, TestBringUp_RCLI80_FailureRevertsAndNeverConfirms, TestBringUp_RCLI80_PrimaryMustBecomeActive,
TestRevert_RCLI80_StandaloneBack, TestBringUp_RCLI80_FailureRollsBackTheSecondBoxFirst, TestBringUp_QHA37_SecondBoxHeldUntilConfirmed; Q-HA-32, Q-HA-37, report-73) **The bring-up order and the way back.** After the last question, with SIGHUP ignored and the output also in
`/var/log/dmz/ha-add-<time>.log`: this node keeps its standalone document in `/var/lib/dmz/ha-add/standalone.yml`, takes a restore point, makes the HA
secrets (`bootstrap`'s step), **arms a dead-man** (`systemd-run --unit=dmz-ha-add-revert --on-active=<window+10>m dmzctl ha add --revert`) and only
then applies the primary document with its NICs renamed; it shall be active within 90 s (keepalived MASTER, the LAN VIP up, a WAN lease, a default
route: the VIP is the standalone address, so it alone does not show that keepalived holds it, report-73). Then the second
box receives (R-CLI-79) and runs `dmzctl host takeover --rename-links --window <window>` (R-CLI-52); when its takeover is done, both pair, both apply
again in-process (the HA overlay is rendered from the pin, so the first applies could not carry it), and this node shall be MASTER and the second box
held (`maintenance  ON`, never MASTER: a MASTER second box stops the run), each reaching the other on the HA link (`dmzctl converged` cannot be the test: the second box's daemon starts only at its confirm, R-CLI-72). **The finish order is fixed:** this node's dead-man is cancelled first, then the second box confirms (`dmzctl host
confirm`), because a confirmed secondary beside a primary that went back to standalone would raise the LAN address twice; only then is the second box
released (`dmzctl ha maintenance off`) and it shall become BACKUP reaching this node (a failed release leaves the pair, says so, and returns 1). Last, the pair's API link is set up by the core of `ha peer setup` (R-OVL-5, R-CLI-84 to R-CLI-86) over the same session, after waiting up to 3 minutes for both daemons to converge; a failure there leaves the pair as it is, says to run `dmzctl ha peer setup`, and returns 1 (TestBringUp_ROVL5_LinksTheAPIAfterTheRelease). **No
takeover until confirmed** (Q-HA-37). A failure after the primary's apply never confirms the second box. Once its takeover was started, the second box is
stopped first over the session (held, `dmz-ha-guard`, keepalived, conntrackd and `dhcpcd-wan` stopped, then `dmzctl host rollback`), and only then does
this node run `--revert`; if the session is gone, a block in capitals says the second box may hold the LAN address or the WAN until its window ends and
to run `dmzctl host rollback` at its console or power it off. Before its takeover nothing runs there and `--revert` runs at once. `--revert` applies the kept standalone document
with `dmz_rename_links=true` after stopping dmz-ha-guard, keepalived and conntrackd (keepalived's exit would delete the VIP, which is the
standalone LAN address; found by V16), then `networkctl reconfigure` of the WAN and every zone (`dmzctl restore --last-good` cannot: it does not rename NICs back, report-66) and stops the timer. `--window` is 5 to
120 minutes (default 20).

**R-CLI-81** (built; TestPlan_RCLI81_TheDocument, TestPlan_RCLI81_RelaysTodo; Q-HA-33) **`dmzctl ha plan [LOGIN@HOST]`: the planning document.** It
changes nothing and needs no second box. From this box's valid standalone document it writes a markdown plan: (1) the blockers, every refusal the
conversion would give today (then nothing else, except how to go on); (2) the addresses of both nodes: hostnames, each zone's own address per node and
its VIP, the shared WAN lease and the renamed physical NIC, the HA link addresses and this box's HA NIC (R-CLI-78's choice); (3) what changes on this
box: the NIC renames and link drops, the LAN address held by keepalived, the services and secrets added, and the configuration diff (both sides in the
form `ha convert` writes, so only real changes show); (4) the changes elsewhere (R-CLI-78's to-dos and the conversion's notes); (5) what `ha add` does
after its last question and the way back (R-CLI-80). The second box's addresses do not depend on its MACs, so the plan converts with dummy local MACs.
With `LOGIN@HOST` it adds (6) the second box's read-only facts and checks of R-CLI-76 (host key confirmed, no sudo, nothing installed) and its NICs.
The plan is printed and written to `--out FILE`, else, as root, to `/var/lib/dmz/ha-add/plan-<time>.md` (0600).

**R-CLI-82** (built; TestConvert_RCLI82_APIListenMovesToTheOwnAddress; report-68) The pair conversion (`ha convert`, and through it `ha plan` and `ha add`) shall move `api.listen` when it names an address that becomes shared (the first LAN's address, the LAN IPv6 gateway, a further zone's address) to that node's own address in the same zone, with the same port, in each node's document (the API listens on an own address, R-API-8), and add the note `api.listen: <old> becomes a shared address ... the primary's API is now <p>, the secondary's <s>. Point Prometheus (one target per node) and dmz-mcp at those; each node has its own certificate pin`. An `api.listen` on any other address is left as it is.

**R-CLI-83** (built; TestConvert_RCLI83_RouterIDAndSourceMoveToTheOwnAddress, TestPlan_RCLI83_BGPPeersTodo; report-76) **BGP in the pair conversion.** The pair conversion (`ha convert`, and through it `ha plan` and `ha add`) shall move `routing.router_id`, `bird.router_id` (which equals it, R-RTG-1) and each `routing.bgp.neighbors[].source` given as an address, when it names an address that becomes shared (R-CLI-82's addresses, and the static WAN address of a VIP pair, `ha.vip.wan`), to that node's own address in the same place, in each node's document: both nodes speak BGP (R-RTG-8), so a router id and a session source are one node's (docs/admin/FIELD-OPERATIONS.md 4b). Each move gets the note `<key>: <old> becomes a shared address ... the primary's is now <p>, the secondary's <s>`, and a moved `bird.router_id` adds that the operator's own `bird.config_file` must change too. A `source` given as a zone name, and any other address, is left as it is. R-CLI-78's to-do for the routing peers is printed for `routing.bgp` as for a `bird:` block: for each `routing.bgp` neighbor, `on your BGP peer <name> (<address>): add both nodes' own addresses, <p> (primary) and <s> (secondary), as neighbors; <old>, the address it peers with today, is now the shared VIP`, where an address is the node's session address toward that neighbor (its `source`, else the address of the zone or WAN the session arrives on, Q-RTG-2), and, when no such pair of own addresses can be named (a DHCP WAN), `add both nodes' own addresses toward it as neighbors; dmzctl cannot name them`; for a `bird:` block, `on the BGP/OSPF peers of your own BIRD configuration (<config_file>): add both nodes' own LAN addresses, <p> (primary) and <s> (secondary), as neighbors; <VIP> is now the shared VIP`.

## Linking the pair's API: `dmzctl ha peer setup` (R-OVL-5, Q-HA-38, 2026-11-29)

`dmzctl ha peer setup [LOGIN@HOST]` writes the admin overlay and `admin.peer` (R-OVL-5) into both documents of a pair that runs, so that configuration
sync, key sync and the peer's checks in the doctor work ([peer-sync.md](../contracts/peer-sync.md)). `ha add` runs the same core at its end (R-CLI-80).
The admin's guide is [FIELD-OPERATIONS.md](../admin/FIELD-OPERATIONS.md), section 11.

**R-CLI-84** (built, gap; TestPreflight_RCLI84_RefusesOnTheSecondary, TestPreflight_RCLI84_RefusesWithoutMatchingPairPins, TestPreflight_RCLI84_RefusesAPendingApply, TestPreflight_RCLI84_VersionsMustMatch, TestPreflight_RCLI84_RefusesAnUnconvergedNode, TestGuard_RCLI84_RefusesAPlanBeyondTheOverlayFiles, TestSection_RCLI84_PrefixPortPathsEndpoints, TestExchange_RCLI84_SealedToThePinnedPeerOnly, TestDecide_RCLI84_AcceptsLanAndHa, TestTokens_RCLI84_MadeWhereCheckedNeverPrintedOrJournaled; R-OVL-5, Q-HA-38, R-SEC-47) **The command, the preflight and the exchange.** `dmzctl ha peer setup [LOGIN@HOST]` shall run as
root on the node whose `ha.role` is `primary` (edits are made on the primary, Q-HA-38); on the secondary it refuses with `run it on the primary`.
`HOST` defaults to `ha.peer`, the secondary's address on the HA cable, the one path the change does not touch; `LOGIN` to `$SUDO_USER`. The session is
`ha add`'s (R-CLI-76): the ed25519 host key confirmed y/N and pinned, ssh as the admin, sudo with a password fed to `sudo -S` when one is needed, every
remote command printed; the secondary's side runs in `dmzctl ha peer setup --respond`, one JSON request on stdin and one answer on stdout. Flags:
`--paths` (default `lan`), `--window MIN` (each daemon's rollback window, 5 to 60, default 10), `--no-journal`. **The preflight** (read only, both
nodes) refuses: a document that does not resolve; dmzd versions that differ (`upgrade ... first`); a node in FAULT, both MASTER, or maintenance on; an
apply waiting for its confirm on either node (R-APPLY-56; another run's apply is never confirmed); a daemon that is not running or a node that is not
converged (R-API-9); no pair pin on either node, or pins that are not each other's pair public key (`run dmzctl ha pair on both consoles first`);
`wg` missing on a node (no package is installed mid-change). Sync switched off on a node is a warning. **The section:** the prefix is the one either
document has (two different ones are refused), else a random RFC 4193 `fdXX:XXXX:XXXX::/64` that overlaps no IPv6 address or prefix of either
document; the port is 51900 unless a tunnel or `wgha0` uses it or the next one, then the next free pair, written as `port:`; the `lan` endpoint is the
other node's own LAN address, never a VIP. `--paths lan,ha` is accepted (Q-OVL-1, report-79): the `ha` endpoint is the other node's address on
the HA link (each node's `ha.peer`), which must be IPv4, else the run is refused naming the node. Both sections and the files each apply may change are shown and asked once. **The exchange:** each node makes sure its overlay key
(the node's one key for every path, `/etc/dmz/admin/overlay.key`, R-OVL-2, made or adopted as the apply does it) and its API certificate (`/etc/dmz/api.crt`) exist, existing ones reused, and makes
the `peer` token for the other node in its own token file, in-process (never `dmzd token`, whose output would reach the command journal). Each sends
the other its overlay public key (one for every path; a peer that sends a different key per path, a dmzd from before Q-OVL-1, is refused), the SHA-256 of its certificate and the token, sealed (`internal/ha/seal`, context `dmzd/ha/peer-setup/v1`) from its
pair key to the pinned peer's public key, with the time it was issued (refused when more than 10 minutes off) and the primary's nonce, so a value from
anything but the pinned peer is refused even if the host key was confirmed wrongly. The received token is written to `/etc/dmz/peer/api.token` (0600,
directory 0700, atomic) and is never on a command line, a screen, a log or the journal.

**R-CLI-85** (built, gap; TestOrder_RCLI85_BackupFirstByLiveState, TestOrder_RCLI85_ConfirmOnlyAfterOverlayChecks, TestFailure_RCLI85_StandbyFailureLeavesThePrimaryUntouched, TestFailure_RCLI85_ChannelFailureRollsBackBoth, TestDrift_RCLI85_ReportedNeverPushed; R-APPLY-49, R-APPLY-53, Q-HA-38) **The applies, the checks and the confirm.** Each node's new document is its own with only
`admin` replaced (every other section and its comments kept). Each is planned through its own daemon, and the run shall refuse unless the change set
is the overlay's files (`06-dmz-wgadm-<path>.netdev`, `26-dmz-wgadm-<path>.network`), the main ruleset and the hold ruleset, with no package, no unit
action, no link drop and nothing removed. The applies go through each daemon under its rollback window, the document saved only at the confirm: the
node that is BACKUP now (`/run/dmz/ha.state`, not the role) first, then the MASTER (the standby first, Q-HA-38). After the standby's apply it shall
still be BACKUP and `wgadm-<path>` shall be up; a failure rolls the standby back and stops, the active node untouched. After the active node's apply it
shall still be MASTER and the standby still BACKUP; a failure rolls back both. Then, with both windows open: a WireGuard handshake on each `wgadm-*`
within 90 s, and `GET /v1/sync/status` from each node through its own daemon (the peer's listener, R-OVL-7, its pin and its token); a failure of the
channel rolls back both and stops. **Drift is reported, never pushed:** a difference of the shared sections or zone keys, or of the tunnel key digests
(`GET /v1/keys/public`), is printed with "decide which node is right, then push from the primary (Q-HA-38)". Then the standby confirms, then the
active node (a run that stops between the two leaves one node linked, which is harmless: the overlay carries no HA signal, R-OVL-6, and the next run
finishes). Older `peer-<other node>` tokens are revoked on both nodes once both confirmed. At the end `dmzctl doctor` runs on both nodes and the
result is printed and recorded in `/var/lib/dmz/ha-peer/state.json`. SIGHUP is ignored and the output also goes to `/var/log/dmz/ha-peer-<time>.log`;
the command journal is switched on on both nodes unless `--no-journal` (Q-HA-36).

**R-CLI-86** (built, gap; TestIdempotent_RCLI86_SecondRunChangesNothing, TestResume_RCLI86_HalfConfirmedFinishes, TestUndo_RCLI86_RemovesSectionTokensAndDevice, TestUndo_RCLI86_TeardownOnANode) **Again, resume, status and the way back.** Every step shall be decided from what the nodes have: keys and certificate are
reused; a node keeps its token when the other node's token file holds a `peer` token it knows (by SHA-256); and when both documents already have the
computed `admin` section nothing is applied. So a second run makes no apply, creates no token and writes no file, and only checks; a half-done run
finishes from what it finds (an apply still waiting for its confirm is refused, R-CLI-84). `dmzctl ha peer status` is read only and local: this node's
`admin` section, its overlay devices and their last handshake, its peer token file (by hash) and the sync status through its daemon, which reaches
the peer over the overlay. `dmzctl ha peer setup --undo` removes `admin` from both documents the same way (standby first, each under its window,
the same change-set guard and checks), deletes the live `wgadm-*` devices (a removed netdev leaves the device up), revokes the `peer-<other node>`
tokens and removes `/etc/dmz/peer/api.token` on both nodes; the overlay keys stay (as the apply keeps them).

**Gap (R-CLI-84 to R-CLI-86):** the unit tests drive the core with nodes in memory and the exchange with two scratch roots; the run on real nodes is the
local bed's V20 (16 of 16, 2026-11-30: ha add linked, --undo, setup on a live overlay device that had no peer, a second run that changed nothing, --undo again; the pair, the WAN lease and the client unchanged); no rig run and no run on the field pair yet. The `ha` path waits for one overlay key per path.

## Pushing the shared sections: `dmzctl ha sync push` (Q-HA-12, Q-HA-38, 2026-11-30)

**R-CLI-87** (built, gap; TestSyncPush_RCLI87; R-HA-18, Q-HA-38; owner, 2026-11-30: "We need ha sync push, not API calls.") **The push from the command line.** `dmzctl ha sync push [--window MIN]` shall push this node's shared sections to its HA peer by calling `POST /v1/sync/push` on this node's daemon over its root socket (no token, the same path as `dmzctl apply`), so that the push is the four steps of the [peer-sync contract](../contracts/peer-sync.md) and its result is recorded in `/var/lib/dmz/ha-sync.json` as for any push. Before it asks the daemon it refuses, with exit 1 and nothing sent: a node without HA (`HA is not configured on this node`), a node whose sync is switched off (the switch's message, R-HA-18: who, since when, why, and `dmzctl ha sync on`), a node without `admin.peer` (it names `dmzctl ha peer setup`), and a `--window` outside 1 to 60 (`window_minutes`; none sends none, so the daemon's default of 5 minutes applies). On a node whose VRRP state is BACKUP (or, with no state yet, whose `ha.role` is `secondary`) it warns on stderr that edits and pushes belong on the active node, that the right fix is to correct the primary and push there, and that a push from here makes the peer take this node's sections; it does not refuse (Q-HA-38: "strongly encourage the user not to change the standby node"; after a failover the standby may be the right one). It prints the result in words: nothing to push (the digests are equal), planned with nothing to change, or pushed (planned, applied under the peer's rollback timer, the peer's API answered, confirmed) with the peer's file and service changes; the zone keys that differed (`zone_diff`). A failure exits 1 and says where the push stopped (before the plan, a pair protocol skew, the plan on the peer, the apply, the check of the peer's API, the confirm), the recorded `cause` and the clear message with what to do (`api.ExplainSync`). There is no `--dry-run`: the API has no plan-only push (the peer-facing `POST /v1/sync/plan` takes the sections from a node, not from an operator). **Gap:** no rig or local-bed run yet; the test drives the command against a fake daemon on a unix socket.
