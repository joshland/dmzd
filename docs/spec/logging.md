# LOGGING: Logging and monitoring


As built (was SPEC 4.10). dmzd keeps what an operator needs to troubleshoot **now** on the box: recent drops, rule counters, live conntrack (with byte counts and
times in monitor mode), DHCP lease history, the DNS query history of the zones that ask for it, VPN handshakes and traffic, and the HA state. Everything goes to the systemd
journal or to kernel interfaces; nothing is shipped off the box by dmzd.

Related: the ruleset in [firewall.md](firewall.md); the query-log lines in [dns.md](dns.md) R-DNS-17; the commands' options and output in
[cli.md](cli.md); the shared-WAN guard's journal lines in [shared-wan.md](shared-wan.md) 11.10.7 and 11.10.8; paths in [paths.md](paths.md).

## 14.1 The boundary

**R-LOG-1** (built) In scope (on the box, from the journal and the kernel): drops (rate-limited kernel-log copy, R-LOG-2), rule counters (`dmzctl fw counters`), conntrack
(`dmzctl conn list|top|watch|stats|kill`), conntrack accounting and timestamps in monitor mode (R-LOG-8), DHCP history from Kea's journal (R-LOG-9), DNS query history of
logging zones (R-LOG-5 to R-LOG-7), VPN handshakes and rx/tx (`wg show`), HA state (R-LOG-10). Implemented by R-LOG-2, R-LOG-5, R-LOG-6, R-LOG-7, R-LOG-8, R-LOG-9, R-LOG-10.
Out of scope: long-term storage, a log shipper, a conntrack-event or nflog consumer, dashboards. dmzd keeps them possible: the nflog copy of every drop goes to a
configurable group that nothing on the box listens to (R-LOG-3), conntrack accounting can be switched on, chain and set names are stable, and log lines are `key=value` with
fixed tags (`dmz-drop:`, `dmz-dns`, `dmz-ha`) a shipper can select on. Implemented by R-LOG-2 to R-LOG-10.

**R-LOG-2** (built; goldens `*/etc__dmz__nftables.nft` chain `drop_log`; rig A.G1, A.G2, A.G4, A.G6) Every default drop of the `input` and `forward` chains of `table inet dmz`, every `deny` verdict of a zone-to-zone or policy rule, and everything
arriving on a shared WAN's underlay ([shared-wan.md](shared-wan.md)) shall `jump drop_log` (or `counter jump drop_log`). The chain is exactly:
```
chain drop_log {
    [limit rate <nflog_rate>/second ]log prefix "dmz-drop: " group <nflog_group> comment "copy to netlink monitor (nflog)"
    limit rate 10/second log prefix "dmz-drop: " comment "kernel log, rate limited, for dmzctl"
    counter drop
}
```
The `limit` on the first rule is present only when `nflog_rate` is non-zero (R-LOG-3). The kernel-log copy is capped at 10 per second for the whole box. The final `counter`
stays even with `performance.rule_counters: false`, so the drop count is always exact while both log copies are rate-limited. Not logged (counted or silent): antispoof drops
(`counter drop` in the raw prerouting chain), `ct state invalid drop`, the per-source ICMP flood meter, broadcast and multicast to the box, and every drop inside a VPN
namespace's own ruleset ([vpn.md](vpn.md)).

**R-LOG-3** (built; rig A.G2, A.G4) `monitor.nflog_group`: integer 0 to
65535, default 1. `monitor.nflog_rate`: packets per second for the nflog copy, default **100** (SR-014); `0` (or an explicit `null`) means unlimited, i.e. no `limit` on that
rule. An nflog group has a single listener; dmzd installs none, so the copies are discarded by the kernel at no cost until a monitor attaches (`tcpdump -i nflog:1`
on the rig, A.G2). With `nflog_rate: 5`, a burst of 60 drops gives at most a few dozen copies while the counter rises by 60 (A.G4).

**R-LOG-4** (built; rig A.G3) `dmzctl conn drops` reads the kernel-log copy: `journalctl -k --since <N seconds ago>
-o short-iso`, keeps lines containing `dmz-drop:`, parses the `KEY=value` tokens after it (IN, OUT, PROTO, SRC, SPT, DST, DPT, LEN, ...) and the bare TCP/IP flags (SYN, ACK,
FIN, RST, PSH, URG, ECE, CWR, DF, MF), takes the timestamp from the line start; a line without `SRC` is ignored. Filters `--src`, `--port` (either side), `-n`. It says the
counts are a lower bound (the copy is rate-limited).

## 14.2 The DNS query log

**R-LOG-5** (built; [dns.md](dns.md) R-DNS-17) The query log is **off by default** for every LAN zone (`lan[].dns.query_log: false`; SR-019) and is never on for
tunnel clients. dnsdist writes one line per query of a logging zone: `client=<ip> qname=<name> qtype=<TYPE> rcode=<RCODE>`.

**R-LOG-6** (built; golden `gateway-dns` and `gateway-ha-vpn` (`etc__systemd__system__dnsdist.service.d__dmz-logns.conf`, `etc__systemd__journald@dmz-dns.conf`); rig A.N11,
A.I5) Only when at least one zone logs (DNS on), the plan shall add:
- `/etc/systemd/system/dnsdist.service.d/dmz-logns.conf`: `[Service]`, `LogNamespace=dmz-dns`, `SyslogIdentifier=dmz-dns` (notify `daemon-reload`, `restart dnsdist`);
- `/etc/systemd/journald@dmz-dns.conf`: `[Journal]`, `Storage=persistent`, `MaxRetentionSec=<hours>h` (notify `restart journald@dmz-dns` =
  `systemctl restart systemd-journald@dmz-dns.service`).
`<hours>`: `dns.log.retain` when set; else the largest `query_log_retain` among the zones that log; `retain` values match `^[1-9][0-9]{0,3}[dh]$` (`d` = 24 hours, `h` = 1;
default `14d` = 336 h; golden `gateway-dns` has `7d`, 168 h). There is no size cap (`SystemMaxUse=` is not set). Retention is box-wide: one namespace for every logging zone.
With no logging zone both files are removed (they are owned) and dnsdist logs to the main journal. While the drop-in is in force **every** dnsdist message (warnings, start
errors) goes to the `dmz-dns` namespace; the role's restart handler therefore reads `journalctl --namespace='*' -u dnsdist` on failure (R-DNS-18).

**R-LOG-7** (built; rig A.N11.history, A.N11.history-block, A.I5) `dmzctl dns history|top` read
`journalctl --namespace=dmz-dns -t dmz-dns --since <N seconds ago> -o short-iso` and parse each line with
`client=(\S+)\s+qname=(\S+)\s+qtype=(\S+)\s+rcode=([A-Z0-9]+)` (searched anywhere in the line) and the leading ISO timestamp. Filters: `--client` (exact), `--name` (the name
or any name below it, case-insensitive, trailing dot ignored), `--failed` (rcode not NOERROR); `--since` default 1h. Output: [cli.md](cli.md).

## 14.3 Conntrack accounting (monitor mode)

**R-LOG-8** (built; rig A.G5.on, G5.state, G5.off,
G5.persist-on, G5.persist-off) `/etc/sysctl.d/90-dmz.conf` shall carry `-net.netfilter.nf_conntrack_acct = <0|1>` and `-net.netfilter.nf_conntrack_timestamp = <0|1>`,
1 only with `monitor.detail: true` (default false: both cost CPU on every packet). `dmzctl monitor on|off` writes `1`/`0` to `/proc/sys/net/netfilter/nf_conntrack_acct` and
`nf_conntrack_timestamp` at run time (lost at reboot or the next apply, which reapplies the sysctl file); `--persist` also sets `monitor.detail: true` (on) or removes the key
(off, and `monitor:` when it becomes empty) in gateway.yml through the common edit path and applies. `dmzctl monitor [status]` shows both values, the configured
`monitor.detail` and whether it differs, the number of counter rules, whether a flowtable is loaded (offloaded flows skip accounting), and conntrack table use.
`dmzctl conn list|top` show bytes, packets and ages only while accounting and timestamps are on.

## 14.4 What goes to the journal

**R-LOG-9** (built) dmzd's components log as follows; a reimplementation keeps the identifiers the readers depend on (marked *read*). Implemented by R-LOG-2 (the drop prefix), R-LOG-4 and R-LOG-7 (the readers), R-DNS-18, and the renderers that set each identifier.

| Source | Where | Identifier / unit | Read by |
|---|---|---|---|
| nftables kernel-log copy of drops | kernel log -> journal | prefix `dmz-drop: ` | *read*: `dmzctl conn drops` (R-LOG-4) |
| nftables nflog copy of drops | nflog group `monitor.nflog_group` | prefix `dmz-drop: ` | nothing on the box |
| dnsdist query lines and messages | journal namespace `dmz-dns` when a zone logs, else the main journal | `SyslogIdentifier=dmz-dns`, unit `dnsdist.service` | *read*: `dmzctl dns history|top` (R-LOG-7) |
| Kea DHCPv4 | stdout -> journal (`loggers`: `kea-dhcp4`, INFO, debuglevel 0, output `stdout`) | unit `kea-dhcp4` | *read*: `dmzctl dhcp history` (`journalctl -u kea-dhcp4`, message ids DHCP4_LEASE_ALLOC, DHCP4_LEASE_REUSE, DHCP4_LEASE_ADVERT, DHCP4_RELEASE, DHCP4_DECLINE_LEASE; [cli.md](cli.md)) |
| Knot Resolver | syslog -> journal (`logging: {level: notice, target: syslog}`) | unit `knot-resolver` | nothing |
| keepalived notify script, `ipv6.sh` | `logger -t dmz-ha` | `dmz-ha` (`VRRP state: <STATE>`, failure lines) | nothing (the state itself is the file `/run/dmz/ha.state`) |
| conntrackd | syslog (`Syslog on`, `LogFile off`) | unit `conntrackd` | nothing |
| shared-WAN guard, pivot | journal | [shared-wan.md](shared-wan.md) 11.10.7, 11.10.8 | `dmzctl ha status` reads files, not the journal |
| BIRD | the operator's config (the example has `log syslog all;`) | unit `bird` | nothing |
| VPN namespace units | journal | `dmz-vpn@<ns>.service` | nothing |
| the apply | the apply's output; dmzd prints a failed dnsdist start's journal (R-DNS-18) | | |
| the lease-names daemon (dmzd, schema 2) | journal | unit `dmz-dnsnames.service`; the Kea hook is `dmzd dns-hook`, run by Kea | *read*: `dmzctl dns status` reads the daemon's socket; the rig reads `hook event`, `count check` and `reconcile` lines (dns-names.md, R-DNSN-4) |
| the apply (dmzd) | `dmzctl apply` output and the journal of `dmzd` | unit `dmzd.service` | nothing |
| rig nodes (not part of the product) | journal shipped to Loki by `tools/alloy-add.sh` | labels `rig`, `host`, `role`, `topology` | `tools/loki.py` |

**R-LOG-10** (built; [cli.md](cli.md)) The status commands read state, not logs: `dmzctl status` reads `systemctl is-active` for the
units the config expects (networkd, nftables, kea-dhcp4 when a zone serves DHCP, dnsdist and knot-resolver when DNS is on, keepalived and conntrackd with HA, bird with a
`bird:` block, every `dmz-vpn@<ns>`), the links (`ip -j addr`), `/proc/sys/net/netfilter/nf_conntrack_count` and `_max`, Kea's active leases (`lease4-get-all`), and
`wg show all dump` per namespace; `dmzctl ha status` reads `/run/dmz/ha.state`, `/run/dmz/ha.maint`, the VIPs on the links, a ping of the peer, and
`conntrackd -C /etc/conntrackd/conntrackd.conf -s` (plus the guard's files with a shared WAN); `dmzctl fw counters` reads `nft -j list table inet dmz`; `dmzctl dns stats`
reads dnsdist's `dumpStats()` and `kresctl metrics`.

## 14.6 The operations journal

**R-LOG-12** (built, gap; TestEnabled_RLOG12_SwitchAndEnvironment, TestSwitch_RLOG12_OnOffStatus, TestOpen_RLOG12_OffWritesNothing, TestOpen_RLOG12_RecordsStartCommandsEnd, TestRedact_RLOG12_NoSecretIsRecorded, TestOpen_RLOG12_UnwritableNeverFails, TestPrune_RLOG12_KeepsThirtyDays, TestLiveRunner_RLOG12_FollowsTheSwitch, TestRead_RLOG12_FiltersBySinceAndOp, TestExecute_RLOG12_JournalsTheRunAndItsCommands, TestJournalCmd_RLOG12_OnShowOff, TestJournalCmd_RLOG12_SwitchNeedsRoot; Q-LOG-3) **The operations journal.** For field debugging, dmzd shall keep, when it is switched on, a record of every operation: each run of `dmzctl`, `dmz-setup` and `dmz-client` (and so the detached takeover run, which is a `dmzctl` process) is a `start` line (program, arguments, pid, uid, version, whether the session is ssh) and an `end` line (exit status, duration), and each external command such a run executes is an `exec` line (arguments or shell line, exit status, duration, stdin length, and for a failed command the tail of its stderr and stdout); a nested command (bootstrap running the takeover) is a `step` line of the same run. The daemon (`dmzd serve`) records the commands of its applies and of the emergency listener the same way, following the switch at each command. The lines are JSON, one file per UTC day in `/var/log/dmz/journal/` (directory 0700, files 0600), kept 30 days; the lines of one run share an `op` id. The switch is `dmzctl journal on|off` (root), a marker file `/etc/dmz/journal.on`, so it works before a `gateway.yml` exists; `DMZ_JOURNAL=1` or `0` overrides it for one process. It is off by default. `dmzctl journal status` shows the switch and `dmzctl journal show [--since D] [--op ID] [--json]` prints the record. The journal shall never hold a secret: stdin is never recorded, the output of commands that print key material (`wg genkey|genpsk|pubkey|showconf`, `openssl`, `gpg`, `chpasswd`, `ssh-keygen`) and of any command given stdin is never recorded, and the values of secret-named arguments (`--token X`, `--password=X`, curl's `-u`, an `Authorization:` header, `private key = ...`) are blanked. A run with `DMZ_JOURNAL_SPOOL=1` (keepalived's scripts, R-HA-7: the failover) writes its lines to the spool `/run/dmz/journal-spool.jsonl` instead of the disk and does not prune ([Q-HA-57](../decision/Q-HA-57.md) B: a hung disk must not stall a takeover in a journal write; owner: "Diagnostics and troubleshooting require the data. Just be sure it won't fill/overflow the space."). The spool is capped at 1 MiB: a line that would pass the cap is counted, not written, and the drain records one `spool` line with the count. dmz-ha-guard drains the spool into the day files every minute, and every other run with the journal on drains it first; `dmzctl journal show` reads it too (TestSpool_RLOG12_TheFailoverWritesRunNotTheDisk, TestSpool_RLOG12_NeverPastItsCap, TestSpool_RLOG12_DrainWhileWritingLosesNothing, TestSpool_RLOG12_AHalfDoneDrainIsFinished). A journal that cannot be written never fails or slows the operation beyond the write itself. **Gap:** the takeover's rollback shell script and the daemon's periodic observation (`Observe`) are not recorded (the takeover log in `/var/log/dmz/` holds the script's output); `dmzctl diag` does not yet include the journal; no rig or field run yet.

## 14.5 Outside dmzd: Alloy and Loki

**R-LOG-11** (built; a rig tool, checked by tests/test_alloy_add.py; owner, 2026-12-11: the rig moves from Alloy to dmzd's own Vector, "this is all rigging") On a dmzd node the shipper is dmzd's
own Vector (R-LOG-13 to R-LOG-16): the rig's firewall nodes get `logging.ship.loki` from the suites (`tests/rig/rigcfg.py` `SHIP_NODES`, labels `rig`, `host`,
`role="dut"`, `job="dmzd-vector"`), one node first beside Alloy, then the rest. `tools/alloy-add.sh` stays the **test rig**'s tool for the nodes that run no dmzd
(clients and coordinators) and for a firewall node until it ships through Vector: it adds a managed block (between `// BEGIN dmz-rig` and `// END dmz-rig`, its own file
`dmz-rig.alloy`) that ships the whole systemd journal and the rig's own log files to the rig's Loki (default `http://10.77.1.250:3100`) with the labels `rig="dmz"`,
`host`, `role` (`dut` | `client` | `wan`), `job`, `unit`, `level`, plus a drop-in for low priority, `--disable-reporting` and the `systemd-journal` group; `--status` checks
it, `--remove --apply` takes it out. It is not part of dmzd.

## 14.7 Shipping to Loki with Vector

Decided in [Q-LOG-4](../decision/Q-LOG-4.md); the schema key waits on [Q-LOG-5](../decision/Q-LOG-5.md). Shipping is optional and only adds: with it off, or Loki unreachable, the box behaves as in
standalone mode (R-LOG-1). Examples are in `contrib/observability/` ([OBSERVABILITY.md](../admin/OBSERVABILITY.md)).

**R-LOG-13** (built; TestLogging_RLOG13_Validate, TestLogging_RLOG13_Resolve, TestVector_RLOG13_Validate; Q-LOG-4, Q-LOG-5) The key `logging.ship.loki` is absent by default (no shipping). When present it holds `url` (http or https, required),
`credentials_file` (an absolute path, optional), `tenant` (optional, `[A-Za-z0-9_.-]{1,150}`), `labels` (optional extra static labels, keys `[a-z_][a-z0-9_]*`, never `node`, `unit` or `tag`) and
`buffer_mb` (0, or 256 to 4096). The renderer (`render.VectorConfig.Render`) refuses anything else; the validator (`checkLogging`) and the model (`model.Logging`) take the same keys, and also `logging.journal.ram` (a boolean) and `logging.storage` (auto, ssd, hdd or flash), which have no effect yet; `reference/gateway.schema.json` is to gain the object (Q-LOG-5, approved). dmzd shall never read the credentials file and never put a secret in `gateway.yml`, the plan, the rendered
configuration or a log line: the file is a path that Vector reads itself.

**R-LOG-14** (built; TestVector_RLOG14_EventLabelsAreBounded, TestAppend_RLOG14_TheFileIsReadableByVector, TestVector_RLOG14_UnitsAndLabels, TestVector_RLOG14_RedactsSecrets, TestVector_RHA56_HALogReadFromTheFileNotTwice; Q-LOG-4) What is shipped: the journal lines of `dmz*` units (the daemon, `dmz-*` helpers), `kea-dhcp4-server.service`,
`kresd@*.service`, `dnsdist.service`, `bird.service`, `keepalived.service`, `conntrackd.service` and `wg-quick@*.service`, plus the kernel lines tagged `dmz-drop:`; no other unit. Every line carries
the labels `node`, `ha_role`, `zone` (where known), `unit` and `tag` (`dmz-drop`, `dmz-ha`, `dmz-dns`) and the operator's `labels`. The two labels taken from the event, `unit` and `tag`,
are bounded before they leave (`[A-Za-z0-9@._:-]`, at most 64 characters, else `other`), and a `dmz-drop:` line is shipped only from the kernel
(`_TRANSPORT=kernel`), so no local process mints label values; Vector 0.57 refuses event-derived label templates unless the Loki sink sets
`dangerously_allow_unconfined_template_resolution`, which dmzd sets for that reason only (bed V29, TestVector_RLOG14_EventLabelsAreBounded). Before it leaves the box the message passes a
redaction step that blanks the value after `token`, `password`, `passwd`, `secret`, `authorization`, `psk`, `private key` and any `Bearer` word; a secret is thus never shipped
even if a unit logs one.
On an HA node the keepalived lines come from the HA log file, not the journal (R-HA-56, Q-HA-53): a `file` source on `/run/dmz/keepalived.log`, given
the unit `keepalived.service` and the tag `keepalived` or `dmz-ha`, through the same redaction; journal entries carrying `DMZ_FORWARDED` (dmzd's copies of
that file) are not shipped.

**R-LOG-15** (built; TestVector_RLOG15_ConfigShape, TestVector_RLOG15_ThePlanCarriesVectorOnlyWithTheKey, TestVector_RLOG15_KeyRemovedStopsVector, TestVector_RLOG15_VRLLinesNeverStartWithAnOperator, bed `tests/vm/flow.py V29`; Q-LOG-4) dmzd writes the Vector configuration (`/etc/vector/dmz.toml`, mode 0644, no secret in it) from the typed key, and a unit
drop-in that runs Vector as the `systemd-journal` group at low CPU and IO priority. It asks for the `vector` package only when `logging.ship.loki` is present, and removes the
configuration when the key is removed. The Loki sink takes `tenant` as the `X-Scope-OrgID` tenant and the user and password from Vector's `file` secret backend over `credentials_file`
(a JSON file with `user` and `password`). The drop-in (`/etc/systemd/system/vector.service.d/dmz.conf`) replaces the packaged unit's command with
`vector --config-toml /etc/vector/dmz.toml` and clears its pre-start check. Both paths are owned whether or not the key is present; when the key is removed the
apply removes them and stops and disables `vector.service`. The files are in their own apply component, `logging` (`dmzctl apply --tags logging`). Arch packages
Vector (`extra/vector`); Fedora does not, so a Fedora node needs Vector's own repository before the apply can install it. The configuration needs
**Vector 0.57 or later** (the sink option above). Bed V29 runs it: Arch's package installed by the apply, `vector validate` on the file, lines
pushed to a Loki stand-in, the key removed.

**R-LOG-16** (built; TestVector_RLOG16_BufferPolicy, TestVector_RLOG16_ARestartFailureIsOnlyAWarning, TestVector_RLOG16_AStartFailureInTheServicesStepIsOnlyAWarning; Q-LOG-4, report-133) Failure behaviour. A Vector that does not (re)start, in the restart handler or in the services step, is a warning of the apply, never its failure. Loki unreachable never blocks or slows the box: the sink buffer is `when_full = "drop_newest"`, so Vector never
back-pressures the journal read. `buffer_mb` 0 (default) is a memory buffer of 5000 events, which writes nothing to flash; a value from 256 (Vector's minimum) is a disk buffer in `/var/lib/vector`
of that size (at least 268435488 bytes: Vector wants 256 MiB plus its 32-byte header), for rigs and SSD nodes. The flash storage profile of Q-LOG-4 will refuse the disk buffer once that key exists.

## Deviations from earlier documents

- SPEC 4.10 says Knot Resolver runs with `LogNamespace=dmz-dns` and 14 days' retention for all DNS; as built dnsdist carries the namespace, only when a zone logs, the query log
  is opt-in per zone, and retention is `dns.log.retain` or the longest `query_log_retain` of a logging zone (default 14 d). Knot logs only to syslog.
- SPEC 4.10 shows the nflog rule "unlimited"; as built it is limited to `nflog_rate` (default 100/s, SR-014), unlimited only with `0`.
- SPEC 4.10 mentions "a rotated file under `/var/log/dmz/`" as a fallback; none exists.
- SPEC 4.10 says "no shipper is installed in v1"; still true for dmzd; `tools/alloy-add.sh` is a rig tool, not a dmzd feature.
- DNS-DESIGN 8 gives `dns.log.max_size` (`SystemMaxUse=`, 200 MB) and a 7-day default; neither exists (SR-019's fix status says "no size cap yet").
- G4 is automated: the rig suite runs it (A.G4).
- TEST-PLAN G1 says "at most 10/s"; the rig check only asserts that `dmz-drop` lines exist.
- `dmzctl dns history --since` help says "retention is 14d"; retention is configurable (R-LOG-6).
