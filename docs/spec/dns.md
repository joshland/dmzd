# DNS: DNS (dnsdist in front of Knot Resolver)


As built (stage 1 of docs/DNS-DESIGN.md, its section 12). dnsdist is the only daemon clients talk to: it binds port 53 on every address, decides per client zone who may ask
what, answers overrides, blocks and lease names itself, and routes everything else to a pool. Knot Resolver 6 is the private backend on `127.0.0.1:5301` (recursion or
forwarding, cache, DNSSEC validation). 

Related: the keys are in [config.md](config.md) (`dns:`, `lan[].dns`, `lan[].domain`, `vpn...tunnels[].dns`), their errors in [validation.md](validation.md);
the per-zone `dns` accept in the firewall in [firewall.md](firewall.md); the DNS server Kea hands out in [dhcp.md](dhcp.md); `/etc/resolv.conf` and freeing
port 53 from systemd-resolved in [apply.md](apply.md); the `dmzctl dns` commands in [cli.md](cli.md); the query-log journal namespace and retention in
[logging.md](logging.md); the console key in [security.md](security.md).

Goldens: `gateway-dns` (overrides: hosts with `only`, a block, forward zones, `policy: local`, `register_leases`, a logging zone, `dns.upstream` forward),
`gateway-dns-site` (forward zones `via` a tunnel with an explicit and a default `source`, `on_failure: recurse`, `action: address`, `dnssec: off`, a LAN secondary network,
a LAN IPv6 prefix), `gateway-ipv6-slaac` (DNS off in every zone), `gateway-ipv6` and `gateway-6in4` (the `[::]:53` listener), every other example (the plain case).

## 6.1 Components

**R-DNS-1** (built; every golden's plan.json; rig A.N1, A.I7; TestRender_RDHCP3_RDNS1_FamilyValues)
DNS is **on** when at least one LAN zone has `dns.enabled` (default true). Then the plan shall contain:

| Path | Mode | Notify | Validate | Content |
|---|---|---|---|---|
| `/etc/dnsdist.conf` (Fedora: `/etc/dnsdist/dnsdist.conf`, the file its unit reads; TestRender_RDHCP3_RDNS1_FamilyValues) | 0644 | `restart dnsdist` | `dnsdist --check-config -C %s` | static Lua, R-DNS-3 |
| `/etc/dmz/dns-overrides.lua` | 0644 | `reload dnsdist` | none | the data, R-DNS-6 |
| `/etc/dmz/dns-client.lua` | 0600 | none | none | console client settings, R-DNS-5 |
| `/etc/knot-resolver/config.yaml` | 0644 | `restart knot-resolver` | `kresctl validate %s` | R-DNS-20 |
| `/etc/systemd/system/dnsdist.service.d/dmz-logns.conf` | 0644 | `daemon-reload`, `restart dnsdist` | none | only when a zone logs ([logging.md](logging.md) R-LOG-6) |
| `/etc/systemd/journald@dmz-dns.conf` | 0644 | `restart journald@dmz-dns` | none | only when a zone logs (R-LOG-6) |

all owner root:root, component `dns`; packages `dnsdist` and `knot-resolver` (Fedora: `dnsdist` only, no Knot row, R-DNS-31); services `dnsdist.service` and `knot-resolver.service` enabled and started.
The owned set (removed when not rendered) is the six paths above plus `/etc/systemd/system/knot-resolver.service.d/dmz-*.conf` (an earlier release put the log
namespace on Knot). `/etc/dmz/dns-leases.lua` and `/etc/dmz/dns-console.key` are **not** owned: an apply never deletes them.
DNS is **off** when no LAN zone has `dns.enabled`: no file is rendered (the owned ones are removed), no package is added, both services are disabled and stopped
(golden `gateway-ipv6-slaac`). DHCP then hands out `wan.dns` ([dhcp.md](dhcp.md)).

**R-DNS-2** (built; DNS-DESIGN 12) The split is fixed: `dnsdist.conf` depends only on whether IPv6 is on
(`Model.ipv6_on`: `wan.ipv6` or any `lan[].ipv6`); every other configuration change (zones, client networks, names, routes, forward servers, policy, log flags) changes only
the data file and is applied by `dmzReload()` without a restart. A change of `dnsdist.conf` restarts dnsdist.

## 6.2 `/etc/dnsdist.conf` (static)

**R-DNS-3** (built; goldens `*/etc__dnsdist.conf`; rig A.N1.check, A.N1.front, B.N1.wildcard)
The file is the golden byte for byte; its only variable is the IPv6 listener line. In order it shall:
1. `addLocal("0.0.0.0:53")`, and `addLocal("[::]:53")` only when IPv6 is on (goldens `gateway-ipv6`, `gateway-6in4`). The wildcard bind is deliberate: a reply leaves from the
   address the query came to, so an HA VIP needs no `ip_nonlocal_bind` and a standby runs dnsdist with no VIP (verified locally and on the rig, B.N1.no-nonlocal, B.N2.vip).
2. `setUDPTimeout(10)` (R-DNS-4).
3. `setServFailWhenNoServer(true)`: a query routed to a pool with no server up gets SERVFAIL at once instead of being dropped (the client would wait out its own timeout);
   then `setACL({"127.0.0.0/8", "::1/128"})`: loopback only until the first `dmzReload()` sets the zones, so a start without a usable data file never keeps dnsdist's
   built-in default ACL (Q-DNS-3, TestDnsdist_RDNS3_LoopbackACLFromTheStart).
4. `setConsoleACL({"127.0.0.1/32"})`; then, only if `/etc/dmz/dns-console.key` can be opened, `setKey(<its first line>)` and `controlSocket("127.0.0.1:5199")`. Without the key
   file there is no console (and no live reload).
5. One backend: `newServer({address = "127.0.0.1:5301", pool = "rec", name = "resolver", checkName = "dmz-health.invalid.", checkType = "A", checkInterval = 2,
   checkTimeout = 1500, maxCheckFailures = 2})`. The health name is answered by Knot itself (R-DNS-20), so the check does not depend on the upstream.
6. The qtype and rcode name tables used by the query log (R-DNS-17): qtypes 1 A, 2 NS, 5 CNAME, 6 SOA, 12 PTR, 15 MX, 16 TXT, 28 AAAA, 33 SRV, 43 DS, 48 DNSKEY, 64 SVCB,
   65 HTTPS, 255 ANY, else `TYPE<n>`; rcodes 0 NOERROR, 1 FORMERR, 2 SERVFAIL, 3 NXDOMAIN, 4 NOTIMP, 5 REFUSED, else `RCODE<n>`.
7. The global table `dmz.st` (empty at start), the function `dmzReload()` (R-DNS-11), the per-query action (R-DNS-12) installed as the only query rule
   (`addAction(AllRule(), LuaAction(action), {name = "dmz"})`), the logging response rule (`{name = "dmz-log"}`, R-DNS-17), and finally one call of `dmzReload()`;
   a result starting `error` is written with `warnlog("dmz: " .. rc)` and dnsdist starts anyway with the empty table.

With the empty table (data file missing or invalid at start) `setACL` is never called, so dnsdist keeps its built-in default ACL, every client has no zone, and every query
goes to the pool `rec`. No golden or test exercises this branch.

**R-DNS-4** (built; every golden `dnsdist.conf`, comment `a cold DNSSEC recursion takes seconds: do not drop the query at the 2 s default`; rig A.I3, A.N5.dnssec)
`setUDPTimeout(10)` shall be set. Reason: dnsdist's default of 2 s dropped the query while Knot was still doing a cold DNSSEC recursion (several seconds); the client then got no
answer at all. A Go reimplementation that keeps dnsdist keeps the line; one that replaces dnsdist shall give the backend at least 10 s before giving up on a UDP query.

## 6.3 The console

**R-DNS-5** (built; golden `*/etc__dmz__dns-client.lua`; rig A.N1.console, A.N1.key)
- The key `/etc/dmz/dns-console.key` shall be created once, when DNS is on and the file does not exist: `openssl rand -base64 32` (32 random bytes, base64, one line), umask 077.
  It is never rewritten by a later apply, so a running dnsdist and its clients keep agreeing. When the group `dnsdist` exists (the package creates it) the file is set to
  root:dnsdist 0640 on every apply, because dnsdist reads it at start as its own user. Key handling as a secret: [security.md](security.md).
- `/etc/dmz/dns-client.lua` (root:root 0600) shall contain only: a comment line, the same "read the first line of the key file and `setKey`" block, and
  `controlSocket("127.0.0.1:5199")`. It holds no secret. Every console call is `dnsdist -C /etc/dmz/dns-client.lua -c -e '<lua>'` and needs root.
- Console commands dmzd uses: `dmzReload()` (reload, R-DNS-11) and `dumpStats()` (`dmzctl dns stats`, R-DNS-21).

## 6.4 The data file `/etc/dmz/dns-overrides.lua`

**R-DNS-6** (built; goldens `*/etc__dmz__dns-overrides.lua`)
The file shall be two comment lines (`-- dmzd from /etc/dmz/gateway.yml - do not edit.`, `-- Read by dnsdist's dmzReload(); a change here is applied without a
restart.`), then `return {`, then the five keys in this order, each as `  <key> = <value>,`: `zones`, `hosts`, `ptr`, `routes`, `lease_domains`, then `}`. Values are written
with these literal rules (the goldens show the layout):

| Value | Lua |
|---|---|
| boolean | `true` / `false` |
| integer | decimal |
| string | `"..."` with `\` -> `\\`, `"` -> `\"`, newline -> `\n` |
| empty list or map | `{}` |
| list of scalars only | one line: `{a, b, c}` |
| list with a map or list inside | `{` newline, each item on its own line indented two spaces per level and followed by `,`, closing `}` at the parent's indent |
| map | `{` newline, `["<key>"] = <value>,` per entry with keys **sorted** (byte order), closing `}` |

Identical input gives an identical file (no spurious reload).

**R-DNS-7** (built; goldens `gateway-dns`, `gateway-dns-site`; TestRemoteNetworks_RNAT7_TheClientsBehindARouterAreTranslatedAndServed for the networks behind a router, R-NAT-7; TestDNS_RDNS7_Report65_RoutedIPv6NetworkMayAsk) `zones`: one map per client zone, in this order:
every LAN zone with `dns.enabled` in file order (`name` = the zone name, `nets` = its IPv4 networks (primary and secondaries, R-NET) as CIDR strings plus its IPv6 prefix when
`lan[].ipv6` is set, plus every IPv6 network routed behind the zone (`routes:` with an IPv6 `to`, the legal sources of R-RT-7; report-65), `policy` = `lan[].dns.policy` (`full` default | `local`), `log` = `lan[].dns.query_log` (default false)); then every VPN tunnel that has `dns:` set, in model
order (`name` = the tunnel name, `nets` = `[<the tunnel's address network>]`, `policy` = `full`, `log` = false). Only the tunnel's own subnet is a client network, not the peers'
`remote_prefixes`.

**R-DNS-8** (built; golden `gateway-dns`; rig A.N2, A.N5.reservation, A.I1) `hosts`: a map from a fully
qualified lower-case name with trailing dot to `{a = [...], aaaa = [...], only = [...]}`, built in this order, a later entry replacing an earlier one with the same name:
1. for every LAN zone with `dns.enabled` and a `domain`: `<hostname>.<domain>.` -> `a = [service address]` (the zone's own address, or its VIP under HA);
   then for each DHCP reservation with a `hostname`: `<hostname>.<domain>.` -> `a = [reservation ip]`. `only` is empty.
2. every `dns.overrides.hosts[]` entry: its IPv4 addresses into `a`, IPv6 into `aaaa` (config order), its `only` list. Host overrides win.

**R-DNS-9** (built; goldens `gateway-dns`, `gateway-dns-site`) `ptr`: for every `hosts` entry **without** `only`, in the insertion order of R-DNS-8, for each address in
`a` then `aaaa`: `<reverse pointer name>.` -> the entry's name, unless that reverse name is already set (the first name for an address wins). A name with `only` has no PTR.

**R-DNS-10** (built; goldens `gateway-dns`, `gateway-dns-site`) `routes`: one map per
`dns.overrides.zones[]` entry, in config order. Always `zone` (lower-case, trailing dot) and `only` (list of LAN zone names, empty = all). Then either
`action` (`nxdomain` | `refuse` | `address`) plus `address` (the address as a string) for `address`, or `forward` (server addresses as strings), `on_failure` (`servfail`
default | `recurse`) and, with `via`, `via` (the tunnel name) and `source` (the entry's `source`, default **this node's own address on the first LAN**, not a VIP).
`lease_domains`: for every LAN zone with `dns.enabled`, `dns.register_leases` and a `domain`: `{domain = "<domain>.", zone = "<zone>"}`.

Why the default `source`: a query sent into a tunnel namespace must leave with an address the far end has in its AllowedIPs and routes back (a site's `remote_prefixes` hold our
LAN), and the reply must be deliverable to the host; the veth address and the tunnel's own address are neither, and a standby has no VIP to bind. The far end's tunnel policy
must admit the queries (udp and tcp 53 from that address).

## 6.5 `dmzReload()`

**R-DNS-11** (built; rig A.N8, A.N9, C.N12)
`dmzReload()` shall build a complete new table and swap it in one assignment; a failure before the swap leaves the table in force.
1. Load `/etc/dmz/dns-overrides.lua` (`dofile` in `pcall`). On failure return `error: <message>` and change nothing.
2. Zones: for each `zones[]` entry a netmask group of its `nets`, kept in data order with name, policy and log flag. `setACL({"127.0.0.0/8", "::1/128", <every zone net>})` (replaces the
   ACL; a client outside it gets no answer at all; `::1` is not in it).
3. Copy `hosts` and `ptr`. Register every `lease_domains[].domain` in a suffix set.
4. Lease names: load `/etc/dmz/dns-leases.lua` (`pcall(dofile)`; a missing or broken file is the same as an empty one). For each `hosts[name]` of it, with `name` lower-cased:
   accept it only if the name is at or below a registering domain **and** not already in `hosts`; then `hosts[name] = {a = e.a or {}, aaaa = e.aaaa or {}, only = {}}` and,
   for each IPv4 address of `a`, the PTR `<reversed octets>.in-addr.arpa.` -> name unless that PTR exists. No PTR for `aaaa`. Count accepted and ignored names.
5. Routes: add every `zone` to a suffix-match set; index the route by zone; for a `forward` route the pool is `z:<zone>` and every server address yields a wanted server keyed
   `z:<zone>|<address>`.
6. Servers: for each wanted key not yet created, `newServer({address = <addr>:53 (IPv6 as [addr]:53), pool = "z:<zone>", name = <key>, checkName = <zone>, checkType = "SOA",
   checkInterval = 2, checkTimeout = 1500, maxCheckFailures = 2, source = <source>})` (`source` only with `via`). Every server created earlier whose key is no longer wanted
   is removed (`rmServer`). Adding or removing a forward zone or server is therefore live too.
7. Swap the table and return `reloaded: <N> names (<L> from leases, <I> lease names ignored), <R> routes` (N counts all names including lease names, R the routes).

The `reloaded:` prefix is the success contract for every caller (the role's handler, `dmzctl`, dmz-leased).

## 6.6 Answering a query

**R-DNS-12** (built; rig A.N2 to A.N5, A.N7, B.N2, C.N12; Q-DNS-1) For each query that passed the ACL, in this order
(first match decides):
1. **Client zone**: the first zone (data order) whose networks contain the source address; none for loopback and for a client outside every zone network (cannot happen
   past the ACL except loopback). The box itself resolves through 127.0.0.1 ([apply.md](apply.md)), so it has no zone.
2. **Visibility**: an entry with an empty `only` is visible to everyone; an entry with `only` is visible to a client whose zone name is in it, and to a client with no zone.
3. **Host name**: if `hosts[qname]` (lower-cased, trailing dot) exists and is visible: qtype A with a non-empty `a` -> spoofed answer with all `a` addresses; AAAA with a
   non-empty `aaaa` -> all `aaaa` addresses; any other case -> NODATA (R-DNS-13). Not visible -> continue.
4. **PTR**: qtype PTR and `ptr[qname]` exists -> answer that name (raw PTR record). No visibility check (names with `only` have no PTR).
5. **Zone route**: the **longest** suffix match among the route zones (the apex included). If it is not visible to the client, continue at 6 (a less specific visible route is
   **not** tried). Visible: `nxdomain` -> NXDOMAIN; `refuse` -> REFUSED; `address` -> the address for qtype A when it is IPv4 or AAAA when it is IPv6, NODATA otherwise
   (every name below the zone and the apex); `forward` -> pool `z:<zone>`, except that with `on_failure: recurse` and no server of that pool up the query goes to pool `rec`.
   With `on_failure: servfail` and the pool down the client gets SERVFAIL (R-DNS-3 item 3), in about 2 s after the tunnel or server went down (rig C.N12.down).
6. **Registering zone**: the name is at or below a `lease_domains` domain -> NXDOMAIN. This includes the apex of the domain. Such a zone is answered by the box only:
   reservations, overrides and lease names exist, nothing else does.
7. **Policy**: client zone with `policy: local` -> REFUSED.
8. Otherwise pool `rec` (Knot).

Spoofed answers use dnsdist's default TTL (dmzd sets none). There is no dnsdist packet cache; the only cache is Knot's. Answers from a forward pool are not
DNSSEC-validated by the box (Knot is not on that path).

**R-DNS-13** (built; rig A.N2.nodata, A.N7.nodata) NODATA shall be NOERROR with QR and RA set and an empty answer
(the query echoed back with the header changed). No SOA is added.

**R-DNS-14** (built; golden `gateway-dns`; rig A.N3, A.N5.public) `policy: local` lets a zone's clients reach host names,
PTRs, zone routes and lease names (steps 3 to 6) and refuses everything else. `only` on a host or zone gives split-horizon: the listed zones see the entry; another zone falls
through (to the public answer for a host; to steps 6 to 8 for a zone).

## 6.7 Forward zones

**R-DNS-15** (built; goldens `gateway-dns`, `gateway-dns-site`; rig A.N4, C.N12) A forward zone sends the whole subtree to its
servers (a dnsdist pool of one or more, the pool's default load-balancing policy), each health-checked every 2 s with an SOA query for the zone apex and marked down after 2
failures. With `via: <tunnel>` the queries leave from `source` (R-DNS-10) and are routed into the tunnel's namespace by the host routes of the tunnel
([vpn.md](vpn.md)); validation requires every server to lie behind that tunnel (a peer address or one of its `remote_prefixes`). The tunnel stopped: SERVFAIL within
about 2 s, other names unaffected; started: answers again, dnsdist not restarted (C.N12.down, C.N12.down-public, C.N12.back, C.N12.same-pid).
`on_failure` accepts `servfail` (default) and `recurse` (R-DNS-12 step 5); `recurse` is for a zone where the public answer is an acceptable second best.

## 6.8 Validation summary

**R-DNS-16** (built; exact texts in [validation.md](validation.md)) The semantic rules the data relies on: a zone or host name is a valid
domain (stored lower-case with a trailing dot); each zone entry has exactly one of `forward` and `action`; `forward` is a non-empty list of addresses; `via` names an existing
tunnel and every `forward` address lies behind it; `source` only with `via`; `on_failure` only with `forward` and only `servfail` | `recurse`; `address` only with
`action: address` and then required; `only` is a non-empty list of existing LAN zone names; a zone or host name appears once; a host name may not lie at or below a zone with
`action: nxdomain` or `refuse`; `register_leases` needs `lan[].domain`; `dns.upstream.mode` is `recurse` | `forward`, `servers` only and required with `forward`;
`dnssec` is `validate` | `off`. `dmzctl validate` warns ([cli.md](cli.md)) when a zone has DNS on but `dns` not in its `to_local`, and when a zone has
`register_leases` but Kea does not answer there.

## 6.9 Query log lines

**R-DNS-17** (built; rig A.N11,
A.I5) Only a client whose zone has `log = true` (a LAN zone with `dns.query_log: true`; tunnels never log) produces lines, one per query, written with dnsdist's `infolog`:
`client=<source address> qname=<qname lower-cased, trailing dot removed> qtype=<name> rcode=<name>` (names per R-DNS-3 item 6). Two sources:
- answers dnsdist makes itself (steps 3 to 7 of R-DNS-12) are logged by the query action with the rcode it gives (NOERROR for spoofed, PTR and NODATA answers);
- queries sent to a pool (steps 5 forward and 8) are tagged and logged by the response rule `dmz-log` with the backend's rcode.

Not logged: queries dropped by the ACL; a query whose backend never answers. Whether a SERVFAIL generated by `setServFailWhenNoServer` passes the response rule is not
verified. Where the lines go (journal namespace, identifier, retention) and who reads them: [logging.md](logging.md) R-LOG-5 to R-LOG-7.

## 6.10 Apply and live changes

**R-DNS-18** (built; rig A.N1.idempotent, A.N1.same-pid) Handlers:
- `restart dnsdist`: `systemctl restart dnsdist`; on failure print the unit status, the last 30 journal lines of the unit from every namespace, the port 53 listeners,
  `ls -ld /etc/dmz /etc/dmz/dns-*` and `runuser -u dnsdist -- dnsdist --check-config`, then fail.
- `reload dnsdist`: if dnsdist is not active, succeed with `reloaded: not running, it reads the data when it starts`; else run `dmzReload()` through the console and fail
  unless the output contains `reloaded`. A bad data file therefore fails the apply and leaves the previous table in force.
- `restart knot-resolver`: `systemctl restart knot-resolver`.
An apply that changes nothing restarts nothing (A.N1.idempotent).

**R-DNS-19** (built; rig A.N8, A.N9, B.N5) `dmzctl dns override host|zone add|rm` ([cli.md](cli.md)) edits
`dns.overrides` in gateway.yml through the common edit path (validated, `.bak` kept, `--dry-run`, `--no-apply`), then, instead of a full apply: renders the data file from the
new config, writes it atomically (0644), runs `dmzReload()`. A result that does not start with `reloaded` raises `dnsdist kept the previous table: <output>` and puts the
previous data file back (when there was one). gateway.yml stays edited in that case. With HA it ends with the line
``HA: copy gateway.yml to the other node and run `dmzctl dns reload` there after `dmzctl apply --tags dns` (the two nodes do not sync overrides at run time)``.
`dmzctl dns reload` runs `dmzReload()` and fails the same way. No dnsdist restart and no separate configuration-management run (A.N8.same-pid).

## 6.11 Knot Resolver

**R-DNS-20** (built; goldens `*/etc__knot-resolver__config.yaml`; rig A.N1.backend,
A.I2, A.I3, A.I8, A.N10) `/etc/knot-resolver/config.yaml` shall be two comment lines (the goldens) and then this YAML, keys in this order, block style:
- `logging: {level: notice, target: syslog}`;
- `network: {listen: [{interface: ["127.0.0.1@5301"]}]}`: loopback only, never a LAN or WAN address;
- `local-data: {addresses: {dmz-health.invalid: 127.0.0.1}}`: the dnsdist health name;
- `dnssec: {enable: false}` only with `dns.upstream.dnssec: off` (golden `gateway-dns-site`); validation is Knot 6's default otherwise;
- `forward: [{subtree: ".", servers: [<addresses>]}]` only when the upstream mode is `forward` with servers (golden `gateway-dns`); otherwise Knot recurses from the roots.

The upstream: `dns.upstream` when the key is present (mode default `recurse`); when it is absent, the `forwarders` of the first LAN zone with DNS on that has any are the
servers and the mode is `forward` (the older per-LAN key; no warning is printed). Knot has no views, no per-client policy, no query log and no overrides: a Knot restart loses
nothing but its cache. Knot down: queries routed to `rec` get SERVFAIL within about 2 s (health check), overrides still answer (A.N10.servfail, A.N10.overrides-still).

**R-DNS-31** (built; TestRender_RDNS31_FedoraForwardOnly, TestRender_RDNS31_FamiliesWithKnotUnchanged, TestConfiguredUnits_RDNS31_NoKnotOnFedora; Q-FED-3 second part, owner 2026-12-02) On a family whose
distribution has no Knot Resolver 6 (`distro.Family.DnsForwardOnly`: Fedora, and Debian 13, which ships Knot Resolver 5.7.5: Q-PKG-9 2A, owner 2026-12-15 "use 2A only for now"; Arch is not) the DNS path is **dnsdist forwarding only**. The family decides, not a
configuration key (no `dns.backend`: the schema is the owner's, and the family is host state like the dnsdist file path of R-DNS-1). With DNS on:
- `dnsdist.conf` replaces the one backend of R-DNS-3 item 5 by one `newServer` per upstream address, in the pool `rec`, port 53 (`[addr]:53` for IPv6), named `upstream<n>`, with the
  health check `checkName = "."`, `checkType = "NS"` (Knot is not there to answer `dmz-health.invalid`); the comment line says so. The upstream is the one R-DNS-20 reads
  (`dns.upstream.servers`, or the first LAN's `forwarders`); when it has none (mode `recurse`, no servers) the servers are `wan.dns`; with neither the file says so in a comment
  and the pool answers SERVFAIL (R-DNS-3 item 3). The rest of the file, the data file and every other rule are unchanged.
- Nothing of Knot is in the plan: no `/etc/knot-resolver/config.yaml` (not rendered, not owned), no `knot-resolver` package, no `knot-resolver.service`, no `kresctl validate`,
  no `restart knot-resolver`; the apply never runs `try-restart` on it and `dmzctl status` does not expect it.
- Consequences, as `mode: forward` already has them: no recursion from the roots and no DNSSEC validation on the box (`dns.upstream.dnssec` has no effect there; the upstream
  validates or does not). `dmzctl doctor` and the status read dnsdist only.
- Port 53: dnsdist binds the wildcard (R-DNS-3 item 1), which the stub of systemd-resolved (`127.0.0.53:53`) would refuse; with DNS on the takeover and `dmzctl host suppress` already
  stop and mask `systemd-resolved` and its sockets (R-DNS-1, suppress table), on Fedora as elsewhere. Knot Resolver 6 on Fedora is a later decision; until it is made this
  requirement is the whole Fedora DNS path.

## 6.12 Statistics and cache

**R-DNS-21** (built; rig A.N11.stats, A.I6) `dmzctl dns stats` reads dnsdist's counters through the console (`dumpStats()`:
`queries`, `self-answered`, `responses`, `frontend-nxdomain`, `frontend-servfail`, `rule-refused`, `acl-drops`, `downstream-timeouts`; no console is not an error) and Knot's
(`kresctl metrics`, JSON). `dmzctl dns flush [NAME] [--exact]` runs `kresctl cache clear [--exact-name] [NAME.]` (Knot's cache; dnsdist has none). Output formats: 13-cli.

## 6.13 HA

**R-DNS-22** (built; rig B.N1 to B.N6) On an HA pair both nodes run dnsdist and Knot with the same rendered files (the VIP is the clients' DNS server through DHCP, and the
wildcard listener answers on it on whichever node holds it). The nodes do not synchronise overrides at run time: each applies its own gateway.yml (R-DNS-19).
Lease names reach the peer in two ways: Kea HA gives the standby the leases (B.N3.sync, [dhcp.md](dhcp.md)), and on a schema 2 pair the names daemon forwards lease events to the peer over the admin API (R-DNSN-9); each node publishes the names its own table holds. After a failover the new master
answers from its own table (B.N4).

## 6.14 Lease names, stage 1 (the stand-in)

**R-DNS-23** (built; rig A.N7, B.N3) `dmzctl dns leases` reads Kea's leases
(`lease4-get-all` over `/run/kea/kea4-ctrl-socket`) and computes names. Sort the leases by `cltt` ascending, then for each:
1. hostname = `hostname` trimmed, lower-cased, trailing dot removed; empty -> ignore silently.
2. inactive (`state` != 0, or `cltt + valid-lft <= now`) -> ignore silently.
3. `ip-address` not an address -> skip `bad address`.
4. registering zones = LAN zones with DNS on, `register_leases` and a `domain`; the first whose IPv4 networks contain the address is the zone; none -> skip
   `its zone does not register lease names` (also for an address in no zone).
5. label = the first label if the hostname ends with `.<zone domain>`, else the whole hostname; it must be a single DNS label (lower-case letters, digits and inner hyphens, 1 to 63 characters, starting and ending with a letter or digit) -> else skip
   `not a single DNS label`.
6. name = `<label>.<domain>.`; a name in `hosts` of R-DNS-8 (the box, reservations, overrides, in any zone) -> skip
   `that name is configured (reservation, override or the box)`.
   a label in `leasezones.Denied` (`wpad`, `isatap`, `localhost`) -> skip `that name may not be claimed through DHCP` (R-DNSN-12).
7. name already taken by another address -> the earlier holder is reported `replaced by the later lease <ip>` (the last committed lease wins).
Without `--sync` it only prints the names and skips. With `--sync` it writes `/etc/dmz/dns-leases.lua` (0644, atomically) and runs `dmzReload()`. Nothing runs it on a
schedule: it is by hand (the rig calls it). The file format:
```
-- Written by `dmzctl dns leases --sync` (stage 1) from Kea's active leases; dnsdist merges it under the zones that register.
return {
  hosts = {
<per name, sorted: "  [\"<fqdn>\"] = " followed by the map {a = {"<ip>"}} written by the R-DNS-6 rules at indent 0>
  },
}
```
dnsdist enforces the zone and "never over a configured name" rules again (R-DNS-11 step 4), so the file cannot reach beyond a registering zone. A lease name answers A and its
PTR; AAAA and other types are NODATA (A.N7.name, A.N7.ptr, A.N7.nodata); after a release and another sync it is NXDOMAIN (A.N7.gone).

## 6.15 Lease names, stage 2: the names daemon (dmzd)

In dmzd the names daemon is written in Go: event driven through a Kea `run_script` hook, a ledger, reconcile against `lease4-get-all`, names pushed to dnsdist over its console.
Its requirements are **R-DNSN-1 to R-DNSN-11** in [dns-names.md](dns-names.md) and its interfaces are the contracts listed there; R-DNS-23 above keeps the naming rules (the daemon applies the same naming rules, dns-names.md). The seven interface items of the names daemon contract are:

**R-DNS-24** (built; TestEngine_RDNSN4_BurstIsOneReload, TestHookEvents, TestLeased_RDNSN7; rig N2 to N6; R-DNSN-7, Q-DNS-5, Q-DNS-6) For schema 2 documents whose LAN zones register lease names: `/etc/dmz/leased.json`
is rendered (the zones, the fixed names of R-DNS-8, the `ha` flag); Kea's `hooks-libraries` has `libdhcp_run_script.so` with `name` `/usr/share/kea/scripts/kea-leaselink` (the Zig hook binary the package installs, R-DNSN-13) and `sync` false; the unit
`dmz-dnsnames.service` is enabled only when a zone registers; the daemon reaches dnsdist's console (root, so no group change to the client file and key); `dmzctl dns leases` asks the daemon, `--sync`
stays the fallback. Schema 1 keeps the stage 1 behaviour (R-DNS-23, no hook). Whether the standby's hook fires for replicated leases is answered in dns-names.md (it does not; the lease-file watch and the
count check cover it, rig runs 148 and 150).

## 6.16 Dynamic DNS (`ddns`)

Decision: [Q-DNS-11](../decision/Q-DNS-11.md) (one entry form for every provider; Route53 first, then Cloudflare, owner 2026-11-26); the providers and
their schedule: [ddns-providers.md](../dev/design/ddns-providers.md).

**R-DNS-25** (built; TestCheckDDNS_RDNS25, TestDDNS_RDNS25_UpdateJob, TestCheckDDNS_QDNS13_TheSwitch, TestDDNS_QDNS13_SwitchAndNamesFile; Q-DNS-13) `ddns` (schema 2 only: `ddns: needs schema_version: 2 (Q-DNS-11)`) is a list, or the map `{enabled, names}` (Q-DNS-13: `enabled` true or false, default true; `names` the list; no other key; error paths then read `ddns.names[<i>]`; a map with neither key is read as one entry written without its dash and refused as `must be a list`). The list form means enabled. With `enabled: false` the names stay in the document and nothing below is installed, as without names; each
entry keeps one DNS name (an A record) at the WAN's IPv4 address. Keys: `provider` (required; built: `route53`, `cloudflare` and every provider of R-DNS-32 to R-DNS-35; any other is refused as not built, listing the built ones), `name` (required; a fully qualified host name: letters, digits and hyphens, at least two labels, at most 253 characters, an optional
trailing dot; a wildcard record only as a whole first label `*` before at least two more, report-67; one entry per name, compared without case and trailing dot), `zone` (optional; for Route53 the hosted zone id, upper-case
letters and digits, with or without `/hostedzone/`; for Cloudflare the zone id, 32 lower-case hex digits; absent: looked up from the name, R-DNS-26,
R-DNS-28), `secret_file` (required; a file directly in
`/etc/dmz/ddns/`, R-SEC-41) and `ttl` (optional; 30 (Cloudflare: 60, others: their own lowest, R-DNS-32) to 86400 seconds, default 300) and `options` (R-DNS-32: a mapping of text values, only for the providers that name options); any other key is refused. With at least one entry the plan adds
(component `network`) `/etc/systemd/system/dmz-ddns-update.service` (oneshot `ExecStart=/usr/bin/dmzctl ddns update --if-changed`, after
`network-online.target systemd-networkd.service`, confined as SR-027 with an empty capability bounding set: it only reads the config and the secret and
writes its state) and `dmz-ddns-update.timer` (`OnBootSec=1min`, `OnUnitActiveSec=5min`, `AccuracySec=10s`), the timer enabled and started on every node,
an HA pair included (R-DNS-27 makes a node that is not MASTER do nothing), and `/etc/dmz/ddns-names.json` (component `network`, notify `update ddns`, R-DNS-30:
the entries as the update sends them, `provider`, `name`, `zone`, `secret_file`, `ttl`, never a secret). The three paths are always owned without appearing in
`plan.json`, so a document without `ddns` renders as before and removing `ddns`, or `enabled: false`, removes them.

**R-DNS-26** (built; TestSign_RDNS26_AWSExamples, TestParseAWSCreds_RDNS26, TestRoute53_RDNS26_Upsert, TestRoute53_RDNS26_Errors,
TestRoute53_RDNS26_FindZone, TestRoute53_Report67_WildcardFindsTheParentZone, TestRoute53_Report75_AccessDeniedSaysSetTheZone) The Route53 client (`internal/ddns`). Credentials: the secret file holds one line `ACCESS_KEY_ID:SECRET_ACCESS_KEY` (what
`dmzctl secret set` writes), or the AWS credentials file form (`aws_access_key_id = ...`, `aws_secret_access_key = ...`, the first of each; `[profile]`
lines and comments skipped); anything else is refused without repeating the content. Requests go to `https://route53.amazonaws.com`, signed with AWS
Signature Version 4 on the standard library (region `us-east-1`, service `route53`; signed headers `content-type` when there is a body, `host`,
`x-amz-date`), `User-Agent: dmzd`, timeout 20 s, the system trust store, redirects never followed (SR-002), at most 1 MiB read. The update is one
`POST /2013-04-01/hostedzone/<zone>/rrset` with a `ChangeResourceRecordSetsRequest` that UPSERTs the A record (`<name>.`, the TTL, the address); its
result is `<Status> <change id>` (for example `PENDING C2682N5HXP0BZ4`). Without `zone` the client asks `GET /2013-04-01/hostedzonesbyname?dnsname=<suffix>&maxitems=10`
for each suffix of the name (a wildcard's `*` label dropped) with at least two labels, longest first, and takes the first public zone whose name equals the suffix; none: `no public
Route53 hosted zone of this account holds <name>: set its id as `zone``; an `AccessDenied` answer to the lookup stops it, with `; this key may not look the zone up: set the hosted zone id as `zone` (dmzctl ddns remove <name>, then dmzctl ddns add <name> --provider route53 --zone <id>)` after Route53's message (report-75). An error answer is `Route53 answered HTTP <code> <Code>: <Message>` (the
messages of an `InvalidChangeBatch` joined), or `Route53 answered HTTP <code>` without a readable document; a network error is `cannot reach Route53:
<reason>`. The key needs `route53:ChangeResourceRecordSets` on the zone, and `route53:ListHostedZonesByName` when `zone` is absent.

**R-DNS-30** (built; TestUpdateDDNS_RDNS30_RunsAtOnceAndNeverFailsTheApply, TestDDNSConds_RDNS30, TestDDNSFailures_RDNS30,
TestDDNSKick_RDNS30_StartsTheUpdateOnAnAddressChange, TestDoctor_RDNS30_DDNSLine; Q-DNS-13) **dmzd runs and checks the update itself**, so the admin
never starts or inspects the unit by hand. With dynamic DNS on:
1. **After an apply.** An apply that changes `/etc/dmz/ddns-names.json` (a name added, removed or changed, or the switch turned on) runs the handler
   `update ddns` (R-APPLY-29 row 19): `systemctl start dmz-ddns-update.service`, then it prints each name the state shows as updated during the apply
   (`ddns: <name>: <ip> (<result>)` or `ddns: <name>: not updated to <ip>: <reason>`). When the unit failed it adds `ddns: the update did not succeed
   (dmzctl ddns status; ...)`, and when no name was sent it adds `ddns: no name sent (each is unchanged, or this node is not the HA master; ...)`. The handler never fails the apply.
2. **When the WAN address changes.** On each alert collection the daemon compares the address of R-DNS-27 step 3 with the last one it saw and, when it
   differs (the first address a sending node sees counts, so a new HA MASTER sends at once), runs `systemctl start --no-block dmz-ddns-update.service`.
   A node that does not send (dynamic DNS off, no names, an HA node that is not the MASTER) starts nothing and forgets the address.
3. **AL-DDNS-1** (problem, warning, 15 minutes, subject the name): a name of the document whose last update in `/var/lib/dmz/ddns.json` failed; the
   reason names the address and the provider's answer. Only a sending node raises it. A stopped timer is AL-SVC-1 (`dmz-ddns-update.timer` is a started
   service of the plan), so no second alert is defined for it.
4. **doctor**, check `ddns`: a warning per failing name (AL-DDNS-1, at once), else an ok line (`off`, `not the HA master`, or `<n> name(s); no update failed`).

**R-DNS-28** (built; TestParseToken_RDNS28, TestCloudflare_RDNS28_Upsert, TestCloudflare_RDNS28_Errors, TestCloudflare_RDNS28_FindZone,
TestUpdate_RDNS28_Cloudflare; owner, 2026-11-26: "Priroty #2 is CloudFlare") The Cloudflare client (`internal/ddns`). The secret file's first non-empty,
non-comment line is an API token (a line with spaces is refused, without repeating it), sent only as `Authorization: Bearer <token>` to
`https://api.cloudflare.com/client/v4`, with `User-Agent: dmzd`, timeout 20 s, the system trust store, redirects never followed (SR-002), at most 1 MiB
read. Without `zone`, `GET /zones?name=<suffix>` for each suffix of the name (without a wildcard's `*`) with at least two labels, longest first, takes the first zone whose name
equals the suffix; none: `no Cloudflare zone this token can read holds <name>: set its id as `zone`, or give the token Zone:Read`. The update lists
`GET /zones/<zone>/dns_records?type=A&name=<name>`: none: `POST` a record `{type: A, name, content: <ip>, ttl, proxied: false}` (result `created <id>`);
one with the same content and TTL: no write (`already <ip>`); one other: `PATCH /zones/<zone>/dns_records/<id>` with only `content` and `ttl`, so its
`proxied` setting stays (`updated <id>`); two or more: `<n> A records hold <name> in the zone: delete all but one in Cloudflare`. An answer that is not
2xx or has `success: false` is `Cloudflare answered HTTP <code>: <code> <message>` (each of `errors`), or `Cloudflare answered HTTP <code>` without a
readable document; a network error is `cannot reach Cloudflare: <reason>`. The token needs Zone:DNS:Edit on the zone, and Zone:Zone:Read when `zone` is
absent.

**R-DNS-27** (built; TestUpdate_RDNS27_SetsEveryNameOnceThenOnlyOnChange, TestUpdate_RDNS27_FailureIsRetried, TestUpdate_RDNS27_SecretFileMode,
TestUpdate_RDNS27_OnlyTheHAMaster, TestUpdate_RDNS28_Cloudflare, TestSwitch_QDNS13_OffOnAndTheMapForm, TestUpdate_QDNS13_ChangedSettingsAreSentAgain) `dmzctl ddns update [--if-changed] [--name NAME]` and `dmzctl ddns status`.
1. No entry: `no ddns names in gateway.yml: nothing to do`, exit 0. `enabled: false` (Q-DNS-13): `dynamic DNS is off in gateway.yml (ddns.enabled: false):
   nothing sent; dmzctl ddns enable turns it on`, exit 0, no request, no state written.
2. With HA, when `/run/dmz/ha.state` is not `MASTER` (or is missing): `this node is not the HA master (state <STATE|unknown>); the names are updated by
   the master only`, exit 0, no request, no state written.
3. The address is chosen as for the HE update (R-HE-6 step 2): the WAN VIP with `ha.vip.wan`, else the first global IPv4 address of the WAN device, else
   the static WAN address; none: `the WAN <wan> has no IPv4 address yet` on stderr, exit 1.
4. For each entry (only `NAME` with `--name`; a name not in the document: exit 1): with `--if-changed`, when the state has this name with the same
   address, `ok`, and the same settings (`conf`: provider, zone, TTL, secret file; a state written before `conf` existed counts as the same; Q-DNS-13),
   print `<name>: unchanged (<ip>)` and send nothing. Else read `secret_file` (no symlink followed; owned by root or the caller; mode
   0600, else `secret_file <path>: mode <mmmm>; it must be 0600 (nobody else may read it)`; not empty), take the zone from the entry, else from the
   state (a zone looked up earlier), else look it up (R-DNS-26, R-DNS-28), and send the update. Print `<name>: <ip> (<result>)`, or on stderr
   `<name>: not updated to <ip>: <reason>` (exit 1 at the end; a failed name is sent again by the next `--if-changed` run).
5. The state is `/var/lib/dmz/ddns.json`, one object per name: `ip`, `when` (unix seconds), `ok`, `result` (sanitised, at most 200 characters),
   `zone` (only when looked up), `conf` (the settings sent with). No credential appears in output, state or logs.
`status` prints whether dynamic DNS is on (with `dmz-ddns-update.timer`'s `systemctl is-active` answer) or off, the WAN address (and the HA state on a pair), then per name its provider and TTL, the A addresses the box's resolver answers, and the
last update (time, ok or FAILED, address, result) or `never`.

**R-DNS-29** (built; TestEdit_RDNS29_AddAndRemove, TestSwitch_QDNS13_OffOnAndTheMapForm, TestSwitch_QDNS13_NothingToSwitch; Q-DNS-13) `dmzctl ddns add NAME --provider P [--secret-file F] [--zone Z] [--ttl S] [--option KEY=VALUE]...` (`--option` writes the `options` mapping, R-DNS-32),
`dmzctl ddns remove NAME`, `dmzctl ddns enable` and `dmzctl ddns disable` edit `ddns` through the shared edit path; they write the map form
`{enabled, names}` (the switch kept, a list form read as enabled). `enable` and `disable` set `enabled` (the same setting again is "no change"; no names: `no ddns
names in gateway.yml: add one first ...`, exit 1); `add` while off says `dynamic DNS is off: dmzctl ddns enable`. The edits go (R-CLI-6: the result is validated, written and applied; `--dry-run`,
`--no-apply`). `add` appends `{provider, name (lower case, no trailing dot), zone?, ttl?, secret_file}` (default secret file
`/etc/dmz/ddns/<provider>.secret`) and prints the `dmzctl secret set` line for it; a name already listed with exactly the same settings is "no change" (exit 0, so a script
can run again, report-67), with other settings it is refused (`remove` it first). `remove` takes the
name out, and the last one takes the `ddns` key away; the DNS record itself is left as it is. `tools/opnsense-ddns.py config.xml` prints these commands
for an OPNsense export's Route53 and Cloudflare entries (both DynDNS lists, the legacy list's `zoneid` and `ttl`, a secret file per entry written from the export's
credentials when it holds them, else a `dmzctl secret set` line, `--no-secrets` for always asking; the other providers as comments), as `tools/kea-reservations.py` does for Kea reservations.

**R-DNS-32** (built; TestDyndns2_RDNS32, TestCustom_RDNS32, TestCheckCustom_RDNS32, TestSpecs_RDNS32, TestCheckDDNS_RDNS32_Providers,
TestCheckDDNS_RDNS32_EveryProviderIsReachable, TestUpdate_RDNS32_CommonInterface, TestEdit_RDNS32_AddWithOptions; Q-DNS-11, owner, 2026-12-06: "Build the rest
of the DynDns providers") **The common provider interface, the dyndns2 family and the custom URL.** Every provider other than Route53 and Cloudflare is a
`Spec` and a `Client` in `internal/ddns` (`Client.Update(ctx, Request)`, `Request` = name, address, TTL, `zone`, the whole secret file, `options`; the
result is a short word such as `good 192.0.2.1`, `created 42`, `updated 7`, `already 192.0.2.1`). The `Spec` says: how `zone` is used (not at all, a
required domain name the entry's name is inside, or an optional provider id in a given form), the options (required or not; only those keys, text values,
and the provider's own check), the lowest TTL, a required suffix of the name (DuckDNS `.duckdns.org`), the secret file's form and the API the client was
built against; the validator (R-DNS-25), `dmzctl ddns add` and the docs read it, so a provider cannot be registered that no document can name. All clients:
https only for the providers' own endpoints, `User-Agent: dmzd`, timeout 20 s, the system trust store, redirects never followed (SR-002), at most 1 MiB
read, a transport error without the URL (a token may be in it), an error answer as `<provider> answered HTTP <code>: <a short single-line piece of the
body>`. `dmzctl ddns update` sends the entry's secret file and options as the Request; an error text that repeats the secret file's first line (eight
characters or more) is printed with `(secret)` in its place, so no provider's echo reaches the output, the state or the journal (R-SEC-41). The state's
`conf` includes the options, so a changed option sends the name again (R-DNS-27); an entry without options keeps the conf it had.
**`dyndns2`**: `options.server` (required, a host name, optional `:port`), no `zone`; the secret file is `user:password`; `GET https://<server>/nic/update?hostname=<name>&myip=<ip>` with
basic auth; `good` and `nochg` (with their address) are success, `badauth` (also any HTTP 401), `!donator`, `notfqdn`, `nohost`, `numhost`, `abuse`,
`badagent`, `dnserr`, `911` and `badsys` are named with their meaning, any other answer is quoted. `ddns.Dyndns2Servers` is the host of each OPNsense service
that speaks it (dyndns2, dns-o-matic, noip, dynu, ovh, nsupdatev4, spdyn, strato, loopia, he-net, googledomains, inwx, changeip). **`custom`**: `options.url` (required: https, no credentials
before the host, no placeholder in the host part, only the placeholders `{ip} {name} {ttl} {secret} {user} {password}`), `method` (GET, POST or PUT; GET by
default, with no body), `body` (a template for POST and PUT) and `content_type` (default `application/x-www-form-urlencoded`); the values go into the URL
query-escaped and into the body as they are; the secret file's first line is `{secret}`, or `user:password` for `{user}` and `{password}`; success is HTTP 2xx, the
result is `HTTP <code>`, and neither the URL nor the body of the answer is ever put in a result or an error. **Every client of R-DNS-32 to R-DNS-35 is built
against the provider's documented API and is unproven live** (no account of any of them has been used); each `Spec.API` names the API and version, and
`docs/admin/DDNS.md` says so.

**R-DNS-33** (built; TestTokenURLProviders_RDNS33) **The token-in-the-URL providers.** One GET, the secret file's first line a token without spaces,
no `zone` except Namecheap's; `duckdns` (`GET https://www.duckdns.org/update?domains=<label>&token=&ip=`, name under `.duckdns.org`, `OK` or `KO`), `freedns`
(`GET https://sync.afraid.org/u/<token>/?address=<ip>`: `Updated ...` is success, `ERROR: Address ... has not changed` is `already`), `freemyip`
(`GET https://freemyip.com/update?token=&domain=&myip=`, name under `.freemyip.com`), `namecheap` (`zone` the registered domain; `GET
https://dynamicdns.park-your-domain.com/update?host=<relative name or @>&domain=&password=&ip=`; the XML's `ErrCount` and `Err1`), `dnsexit2` (`GET
https://api.dnsexit.com/dns/ud/?apikey=&host=&ip=`, JSON `code` 0), `njalla` (`GET https://njal.la/update/?h=&k=&a=`, JSON `status` 200). Not built (owner
may ask): `cloudns`, `allinkl`, `dinahosting`, `dondominio`, `yandex` (their update URLs are not certain enough to write without an account; the `custom` provider
covers a URL-based one with the URL from the provider's documentation).

**R-DNS-34** (built; TestRESTProviders_RDNS34, TestSignedRESTProviders_RDNS34) **The provider REST APIs.** Each finds the A record of the name (a
domain-scoped API uses `zone` as the domain, a required key; the name is `@` for the zone itself), leaves it when address and TTL are right (`already <ip>`),
replaces it (`updated <id or name>`), creates it when absent (`created ...`), refuses two records of the name, and reports the provider's error. API and
auth: `digitalocean` (API v2 `/v2/domains/{domain}/records`, Bearer token), `gandi` (LiveDNS v5 `/v5/livedns/domains/{domain}/records/{name}/A`, Bearer
personal access token, TTL at least 300), `hetzner` (Cloud API v1 DNS RRSets `/v1/zones/{zone}/rrsets`, `set_records` and `change_ttl` actions, Bearer; the least
certain of the family), `porkbun` (API v3 `retrieveByNameType`, `create`, `editByNameType`, the key pair `APIKEY:SECRETAPIKEY` in the body as Porkbun defines,
TTL at least 600), `godaddy` (v1 `/v1/domains/{domain}/records/A/{name}`, `sso-key KEY:SECRET`, TTL at least 600), `ionos` (DNS API v1 `/dns/v1/zones`,
header `X-API-Key`; `zone` optional, the zone id, else the longest zone holding the name), `domeneshop` (v0, basic auth `TOKEN:SECRET`, the domain id looked
up from `zone`), `hostinger` (DNS API v1 `/api/dns/v1/zones/{domain}`, Bearer, PUT with `overwrite`), `powerdns` (Authoritative HTTP API v1 `PATCH
/api/v1/servers/{server_id}/zones/{zone}.` with an RRSet `REPLACE`, header `X-API-Key`; `options.server` the base URL, `options.server_id` default `localhost`),
`nfsn` (`POST /dns/{domain}/replaceRR`, header `X-NFSN-Authentication: login;timestamp;salt;SHA1(login;timestamp;salt;apikey;path;SHA1(body))`, TTL at least
180), `dnsmadeeasy` (REST V2.0, headers `x-dnsme-apiKey`, `x-dnsme-requestDate`, `x-dnsme-hmac` = hex HMAC-SHA1 of the date with the secret key), `dnspodcn` (the legacy
`https://dnsapi.cn` `Record.List`, `Record.Create`, `Record.Modify` with `login_token=ID,TOKEN`, the default line, TTL at least 600), `netcup` (the CCP JSON API:
`login`, `infoDnsRecords`, `updateDnsRecords`, `logout` (always sent after a login); the TTL is the zone's and is not set), `azure` (Azure DNS, Resource Manager
`api-version=2018-05-01`; `options.subscription` and `options.resource_group` required; a token from the Microsoft identity platform v2.0 client-credentials
flow, the secret file `TENANT:CLIENTID:CLIENTSECRET`). Not built: IONOS IPv6 (`ionos-v6`; the entry keeps A records only).

**R-DNS-35** (built; TestRFC2136_RDNS35, TestRFC2136_RDNS35_Algorithms, TestParseTSIGKey_RDNS35, TestRFC2136_RDNS35_Wire) **RFC 2136 dynamic update with TSIG**, on the
standard library (no dependency, DEPS.md). `provider: rfc2136`, `zone` required (the zone the server is primary of), `options.server` required (host or address,
optional `:port`, default 53). The secret file's first line is `KEYNAME:SECRET` or `KEYNAME:ALGORITHM:SECRET` (base64 as BIND's tsig-keygen writes it;
`hmac-sha256` by default, `hmac-sha384` and `hmac-sha512` accepted, others including hmac-md5 refused). One UPDATE message over TCP (2-byte length prefix):
opcode UPDATE, zone section `<zone> SOA IN`, update section the delete of the name's A RRset (class ANY, TTL 0, no data) and the add of the A record (class IN, the
TTL, the address), one TSIG RR (class ANY, TTL 0) signed over the message and the variables of RFC 8945 4.3.3, fudge 300 s. The answer is accepted only when it is the
answer to this id, its rcode is NOERROR and its TSIG verifies (the request's MAC in front of the answer, RFC 8945 5.3.2), the key name and algorithm are the request's and
the time is within the fudge; an unsigned or wrongly signed NOERROR is refused as possibly forged; a non-zero rcode is named (REFUSED, NOTAUTH, NOTZONE, ...); an
answer carrying a TSIG error is named (BADKEY, BADSIG, BADTIME, ...); no connection, no answer and a short answer are errors without the key.

**R-DNS-36** (built; TestConvert_RDNS36_NewProvidersAreMapped, TestConvert_RDNS36_TheRestStaysByHand, TestConvert_RDNS36_NameOutsideTheProvidersDomain,
TestDDNSZoneOK_RDNS36) **The migrator maps the OPNsense services of R-DNS-32 to R-DNS-35** (R-MIG-20): an enabled entry whose service id is a dyndns2 one
(`Dyndns2Servers`, the row gives `options: {server: <host>}`), or one of `duckdns freedns freemyip namecheap dnsexit2 njalla digitalocean gandi hetzner porkbun godaddy
ionos-v4 netcup domeneshop hostinger dnsmadeeasy nfsn dnspodcn azure powerdns rfc2136`, gives the `ddns:` entry to paste and the `dmzctl secret set` line with the
secret's form; the zone is the export's when it validates for the provider, else, for a provider that requires one, the last two labels of the name (the row says to check
it); a required option the export does not carry is an upper-case placeholder that passes validation and the row says to replace it; a name outside a provider's
suffix (DuckDNS) is its own BY HAND row; `custom`, `ionos-v6`, `nsupdatev6` and the services without a client stay BY HAND (`custom` with a pointer to the custom URL
provider). The credentials are never copied. `tools/opnsense-ddns.py` still generates commands for Route53 and Cloudflare only.

## Deviations from earlier documents

- SPEC 4.4 (v1) describes Knot Resolver as the client-facing resolver on the LAN address, VIP and 127.0.0.1 with ACLs and a hints zone; as built Knot is loopback-only on port
  5301 behind dnsdist, and local names live in dnsdist's data file.
- DNS-DESIGN 4 names `/etc/dnsdist/dnsdist.conf` and pools in `dnsdist.conf` (`t-<tunnel>`, `local`); as built the file is `/etc/dnsdist.conf` and forward pools are created by
  `dmzReload()`, one per zone (`z:<zone>`).
- DNS-DESIGN 4 lists drop-ins with `Restart=on-failure` and `RestartSec=1`; none is rendered (the only dnsdist drop-in is the log namespace, rendered only when a zone logs).
- DNS-DESIGN 5 step 2 and 8 expunge dnsdist's pool caches; dnsdist has no packet cache, and `dmzctl dns flush` clears Knot's cache only.
- DNS-DESIGN 3 says `via` must name a tunnel that "is not isolated"; the code only checks that the tunnel exists and that the servers lie behind it. It also says the old
  `lan.dns.forwarders` is read "with a validate warning"; no warning exists.
- DNS-DESIGN 7 calls the fallback `on_failure: recursor`; the code accepts `servfail` | `recurse`. It also says the `source` is the veth address; as built it is the node's own first
  LAN address (DNS-DESIGN 12 agrees).
- DNS-DESIGN 12 says the forward-server health check is an `A` query for `x.<zone>`; as built it is an `SOA` query for the zone apex.
- DNS-DESIGN 12 says "the apex and other types of an existing name are NODATA" in a registering zone; as built other types of an existing name are NODATA but the apex of a
  registering domain (with no host entry) is NXDOMAIN (R-DNS-12 step 6).
- DNS-DESIGN 9.0 expects NODATA through `NegativeAndSOAAction`; as built NODATA carries no SOA (R-DNS-13).
- DNS-DESIGN 8 gives `dns.log.max_size` and a 7-day default retention; neither a size cap nor that default exists ([logging.md](logging.md)).
- This repository's `docs/LEASED-SPEC.md` is older than leaselinkd's; R-DNS-24 follows leaselinkd's working copy (2026-10-24 revision).
