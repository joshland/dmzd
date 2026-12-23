# SECURITY: Security requirements


Security requirements of dmzd: every finding (the `SR-nnn` ids) of the 2026-10-23 security review (fixes 2026-10-23 and 2026-10-24; the review document is not in this repository) that is marked
fixed, the handling of secrets, the guarantees that keep management access, and the findings that remain open or accepted. Where a fix lives in another area's file, the
requirement here states the security property and names the implementing requirement; the rule itself is not repeated. This file is the basis for
the security and access rules of the API (api.md).

## 1. Threat model

The review read the repository against these attackers; `dmzd` shall be held to the same list:

| # | Attacker | Reaches |
|---|---|---|
| a | on the WAN, including one spoofing the 6in4 broker's IPv4 address | WAN-facing input, port forwards, pinholes, protocol 41 |
| b | a malicious or compromised LAN or guest client | its zone's `to_local` services, other zones, the WAN, forged sources |
| c | a VPN peer (road warrior or site) | its policy's destinations, the namespace, enrolment requests |
| d | untrusted data from the network | DHCP hostnames, DNS names, a broker's HTTP answer, enrolment blobs, printed by root tools |
| e | a rogue node on the HA link | VRRP, conntrackd, Kea HA API, the guard sync channel |
| f | a low-privilege local user | secret files, paths root reads or installs from, `/proc/<pid>/cmdline` |
| g | anyone with write access to the repository or CI | code root runs on the box and on the lab nodes |

Out of scope (review "Not examined"): runtime behaviour of third-party daemons and their CVEs (sshd, journald, kernel, Kea, Knot, dnsdist), package supply chain beyond
pacman signature checking, sshd hardening (the admin's).

## 2. Requirements from the fixed findings

**R-SEC-1** (built; rig-verified runs 79, 80; was SR-001) IPv6 sources shall be validated: per LAN prefix check and `fib saddr . iif oif missing drop` for IPv6 on every
interface, before conntrack. Implemented by R-FW-15, R-FW-16.

**R-SEC-2** (built; rig-verified runs 79, 80; was SR-002) The tunnel broker update key shall travel only over
TLS to the configured host: `wan.ipv6.tunnel.update.url` must start with `https://` (validation, and the fetch refuses any other scheme), the request uses an explicit
default TLS context with certificate verification, and no redirect is followed (the key is never re-sent to another URL). There is no `insecure` option. Implemented by
R-HE (07).

**R-SEC-3** (built; unit-tested; the hold at boot rig-verified runs 80, 82; the role's first-task load on a clean host not rig-verified; was SR-003) No apply shall
enable forwarding or configure links before a fail-closed ruleset is loaded. Implemented by R-FW-5, R-FW-8 and the apply order (R-APPLY, 12).

**R-SEC-4** (built; was SR-004) An enrolment request's `comment` shall consist of printable characters only (`str.isprintable()`:
no ESC, BEL, CR, C0/C1 controls, DEL) and at most 200 characters; a blob that breaks this is rejected. Blobs are at most 16 KiB with a strict field set. Implemented by
R-ENR (08).

**R-SEC-5** (built; was SR-005) Every name validator (hostname, domain, interface, namespace, peer and enrolment names, CLI
arguments) shall match the whole string: a value with a trailing newline is rejected. Implemented by R-VAL (02). Text that is not a name: R-SEC-56 and R-SEC-57.

**R-SEC-6** (built; was SR-006) A VPN namespace shall load its ruleset before its veth and tunnels exist and switch forwarding on last.
Implemented by R-FW-37.

**R-SEC-7** (built; was SR-007) A valid `gateway.yml` shall not render a ruleset nft refuses because of
data length: rule comments are clipped to 128 bytes (R-FW-13), and every `dmzctl` edit runs `nft -c` on the rendered ruleset before `gateway.yml` is written (R-FW-3).

**R-SEC-8** (built; TestSEC_RSEC8_HAPeerReachesOnlyWhatHANeeds; rig pending; was SR-008) The HA peer shall reach only what HA needs: VRRP, conntrackd (udp 3780), ssh and the Kea
HA API (tcp 22, 8000), the guard sync port of a pair with a sync key (Q-HA-18: the guard runs in a VIP pair too; report-56), and ping, matched on the HA interface and the peer address (R-FW-19). keepalived shall set
`vrrp_check_unicast_src` (R-HA, 10). The HA link shall be a direct cable or a VLAN nothing else uses (documented; not enforced). Decided and not done: pinning the peer by
MAC, Kea HA basic authentication, WireGuard over the HA link.

**R-SEC-9** (built; rig Z4; was SR-009) LAN zones shall not reach each other unless `firewall.zones`
allows it (`between_zones: deny` default). Implemented by R-FW-24, R-FW-25. `dmzctl validate` prints the zone matrix and warns about a zone no rule mentions (R-CLI, 13).

**R-SEC-10** (built; rig run 80 good boot, run 82 corrupted ruleset; was SR-010) A boot whose main ruleset does not load shall stay fail-closed and visible
(`systemctl --failed`). Implemented by R-FW-7.

**R-SEC-11** (built; rig-verified runs 79, 80; was SR-011) IPv4 sources from a LAN shall be inside that LAN's networks (or `0.0.0.0`), also when bird makes `rp_filter`
loose; a `mode: bird` LAN is exempt (routes learned from a peer decide). Implemented by R-FW-15.

**R-SEC-12** (built; was SR-012) Every `dmzctl` output of network-derived text (DHCP lease hostnames, DNS names and history, the
broker's answer in `ipv6 tunnel update|status`, `vpn request show`, every table) shall replace each non-printable character with `\xNN` (code point below 256) or `\uNNNN`.
Implemented by R-CLI (13).

**R-SEC-13** (built; TestSEC_RSEC13_TunnelToTunnelNeedsInbound; rig pending; was SR-013) A packet from one tunnel to another shall
need the destination's inbound permission as well as the source's outbound permission, and `vpn explain` shall apply the same rule, except in the three cases of R-VPN-26 where it differs from the ruleset as built (a `permit <cidr>` to another tunnel, a destination in a tunnel subnet that is no peer network, an inbound `from: <cidr>` rule). Implemented by R-FW-31, R-FW-32 and
R-VPN (08).

**R-SEC-14** (built; TestSEC_RSEC14_IcmpMeteredAndNflogCapped; rig pending; was SR-014) ICMP to the box shall be limited per source address (10/s, burst 10, IPv4 and IPv6 echo),
and the nflog copy of drops capped (`monitor.nflog_rate`, default 100/s, 0 unlimited). Implemented by R-FW-11, R-FW-17, R-FW-34.

**R-SEC-15** (built; rig E2.rate; was SR-015) New ssh connections from the WAN side (WAN, 6in4 tunnel, shared-WAN underlay) shall be
metered per source address (10 a minute, burst 5, IPv4 and IPv6); `dmzctl validate` warns when `wan_to_local` has `ssh`. Implemented by R-FW-18 and R-CLI (13). sshd's own
configuration is not managed.

**R-SEC-16** (built; was SR-016) A secret file read by a dmz tool shall be opened with `O_NOFOLLOW` and checked on the open
descriptor (`fstat`): owner root or the running user, mode `& 0o077 == 0`, non-empty first line; anything else is an error naming the file. The apply shall refuse an HA
secret file that is not root-owned with group/other bits clear (section 3).

**R-SEC-17** (built; rig V6.nonlocal; was SR-017) No global `ip_nonlocal_bind` (both families set to `0` explicitly under HA;
the resolver binds with freebind, dnsdist binds the wildcard). `nf_conntrack_tcp_be_liberal = 1` and `nf_conntrack_tcp_loose = 1` only with HA (conntrackd mid-stream
pickup; accepted cost: out-of-window segments are not INVALID there); without HA `tcp_loose = 0`. Implemented by R-NET (03).

**R-SEC-18** (built; was SR-018) An imported enrolment request's `created` shall be clamped to the import time (on store and on
load), so a future value counts from now and the 7-day expiry holds. Implemented by R-ENR (08).

**R-SEC-19** (built; rig-verified run 98; was SR-019) The DNS query log shall be opt-in per LAN zone (`lan[].dns.query_log`, default off), written by
dnsdist, with retention `dns.log.retain` (default: the longest `query_log_retain` of a logging zone). No journal size cap (`SystemMaxUse=`) is set. Implemented by R-DNS
(06) and R-LOG (14).

**R-SEC-20** (not built; dropped) Was repository hygiene of the formula (`*.out` git-ignored, `debug-samples.sh` with `umask 077`). dmzd has no such script; nothing to build.

**R-SEC-21** (built; was SR-021) Installing a rendered file shall not keep a backup copy of the previous version (a keepalived.conf
backup keeps the old VRRP secret). Implemented by R-APPLY (12).

**R-SEC-22** (built; was SR-022) `dmzctl vpn key rotate` shall delete `private.key.prev` once the new key is live; `--keep-old` keeps it; with
`--no-apply` it stays and the command says to delete it. PSK files of removed peers are not removed (not part of the fix). Implemented by R-CLI (13).

**R-SEC-23** (built; was SR-023) Kea's raw sockets bypass netfilter, so Kea shall serve only the LAN zones that have
both `dhcp.enabled` and `dhcp` in their effective `to_local`; `dmzctl validate` warns when the two disagree. Implemented by R-DHCP (05).

**R-SEC-24** (built; TestSEC_RSEC24_WanDhcpAnswers; rig pending; was SR-024) WAN DHCP answers shall be refused from loopback and the box's LAN networks, or
accepted only from `wan.dhcp_servers` when set. Implemented by R-FW-21.

**R-SEC-25** (built; TestSEC_RSEC25_UnitHardening; rig: blocks AR.unit.* and phases W, L of the shared-WAN suite; was SR-027) Units that run dmz code shall be confined as far as their job allows:
`dmz-he-update.service` with `NoNewPrivileges=yes`, `CapabilityBoundingSet=CAP_NET_ADMIN` (only that: it re-points the tunnel, R-HE-6 step 4; report-62), `ProtectSystem=strict`, `StateDirectory=dmz`, `ProtectHome`, `PrivateTmp`,
`PrivateDevices`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK`,
`RestrictSUIDSGID`, `LockPersonality`; `dmz-ddns-update.service` the same with an empty `CapabilityBoundingSet=` (it only reads and asks; R-DNS-25, TestDDNS_RDNS25_UpdateJob); `dmz-vpn@.service` with `NoNewPrivileges`, `RestrictSUIDSGID`, `LockPersonality` and no mount sandboxing (the network namespace is
a bind mount that must stay visible; rig run 85); `dmzd.service` and the rendered `dmz-ha-guard.service` (S-9) with `ProtectClock`, `ProtectKernelLogs`, `ProtectKernelModules`, `ProtectControlGroups`, `ProtectHostname`, `RestrictRealtime`, `MemoryDenyWriteExecute` (the guard only: dmzd runs dnsdist, whose LuaJIT needs writable and executable memory, report-108, TestUnit_RSEC25_DmzdAllowsLuaJIT), `SystemCallArchitectures=native` and `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET` (the guard for dhcpcd, dmzd for the duplicate-address probe `arping -D` of R-ALERT-11; TestUnit_RALERT11_DmzdMayProbeARP), `NoNewPrivileges`; `dmzd.service` also keeps `/boot` and `/efi` read-only. Neither gets a capability bounding set, a syscall filter or `ProtectSystem` yet: dmzd installs packages, loads rulesets and moves links, and the set it needs is to be found by trial on the rig (rig block `unit`); `dmz-nic-tune.service` with `NoNewPrivileges`, `ProtectHome`, `RestrictSUIDSGID`, `LockPersonality`. Unit texts: goldens.

**R-SEC-26** (built; was SR-028) The apply shall refuse to install the tools from a
checkout that is not root-owned or is group/world writable, unless `dmz_allow_foreign_checkout: true` (not checked under a test root). For `dmzd`: root executes only
root-owned, non-writable code (a package).

**R-SEC-27** (built; was SR-029, documented; Q-NET-2) Replacing a declared virtual device (`links:`) whose parameters differ deletes and recreates it; the device the management
session arrives on, and devices it depends on, shall not be deleted (R-LINK, 03). That an existing device with the same name is taken over is a documented limit.

**R-SEC-28** (built; was SR-030) A user-supplied host passed to an external command (`vpn ns ping`, `vpn ns trace`) shall
follow `--`, so it is never parsed as an option. In general every subprocess is an argv list, never a shell string.

**R-SEC-29** (built; `python3 tests/rig/genwf.py --check`; was SR-031) CI (lab tooling): every push trigger has `branches: [master]`; the checkout passes the token through
`GIT_CONFIG_*` environment variables, never on a command line; `inputs.*` reach scripts through `env:`, not interpolated into `run:`.

## 3. Secrets

**R-SEC-30** (built) Secrets shall never appear in `gateway.yml`, the rendered plan, `plan.json`, a state file, a log line or an error message; config names the *file*.

| Secret | File | Owner, mode | Made by | Checks |
|---|---|---|---|---|
| VRRP password (HA) | `ha.auth_pass_file` | root, group/other bits clear (`0600`) | `dmz-setup` on the primary (`secrets.token_urlsafe(6)[:8]`, written `0600`); copied by hand to the secondary with `umask 077` | the apply asserts: exists, root-owned, mode ends in `00`, 1 to 8 characters after trim (VRRP PASS limit) |
| keepalived.conf | `/etc/keepalived/keepalived.conf` | root `0600` | rendered with the placeholder `@@HA_SECRET@@`; the apply substitutes the secret in a task that logs nothing (also hides `--diff`) | no backup (R-SEC-21) |
| guard sync HMAC key (shared WAN) | `ha.sync_key_file` | root, mode exactly `0600` or `0400` | the admin (`umask 077; head -c 48 /dev/urandom \| base64 -w0`), same content on both nodes | the apply asserts exists, root, mode, at least 32 bytes after trim; `dmz-ha-guard` refuses to start or reload with a missing or shorter key (it does not check the mode) |
| dnsdist console key | `/etc/dmz/dns-console.key` | root:dnsdist `0640` | the apply, once (`umask 077; openssl rand -base64 32`), never replaced; then chowned to group `dnsdist` and `0640` when that group exists and owners are managed | read by dnsdist at start (`setKey`) and by `/etc/dmz/dns-client.lua` (root `0600`) for `dnsdist -c`; the console listens on `127.0.0.1` only |
| WireGuard server key | `/etc/dmz/wg/<tunnel>/private.key` | root `0600`, directory `0700` | the apply, once (`umask 077; wg genkey`); `public.key` with `umask 022` | the state JSON holds key *paths*; `wg syncconf` gets the key through a `0600` temp file deleted afterwards |
| WireGuard PSK | `/etc/dmz/wg/<tunnel>/<peer>.psk` | root `0600` | `dmzctl vpn request approve --psk` | the response blob carrying a PSK is written `0600` (`0644` without) |
| client private key | client side only | `0600` | `dmz-client` | never on the server or in `gateway.yml` (SPEC 6 item 8) |
| broker update key | `update.password_file` | root (or the running user), `0600` | the admin | R-SEC-16 on every read; never in `he-update.json` or the state file |

Other files with mode below `0644`: `/etc/kea/kea-dhcp4.conf` root:kea `0640`, `/etc/dmz/vpn/<ns>.json` and `.nft` `0640`, enrolment request files `0600`.

## 4. Management access and fail-closed guarantees

**R-SEC-31** (built) The box shall keep its management path and fail closed:
1. Lock-out guard: no config without ssh from a LAN zone, and no `tcp/22` forward on every WAN address while the WAN offers ssh, unless `firewall.allow_lockout: true`
   (R-FW-38, 02).
2. The hold ruleset is in force from the first apply's first step and at every boot until the main ruleset loads; it forwards nothing and keeps ssh per `hold_ssh`
   (R-FW-5 to R-FW-8).
3. A ruleset is validated before install and replaced atomically; a failure leaves the previous table loaded (R-FW-2 to R-FW-4).
4. A failed VPN namespace start forwards nothing (R-FW-37).
5. `dmz_vlinks` never deletes the device of the management session (R-SEC-27).
6. The role installs no backups of rendered files and deletes only files matching owned globs under root-owned directories (12).
7. Runtime state under `/run/dmz` is root-owned; keepalived runs scripts with `enable_script_security` from root-owned `0755` files in `/usr/lib/dmz/ha` (10).

## 4a. Web users and sessions (Q-WEB-14, owner 2026-12-14)

The home web interface (Q-WEB-14; [web-home.md](../dev/design/web-home.md)) logs a person in with a user name and a password. Owner, 2026-12-14: "yes we want users which are dedicated to the web".

**R-SEC-52** (built; TestStore_RSEC52_HashNotPassword, TestStore_RSEC52_Rules, TestWebUser_RSEC52_AddPasswdRemoveList, TestSession_RSEC52_AdminWebUserWritesSecrets; [Q-WEB-14](../decision/Q-WEB-14.md) point 2, [Q-WEB-16](../decision/Q-WEB-16.md) point 1) **Web users.** A web user shall exist only for the web interface: it is not a Linux account and not an API token, and it opens no ssh, console or API-token path. The users are kept in `/etc/dmz/web-users.json` (root, mode 0600) and managed by `dmzctl web user add NAME [--role apply|read|admin]`, `dmzctl web user passwd NAME`, `dmzctl web user remove NAME` and `dmzctl web user list`; the password is read twice from the terminal, never from an argument or the environment, and is at least 10 characters. A password is stored as PBKDF2-HMAC-SHA256 with 600000 iterations and a 16-byte random salt (`pbkdf2-sha256$<iterations>$<salt>$<hash>`, base64), compared in constant time; the file never holds a password. A user's role is `apply` (read, plan, apply, confirm, roll back), `read`, or `admin` (owner, 2026-12-15, Q-WEB-16: a new web admin role): a session has its user's role as its scope, so an admin web user has the `admin` scope of R-API-2 and may write a secret the configuration references (`PUT /v1/secrets/KEY`, over TLS, write-only: the page's key fields send the value and clear it, and the answer never echoes it) and edit the node's own keys; `apply` and `read` users may not. A role is never `peer`, `events` or `capture`.

**R-SEC-53** (built; TestSession_RSEC53_Ends, TestSession_RAPI25_LoginCSRFScopeAndAudit; Q-WEB-14 point 2) **Sessions.** `POST /v1/session` with `{"user", "password"}` shall answer with a session cookie `dmz_session`: 32 random bytes, base64url, `HttpOnly`, `SameSite=Strict`, `Path=/`, and `Secure` when the listener serves TLS. The daemon keeps only the SHA-256 of a session id, in memory (a restart logs everyone out). A session ends after 30 minutes without a request or 12 hours after the login, at `DELETE /v1/session`, and when its user is removed or its password changed. `GET /v1/session` returns the user, the role, the expiry and the session's CSRF token. A request that carries the cookie with a method other than GET or HEAD shall carry the header `X-Dmz-CSRF` equal to that token, or it is refused with 403. The session gives the user's role as the request's scope, as a token does (R-API-2).

**R-SEC-54** (built, gap; TestLogin_RSEC54_Locks, TestSession_RAPI25_LoginCSRFScopeAndAudit; Q-WEB-14 point 2. Gap: that an unknown user costs one hash is in the code, not measured by a test) **Failed logins.** An unknown user and a wrong password shall get the same 401 answer after the same work (a password hash is computed for an unknown user too). Five failures for one user name within 15 minutes lock that name for 15 minutes; twenty failures from one source address within 15 minutes lock that address for 15 minutes; a locked login is answered 429 with `Retry-After` and checks no password. Every login, failure, lock and logout is written to the audit log with the user name and the source address, never the password.

**R-SEC-55** (built; TestPrograms_RSEC55_DevToolsNeverShip, TestRefuseOnABox_RSEC55_RootInstalledOrRunning; [Q-WEB-18](../decision/Q-WEB-18.md)) **Development tools never reach a firewall.** Every program under `cmd/` shall be either shipped (`dmzd`, `dmzctl`, `dmz-client`, `dmz-setup`, `dmz-vpn`, `dmz-ha-guard`, `dmzd-witness`, `dmz-mcp`, `dmzd-webbs`) or development-only (`dmzd-uidemo`, the web UI on a pretend box with a known password over plain HTTP; `dmzd-migrate-wasm`, built into an asset of `dmzd-webbs`). The program lists of the Arch, RPM and Debian builds and of the rig builds name shipped programs only, and no file of `packaging/` or the rig build names a development-only program; a new program fails the check until it is put in one list. `dmzd-uidemo` shall refuse to start, saying why, as root, where `/etc/dmz` or `/run/dmz` exists, or beside a running process named `dmzd`.

## 5. Open and accepted findings

| Finding | Status | What remains |
|---|---|---|
| SR-025 ICMPv6 handling / ND spoofing | open, documented limit | a LAN client can spoof NS/NA like ARP (a switch's job: RA-Guard, ND inspection); RAs from LANs are ignored (`accept_ra = 0`), off-link ND fails the hop-limit check, MLD is dropped with multicast; the forwarded ICMPv6 error accept is redundant (unsolicited errors are INVALID) |
| SR-026 HA IPv6 split brain | open, documented limit | keepalived killed without its stop notification leaves radvd advertising and the tunnel up on the old master until fenced; clients keep the dead router up to `AdvDefaultLifetime` 1800 s; the shared link-local router address (was R-3.7) is not built |
| SR-029 devices taken over | documented limit | R-SEC-27 |
| SR-003 clean-host first apply | fixed, not rig-verified | needs `rig-stage1` with the owner's go |
| SR-019 query log size | fixed (opt-in) | no `SystemMaxUse=` cap |
| SR-022 PSK files of removed peers | not addressed | they stay in `/etc/dmz/wg/<tunnel>/` |
| SR-008 parts | decided not to do | MAC pinning, Kea HA basic-auth, WireGuard on the HA link |
| SR-012 upstream escaping | needs verification on the box | Kea `hostname-char-set` with DDNS off; Knot `dname2str` (moot for the dnsdist log) |

## What dmzd adds (schema 2 and the daemon)

**R-SEC-32** (built; TestStrictDecoding_QCLI3; Q-CLI-3) An enrolment blob shall be decoded strictly: a `created` that is not a JSON integer in the int64 range, an unknown field and trailing data are refused, where schema 1 accepts them (extends R-SEC-18).

**R-SEC-33** (built; TestSeal_QHA13_RoundTrip, TestSeal_QHA13_OnlyTheNamedSenderCanHaveMadeIt, TestSeal_QHA13_TamperingAndContext; Q-HA-13) Secrets the two nodes of a pair share shall travel sealed to the node they are for (R-HA-24, ha.md) on top of the pinned, token-authenticated channel; a paired backup refuses a plaintext answer.

**R-SEC-34** (built; TestProxy_ScopeTable, TestProxy_ScopeUsesAPITable; Q-REMOTE-1) A remote `dmzctl --host` call shall reach the daemon through a forced-command key whose scope (`read`, `plan`, `apply` or `admin`, the API's token scopes) is the most it may do: a call above the scope is refused with the scope named, and the audit log names the key (rig N8).

## Deviations from earlier documents

- docs/DNS-DESIGN.md 5 says the console key is root `0600`; the role makes it root:dnsdist `0640` so dnsdist can read it. The comment in
  `dns-client.lua` ("root only") describes the older mode.
- SR-029 is a documented limit with a guard (R-SEC-27), not a fixed defect.
- The resolver and query log are dnsdist in front of Knot (06), not Knot Resolver's query-log Lua and `knot.py` the review checked.
- SR-014: the per-source rate built is 10/s burst 10 (the review proposed 5/s).
- SR-016: the secret-file owner check built accepts root and also the running user's own file (the review proposed root only).
- docs/FIREWALL.md "Known limits" holds SR-023 and SR-028, which are fixed requirements here (R-SEC-23, R-SEC-26).
- The sync key mode check (`0600` or `0400` exactly) is stricter than the HA secret check (group/other bits clear, so `0700` passes).

**R-SEC-35** (built; TestBodyLimit_RSEC35; S-5) **A request body is never cut.** The management API shall refuse a request body larger than 4 MiB (4194304 bytes) with HTTP 413 and `{"error": "request body is larger than 4194304 bytes", "limit": 4194304}`, on the unix socket and on the network listener alike, before a handler sees it; a body of unknown length is read to the limit plus one byte. A document is never planned or applied from a truncated body.

**R-SEC-36** (built; TestHarden_RSEC36, TestSyncChannel_RSEC36_ConnectionCap; S-10) **Servers have limits.** The API's unix-socket server and its network server shall set `ReadHeaderTimeout` 10 s, `ReadTimeout` 60 s, `IdleTimeout` 2 min and `MaxHeaderBytes` 64 KiB, and no `WriteTimeout` (an apply runs inside its request). The guard's sync server shall serve at most 16 connections at once and close the next one unread, read at most 64 KiB of request line and headers, and give each connection 10 s.

**R-SEC-37** (built; TestAudit_RSEC37_EveryRouteIsAudited, TestAuditLine; S-11) **Every request is audited, in one place.** The audit middleware shall write one JSON line (time, actor, source, level, method, path, status, SHA-256 of the body) for every request to the API, on the unix socket and on the network listener, whatever its path; only GET `/`, `/ui/*`, `/v1/version`, `/v1/openapi.json` and `/metrics` are left out when they succeed. A refusal (401 or 403) is always written, those paths included, at level `warn`, with the source address (`unix` for the socket). The key-export routes (`/v1/keys/tunnels`, `/v1/keys/sync`, `/v1/keys/public`) are written at level `alert`, which a log matcher can select. A test walks every registered route, so a new route is audited without being listed.

**R-SEC-38** (built; TestRead_RSEC16, TestNoShellStrings_RSEC38, TestDiagnostics_RSEC38_OnlyTheNewestAreKept, TestKeysAndRuntimeFiles_RAPPLY35_37; S-13) **Secret reads and key writes go through one door and no shell.** `secretfiles.Read(path, Policy)` is the one way a tool reads a secret file under R-SEC-16: `O_NOFOLLOW`, `fstat` on the open descriptor (a regular file, owner root or the running user, no group or other bits), at most 64 KiB, the first non-empty line, an error that names the file and never shows the content. The guard's sync key, the peer API token, the pair key, the tunnel private keys served to the peer and the apply engine's HA secret and sync key (`FS.ReadSecret`) are read that way. The engine shall generate WireGuard keys with `wg genkey` and `wg pubkey` as argument lists (the key on stdin) and write the files itself with their mode; a key path never becomes part of a shell command string, and the places in `internal/apply` that still run a shell script are an allow-list in a test. The apply keeps the newest 10 `diagnostics-*.txt` files in the state directory and removes the others. (Not yet through the one door: the WireGuard keys read by `internal/vpnrun`, the secret generator of `dmzctl secret`, and the shell probes of `dmzctl host`.)

**R-SEC-39** (built; TestProtectedChanges_RSEC39, TestApplyScope_RSEC39, TestApplyScope_RSEC39_UnchangedKeysNeedNoAdmin, TestScopeHeader_RSEC39, TestProxy_RSEC39_ScopeReachesTheDaemon; Q-SEC-2, S-2) **`apply` is less than root.** An apply (`POST /v1/apply`, and the sync apply, which goes through it) whose document changes a protected key against the document on disk shall be refused with HTTP 403 `{"error", "scope", "needs": "admin", "keys": [...]}` naming the keys, unless the caller has the `admin` scope. Protected keys: everything under `admin.peer` (the peer's public key, endpoints, port, token file and certificate pin), `ha.peer`, `ha.peer_key`, the tunnel broker's `wan.ipv6.tunnel.update.url`, the Loki server `logging.ship.loki.url`, the `provider` and every one of the `options` of a dynamic DNS name, the `peer` and `remote_id` of an IPsec tunnel (each says where a stored credential is sent or offered: report-151, report-155; Q-SEC-9, Q-SEC-10), everything under `sysctl.dangerous` (kernel settings that override the renderer: report-156, R-SEC-60), and every key whose name ends in `_file`, at any depth (a key added, removed or changed counts). A document that leaves them as they are, and plan and validate, are not affected. The scope of a caller is the token's on the network listener; for an SSH key it is the key's scope, which the proxy passes to the daemon in the `X-Dmz-Scope` header on the root-only unix socket (the network listener ignores that header; an unknown value is `read`); a caller on the unix socket without the header is root and has `admin`. MCP and the Terraform provider carry only the scope of the token they are given (`allow_apply` and an apply token are `apply`): they cannot make such a change. The confinement of the `*_file` paths is R-SEC-41.

**R-SEC-56** (built; TestText_RSEC56_RSEC57_NothingInjects, TestText_RSEC56_KeysToo, TestSnippets_RCFG63_AllValidate; [Q-SEC-9](../decision/Q-SEC-9.md), report-149) **No line breaks and no placeholders in a document.** The validator shall refuse a document in which any string, key or value, holds a control character (a line break, a tab, NUL, DEL, U+0080 to U+009F, U+2028, U+2029) or `@@`, the mark of a secret placeholder, before any other check reads it. It holds for every field, also one added later: dmzd's renderers write lines, and each field's own check is the second barrier, not the first.

**R-SEC-57** (built; TestText_RSEC56_RSEC57_NothingInjects, TestText_RSEC57_FieldForms, TestText_RSEC57_Report181_LinkMatchName, TestText_RSEC57_LokiURLExpandsNothing, TestText_RSEC57_EveryFieldIsTried, TestConfine_RSEC41, TestSnippets_RCFG63_AllValidate; Q-SEC-9, report-149) **Text that another program parses has a character class.** A field that is written into another program's configuration as it is shall match a class that holds no character with a meaning there: an IKE identity (letters, digits, spaces and `.,:=@/_*+%&()'-`, at most 255), an IKE or ESP proposal (letters, digits, `-`, `_`, commas and spaces), a certificate or CA path and `bird.config_file` (a cleaned path of plain file names), the file name of every `*_file` path of R-SEC-41 (letters, digits, `.`, `_`, `-`, `+`; not starting with a dot; at most 128), and `match.name` (1 to 15 letters, digits, `-`, `_`, `.`, `:`). A field that takes more is quoted by its renderer or never rendered, and is named with that reason in the test's list `freeText`; a field that is not in the list and takes such a character fails the test, which changes every string of every example and snippet. The Loki URL takes no `$` and no `SECRET[`, which the log shipper expands in its configuration (report-155). Every text field of the schema is in an example, a snippet or a test document, so the injection test tries it, or is listed with its reason (report-155).

**R-SEC-58** (built; TestSEC_RSEC58_PlaceholdersOnlyInMarkedFiles, TestRender_RSEC58_EveryPlaceholderIsInAMarkedFile; Q-SEC-9, report-150) **A secret goes only into a file made for it.** The apply shall fill a secret placeholder in only in a file the renderer marked as holding a secret (keepalived.conf, the swanctl secrets, the IPsec private keys), shall refuse to install a marked file that other users could read, and shall read only a path that R-SEC-41 allows for an IPsec key. In any other file the text stays as it is.

**R-SEC-59** (built; TestSEC_RSEC59_PSKIsWrittenEncoded, TestRender_RSEC59_EveryPSKIsAKeyToken, TestPSK_RSEC59_ValueIsOneToken, TestCheckValue_RSEC59_WritersRefuseSyntax; [Q-SEC-10](../decision/Q-SEC-10.md), report-153) **The content of a secret file is never configuration syntax.** An IPsec pre-shared key shall be written into swanctl.conf as strongSwan's `0s<base64>` of the file's content (without surrounding whitespace), so no byte of it is read as syntax; a key that already is in strongSwan's own `0x<hex>` or `0s<base64>` form is written as it is, so its meaning does not change. A key whose meaning the earlier raw form changed (a `#` cut it short, `{`, `}` or `"` broke the file, a tab or a run of spaces became one space) is named in a warning of the apply, so both ends can be checked. A new value written by dmzd (`PUT /v1/secrets/{key}`, the site page, `dmzctl secret set`) is refused when a pre-shared key holds `{`, `}`, `#`, `"` or a control character, or a VRRP password holds anything but printable ASCII without spaces, `{`, `}`, `#`, `!` and `"`.

**R-SEC-60** (built; TestDangerous_RSEC60_NoProgramAndPlainValues, TestProtectedChanges_RSEC39; Q-SEC-10, report-156) **`sysctl.dangerous` never makes the kernel run a program.** The validator shall refuse in `sysctl.dangerous` a kernel setting by which the kernel runs a program or writes a file as root (`kernel.core_pattern`, `kernel.modprobe`, `kernel.hotplug`, `kernel.poweroff_cmd`, `kernel.usermodehelper.*`), a key that is not one setting (letters, digits and `_.:/-`; no glob, no space, no `=`), and a text value that is not numbers and words (letters, digits and `_.,:+-`, separated by single spaces, at most 256). The section is a protected key (R-SEC-39).

**R-SEC-40** (built; TestPeerScope_RSEC40, TestTunnelKeys_RHA21_PrivateKeysNeedPeerScope; Q-SEC-2, S-2) **Key export has its own scope.** `dmzd token create NAME peer` makes a token of the `peer` scope: it can do what an `apply` token can and, with `admin`, it alone may call `GET /v1/keys/tunnels` and `POST /v1/keys/sync`. An `apply`, `plan`, `read` or `events` token is refused (403) there. The token a node names in `admin.peer.api_token_file` is a `peer` token. An SSH key cannot have the `peer` scope. The key-export routes are audited at level `alert` (R-SEC-37).

**R-SEC-41** (built; TestConfine_RSEC41, TestLegacy_RSEC41, TestSecretFileConfinement_RSEC41, TestSecretFileConfinement_RSEC41_OSPFAndPeer, TestMigrate_RSEC41_MovesAndRewrites, TestMigrate_RSEC41_Idempotent, TestMigrate_RSEC41_Conflicts, TestMigrate_RSEC41_NoConfigNothingToDo, TestDiagnose_RSEC41_FlatSecretPathIsNamed, TestSecretDirs_RSEC41_HADirTraversableByNetworkd, TestPrepareDir_RSEC41_HADirIsTraversableByNetworkd; Q-SEC-2, Q-SEC-3, S-2, report-80) **A secret file is in the directory of its kind.** Every `*_file` key shall name a file directly in the directory of its kind, as a cleaned absolute path (no subdirectory, no `..`, no repeated or trailing slash), and the validator (`internal/validate`, through `secretfiles.Confine`) shall refuse any other value; a path that is another known secret is refused too. The directories are mode 0700 root, except `/etc/dmz/ha`, which is 0750 root:systemd-network because systemd-networkd (user `systemd-network`) reads the HA overlay key `/etc/dmz/ha/wgha0.key` (0640, group systemd-network, R-SW-43) there, and every apply keeps it so (R-APPLY-61, checked by the doctor: R-DOC-10); every secret file in it stays 0600 root. The package creates them, with a tmpfiles.d `d` line each (which also resets an existing directory at every boot, so the line states the mode the directory must have: report-80), and a tool that has to create one (`bootstrap --join`, `dmzctl secret`, `secret migrate`) creates it the same way (`secretfiles.DirMode`): `ha.auth_pass_file` in `/etc/dmz/ha/` (default `vrrp.secret`), `ha.sync_key_file` in `/etc/dmz/ha/` (default `sync.key`), `wan.ipv6.tunnel.update.password_file` in `/etc/dmz/he/` (default `update.secret`), each `ddns[].secret_file` in `/etc/dmz/ddns/` (R-DNS-25), `admin.peer.api_token_file` in `/etc/dmz/peer/` (default `api.token`), and the OSPF `auth.key_file` in `/etc/dmz/ospf/` (`<name>.key`). The file of one key is never the default file of another (`ha.auth_pass_file` may not be `ha/sync.key`); the check that `sync_key_file` differs from `auth_pass_file` keeps its own message (R-VAL-176). The migration from the flat layout of before 1.33.6 (`/etc/dmz/ha.secret`, `ha-sync.key`, `he.secret`, `admin/peer.token`, `ospf.<name>.key`) is `dmzctl secret migrate` (also `dmzctl secrets migrate`): for every secret key of `gateway.yml` that names one of those flat files it makes the directory (0700), moves the file with a rename (mode and owner stay) and rewrites that path in the config text, touching nothing else of the file (comments, order and quoting stay; the new file has the old mode and owner); a file already in place, or an identical copy, is not an error; two different files, a path that is not one of the old names, or a value that cannot be edited in place are left alone and reported (exit 1). It is idempotent, and the package scriptlets of dmzd (Arch `post_install` and `post_upgrade`, Debian `postinst`, RPM `%post`) run it, so that an upgrade keeps working; `dmzctl doctor` names a config that still has a flat path (check `secrets.layout`, defect), because the validator refuses it. `dmzctl apply` afterwards re-renders what names the new paths (the OSPF key include).

**R-SEC-42** (built; TestSecretPut_RSEC42_TheValueIsInNoOutput, TestSecretPut_RAPI10_ConfinedAndValidated, TestSecretResource_RAPI12_CreateSendsTheValueAndStoresNone, TestSecretSet_RAI8_SendsTheValueAndPrintsNone; Q-SEC-4; contract [secret-write](../contracts/secret-write.md)) **A secret value goes in and never comes out.** The value of a secret written through the API, `dmzctl secret set --host` or `dmz_secret` shall be in no response body (the write, the presence check, the configuration, a plan, an error, whatever the failure), no audit line, no log, no terminal output and no Terraform plan or state; an error never quotes the request body or the parser's message about it. The audit line of a write (R-SEC-37) carries the actor, source, method, path (which names the key) and status at level `alert`, and **no body hash**, since a hash of a short secret is the secret to a guesser. No route returns the content or a hash of a secret file; the file is read only by the component that uses it (R-SEC-38). Gap: backups and exports of the host (a system backup of `/etc/dmz`) are the operator's, and carry the 0600 files as files.

**R-SEC-43** (built; TestSecretPut_RSEC43_TLSAndAdminOnly, TestSecretPresence_RAPI11_NeedsApplyScope, TestSecretPut_RAPI10_AtomicMode0600InTheKindsDirectory; Q-SEC-4, R-SEC-39) **A secret write is admin and encrypted.** `PUT /v1/secrets/{key}` shall need the `admin` scope (the route table of R-API-2 and again in the handler, from the token's scope or the key's scope that the SSH proxy passes, so that no listener or proxy can skip it) and shall be accepted only on a TLS connection or the root-only unix socket (reached inside the SSH channel by `dmzctl --host`): a request that is neither is refused 403 and nothing is written. The presence check needs `apply`. The body limit is R-API-10.

**R-SEC-44** (built, gap; Q-WEB-8; TestConfirm_RSEC44_SchedulesTheRemovalOfBothAccounts, TestConfirm_RSEC44_OnlyTheAccountThatExists, TestConfirm_RSEC44_SilentWithoutAccounts, TestConfirm_RSEC44_FailedArmWarnsAndKeepsExitZero, TestConfirm_RSEC44_RefusedConfirmSchedulesNothing, TestInstaller_RSEC44_SudoersIsExactlyTheDocumentedList, TestInstaller_RSEC44_VisudoFailureLeavesNoSudoers, TestInstaller_RSEC44_EnableAccountPasswordSshAndTimer, TestInstaller_RSEC44_ShellIsListedInEtcShells, TestInstaller_RSEC44_DisableIsIdempotent, TestInstaller_RSEC44_EnableRefusesOnAConfiguredBox, TestInstaller_RSEC44_DurationLimits, TestInstaller_RSEC44_ShellWithoutDialog, TestInstaller_RSEC44_ShellScriptIsInstalled, TestProbe_RSEC44_EnableWritesKeyForcedCommandAndDropin, TestProbe_RSEC44_RejectsOptionsMultiLineAndNoKey, TestProbe_RSEC44_DisableRemovesEverythingTwice). Gap: nothing run on a real system (useradd, chpasswd, visudo, sshd and systemd-run only through fakes); the installer dialog behind `dmzctl installer shell` is R-WEB-60. The removal after a completed install is wired: a confirmed `dmzctl host confirm` calls `installer.ScheduleRemoval`, which arms the expiry timers of the accounts that exist with a delay of 2 minutes (they run `dmzctl installer disable` and `dmzctl probe disable`; never a synchronous userdel, because the account may be the login running `confirm`), prints `the installer and probe logins are removed in 2 minutes (R-SEC-44)`, prints nothing when neither exists, and only warns (with the manual commands) when arming fails. As built: `dmzctl installer enable|disable|status|shell` and `dmzctl probe enable|disable|status` (package internal/ctl/installer); the sudoers list is `installer.AllowedCommands` (the one wildcard is the argument list of `emergency listen-on`); the window is 24h by default and 7d at most; the login shell `/usr/lib/dmz/installer-shell` is listed in `/etc/shells` by enable (once) and taken out by disable, since Arch's console login (pam_shells) refuses an unlisted shell (report-52); the sshd drop-in is `DenyUsers installer` **The installer and probe accounts.** `installer` (default password `dmzd`) exists only on a box that has no configuration and is for the **local console only**: it is refused over ssh (and on every network login). Its sudoers entry is a fixed list of commands with fixed arguments (`dmzd-webbs`, the `dmzctl host check`, takeover, confirm, rollback and bootstrap
commands, `dmzctl webbs on|off`, `dmzctl emergency`); it has no shell as root. It is removed after a completed install and by a timer (the window is a detail named in Q-WEB-8's actions); doctor treats its existence as critical (R-DOC-7). `probe` is a separate restricted login (ssh key, forced command) that returns the hardware and NIC facts of R-WEB-58 as JSON and nothing else:
no configuration read or write, no sudo; it has the same removal rule. Neither account can exist on a box with an installed configuration unless the admin recreates it. A group of the account's name left without its user does not stop the account being made: the account joins it as its primary group (report-109, TestInstaller_RSEC44_EnableJoinsALeftoverGroup).

**R-SEC-45** (built; Q-CLI-15; TestStart_RSEC45_TokenIsNeverKept, TestListenOn_RSEC45_TokenPrintedOnceAndStatusNeverShowsIt, TestEmergencyServe_RSEC45_TokenValidOnlyWhileTheListenerRuns). As built the hash is kept in `/run/dmz/emergency-tokens.json` (tmpfs, mode 0600), removed with the listener and at daemon start **The emergency token.** The listener of R-CLI-58 shall use a token generated for that listener only: scope `apply`, printed once on the console, never logged, never sent through webbs, valid until the listener ends (and no longer), and its hash is the only thing kept (as the token file of R-API-2).

**R-SEC-46** (built, gap; Q-CLI-18; TestProvisionStart_RSEC46_InstallerAccountOnAConfiguredBoxWithoutForce, TestProvisionOff_RCLI73_UndoesEverythingAndIsIdempotent). Gap: no rig run yet; removal at the first confirmed full configuration is not wired (see R-CLI-73) **The installer account is created by provisioning.** `dmzctl provision start` (R-CLI-73) shall create the `installer`
account of R-SEC-44 (password `dmzd`, console only, the documented sudoers list) for the provisioning window, without the `--force` the bare-box rule
otherwise needs (the minimal configuration exists by then). `provision off`, the expiry and the first confirmed full configuration remove it. The doctor's
warning while it exists (R-SEC-44) stays.

**R-SEC-48** (built; TestProvisionStart_RSEC48_WebbsTokenIsACredentialOnly, TestProvisionStart_RSEC48_OlderWebbsStartsWithoutTheApplyAPI, TestProvisionListen_RSEC48_OnlyInAnOpenWindowWithTheTokenFile, TestProvisionToken_RSEC48_OwnFileAndLocalRoot, TestSecretPut_QSEC8_ProvisioningApplyTokenWrites. rig P1.RSEC48 in tests/rig/provision_flow.py (rig-1b-provision, run 1332 on 2.1.35: all pass); [Q-WEB-11](../decision/Q-WEB-11.md), owner 2026-12-02: "q-web-11: option b") **The provisioning apply token.** `dmzctl provision start`
mints one apply-scope token for the webbs unit (R-WEB-73) into its own token file, `/var/lib/dmz/provision-tokens.json` (root, 0600), never into
`/etc/dmz/api-tokens.json`: no other listener knows it and the pair's token sync never carries it (R-API-23). The secret is written to
`/run/dmz/provision-webbs.token` (root, 0600) and reaches webbs only as the unit's systemd credential (`LoadCredential=`), never on a command line, in
the environment, in a page or in the activity log. While provisioning is on and unexpired, dmzd serves the API on `127.0.0.1:8443` (TLS, the API
certificate) with that token file only; a request it accepts counts as root on the box for the two-file save (R-CFG-60). `provision off` and the expiry
remove both files, which revokes the token at once (each request reads the file), and the listener closes within its 5 s check. A dmzd-webbs that does not list `--apply-api` in its usage (one released before it, R-WEB-27) is started without the flag and the admin is told the page cannot apply.
**Secrets** ([Q-SEC-8](../decision/Q-SEC-8.md) A, owner 2026-12-06): on this listener only, the token's apply scope may also write a secret, `PUT /v1/secrets/{key}` for a key the configuration on the box references ([secret-write](../contracts/secret-write.md)); the listener marks its requests before the token check, the handler checks again, and no other admin path opens to it.

**R-SEC-47** (built; TestReceive_RCLI79_CarriesEveryCommonSecret, TestPerNode_RSEC47_OnlyThePeerTokenIsPerNode; report-77) **Per-node and common secrets of a pair.** Owner, 2026-11-29: "ha add should transfer secrets." and "per-node secrets is a core requirements. Other secrets are common across the units." The secrets of a pair are in two kinds. **Per node**, never copied to the other node by `ha add` or `bootstrap --join`: the node's own API TLS key and certificate, the admin overlay private keys (`/etc/dmz/admin/*.key`), the HA pair key (`/var/lib/dmz/ha/pair.key`), the HA overlay node key, and `admin.peer.api_token_file` (a token made on the peer). **Common**, the same on both nodes: everything else. The HA secret, the sync key, the tunnel keys and the pair CA (its key and certificate, `/etc/dmz/ha/api-ca.*`, R-API-18, Q-SEC-6: either node issues its own API certificate with it) travel in their own fields of the bundle; every other `*_file` key of R-SEC-41 that the secondary's document names (`ddns[].secret_file` in both forms, `wan.ipv6.tunnel.update.password_file`, the OSPF `auth.key_file`, and any key added later) is carried in the bundle's `files` (one entry per path), compared by sha256 like the rest, and written in the directory of its kind (0700) with mode 0600; a path outside that directory is refused. A common secret the primary does not have is not carried and not invented: the secondary's output names it (`NOT carried, the primary has none: <key> (<path>)`). A file that differs on the secondary is refused unless `bootstrap --join --replace-keys` (the old file backed up). **A new secret is common unless it is listed here as per node** (`secretfiles.PerNode`).

**R-SEC-50** (built; TestRender_RAPPLY3_DebianFamily, HandlerCoverage; Q-PKG-9 3A) **The distribution's AppArmor profiles.** On a family whose distribution confines Kea and chronyd
with enforcing AppArmor profiles (`distro.Family.AppArmor`: Debian), the plan installs the lines dmzd's own files need in each profile's local include, root:root 0644: with Kea,
`/etc/apparmor.d/local/usr.sbin.kea-dhcp4` with `/usr/share/kea/scripts/kea-leaselink Ux,` (the run_script hook of R-DNSN-13 runs outside Kea's profile), component `dhcp`, notify
`reload apparmor` and `restart kea`; with a schema 2 document, `/etc/apparmor.d/local/usr.sbin.chronyd` with `/run/dmz/chrony-sources.d/{,*} r,` (R-TIME-11), component `time`,
notify `reload apparmor` and `restart chrony`. Each file starts with the two comment lines of the other rendered files. They are not owned (never removed): the profiles include
them without `if exists`, so a removed file would stop the profile from loading. dmzd's own profile is R-SEC-51.

**R-SEC-51** (built, gap; TestAppArmorProfile_RSEC51_ComplainAndShipped; local KVM bed 2026-12-15 (Debian 13: takeover, applies through the daemon, status, doctor); Q-PKG-9 3A) **The dmzd AppArmor profile.** The Debian package ships `/etc/apparmor.d/usr.bin.dmzd` (from `packaging/apparmor/`): profile `dmzd` attached to `/usr/bin/dmzd`, flags `complain` and `attach_disconnected` (the unit's PrivateTmp leaves paths without a name), the capabilities, networks and paths dmzd uses (its own trees `/etc/dmz`, `/var/lib/dmz`, `/run/dmz`, `/var/log/dmz`; the files the plan renders; `/proc/sys/net`), the tools it runs inheriting the profile (`ix`, as they run in `dmzd_t` under SELinux, R-SEC-49), and `include if exists <local/usr.bin.dmzd>`. dmzctl is the admin's tool and is not confined (package installs and the takeover are its, R-APPLY-64). `dmzd.postinst` loads the profile (`apparmor_parser -r -W -T`) only where `aa-enabled -q` says AppArmor is on, and a failed load is a message, never a failed install; `dmzd.postrm remove` unloads it. In complain mode nothing is refused: every access the rules do not name is logged as `apparmor="ALLOWED" profile="dmzd"`, and a rule is added from those lines, reviewed. **Gap:** enforce mode (owner, Q-PKG-9 3A: "complain then enforce") waits for a single rig-deb node and the pair to leave no such line unexplained; the bed run covered one node's takeover and applies, not HA, BGP, VPN or the shared WAN.

**R-SEC-49** (built, gap; rig blocks `FD.SELINUX.<phase>.avc` of tests/rig/fed_stage.py, series runs 1497 to 1500; `FD.SELINUX.pair-<step>.avc` of tests/rig/fed_pair.py, runs 1538, 1542, 1549 and 1552; Q-FED-8) **The dmzd SELinux domain.** On a system with SELinux (Fedora first, the RHEL family after it), the daemon `dmzd` runs in its own confined domain `dmzd_t`, entered from `/usr/bin/dmzd` (`dmzd_exec_t`) when systemd starts it; its files have types of their own (`/etc/dmz` `dmzd_conf_t`, `/etc/dmz/ha` and `/etc/dmz/admin` `dmzd_netkey_t` (the overlay keys systemd-networkd reads), `/var/lib/dmz` `dmzd_var_lib_t`, `/run/dmz` `dmzd_runtime_t`, `/var/log/dmz` `dmzd_log_t`). The module is `packaging/selinux/` (`dmzd.te`, `dmzd.fc`), shipped in a `dmzd-selinux` subpackage. `dmzctl` and the other programs stay in the admin's or their own domain; packages and the host takeover are `dmzctl`'s (R-APPLY-64). Every rule comes from AVC evidence of a rig series, reviewed. Built when a whole `rig-fed-1a-stage` series runs enforcing with `dmzd_t` not permissive and every `FD.SELINUX.<phase>.avc` passes. Built 2026-12-10 (module 0.3.1): proof, stage1, reboot (the boot itself enforcing) and stage2 enforcing, the dontaudit rules in force, 0 dmzd denials, the daemon in `dmzd_t` after the boot. The VIP pair 2026-12-10 (module 1.0.0, rig-fed-1a and rig-fed-1b): prep, `dmzctl ha pair`, check, a failover and a takeback (`dmzctl ha maintenance`) and the finish, with `dmzd_t` enforcing on both nodes, 0 denials of dmzd or what it drives with the dontaudit rules off (run 1538) and on (run 1542); keepalived runs dmzd's scripts under `/usr/lib/dmz` (`keepalived_unconfined_script_exec_t`) in Fedora's `keepalived_unconfined_script_t`, and the client lost no probe through either event. With DHCP on the pair (kea in hot-standby, runs 1549 and 1552, the second with the dontaudit rules on and the client taking a lease) every step is again free of denials; kea itself runs as `unconfined_service_t` on Fedora (its package ships no domain). Gap: the `dmzd-selinux` subpackage is in packaging/rpm/dmzd.spec (tests/test_packaging_parity.py) but not yet proven installed on a node (the rig builds and loads the module from the source tree); IPsec has run with `dmzd_t` permissive (run 1564, the evidence round: module 1.1.0 adds dmzd writing strongSwan's files and `ip -n` reading `/run/netns`) and enforcing (runs 1567 and 1570: module 1.2.0 adds the connect to charon's VICI socket and the namespace's nsfs file, 1.3.0 `CAP_SYS_ADMIN` for `ip -n`'s setns, 1.4.0 the private sysfs mount `ip -n` makes after it, run 1576); run 1579 (module 1.4.0) is the first IPsec round with every phase free of denials, `dmzd_t` enforcing on both nodes: prep, pair, check, the tunnel from the WAN VIP, the failover and takeback, the finish (its two probes were cut by the harness, fixed in tests/rig/fed_pair.py); WireGuard VPN and BGP have not run under it; `iptables_t` reads all of `dmzd_conf_t` until the nft files get a type of their own; systemd-networkd reads all of `dmzd_netkey_t`, the pair's VRRP secret and sync key beside the overlay keys.
