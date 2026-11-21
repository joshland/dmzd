# Difference report: the fresh spec against docs/spec

Compares [SPEC.md](SPEC.md) (ids `FS-…`, written without reading the repository) with the project's spec in [../spec/](../../spec/) and [../contracts/](../../contracts/) (ids `R-…`), as of the working tree on 2026-11-10.
The advice that follows from it is in [PRACTICAL-ADVICE.md](PRACTICAL-ADVICE.md).

## How this was made, and its limits

- Five readers each read one group of project spec files in full, together with the fresh spec, and reported differences with ids. I spot-checked the headline findings against the spec text and wrote this report from their results.
- **Spec text only.** No Go code was read. "Nothing" in a table means no requirement was found in `docs/spec`, not that the code lacks the behaviour.
- Several `docs/spec` files have uncommitted edits; the working tree was read.
- The fresh spec describes nothing that exists. Where the two differ, the project side is usually backed by tests and rig runs and the fresh side by argument only.

## 1. The short version

The two specs agree on the goal and on most of the plumbing: nftables in one owned table, networkd-style link handling, Kea, conntrackd, WireGuard, BIRD, a plan before an apply, a rollback timer, an empty second apply (R-APPLY-47, FS-PRIN-3), secrets outside the document in per-kind directories, an API on a root-only socket with scopes.

They differ in six structural ways:

| # | Topic | Project | Fresh spec |
|---|---|---|---|
| 1 | **Configuration model** | A list of fixed roles: exactly one `wan`, `lan` zones, `ha`, `vpn` (R-CFG-6, R-CFG-12). The first LAN is special. | Named general objects: zones, interfaces, sets, gateways, policies (FS-CFG-5). |
| 2 | **Firewall expressiveness** | Generated chains in a fixed order; the user gives service lists per zone and allow/deny per LAN pair (R-FW-18, R-FW-24). No rule with addresses and ports between two zones; no user sets. | Ordered rule lists per zone pair with sets, limits, schedules, logging per rule (FS-FW-1, FS-FW-2, FS-FW-7). |
| 3 | **Document per node or per cluster** | One file per node; selected sections are pushed to the peer (R-CFG-1, R-HA-18). Pair consistency is not validated. | One cluster document, no push, digest in the heartbeat, `cluster apply` (FS-CFG-4, FS-HA-25, FS-HA-26). |
| 4 | **HA engine** | keepalived VRRP on the HA link; for a shared WAN port a separate guard gates keepalived (R-HA-4, R-SW-5, R-SW-6). Lease and witness are planned (R-SW-23 to R-SW-33). | One role machine inside the daemon, a lease as core, an optional granting witness (FS-HA-2, FS-HA-21, FS-HA-24). |
| 5 | **History and rollback** | One snapshot and one pending record; rollback restores the snapshot (R-APPLY-52, R-APPLY-53, R-APPLY-55). | Numbered immutable generations; rollback is an ordinary apply of an older one (FS-APPLY-7, FS-APPLY-8). |
| 6 | **Machine interface** | Text formats are the contract; exit codes 0, 1, 2 (usage), 3 (`vpn explain` deny) (R-CLI-3, R-CLI-5). Validation errors are exact strings without codes (R-VAL-1). | JSON is the contract; exit 2 means "changes pending"; errors have permanent codes (FS-API-2, FS-API-3, FS-VAL-2). |

In breadth, the fresh spec is wider (multi-WAN, general rules, dynamic sets, shaping, lifecycle). In depth, the project is far deeper: it holds hundreds of specific rules that the fresh spec covers with one sentence or not at all, and most of them record a failure that actually happened.

## 2. Area by area

### 2.1 Configuration and validation

| Topic | Project | Fresh spec |
|---|---|---|
| Schema version | R-CFG-1: "there is no version key". Other areas depend on `schema_version: 2` (R-RT-4, R-OVL-1, R-SW-35); Q-CFG-5 says v2 is the standard. | `schema` key, unknown version refused, `config migrate` (FS-CFG-2). |
| Unknown keys | Error (R-CFG-5, R-VAL-19). | Error (FS-CFG-3). |
| Unused configuration | Often an error (R-VAL-345 and the "only with" rows). | A warning (FS-CFG-5). |
| Includes, templating | None; anchors, aliases and merge keys refused, with a node budget (R-CFG-47, R-CFG-48). | Include list and `for_each` (FS-CFG-1, FS-CFG-9). |
| Secrets | By file path, confined to per-kind directories (R-VAL-433 to R-VAL-435). | By name (FS-CFG-6). |
| Error format | `<path>: <text>`, every character pinned by `golden_errors` (R-VAL-1, R-VAL-7). | Code, path, message, hint; JSON (FS-VAL-2). |
| Warnings | Seven fixed warnings, never change the exit status (R-VAL-11, R-VAL-13). | Shown in the plan; `--strict` (FS-VAL-3). |
| Lock-out guard | ssh must remain from a LAN; no tcp/22 forward; `firewall.allow_lockout` (R-VAL-368, R-VAL-378, R-VAL-397); at apply the device of the SSH session (R-APPLY-16). | Declared management sources and services, checked at validation (FS-VAL-6). |
| Offline explain | `vpn explain` for tunnel flows only (R-VPN-22, R-VPN-23). | General `fw explain`, semantic diff, policy tests (FS-VAL-7, FS-VAL-8, FS-FW-19). |
| Dynamic inputs | No concept. A DHCP WAN is a flag (R-CFG-37). | Facts: typed, bounded, persisted, replicated (FS-FACT-1 to FS-FACT-6). |

### 2.2 Plan and apply

| Topic | Project | Fresh spec |
|---|---|---|
| Plan content | Files, services, packages, owned globs; the daemon plan adds a per-module diff and effects in plain words, including sessions that would be cut (R-APPLY-5, R-APPLY-9, R-APPLY-50). | Ordered actions with an impact class (FS-APPLY-1). |
| Ordering | A fixed 26-step table by component and a fixed handler table (R-APPLY-11, R-APPLY-29). | Stated as properties: never more permissive than old and new; dependency first (FS-APPLY-6). |
| Reload or restart | Fixed per file, with fall-backs (R-APPLY-29, R-APPLY-30). | "Cheapest action that works" (FS-APPLY-3). |
| Confirm | Timer always armed on the daemon path; `--window`, `--confirm-now` (R-APPLY-49, R-CLI-16). | Opt-in `--confirm`, default for remote (FS-APPLY-9). |
| Engines | Two: the daemon and an in-process engine without rollback (R-APPLY-28, R-APPLY-49 gap). | One; the CLI is a thin client (FS-API-1). |
| Concurrency | `flock`; plan refused if the base moved (R-APPLY-51, R-APPLY-54). | Same idea (FS-APPLY-12). |
| Post-conditions | A failed apply rolls back (R-APPLY-52). | Also ruleset digest, probes, management path (FS-APPLY-10). |
| Drift | Peer configuration difference only (R-ALERT-5). | Local owned state against the generation (FS-APPLY-13). |
| Runtime changes | Exist without expiry: `monitor on`, `ha maintenance`, live `dns override` (R-CLI-20, R-CLI-22, R-CLI-26). | Only as expiring overrides (FS-APPLY-14). |

### 2.3 Firewall and NAT

| Topic | Project | Fresh spec |
|---|---|---|
| Sets | Three generated IPv4 sets (R-FW-10). | User sets, both families, nestable; dynamic sets (FS-FW-7, FS-FW-15). |
| Hold ruleset | ICMP, DHCP client, `hold_ssh`; no HA traffic; loaded by an `nftables.service` drop-in (R-FW-5 to R-FW-7). | Also heartbeat and sync; loaded before interfaces; fallback after a failed rollback (FS-FW-14). |
| Logging | One `drop_log` chain, global limits, no rule id, drops only (R-FW-34, R-LOG-2). | Per-rule structured records with rule id (FS-FW-5, FS-FW-11). |
| Limits | Fixed meters for ICMP and WAN ssh (R-FW-11, R-FW-18). | Per rule, with auto-ban (FS-FW-17). |
| Anti-spoofing | Source lists per LAN; `fib` for IPv6; `rp_filter` for IPv4 (R-FW-15, R-FW-16). | Reverse-path check per zone with opt-out; bogons on internet zones (FS-FW-8, FS-FW-10). |
| Port forward | DNAT plus automatic accept; no source restriction; no hairpin (R-NAT-1, R-FW-26). | One object with `allow`, source restriction, hairpin (FS-NAT-3, FS-NAT-5). |
| Outbound NAT | One rule for `@lan_nets`; SNAT to `ha.vip.wan` under HA, else masquerade (R-NAT-3). | Per zones and egress; floating address enforced (FS-NAT-1, FS-NAT-2). |
| 1:1 NAT, NPTv6, schedules | Nothing or not built. | FS-NAT-4, FS-NAT-6, FS-FW-13. |
| Flow offload | Global flag, refused with HA (R-FW-35, R-HA-2). | Per policy (FS-FW-16). |

### 2.4 Network, routing, IPv6

| Topic | Project | Fresh spec |
|---|---|---|
| Link handling | networkd files with an explicit teardown list, because networkd never deletes or changes a netdev (R-NET-1, R-LINK-10, R-APPLY-15 to R-APPLY-19). | Leans to direct netlink (section 20, item 5). |
| VLAN, bond, bridge | Built; stacking refused (R-LINK-6 to R-LINK-9, R-VAL-34). | Any nesting (FS-NET-1). |
| IPv6 | Explicit /64 per LAN; static, SLAAC or a 6in4 tunnel; prefix delegation only in schema 2 (R-V6-1, R-V6-5, R-HE-1 to R-HE-6). | Prefix delegation with a subnet-id rule (FS-NET-5); no 6in4. |
| Multi-WAN | Not built (not-built.md). | Core (FS-RT-2 to FS-RT-5). |
| Dynamic routing | The operator owns the BIRD configuration; dmzd adds a BGP include for VPN peers; OSPF rendered but refused with HA (R-BGP-3, R-BGP-8, R-RTG-2, R-RTG-3). | Rendered from the model, with a declared standby behaviour (FS-RT-6). |
| Shaping | Nothing. | FS-QOS-1 to FS-QOS-3 (ext, later). |

### 2.5 High availability

| Topic | Project | Fresh spec |
|---|---|---|
| Heartbeat paths | Static VIP: the HA link only, VRRP password of at most 8 characters in clear (R-HA-4, R-HA-8). Shared WAN adds a LAN ping, a signed `/state` call and optional link-local heartbeats (R-SW-6, R-SW-36, R-SW-42). | Every named interface, authenticated; a warning with one path (FS-HA-4). |
| Preemption | Default true for a static VIP (R-HA-1); a shared WAN never preempts and has a takeback policy with flap limit (R-SW-10, R-SW-21). | Off by default; minimum healthy time (FS-HA-7, FS-HA-8). |
| Health | Tracked interface down is FAULT; gateway ping weight -60; maintenance weight -80 (R-HA-5). | Also service and daemon liveness (FS-HA-5). |
| Split brain | Built: every start held, never active beside a live peer, a ping witness that delays a lone survivor (R-SW-5, R-SW-7, R-SW-9). Lease and granting witness planned. | Lease core; `prefer-availability` or `prefer-safety` (FS-HA-21, FS-HA-22). |
| Single DHCP address | macvlan with the shared MAC on the active node; the standby copies the lease every 10 s and starts with INIT-REBOOT (R-SW-1, R-SW-11, R-SW-41). | Floating DHCP client with a shared MAC; the lease is a replicated fact (FS-HA-9, FS-HA-10). |
| State sync | conntrackd FTFW, no authentication; the sync gate is "a wait, not a requirement" (R-HA-12, shared-wan 11.4). | State installed before the addresses move; lag shown (FS-HA-15, FS-HA-20). |
| Readiness | `syncing` state; `failover: possible` planned (R-SW-13, R-SW-31). | A readiness report with reasons (FS-HA-29). |
| Role history | None: "no history and no timestamp" (ha-state §4). | Every change recorded with its cause (FS-HA-32). |
| Several LAN zones under HA | Refused (R-HA-19 not built, R-VAL-393). | Assumed (FS-HA-3). |
| Rolling upgrade | "No version-1 fallback" on the sync channel (R-SW-42). | Interoperation one release apart (FS-HA-28). |
| Measured against target | VIPs move "within the 26 s window", longest outage under 5 s (R-HA-5). | 3 s unplanned, 1 s planned (section 12.7); unproven. |

### 2.6 Services, VPN, observability, security

| Topic | Project | Fresh spec |
|---|---|---|
| DNS | dnsdist in front of Knot Resolver; a separate names daemon for lease names with four contracts (R-DNS-1, R-DNSN-1 to R-DNSN-12). | One resolver; lease names in one sentence (FS-SVC-4, FS-SVC-5). |
| DNS listener | Wildcard bind on purpose, so a VIP needs no `ip_nonlocal_bind`; access by ACL (R-DNS-3, R-SEC-17). | "Listening only on named zones" (FS-SVC-4). |
| DHCP HA | Kea hot-standby over plain HTTP on the HA link, one LAN zone (R-DHCP-7). | Replicated, encrypted (FS-HA-17, FS-SEC-7). |
| NTP, DDNS, relay, DHCPv6 | Nothing or not built. | FS-SVC-3, FS-SVC-7 to FS-SVC-9. |
| VPN model | Each group in its own network namespace with a veth and a /30; its own policy language and `explain` (R-VPN-1, R-VPN-9, R-VPN-15 to R-VPN-22). | A tunnel is an ordinary zone member (FS-VPN-1, FS-VPN-5). |
| Peer onboarding | The client makes its own key; offline request and response blobs; fingerprint comparison (R-ENR-1 to R-ENR-10). | `vpn peer add` emits a client configuration, so the server makes the key (FS-VPN-2). |
| IPsec, OpenVPN | Nothing. | FS-VPN-4 (ext), FS-VPN-6 (later). |
| Logs | `key=value` lines with fixed tags (R-LOG-1, R-LOG-9). | JSON with stable event names (FS-OBS-3). |
| Alerts | Engine and tested catalogue built; sinks other than the API and a metric not built (R-ALERT-1 to R-ALERT-4, R-ALERT-7). | Webhook, email, push; resolved events (FS-OBS-4). |
| Audit | One JSON line per API request (R-SEC-37). | Per operation, append-only, replicated (FS-OBS-6). |
| Network API | TLS with bearer tokens; mutual TLS not built; a WAN listen address not refused (R-API-3, built, gap). | Client certificates only, on named zones (FS-SEC-1). |
| Lifecycle | Apply installs packages with pacman (R-APPLY-3, R-APPLY-43). No requirement for backup, restore, upgrade or teardown. | FS-LIFE-1 to FS-LIFE-9. |

## 3. What the project knows that the fresh spec does not

These are in the project spec because something broke. A fresh design would meet each of them again.

**Kernel and daemon behaviour**
- networkd never changes or deletes a netdev: changed virtual links are deleted first, VLANs before parents, then socket holders restarted because Kea binds by ifindex (R-APPLY-15 to R-APPLY-19, R-LINK-10).
- `sysctl --system` never undoes a key, so both states are written explicitly; `tcp_loose = 0` with conntrackd's start-up flush made every flow INVALID (R-NET-7, R-HA-14, rig run 99).
- A bond rewrites its members' MACs, so members are matched by permanent MAC (R-LINK-2).
- One nftables comment over 128 bytes fails the whole ruleset (R-FW-13).
- An echo flow is ESTABLISHED after its first packet, so the ICMP meter sits before the established accept (R-FW-17).
- Kea's raw socket bypasses netfilter; the zone's service list, not a filter rule, decides who is served (R-DHCP-1, R-SEC-23).
- keepalived notifies only on change, so the VRRP state is replayed after the `ha` component (R-APPLY-22); `keepalived -t` fails on a missing track file after boot (R-APPLY-37).
- A netns bind mount must stay visible, so the VPN unit has no mount sandboxing (R-VPN-9, rig run 85).
- The standby's Kea hook does not fire for replicated leases; a lease-file watch covers it (R-DNSN-4, rig runs 148, 150).

**HA on one WAN address**
- The standby must be silent toward the ISP: output drops with leak counters, ARP-flux sysctls, a re-announce of the underlay (R-SW-2, R-SW-3, R-SW-16, R-SW-17, R-SW-20).
- The pivot is break-before-make, stops the DHCP client without a release, presets the copied lease, sends exactly four gratuitous ARPs at 0, 1, 2 and 30 s (R-SW-11), and flushes connection tracking only when the address changed.
- An apply never moves the WAN: keepalived is reloaded, not restarted, and the guard resumes as holder (R-SW-14, R-SW-22).
- Data from the peer is hostile: the lease is parsed into a typed record and never sourced; the MAC binds sender, receiver and nonce (R-SW-41, R-SW-42).
- Pairing is commit-then-reveal with a short code; a cloned machine-id is refused (R-SW-38, R-SW-40).

**Input hardening**
- `validate` never raises, with the list of inputs that once crashed it (R-VAL-16); alias bombs refused (R-CFG-47, R-CFG-48); YAML 1.1 boolean and base-60 traps (R-CFG-2 to R-CFG-4, R-VAL-406).
- Kernel name limits checked on derived names (R-VAL-4, R-VAL-244, R-VAL-257).
- Terminal-escape sanitising of network-derived text (R-CLI-5, R-SEC-12).
- Lease names: clients cannot claim `wpad`, `isatap` or `localhost`; a name stays with its first MAC; an empty Kea reply never wipes the table (R-DNSN-4, R-DNSN-12).
- Enrolment blobs: size cap, strict fields, expiry (R-ENR-2, R-ENR-3, R-ENR-7).

**Design choices that are better than the fresh spec's**
- Client-generated VPN keys with offline enrolment (R-ENR-*) against a server that generates and prints a client key (FS-VPN-2).
- Wildcard DNS bind with ACLs (R-DNS-3) against per-zone listeners (FS-SVC-4), which would need `ip_nonlocal_bind` or a restart at every failover.
- Tunnel-to-tunnel traffic needs both sides' consent (R-VPN-20, R-SEC-13).
- Pinned WAN DHCP servers (R-FW-21).
- A written threat model and an open-findings table (security.md).

## 4. What the fresh spec has that the project lacks

"Tier" is the fresh spec's own tier. "Project" is what `docs/spec` says today.

| Fresh id | Feature | Tier | Project |
|---|---|---|---|
| FS-FW-1, FS-FW-2 | General rules between zones | core | Nothing; per-host rules listed as not built (firewall.md section 13) |
| FS-FW-7 | User address and service sets | core | Nothing |
| FS-RT-2 to FS-RT-5 | Gateways with probes, groups, multi-WAN | core | Not built |
| FS-NAT-4, FS-NAT-5 | 1:1 NAT, hairpin | core | Nothing |
| FS-HA-3 with several LANs | HA with more than one LAN zone | core | Refused (R-HA-19) |
| FS-HA-21 to FS-HA-24 | Lease, granting witness, dual-active resolution | core | Planned (R-SW-23 to R-SW-29) |
| FS-HA-29 | Failover readiness report | core | Partly (R-SW-13); R-SW-31 planned |
| FS-HA-32 | Role history with cause | core | Nothing |
| FS-HA-28 | Interoperation one release apart | core | Nothing |
| FS-HA-20 | Replication lag shown | core | Nothing |
| FS-APPLY-1 | Impact class per action | core | Partly (R-APPLY-50 effects text) |
| FS-APPLY-2, FS-API-3 | Exit 2 for a non-empty plan | core | Nothing; 2 means usage error |
| FS-APPLY-7 | Generations | core | One snapshot |
| FS-APPLY-13 | Drift detection | core | Peer difference only |
| FS-VAL-2 | Error codes, JSON errors | core | Nothing |
| FS-VAL-7 | General `fw explain` | core | `vpn explain` only |
| FS-API-2 | JSON output on every command | core | `secret check` only |
| FS-CFG-2 | Version key and `config migrate` | core | Unclear (see section 6) |
| FS-CFG-7 | Normalised output as a fixed point | core | Defaults specified; no print |
| FS-SVC-7 | NTP server | core | Nothing |
| FS-LIFE-4 to FS-LIFE-6, FS-LIFE-9 | Restore, backup, rolling upgrade, teardown | core | Nothing |
| FS-SEC-10 | Reproducible, signed releases | core | Nothing in the spec |
| FS-FACT-1 to FS-FACT-6 | Facts | core | Nothing |
| FS-FW-5, FS-FW-11 | Rule ids in logs; per-rule logging | core | Nothing |
| FS-FW-10 | Bogon filtering on WAN ingress | core | `bogons` set used only for a VPN match |
| FS-APPLY-14 | Expiring overrides | ext | Unexpiring runtime changes exist |
| FS-FW-19, FS-VAL-8 | Policy tests, semantic diff | ext | Nothing |
| FS-FW-13, FS-FW-15, FS-FW-17 | Schedules, dynamic sets, per-rule limits | core / ext | Nothing or not built |
| FS-OBS-4 | Alert sinks | core | R-ALERT-7 not built |
| FS-OBS-7 | Support bundle | ext | R-ALERT-7 not built |
| FS-VPN-4 | IPsec | ext | Nothing |
| FS-QOS-1 | Shaping | ext | Nothing |
| FS-TEST-4, FS-TEST-5, FS-TEST-8 | Namespace tests, model-against-kernel, fuzzing | core / ext | Not built or nothing |
| FS-APPLY-15, FS-SEC-8 | Pull mode, signed documents | ext | Nothing |

## 5. Where the fresh spec is wrong or thin, seen from the project

| Fresh id | Problem | Project evidence |
|---|---|---|
| Section 20, item 5 | Leaning to netlink ignores how much reload and teardown knowledge the networkd path already holds. | R-APPLY-15 to R-APPLY-19, R-LINK-10 |
| FS-SVC-4 | Per-zone listeners do not work with floating addresses without extra kernel settings. | R-DNS-3 |
| FS-SVC-10 | "Enabling a service produces its filter rule" is not enough for DHCP. | R-DHCP-1 |
| FS-VPN-2 | Server-generated client keys are weaker than client-generated ones. | R-ENR-1 to R-ENR-10 |
| FS-VPN-5 | A plain zone member loses the isolation that namespaces give, and says nothing on tunnel-to-tunnel consent. | R-VPN-9, R-VPN-20 |
| FS-HA-9 to FS-HA-11 | A floating DHCP client is one sentence. The real work is silence toward the ISP, the pivot and takeback. | R-SW-2, R-SW-11, R-SW-21 |
| FS-HA-15 | "Install state before taking the addresses" as a hard rule; the project found it must be a bounded wait. | shared-wan 11.4 |
| FS-APPLY-3 | "Cheapest action" hides that the choice is per daemon and that a wrong choice moves the HA role. | R-APPLY-29, R-SW-14 |
| FS-NET-6 | Owning sysctls needs both values written. | R-NET-7 |
| Section 12.7 | 3 s and 1 s are targets without a measurement. | R-HA-5 measured under 5 s |
| FS-VAL-2 | Nothing on parser robustness or YAML dialect. | R-VAL-16, R-CFG-2 |
| FS-HA-1 | Says nothing on kernel settings that state sync needs. | R-HA-14 |

## 6. Findings inside the project spec

The readers were asked to note what a reviewer would question in `docs/spec` itself. This is a by-product, not a full audit.

### 6.1 Contradictions

| Where | What |
|---|---|
| apply.md | R-APPLY-28 and section 12.14 say "no rollback"; R-APPLY-52 and R-APPLY-53 roll back. The intro and the 12.15 heading call Part B "not built" while R-APPLY-48 to R-APPLY-56 are built. |
| config.md, validation.md | Both describe schema 1 only: R-CFG-1 says there is no version key, and the top-level key set of R-VAL-6 has no `schema_version`, `routes`, `routing`, `admin`, `ha.link`. R-RT-4, R-OVL-1, R-SW-35 and R-VAL-433 depend on schema 2, and Q-CFG-5 makes it the standard. |
| shared-wan.md, ha-guard.md | R-SW-42 and ha-guard §3.1 serve two identical calls in one second (nonce); shared-wan 11.11, 11.13 item 8 and ha-guard §4/§5 still say the second is refused. |
| ha-guard.md | §6 says the channel has no version field; §3.1 requires `X-Dmz-Sync: 2`. |
| shared-wan.md | R-SW-35 is `built`; 11.13 item 2 says "decided, not built: R-SW-35"; R-HA-23 lists it as a gap. |
| ha-lease.md | §6: "a new field is a new version"; §3 adds fields and kinds with `v` still 1. |
| vpn.md, security.md | R-VPN-14: "dmzd does not copy" the tunnel key; R-SEC-33, R-SEC-40 and R-HA-21 describe sealed key export to the peer. |
| vpn.md | R-VPN-26 lists three cases where `explain` differs from the ruleset; R-VPN-23 and R-SEC-13 say they agree. |
| dns.md, dns-names.md | R-DNS-22: nodes do not synchronise lease names; R-DNSN-9 forwards events to the peer. |
| validation.md, config.md | `rule_counters` defaults false in R-VAL-234 and true in R-CFG-24. R-VAL-20 passes an integer hostname; R-CFG-4 and R-VAL-5 refuse it. |
| firewall.md, overlay.md | R-FW-5 says the hold depends on the configuration only for ssh; R-OVL-4 adds the overlay port to the hold. |
| firewall.md | Hold and main ruleset treat ICMPv6 differently: hop limit 255 for neighbour discovery only in the hold (R-FW-5, R-FW-17). |
| not-built.md | Stale against ipv6.md (6in4 as a WAN mode, the `password_file` mode check, prefix delegation) and against dns-names.md (lease names under HA). |
| lease-event.md | Calls the lease-file watch "planned"; R-DNSN-4 and R-DNSN-11 say built and proven. |

### 6.2 Residue of the formula

CLAUDE.md says the formula is "deprecated and not a reference". The spec still leans on it:

- Built requirements describe Ansible behaviour: "the play runs on `localhost`" (R-APPLY-1), `dmz_*` switches (R-APPLY-2), `python-yaml` (R-APPLY-43), `site.yml` and `inventory.ini` (R-CLI-2), argparse behaviour (R-CLI-4).
- Definitions cite Python sources and semantics: `dmz/schema.py`, `model.py`, `str()` and `repr` (R-VAL-3, R-ENR-2), `str.isprintable()` (R-SEC-4).
- Evidence names tests and files that are not in the repository: `tests/test_ha_ipv6.py`, `tests/test_tunnel6.py` (R-HE-5, R-HE-6), `tests/test_json_schema.py` (R-CFG-46), `bin/dmzctl` (R-CLI-3), `VpnRender.test_…` (R-VPN-7).
- Known defects are kept as contract: the multi-LAN wrapper drops errors by text prefix (R-VAL-10); pinholes checked against zone 0 only (R-VAL-367); `ha.enabled: "no"` turns HA on (R-CFG-4, R-CFG-17); a duplicate key silently wins (R-CFG-2).

### 6.3 `built` with weak evidence

The gate already warns about 45 such ids. The readers named more that state their own doubt:

- "rig pending" or "never run on the rig": R-SEC-8, R-SEC-13, R-SEC-14, R-SEC-24, R-SEC-25, R-SW-38, R-RTG-2, R-FW-8, R-HA-18 (rig N1 skipped).
- "no test": R-OVL-6, R-SEC-20, R-MIG-7, R-HA-6, R-HA-10.
- Marked `built` where the text describes a gap: R-HA-21, R-HA-24, R-LINK-4.
- Too wide to test as one id: R-V6-1 (a list of things not implemented), R-ALERT-7 (about ten features).

### 6.4 Complexity that a reviewer should ask about

- **Two apply engines** (R-APPLY-49 gap): editing commands outside confirm and rollback; R-CLI-6 still writes directly with a `.bak`.
- **Three liveness mechanisms** on a shared WAN: VRRP, the guard's `/state` and pings, the link-local heartbeat. **Two meanings of "witness"** (R-SW-7, R-SW-29). Several pair secrets (VRRP password, sync key, pair key, API token and pin).
- **Lease timing**: `L` = 1 s and `R` = 200 ms (R-SW-24) under a 1 s guard tick and a 3 s path timeout; wall-clock time with a 10 s window (R-SW-25); "LAN host heard within the last `L`" (R-SW-28) would fence on a quiet LAN.
- **DNS**: two daemons, a names daemon, a hook script, a ledger, a console protocol, an events API, peer forwarding, and the older pull path kept for schema 1 (R-DNS-23).
- **VPN**: namespaces, veths, a unit template, three binaries, a request store, and a policy language separate from the firewall's.
- **CLI**: about 80 subcommands with fixed column widths (R-CLI-7 to R-CLI-13) and no golden, while `confirm`, `plan`, `doctor`, `bootstrap`, `ha pair`, `secret`, `diagram` have no R-CLI of their own.
- **Limits that look arbitrary**: a /31 or /32 WAN cannot validate (R-VAL-71, R-VAL-72); LAN /29 minimum (R-VAL-115); transit exactly /30 (R-VAL-250); six IPv4 bogon prefixes (R-FW-10); enrolment IPv4 only (R-ENR-4).
