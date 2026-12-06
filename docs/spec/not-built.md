# NOT-BUILT: not-built

Imported on 2026-11-09 from the earlier spec of this area (docs/spec/README.md). Status and evidence name dmzd's tests and the rig. Differences from the inherited goldens are folded in below and listed in [../DEVIATIONS.md](../dev/DEVIATIONS.md).

What the earlier specs and drafts (not in this repository) describe and dmzd does not
have. Nothing here is built unless an entry says so. Requirements written for dmzd but
not built are marked "(not built)" in their own files and listed here only by reference. Decisions on any entry are decision records in
../decision/, indexed in ../OPEN-QUESTIONS.md.

## Specified for dmzd, not built

| Item | Where | Note |
|---|---|---|
| Single-ip lease, self-fencing, lease witness | [shared-wan.md](shared-wan.md) 11.14, R-SW-23 to R-SW-33 | core in dmzd (Q-CORE-6; Q-LEASE-1 to 6); the witness service is built and not yet used by the guard (R-SW-29, docs/dev/WITNESS-PLAN.md); the hardware watchdog and fencing hardware are later |

## Decided, not built (decision audit 2026-12-05)

Decisions whose only action was a change to the deprecated formula, or whose spec change was named but not made. dmzd carries the formula's earlier
behaviour, so each is a difference between the decision and dmzd. Each is built through its own requirement, with a test, before its row goes.

| Decision | What it decided | What dmzd does |
|---|---|---|
| Q-DNS-2 | dnsdist's ACL admits any source; who may query is decided by the firewall's port-53 rules only | the ACL is loopback plus the zone networks (`setACL` in the rendered `dnsdist.conf`, R-DNS-3) |
| Q-DNS-3 | the ACL before the first reload is loopback only, `::1` included | `127.0.0.0/8` only |
| Q-VAL-6 | `wan.ipv6.tunnel.local_ipv4` must be a unicast WAN address | parsed as IPv4 only, not checked against the WAN addresses (R-VAL-104) |
| Q-V6-3 | a private 6in4 local address behind NAT gives a warning | no warning |
| Q-NET-3 | a bridge member's `untagged` VLAN that is in neither `vlans` nor `pvid` is refused | accepted and renders nothing (R-VAL-46, R-VAL-47 check only the form) |
| Q-VAL-8 | duplicate `to_local` entries are refused | not refused |
| Q-VAL-9 | names that collide after normalisation (`wg-r0` and `wg_r0`, BIRD peers) and `he-<wan.name>` over 15 characters are refused | not checked |
| Q-FW-6 | the namespace MSS clamp is aligned with the main ruleset (before `established accept`, with the SYN mask) | after `established accept`, `tcp flags syn` without the mask (`internal/render/vpn.go`, R-FW-36) |
| Q-NET-9 | `endpoint[]`: named per-node management and service endpoints (macvlan, source policy route, never forwarded) | no requirement yet; the spec change the record names is owed |
| Q-WEB-12 | webbs feature boxes, secrets by where webbs runs, one export document, the `dmzctl config` group, every referenced secret set before an apply | R-WEB-67 to R-WEB-72, R-CLI-104, R-CLI-105, R-APPLY-63 (planned, 2026-12-06) |
| Q-ALERT-1 | alert push by webhook (signed JSON) and e-mail | not built (R-ALERT-7) |
| Q-WEB-11 | a provisioning-scoped apply path: a token for the webbs unit only, expiring with the provisioning window | not built; the record names R-WEB-66, an id since used for Q-MIG-5, so the requirement gets a new id |

## Networking

| Item | Old reference | Note |
|---|---|---|
| Several WANs: `wan:` as a list, `wan_policy` (failover, balance, policy), health probes, per-WAN NAT and reply routing | earlier spec | `wan:` is one mapping. Later tier. |
| Zone selectors on port forwards and VPN egress | earlier spec | a forward goes to the zone that owns its address |
| `mode: bird` on a second LAN | earlier spec | |
| HA with several LAN zones: NAT per zone pair, the rig proof | R-HA-19 (Q-HA-30) | built: `ha.vip.zones`, the VIPs in keepalived, DHCP/DNS/time in every zone (render level); not built: NAT per zone pair (Q-FW-15), the rig proof |
| Bridge filtering (`bridge.filter`, `br_netfilter`) | earlier spec | the key does not exist; bridged traffic between members of one bridge is not filtered |
| Bond: member-failure and LACP partner checks on hardware | bare-metal only | bonds are rendered and unit-tested; no hardware test (VMs cannot test LACP) |
| VRID allocation, one VRRP instance per VIP interface | earlier spec | as built: one instance `DMZ`, a typed `vrid` |
| Static extra WAN addresses on a DHCP WAN (separate from HA VIPs) | Q-FEAT-1 (superseding Q-VAL-7) | decided: allowed as an admin override with a warning; not built: `wan.secondary` on a DHCP WAN is still refused |
| LAN IPv6 by the admin's choice: none, the HE tunnel, or the provider's IPv6 with NAT66 to the provider address | owner, with Q-VAL-4 | decided, tier Core (Q-FEAT-3: `none`, `tunnel` or `provider` per zone; `provider` is DHCPv6 prefix delegation; NAT66 only as an explicit fallback); dmzd routes IPv6 and has no NAT66 by default; `none` and `tunnel` and, in schema 2, `provider` as DHCPv6 prefix delegation through networkd (`ipv6_pd:`, [ipv6.md](ipv6.md)) are built |
| DHCP for remote subnets through relay agents | owner, with Q-DHCP-1 | built as `lan[].dhcp.relay_subnets` (R-DHCP-10 to R-DHCP-12, Q-DHCP-2); not built: forwarding or NAT for the relayed clients beyond a routed network (R-DHCP-11), a per-subnet lease time (reservations in a relay subnet: R-DHCP-13, Q-DHCP-5) |

## IPv6

| Item | Old reference | Note |
|---|---|---|
| WAN modes `dhcpv6`, `dhcpv6-pd`, `tunnel` as a WAN mode | earlier spec | built: `static`, `slaac` and `tunnel` (6in4 as a WAN mode, [ipv6.md](ipv6.md)); `dhcpv6` and `dhcpv6-pd` as WAN modes are not built (prefix delegation is `ipv6_pd:`) |
| `prefix: auto`, ULA carving, `id-assoc` per LAN | earlier spec | built: an explicit /64 per LAN |
| Stateful DHCPv6 (Kea `dhcp6`) | earlier spec | |
| IPv6 VPN peers | earlier spec | |
| BIRD over IPv6 | earlier spec | |
| IPv6 views in `dmzctl` | earlier spec | `dmzctl ipv6 tunnel` exists |
| IPv6 on a shared WAN (static, SLAAC, DHCPv6/PD, a tunnel on the DHCP address) | 11.13 item 3 | refused by validation |
| HE broker update after a WAN IPv4 change via an address event | earlier spec | built: a 5-minute timer and the MASTER notify |
| A check that `password_file` is mode 0600 | earlier spec | built when the update runs (R-SEC-16, [ipv6.md](ipv6.md)), not at validation |

## HA

| Item | Old reference | Note |
|---|---|---|
| The 11.13 list: cross-host and reboot runs, real ISP gear, teardown from shared mode, guard hardening, configuration sync | 11.13 | open items; the rig runs that did not happen are listed there |
| HA with a bird WAN on the rig | (no rig run) | rendered and unit-tested, never run on the rig; accepted in schema 2 (R-HA-22, Q-HA-24); bird stays untested and unvetted, to be implemented later (owner, 2026-11-13) |
| `warm`/`cold` standby, PPPoE, a 100 ms heartbeat, a static single-ip address | earlier drafts | dropped or not built |

## DNS

| Item | Old reference | Note |
|---|---|---|
| Lease names through `dmz-leased` (the Zig daemon of the leaselinkd repository) | [dns-names.md](dns-names.md) | not used: the names daemon is in Go, built in dmzd (R-DNSN-*, Q-DNS-5, Q-DNS-6); `dmzctl dns leases --sync` is the manual route |
| HA behaviour of lease names | DNS-DESIGN 9.3 | built for schema 2: lease events are forwarded to the peer (R-DNSN-9, R-DNS-22); the standby also has the leases through Kea HA |
| RFC 2136 updates, an authoritative server | DNS-DESIGN 9.0 | RFC 2136 is not a target; an authoritative server is deferred |
| DoT/DoH to clients | DNS-DESIGN | out of scope, a hook left |
| `dns.log.max_size` | DNS-DESIGN | not in the code |

## Tooling and tests

| Item | Old reference | Note |
|---|---|---|
| The lab framework: `bin/dmz-test`, `tests/lab/`, a runner image, quarantine, the mutation check | earlier spec | not built; the CI is the Forgejo rig workflows (`.forgejo/workflows/rig-*.yml`, docs/ci/RIG-ACCESS.md, docs/ci/TEST-PLAN.md) |
| MCP tool `dmz_test` (the self-test over the API) | earlier spec | `dmzctl test` is built (R-CLI-44 to R-CLI-46); the MCP tool is R-CLI-47, planned |
| A management zone | SPEC Q9-5 | partly covered by `hold_ssh` and the SSH meters ([firewall.md](firewall.md), [security.md](security.md)) |
| An enrolment transport (other than copy and paste) | SPEC 7 Q1 | dmzd's API may carry it |
