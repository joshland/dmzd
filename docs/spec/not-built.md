# NOT-BUILT: not-built

Imported on 2026-11-09 from the earlier spec of this area (docs/spec/README.md). Status and evidence name dmzd's tests and the rig. Differences from the inherited goldens are folded in below and listed in [../DEVIATIONS.md](../DEVIATIONS.md).

What earlier documents (old `docs/SPEC.md` sections 4 and 9, `docs/PLATFORM-SPEC.md` drafts, `docs/DNS-DESIGN.md` sections 2 to 11) describe and dmzd does not
have. Nothing here is built unless an entry says so. Requirements written for dmzd but
not built are marked "(not built)" in their own files and listed here only by reference. Decisions on any entry are decision records in
../decision/, indexed in ../OPEN-QUESTIONS.md.

## Specified for dmzd, not built

| Item | Where | Note |
|---|---|---|
| Single-ip lease, self-fencing, lease witness | [shared-wan.md](shared-wan.md) 11.14, R-SW-23 to R-SW-33 | core in dmzd (Q-CORE-6; Q-LEASE-1 to 6); the hardware watchdog and fencing hardware are later |
| Every client through the socket (R-APPLY-49): `dmzctl apply`, `edit`, `host`, `vpn key` | [apply.md](apply.md) R-APPLY-49 | the plan, apply and confirm routes are built (R-APPLY-50 to 53); the CLI's in-process engine is locked and refused under a pending apply (R-APPLY-54, 56); the move waits for Q-APPLY-10 |

## Networking

| Item | Old reference | Note |
|---|---|---|
| Several WANs: `wan:` as a list, `wan_policy` (failover, balance, policy), health probes, per-WAN NAT and reply routing | SPEC 9.2 R-2.1 to R-2.3, R-2.7; acceptance 12 | `wan:` is one mapping. Later tier (PLATFORM-SPEC 19). |
| Zone selectors on port forwards and VPN egress | SPEC 9.2 R-2.4 | a forward goes to the zone that owns its address |
| `mode: bird` on a second LAN | SPEC 9.2 | |
| HA with several LAN zones | SPEC 9.2; 11.13 item 9 | refused by validation (`ha.vip.lan` is one address) |
| Bridge filtering (`bridge.filter`, `br_netfilter`) | SPEC 9.5 | the key does not exist; bridged traffic between members of one bridge is not filtered |
| Bond: member-failure and LACP partner checks on hardware | SPEC 9.7 acceptance 11; docs/BARE_METAL.md | bonds are rendered and unit-tested; no hardware test (VMs cannot test LACP) |
| VRID allocation, one VRRP instance per VIP interface | PLATFORM-SPEC 3.1 | as built: one instance `DMZ`, a typed `vrid` |
| Static extra WAN addresses on a DHCP WAN (separate from HA VIPs) | owner, with Q-VAL-7 | raised as Q-FEAT-1; `wan.secondary` on a DHCP WAN is refused until then |
| LAN IPv6 by the admin's choice: none, the HE tunnel, or the provider's IPv6 with NAT66 to the provider address | owner, with Q-VAL-4 | decided, tier Core (Q-FEAT-3: `none`, `tunnel` or `provider` per zone; `provider` is DHCPv6 prefix delegation; NAT66 only as an explicit fallback); dmzd routes IPv6 and has no NAT66 by default |
| DHCP for remote subnets through relay agents | owner, with Q-DHCP-1 | tier Next (Q-FEAT-2); the stable subnet ids of Q-DHCP-1 are chosen so relayed subnets fit |

## IPv6

| Item | Old reference | Note |
|---|---|---|
| WAN modes `dhcpv6`, `dhcpv6-pd`, `tunnel` as a WAN mode | SPEC 9.3 R-3.1 | built: `static`, `slaac`; the 6in4 tunnel is its own block |
| `prefix: auto`, ULA carving, `id-assoc` per LAN | SPEC 9.3 R-3.1 | built: an explicit /64 per LAN |
| Stateful DHCPv6 (Kea `dhcp6`) | SPEC 9.3 R-3.2 | |
| IPv6 VPN peers | SPEC 9.3 R-3.6 | |
| BIRD over IPv6 | SPEC 9.3 R-3.8 | |
| IPv6 views in `dmzctl` | SPEC 9.3 R-3.9 | `dmzctl ipv6 tunnel` exists |
| 6in4 `routed:` prefix (/48) and per-LAN `assign` | SPEC 9.4 R-4.8 | |
| IPv6 on a shared WAN (static, SLAAC, DHCPv6/PD, a tunnel on the DHCP address) | 11.13 item 3 | refused by validation |
| HE broker update after a WAN IPv4 change via an address event | SPEC 9.7 acceptance 14 | built: a 5-minute timer and the MASTER notify |
| A check that `password_file` is mode 0600 | SPEC 9.4 R-4.7 | not enforced |

## HA

| Item | Old reference | Note |
|---|---|---|
| The 11.13 list: the standby's own internet route, cross-host and reboot runs, real ISP gear, teardown from shared mode, guard hardening, configuration sync | 11.13 | open items; the rig runs that did not happen are listed there |
| HA with a bird WAN on the rig | docs/TODO.md | rendered and unit-tested, never run on the rig |
| `warm`/`cold` standby, PPPoE, a 100 ms heartbeat, a static single-ip address | PLATFORM-SPEC 7.1, 7.2 drafts | dropped (PLATFORM-SPEC 7.2) or not built |

## DNS

| Item | Old reference | Note |
|---|---|---|
| Lease names through `dmz-leased` (the Zig daemon of the leaselinkd repository) | [dns-names.md](dns-names.md) | not used: the names daemon is in Go, built in dmzd (R-DNSN-*, Q-DNS-5, Q-DNS-6); `dmzctl dns leases --sync` is the manual route |
| HA behaviour of lease names | DNS-DESIGN 9.3 | design open |
| RFC 2136 updates, an authoritative server | DNS-DESIGN 9.0 | RFC 2136 is not a target; an authoritative server is deferred |
| DoT/DoH to clients | DNS-DESIGN | out of scope, a hook left |
| `dns.log.max_size` | DNS-DESIGN | not in the code |

## Tooling and tests

| Item | Old reference | Note |
|---|---|---|
| The lab framework: `bin/dmz-test`, `tests/lab/`, a runner image, quarantine, the mutation check | SPEC 9.6.1 to 9.6.7; acceptance 16 | not built; the CI is the Forgejo rig workflows (`.forgejo/workflows/rig-*.yml`, docs/ci-dispatch.md, docs/TEST-PLAN.md) |
| On-unit self-test `dmzctl test` | SPEC 9.6.8, Q9-8 | PLATFORM-SPEC 18 has it as an MCP `test` tool |
| A management zone | SPEC Q9-5 | partly covered by `hold_ssh` and the SSH meters ([firewall.md](firewall.md), [security.md](security.md)) |
| An enrolment transport (other than copy and paste) | SPEC 7 Q1 | dmzd's API may carry it (PLATFORM-SPEC 10, 12) |
