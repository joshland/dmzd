# Feature guide: a declarative HA firewall for Linux

Status: an independent draft that accompanies [SPEC.md](SPEC.md). It describes the system from the operator's side: what each feature is, how you use it, and how it compares with OPNsense and pfSense.
Ids such as `FS-HA-21` point at requirements in the spec. Tiers: **core** (needed to replace a pair), **ext** (build next), **later**.
The configuration snippets show a shape, not a final syntax.

## 1. The idea

OPNsense and pfSense keep their configuration in an XML file that the GUI edits and a set of scripts turns into running state.
That works well for one person at one device. It works badly when you want to review a change before it is live, apply the same change to twenty sites, rebuild a failed device in minutes, or prove that the backup node really has the same policy as the primary.

This system turns that around:

- The device is described by **one document** that you keep in version control.
- A change is a **plan** you can read before it happens, and an **apply** that either reaches the described state or goes back.
- Applying the same document again **does nothing**. Automation can run it every hour.
- A pair is **two nodes that render the same document**. There is no primary that pushes settings to a secondary.

## 2. The daily workflow

```
edit gateway.yml
dmzctl validate gateway.yml          # all errors at once; no root, no daemon needed
dmzctl plan gateway.yml              # what would change, and what it costs
dmzctl cluster apply gateway.yml --confirm 2m
dmzctl confirm                       # or do nothing, and it rolls back after 2 minutes
```

What a plan looks like:

```
generation 41 -> 42
  nftables   replace ruleset (1 rule added in lan->wan)        impact: none
  dhcp       add reservation printer 10.0.0.40                 impact: control-plane
  unbound    reload (1 host record)                            impact: control-plane
semantic changes:
  + lan -> wan tcp/8443 accept          (rule "allow-alt-https")
tests: 14 passed
```

Things to know:

- **Confirmed apply** (FS-APPLY-9) is the answer to "I locked myself out of a remote site". If you lose your session, the node returns to the previous generation by itself.
- **The lock-out guard** (FS-VAL-6) refuses a document that would cut the management access you declared, before anything is applied.
- **Generations** (FS-APPLY-7) are numbered snapshots. `dmzctl rollback 40` is an ordinary apply of generation 40.
- **Drift** (FS-APPLY-13): if someone changes the node by hand, the daemon notices, shows the difference and alerts. You choose whether it also puts things back.
- **Exit codes** (FS-API-3) make `dmzctl plan` usable as a check in CI: 0 means nothing to do, 2 means changes are pending.

## 3. Feature tour

### 3.1 Zones, policies and rules

A zone is a group of interfaces with the same trust. A policy is the ordered rule list between two zones. No policy means drop.

```yaml
zones:
  wan:   {internet: true}
  lan:   {}
  guest: {}
sets:
  servers:  [10.0.0.20, 10.0.0.21]
  web:      [tcp/80, tcp/443]
policies:
  - {from: lan, to: wan, action: accept}
  - from: guest
    to: lan
    rules:
      - {name: guest-print, to: 10.0.0.40, service: tcp/631, action: accept}
  - from: lan
    to: self
    rules:
      - {service: [dns, ntp, ssh], action: accept}
```

- **No hidden rules** (FS-PRIN-7). The defaults (state handling, required ICMPv6, anti-spoofing, bogon filtering, management and HA traffic) are a named baseline that you can print and switch off item by item.
- **One rule set for IPv4 and IPv6** (FS-FW-4).
- **Stable rule ids** (FS-FW-5) appear in logs and counters, so a log line points at a line of your document.
- **Schedules** (FS-FW-13) are matched in the kernel; no cron job reloads the firewall at 18:00.
- **Dynamic sets** (FS-FW-15, ext): hostnames, URL blocklists, GeoIP and auto-ban lists. A feed that fails keeps its last good content; it never empties the set.

*Coming from pfSense/OPNsense:* rules there are attached to interfaces and evaluated on ingress, with floating rules as the exception. Here a rule belongs to a zone pair, so "guest may not reach lan" is one statement instead of a block rule you must remember to put above a pass rule. Aliases become sets.

### 3.2 Explain and policy tests

```
$ dmzctl fw explain --from 10.0.50.7 --to 10.0.0.40 --proto tcp --port 631
zone guest -> zone lan
  baseline: state new, source address valid
  policy guest->lan rule "guest-print"  (gateway.yml:31)   ACCEPT
  route: connected via lan
  nat: none
```

`fw explain` (FS-VAL-7) evaluates the document, not the live device, so it works on a laptop and on a document that is not applied yet.

Policy tests (FS-FW-19, ext) turn the same engine into regression tests that run on every `validate`:

```yaml
tests:
  - {from: guest, to: lan,       service: ssh,     expect: drop}
  - {from: wan,   to: wan:self,  service: https,   expect: accept, nat_to: 10.0.0.20}
  - {from: lan,   to: 1.1.1.1,   service: https,   expect: accept, via: wan}
```

A change that breaks a test does not validate. Neither OPNsense nor pfSense has an equivalent.

### 3.3 NAT

```yaml
nat:
  outbound:
    - {from: [lan, guest], via: wan}
  forwards:
    - {on: wan, service: tcp/443, to: 10.0.0.20, allow: true, hairpin: [lan]}
    - {on: wan, service: tcp/2222, to: 10.0.0.21:22, from: [203.0.113.0/24], allow: true}
  one_to_one:
    - {external: 198.51.100.10, internal: 10.0.0.30}
```

- A port forward is one object. `allow: true` produces the matching filter rule, visibly (FS-NAT-3).
- In a pair, outbound NAT must use a floating address; validation refuses anything else, because those flows would die at failover (FS-NAT-2).
- IPv6 is routed, not translated. Prefix translation exists for multi-WAN IPv6 (FS-NAT-6, ext).

*Coming from pfSense/OPNsense:* "automatic", "hybrid" and "manual" outbound NAT modes collapse into the declared list. The "associated filter rule" becomes `allow: true`. NAT reflection becomes `hairpin`.

### 3.4 Interfaces and addressing

Ethernet, VLANs, bonds and bridges; static, DHCP, SLAAC and prefix delegation (FS-NET-1, FS-NET-2). Devices are bound by MAC or path per node, so both nodes of a pair, and a replacement machine, use the same document (FS-CFG-8).

```yaml
interfaces:
  uplink:  {device: {a: {mac: "52:54:00:aa:00:01"}, b: {mac: "52:54:00:bb:00:01"}}}
  wan:     {parent: uplink, vlan: 7,  zone: wan,   address: {floating: dhcp, shared_mac: auto}, ipv6: {pd: {hint: 56}}}
  lan:     {device: {a: enp2s0, b: enp2s0}, zone: lan,
            address: {floating: 10.0.0.1/24, a: 10.0.0.2/24, b: 10.0.0.3/24}, ipv6: {from_pd: wan, subnet: 0}}
  guest:   {parent: lan, vlan: 50, zone: guest,
            address: {floating: 10.0.50.1/24}, ipv6: {from_pd: wan, subnet: 50}}
```

### 3.5 Multi-WAN and routing

```yaml
gateways:
  fibre: {interface: wan,  probe: {icmp: [1.1.1.1, 9.9.9.9], loss: 20%, down_after: 3, up_after: 10}}
  lte:   {interface: wan2, probe: {icmp: [8.8.8.8]}}
gateway_groups:
  default: {tiers: [[fibre], [lte]]}
  bulk:    {tiers: [[fibre, lte]], weights: {fibre: 4, lte: 1}}
policies:
  - {from: lan, to: wan, action: accept, via: default}
```

- Health probes with hysteresis; the result is a fact, so a flapping line cannot rewrite the firewall structure (FS-RT-2, FS-FACT-2).
- Flows stay on their gateway; when it fails they are removed from tracking so clients reconnect at once (FS-RT-5).
- BGP and OSPF through a routing daemon, with a declared behaviour for the standby node (FS-RT-6, ext).

### 3.6 DHCP, DNS, NTP

```yaml
services:
  dhcp:
    lan:   {pool: 10.0.0.100-10.0.0.199, reservations: {printer: {mac: "00:11:22:33:44:55", address: 10.0.0.40}}}
    guest: {pool: 10.0.50.10-10.0.50.250, lease: 1h}
  dns:
    listen: [lan, guest]
    mode: recursive            # or forward: {tls: [1.1.1.1@cloudflare-dns.com]}
    local_domain: home.example
    register: {reservations: true, leases: false}
    blocklists: [{url: "https://example.org/hosts.txt", max_entries: 300000}]
  ntp: {listen: [lan, guest]}
```

- Enabling a service on a zone produces the rule that admits it, visibly (FS-SVC-10).
- Reservations become DNS names without a second entry (FS-SVC-5).
- In a pair, leases are replicated; a promoted node does not hand out an address that is in use (FS-HA-17).

### 3.7 VPN

```yaml
vpn:
  wireguard:
    roadwarrior:
      zone: vpn
      listen: {on: wan, port: 51820}
      address: 10.9.0.1/24
      key: {secret: wg-roadwarrior}
      peers:
        laptop-ana: {public_key: "…", address: 10.9.0.10}
    site-b:
      zone: site-b
      key: {secret: wg-site-b}
      peers:
        b: {public_key: "…", endpoint: b.example.net:51820, allowed: [10.20.0.0/16], keepalive: 25}
```

- `dmzctl vpn peer add roadwarrior phone-ana` edits the document, shows the plan, and prints the client configuration and a QR code once (FS-VPN-2).
- A tunnel interface is a zone member like any other. Its traffic is filtered by ordinary policies (FS-VPN-5).
- In a pair, both nodes hold the keys and the active node holds the tunnel. Remote peers come back by their keepalive (FS-VPN-3).
- IPsec IKEv2, route based, for other vendors' devices (FS-VPN-4, ext).

### 3.8 Traffic shaping

```yaml
shaping:
  wan: {down: 480mbit, up: 45mbit, per_host_fairness: true}
```

One line per interface gives fair queueing and low latency under load (FS-QOS-1, ext). There are no queue trees to design.

### 3.9 Observability

- `dmzctl status`: one screen, or JSON (FS-OBS-1).
- Prometheus metrics, including per-rule counters by rule id (FS-OBS-2).
- Alerts with catalogue ids and suggested actions, to webhook, email or push (FS-OBS-4).
- `dmzctl doctor`: checks the host and the running node, prints findings with fixes (FS-OBS-5).
- An audit log of who applied what, replicated to the peer (FS-OBS-6).
- A support bundle with secrets redacted (FS-OBS-7, ext).

## 4. High availability

### 4.1 What you get

Two nodes, one active. When the active node fails, the standby takes the floating addresses and carries on with the same connection state, NAT mappings, DHCP leases and dynamic sets.

```yaml
cluster:
  name: edge
  nodes:
    a: {id: 1, priority: 150}
    b: {id: 2, priority: 100}
  heartbeat: [sync, lan]
  sync: sync
  track:
    links: [wan, lan]
    gateways: [fibre]
  preempt: false
  partition: prefer-safety
  witness: {url: "https://witness.example.net:8443", key: {secret: witness}}
```

### 4.2 How it differs from CARP pairs

| Topic | OPNsense / pfSense | This system |
|---|---|---|
| Election | One CARP election per virtual address; a group can be forced to move together | One role for the whole node (FS-HA-3) |
| Addresses per segment | Three (two node addresses and the virtual one) | Three, or one floating address only, or one floating DHCP lease (FS-HA-9) |
| WAN with a single address or DHCP | Not supported by design; workarounds are fragile | Supported with a shared MAC and a lease-guarded role (FS-HA-10, FS-HA-21) |
| Configuration on the standby | XML-RPC push from the primary, for selected sections | Both nodes render the same document; digests compared in the heartbeat (FS-HA-25) |
| Proving the pair is in sync | Manual comparison | `dmzctl ha status` readiness report (FS-HA-29) |
| Partition | Both nodes become master | Lease: a node that cannot renew gives up the role; a witness breaks the tie (FS-HA-21 to FS-HA-24) |
| Preemption | On by default for the primary | Off by default (FS-HA-7) |
| State sync | pfsync | Connection-tracking replication, plus leases, facts, dynamic sets and overrides (FS-HA-15 to FS-HA-18) |
| IPv6 gateway | Virtual link-local needs careful manual setup | Floating link-local and active-only router advertisements by default (FS-HA-12) |
| Prefix delegation | Problematic in a pair | Shared DUID, active-only client, prefix kept as a replicated fact (FS-HA-13) |
| Upgrade | Per node, by hand | Rolling, with protocol compatibility one release apart (FS-HA-28, FS-LIFE-6) |

### 4.3 The readiness question

```
$ dmzctl ha status
role: active (since 12 days)      peer: b standby, healthy
readiness: READY
  heartbeat      sync ok, lan ok
  generation     42 on both (digest 9f3c…)
  conntrack      lag 0.2 s, 14 entries
  leases         in sync
  facts          in sync (wan lease, pd prefix, 3 sets)
  lease          held, renewed 0.4 s ago (peer)
  last switch    12 days ago, operator, 0 flows lost
```

If any line is not good, the answer is `NOT READY` with the reason. This is the number to put on a dashboard.

### 4.4 Operations

- `dmzctl ha switch`: planned handover without losing established flows (FS-HA-30).
- `dmzctl ha maintenance on`: take a node out of the election to work on it (FS-HA-31).
- `dmzctl cluster apply`: standby first, check, then active, as one confirmed apply (FS-HA-26).
- Failover drill on a schedule, with measured loss (FS-HA-33, ext).
- Every role change has a recorded cause (FS-HA-32).

### 4.5 What a failover costs

| Event | What clients see |
|---|---|
| Planned switch | Nothing, or a pause under a second |
| Active node dies | A pause of about 3 seconds at default timers; open TCP connections continue |
| Very recent connections (younger than the replication interval) | May have to reconnect |
| WireGuard peers | Reconnect within their keepalive interval |
| IPsec tunnels | Renegotiate; seconds |
| DNS cache | Starts cold on the promoted node |

## 5. Parity matrix

Where a feature of OPNsense or pfSense lands here. "Out" means deliberately not part of the product.

| Area | OPNsense / pfSense feature | Here | Tier |
|---|---|---|---|
| Firewall | Interface rules, floating rules | Zone-pair policies | core |
| Firewall | Aliases (hosts, networks, ports, nested) | Address and service sets | core |
| Firewall | URL table aliases, GeoIP, pfBlockerNG-style lists | Feed and GeoIP sets as facts | ext |
| Firewall | Hostname aliases | FQDN sets | ext |
| Firewall | Schedules | Kernel time matches | core |
| Firewall | State limits, rate limits, overload tables | Limits and auto-ban sets | ext |
| Firewall | Block bogons, block private networks | Baseline items per zone | core |
| Firewall | Rule logging, live log view | Structured log stream by rule id | core |
| Firewall | Bridge filtering | Layer-2 filtering | later |
| NAT | Outbound (automatic, hybrid, manual) | Declared outbound list | core |
| NAT | Port forward with associated rule | Forward with `allow: true` | core |
| NAT | 1:1 NAT | 1:1 | core |
| NAT | NAT reflection | `hairpin` | core |
| NAT | NPTv6 | Prefix translation | ext |
| NAT | UPnP / NAT-PMP | Port mapping, restricted | later |
| Interfaces | VLAN, LAGG, bridge | VLAN, bond, bridge | core |
| Interfaces | PPPoE | PPPoE | ext |
| Interfaces | DHCPv6-PD, track interface | Prefix delegation with subnet rule | core |
| Routing | Static routes | Static routes | core |
| Routing | Gateway monitoring (dpinger) | Gateway probes with hysteresis | core |
| Routing | Gateway groups, policy routing | Gateway groups, policy routing | core |
| Routing | FRR plugin (BGP, OSPF) | Routing daemon rendered from the model | ext |
| Services | DHCPv4 server, static mappings | DHCPv4 with reservations | core |
| Services | Router advertisements | RA | core |
| Services | DHCPv6 server | Stateful DHCPv6, PD to downstream | ext |
| Services | Unbound resolver, overrides, DoT | Resolver, local names, DoT | core |
| Services | DNS blocklists | Feed-based blocklists | ext |
| Services | NTP | NTP | core |
| Services | Dynamic DNS | DDNS client on the active node | ext |
| Services | DHCP relay, mDNS repeater | Relay, reflection | ext |
| Services | Captive portal | Out | |
| Services | Web proxy, content filter | Out | |
| VPN | WireGuard | WireGuard | core |
| VPN | IPsec | IKEv2, route based | ext |
| VPN | OpenVPN | OpenVPN | later |
| HA | CARP virtual IPs | Floating addresses, cluster role | core |
| HA | pfsync | Connection-state replication | core |
| HA | XML-RPC config sync | Same document on both nodes | core |
| HA | DHCP failover | Lease replication | core |
| Shaping | ALTQ / dummynet queues, limiters | Fair queueing per interface; limiters | ext / later |
| IDS | Suricata, Snort | Mirror port or queue hand-off | later |
| Monitoring | Dashboard, RRD graphs | Metrics endpoint, status page | core / ext |
| Monitoring | NetFlow | IPFIX | later |
| Monitoring | SNMP | SNMP | later |
| Monitoring | Packet capture, states view | Capture helper, flow view | ext |
| System | Config history and restore | Generations and rollback | core |
| System | Backup and restore | Document plus encrypted secrets archive | core |
| System | Users, groups, LDAP for the GUI | API identities with scopes | core |
| System | Certificate manager | Secrets by reference; ACME client | ext |
| System | Web GUI | Read-only status page only | ext |
| System | Plugins / packages | Out | |
| System | Config import | Import from `config.xml` with report | ext |

## 6. What neither product has

1. **Empty second apply.** Idempotence as a tested property (FS-PRIN-3, FS-TEST-2).
2. **Plans with impact classes.** You know before the apply whether flows will break or the role may move (FS-APPLY-1).
3. **Confirmed apply with automatic rollback** (FS-APPLY-9).
4. **A lock-out guard that reasons about the new policy** (FS-VAL-6).
5. **Offline `explain` and semantic diff** (FS-VAL-7, FS-VAL-8).
6. **Policy tests in the document** (FS-FW-19).
7. **Dynamic facts with bounds and last-known-good**, separate from configuration (section 5.4 of the spec).
8. **HA on a single WAN address or a DHCP WAN**, guarded by a lease (FS-HA-9, FS-HA-21).
9. **A failover readiness answer**, and drills that measure it (FS-HA-29, FS-HA-33).
10. **Drift detection** against the applied generation (FS-APPLY-13).
11. **Time-limited operator overrides** in place of "temporary" rules that stay for years (FS-APPLY-14).
12. **Replace, do not repair**: a tested time from bare host to forwarding (FS-LIFE-4).

## 7. What you give up

- **A GUI for changes.** Occasional administrators will miss it. The setup wizard, the import tool and the convenience commands lower the step, but the document is the interface.
- **The plugin catalogue.** Anything outside routing, filtering and the core network services runs on another machine.
- **Appliance packaging.** This is a package on a general Linux distribution, so you own the base system's updates.
- **Per-segment failover.** A fault on one segment moves the whole node's role.
- **BSD's pf semantics.** Rule order and matching follow the zone model here; imported rule sets need review, and the import report says where.

## 8. Suggested build order

| Stage | Content | Exit test |
|---|---|---|
| 1 | Document, schema, validation, model, deterministic rendering, goldens | Same input gives the same bytes; native checkers pass |
| 2 | Plan, apply, generations, rollback, confirmed apply, hold ruleset | Second apply is empty; lock-out test recovers by itself |
| 3 | Standalone router: interfaces, firewall, NAT, DHCP, DNS, NTP, one WAN | Replaces a single OPNsense box at a small site |
| 4 | Pair with three addresses per segment: heartbeat, role, state replication, cluster apply, readiness | Power-loss test meets the targets |
| 5 | Facts, multi-WAN, IPv6 with prefix delegation in a pair | Line failover and prefix renewal without an operator |
| 6 | Lease, witness, floating-only and floating-DHCP WAN | Partition tests never show two active nodes |
| 7 | WireGuard, explain, policy tests, drift detection, metrics and alerts | Operators stop logging in to look |
| 8 | Extensions by demand: IPsec, shaping, dynamic sets, dynamic routing, import, pull mode | |

## 9. Questions to put to reviewers

1. Is one cluster-level role right, or do some sites need per-segment roles (for example a node that should stay active for LAN-to-LAN routing while its WAN is down)?
2. Is the lease worth its complexity when every segment has three addresses, or only for shared-MAC and single-lease WANs?
3. Should a generation mismatch block promotion at sites that value policy correctness over availability?
4. Where is the line for facts? Is a hostname-based set acceptable in a security policy at all, given that DNS decides its content?
5. Should tightening a policy remove existing flows by default?
6. Is YAML with a schema enough, or does fleet use (twenty sites, one base policy) need composition in the language itself?
7. Delegation or built-in for address takeover and state replication, given that role transitions need strict ordering across them?
8. Which absent feature would stop a migration: the GUI, captive portal, inline IPS, OpenVPN?
9. Does the read-only assistant endpoint (FS-API-7) need write proposals, or is read and explain enough?
10. What is the smallest witness that people will actually deploy: a container, a cloud function, a third firewall at another site?
