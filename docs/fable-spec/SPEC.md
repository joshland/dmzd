# A declarative HA firewall for Linux: specification (fresh take)

Status: an independent draft, written without reference to the rest of this repository, for comparison against the project's own spec. Nothing here is binding.
Requirement ids use the prefix `FS-` so that they cannot collide with the project's `R-` ids.

Companion: [FEATURE-GUIDE.md](FEATURE-GUIDE.md) explains the same system from the operator's side, with examples and an OPNsense/pfSense parity matrix.

## 1. Purpose

A highly available firewall and router for Linux that covers what people run OPNsense and pfSense for, built around two properties those products lack:

- **Idempotence.** The whole device is a function of one declarative document. Applying the same document twice changes nothing the second time.
- **Automation.** Every operation is a command with machine-readable input and output. Nothing can be done only through a GUI, and nothing is stored only in runtime state.

The system is one daemon (`dmzd`) and one CLI (`dmzctl`). The daemon does not forward packets and does not reimplement protocols. It turns the document into configuration for the kernel and for established daemons, applies it safely, and runs the HA role.

### 1.1 Conventions

- MUST, SHOULD and MAY are used as in RFC 2119.
- Each requirement has a tier:
  - **[core]**: without it the product does not replace an OPNsense/pfSense pair.
  - **[ext]**: expected by a large part of the users; build after core.
  - **[later]**: worthwhile, not needed for a first release.
- "Active" and "standby" are the two HA roles. "Node" is one machine. "Cluster" is one or two nodes that share one document.

### 1.2 Non-goals

- A configuration GUI. A read-only status page is allowed (FS-OBS-9); editing is by document only.
- Active/active forwarding. Two nodes, one forwards.
- A plugin ecosystem, web proxy, content filtering, captive portal, mail or file services.
- Inline IDS/IPS in the first release (a mirror port or NFQUEUE hook is [later]).
- BSD compatibility. Linux, nftables and systemd are assumed.

## 2. Principles

| Id | Tier | Requirement |
|---|---|---|
| FS-PRIN-1 | core | **One source of truth.** The running state of a node MUST be derivable from three inputs only: the configuration document, the secrets it refers to, and the recorded dynamic facts (section 5.4). No setting exists only in runtime state. |
| FS-PRIN-2 | core | **Pure rendering.** Rendering MUST be a pure function of those inputs: the same inputs give the same bytes on every node and every run. Rendered output contains no timestamps, no random values and no map-iteration order. |
| FS-PRIN-3 | core | **Idempotent apply.** An apply whose plan is empty MUST change nothing: no file written, no service reloaded, no netlink call that modifies state, no packet dropped. |
| FS-PRIN-4 | core | **Plan before apply.** Every change MUST be available as a plan (what will be written, reloaded, restarted, and what traffic impact is expected) before it is made. The apply executes exactly the plan that was shown. |
| FS-PRIN-5 | core | **Fail closed, fail visible.** When the daemon cannot establish the intended state, the node MUST forward less traffic, not more, and MUST say so (status, alert, exit code). |
| FS-PRIN-6 | core | **Owned state only.** The daemon MUST change only objects it owns (its nftables tables, its files, its routing tables, its interfaces as declared) and MUST leave foreign objects alone. It reports foreign objects that conflict. |
| FS-PRIN-7 | core | **No hidden behaviour.** Every rule, route and service setting that ends up on the node MUST be traceable to a line of the document or to a documented default that the tooling can display. |
| FS-PRIN-8 | core | **Delegate the data plane.** Packet forwarding, VRRP-style address takeover, DHCP, DNS, IKE and routing protocols are done by the kernel and by established daemons. The daemon renders, supervises and checks them. |
| FS-PRIN-9 | core | **Convenience commands edit the document.** A CLI command that changes behaviour (add a VPN peer, add a port forward) MUST do it by changing the document and going through plan and apply. There is no "runtime only" change, with the single exception of explicit, time-limited operator overrides (FS-APPLY-14). |

## 3. Architecture

```
            document + secrets + facts
                      |
     load -> validate -> model -> render -> check -> plan -> apply -> verify -> confirm
                                                                |                 |
                                                                +---- rollback <--+
```

| Component | Role |
|---|---|
| `dmzd` | The daemon. Owns the pipeline, the generation store, the fact collectors, the HA role machine and the control API. |
| `dmzctl` | The CLI. A thin client of the control API. Also works offline for `validate`, `render`, `plan --offline` and `fw explain`. |
| Renderers | One per target (nftables, network, routing daemon, DHCP, DNS, NTP, VPN, HA, shaping). Each maps the typed model to artifacts. |
| Appliers | One per target. Each knows how to install an artifact and what the cheapest safe action is (no-op, reload, restart, netlink operation). |
| Generation store | Immutable, numbered generations: normalised model, artifacts, plan, result, author. |
| Fact collectors | Gather dynamic facts (WAN lease, delegated prefix, resolved names, feed contents, gateway health). |
| HA agent | Part of `dmzd`. Heartbeat, election, lease, role transitions, state-sync supervision. |
| Witness | Optional small process on a third machine. Gives the tie-breaking vote. Holds no configuration. |

Suggested delegation (a design choice, see section 20): nftables for filtering and NAT; kernel netlink or systemd-networkd for links and addresses; conntrackd for state sync; Kea for DHCP; Unbound for DNS; chrony for NTP; BIRD for dynamic routing; kernel WireGuard; strongSwan for IPsec; `tc` with CAKE for shaping.

## 4. Configuration model

| Id | Tier | Requirement |
|---|---|---|
| FS-CFG-1 | core | The configuration is one logical document in YAML, described by a published JSON Schema. It MAY be split into files with an explicit include list; includes are resolved before validation and the result is one document. |
| FS-CFG-2 | core | The document carries a `schema` version. The daemon MUST refuse a document whose version it does not know, and MUST provide `dmzctl config migrate` to move a document from each older version to the current one, deterministically. |
| FS-CFG-3 | core | Unknown keys are errors. There are no silently ignored settings. |
| FS-CFG-4 | core | **One document for the cluster.** Both nodes take the same document. Per-node values (node addresses, device names, priority) are keyed by node name inside it. A node finds its own name in a local identity file, not in the document. |
| FS-CFG-5 | core | Named objects are first class: zones, interfaces, address sets, service sets, gateways, gateway groups, schedules. Rules refer to objects by name. A reference to a missing object is an error; an object that nothing refers to is a warning. |
| FS-CFG-6 | core | Secrets never appear in the document. The document refers to them by name (`secret: wg-site-b`); values live in root-only files outside it, or come from a secret provider. A document is safe to keep in a public repository. |
| FS-CFG-7 | core | Defaults are explicit in the normalised model. `dmzctl config show --normalised` prints the document with every default filled in, and that output is itself a valid document that renders to the same bytes. |
| FS-CFG-8 | core | Device binding is by stable property (MAC address, PCI path or explicit kernel name), per node, so that the same document works on two machines with different NIC names and so that a restore on new hardware needs a change in one place. |
| FS-CFG-9 | ext | Variables and simple templating (`for_each` over a list of VLANs) MAY be offered, evaluated at load time, with the expanded document visible through `config show`. No general-purpose programming language in the document. |
| FS-CFG-10 | ext | The document MAY contain `tests:` (section 8.3): assertions about traffic that are evaluated on every validation. |
| FS-CFG-11 | ext | Free-text `description` on every object, carried into rendered comments, logs and explain output. |

Illustrative shape (not normative):

```yaml
schema: 1
cluster:
  name: edge
  nodes:
    a: {id: 1, priority: 150}
    b: {id: 2, priority: 100}
  heartbeat: [sync, lan]
zones:
  wan:   {}
  lan:   {}
  guest: {}
interfaces:
  wan:
    zone: wan
    device: {a: {mac: "52:54:00:aa:00:01"}, b: {mac: "52:54:00:bb:00:01"}}
    address: {floating: dhcp, shared_mac: "02:00:5e:10:00:01"}
  lan:
    zone: lan
    device: {a: enp2s0, b: enp2s0}
    address: {floating: 10.0.0.1/24, a: 10.0.0.2/24, b: 10.0.0.3/24}
  sync:
    zone: sync
    device: {a: enp3s0, b: enp3s0}
    address: {a: 10.255.0.1/30, b: 10.255.0.2/30}
policies:
  - {from: lan,   to: wan, action: accept}
  - {from: guest, to: wan, rules: [{service: [dns, http, https], action: accept}]}
nat:
  outbound: [{from: [lan, guest], via: wan}]
  forwards: [{on: wan, service: https, to: 10.0.0.20, allow: true}]
tests:
  - {from: guest, to: 10.0.0.20, service: ssh, expect: drop}
```

## 5. Validation, facts and errors

### 5.1 Validation

| Id | Tier | Requirement |
|---|---|---|
| FS-VAL-1 | core | Validation runs in layers: schema, references, semantics (overlapping subnets, duplicate addresses, impossible combinations), cross-area consistency (a DHCP pool inside its interface subnet, a NAT target reachable by a route), and HA consistency (section 12). |
| FS-VAL-2 | core | Validation reports **all** errors in one run, not the first. Each error has a stable code, the path into the document, and one sentence that says what to change. Output order is deterministic. |
| FS-VAL-3 | core | Errors stop the pipeline. Warnings do not, but are shown in the plan and can be made errors with `--strict`. |
| FS-VAL-4 | core | Validation needs no root, no network and no running daemon, so that it can run in CI on any machine. |
| FS-VAL-5 | core | After rendering, every artifact that has a native checker MUST pass it before apply (`nft -c`, the DHCP, DNS, routing and VRRP daemons' own config tests). A checker failure is a daemon bug or an unsupported host version; it is reported as such, with the artifact. |
| FS-VAL-6 | core | **Management reachability.** Validation MUST refuse a document that would cut the declared management access (the management sources, to the management services, on the management interface) unless the operator passes an explicit override. |

### 5.2 Error format

`<code> <path>: <message>` in text, and an array of `{code, path, severity, message, hint}` in JSON. Codes are permanent once released.

### 5.3 Offline evaluation

| Id | Tier | Requirement |
|---|---|---|
| FS-VAL-7 | core | `dmzctl fw explain --from <addr> --to <addr> --proto <p> --port <n> [--in <iface>]` MUST evaluate the model (not the live kernel) and print the verdict, the NAT translations, the route chosen and the rule that decided, with its location in the document. |
| FS-VAL-8 | ext | The same evaluator MUST be able to compare two documents and list the traffic classes whose verdict changed ("semantic diff"), so that a review reads "guest can now reach 10.0.0.20:22" and not a text diff of rules. |

### 5.4 Dynamic facts

Some inputs change without a document change: the WAN DHCP lease, a delegated IPv6 prefix, the addresses behind a hostname, a blocklist feed, the health of a gateway.

| Id | Tier | Requirement |
|---|---|---|
| FS-FACT-1 | core | Dynamic inputs are **facts**: typed, named, recorded with time and source. Rendering takes (document, secrets, facts). Facts are never written back into the document. |
| FS-FACT-2 | core | The document declares where each fact may have an effect (a set's elements, an address on an interface, a route's next hop). A fact change MUST NOT alter anything outside its declared effect; in particular it never changes chain structure or service topology. |
| FS-FACT-3 | core | A fact change goes through the same plan and apply path as a document change, marked as automatic, and is logged with the old and new value. |
| FS-FACT-4 | core | A collector failure keeps the last known good value and raises an alert. It MUST NOT empty a set, remove an address or withdraw a route by itself. Each fact has a maximum age after which a declared fallback applies. |
| FS-FACT-5 | core | Facts have bounds (maximum set size, permitted prefix lengths, permitted address families). A fact outside its bounds is rejected and alerted. |
| FS-FACT-6 | core | Facts are persisted, so that a reboot or a promotion can render the full configuration before the collectors have run. |

## 6. Plan and apply

| Id | Tier | Requirement |
|---|---|---|
| FS-APPLY-1 | core | A plan lists actions in execution order. Each action names its target, its kind (write, reload, restart, kernel operation), and its **impact class**: `none`, `control-plane` (a daemon reloads, no packet affected), `flows` (some existing flows may break), `role` (the node may change HA role). |
| FS-APPLY-2 | core | The plan is available as text and as JSON. `dmzctl plan` exits 0 when the plan is empty and 2 when it is not, so that automation can detect drift and pending change. |
| FS-APPLY-3 | core | The applier MUST choose the cheapest action that reaches the target state: no action when bytes are equal, an in-place update where the target supports it (set elements, a DHCP reservation through the control channel), a reload before a restart. |
| FS-APPLY-4 | core | The packet filter is replaced in one kernel transaction. At no instant is there a partial ruleset or an empty one. Existing connection-tracking entries survive a ruleset replacement. |
| FS-APPLY-5 | core | Contents that live in the kernel and not in the document (dynamic set elements, meters, counters where requested) MUST survive a ruleset replacement, either by restoring them in the same transaction or by keeping them in objects that the transaction does not touch. |
| FS-APPLY-6 | core | Actions are ordered so that the node never passes through a state that is more permissive than both the old and the new state, and so that a dependency is in place before its user (address before the service that binds it, set before the rule that uses it). |
| FS-APPLY-7 | core | Each apply creates a **generation**: number, digest of the normalised model, digest of each artifact, the plan, the result, the author and the time. Generations are immutable. The store keeps a configurable number of them. |
| FS-APPLY-8 | core | **Rollback is an apply.** Rolling back to generation N runs the normal pipeline with generation N's inputs. There is no separate undo code path. |
| FS-APPLY-9 | core | **Confirmed apply.** `dmzctl apply --confirm <duration>` applies and then waits. Unless `dmzctl confirm` arrives within the duration, the daemon rolls back to the previous generation by itself. Remote applies SHOULD use this by default. |
| FS-APPLY-10 | core | After the actions, the daemon runs post-conditions: each managed service is active, the ruleset in the kernel has the expected digest, declared probes succeed, the management path answers. A failed post-condition triggers rollback (or, with `--no-rollback`, leaves the state and reports). |
| FS-APPLY-11 | core | A failed action stops the apply. The daemon then rolls back the actions already made. If the rollback also fails, the node enters the **hold** state (FS-FW-14) and alerts. |
| FS-APPLY-12 | core | One apply at a time. A second request waits or fails with a clear message, by the caller's choice. The API accepts an expected current generation, and refuses when it has moved (optimistic locking for automation). |
| FS-APPLY-13 | core | **Drift detection.** The daemon periodically compares owned live state (ruleset digest, addresses, routes, sysctls, managed files, service state) with the current generation. Drift is alerted with a diff. Policy per target: `report` (default) or `reconverge`. |
| FS-APPLY-14 | ext | **Operator overrides.** A small set of runtime overrides is allowed (block an address now, disable a rule now), each with a mandatory expiry, visible in status, logged, synchronised to the peer, and never surviving past the expiry. |
| FS-APPLY-15 | ext | **Pull mode.** The daemon MAY fetch the document from a Git repository or URL on an interval, verify a signature against configured keys, and apply it with a confirmed apply whose confirmation is an automated health check. |
| FS-APPLY-16 | ext | When a change tightens policy, the plan SHOULD state how many tracked flows the new policy would not have admitted, and the operator chooses per apply whether those flows are removed or left to end by themselves. |
| FS-APPLY-17 | core | At boot the node applies its current generation from the store with the persisted facts, without needing the network, the peer or the source repository. |

## 7. Interfaces and addressing

| Id | Tier | Requirement |
|---|---|---|
| FS-NET-1 | core | Ethernet, VLAN (802.1Q), bond (LACP, active-backup) and bridge interfaces, with MTU, and any nesting that the kernel permits. |
| FS-NET-2 | core | Static IPv4 and IPv6 addresses; DHCPv4 client; SLAAC and DHCPv6 client with prefix delegation; PPPoE [ext]. |
| FS-NET-3 | core | Each interface belongs to exactly one zone. An interface that is not in the document is not touched and its traffic is dropped by the default policy. |
| FS-NET-4 | core | In a cluster an interface has **floating** addresses (present only on the active node) and optional **node** addresses (always present, one per node). Section 12 defines takeover. |
| FS-NET-5 | core | Delegated IPv6 prefixes are split into per-interface /64s by a declared rule (interface id to subnet id), stable across renewals and identical on both nodes. |
| FS-NET-6 | core | Sysctls that the model implies (forwarding, reverse-path settings, RA acceptance on WAN, conntrack sizing) are rendered and owned; others are untouched. |
| FS-NET-7 | ext | QinQ, VXLAN and GRE interfaces; MAC override per interface; link-speed and offload settings. |
| FS-NET-8 | later | VRFs, for a management plane isolated from the data plane. |

## 8. Firewall

### 8.1 Model

| Id | Tier | Requirement |
|---|---|---|
| FS-FW-1 | core | The model is zone based. A **policy** is an ordered rule list for one (source zone, destination zone) pair. A pair without a policy drops. Traffic to the node itself is the destination zone `self`; traffic from the node is the source zone `self`. |
| FS-FW-2 | core | A rule matches on source, destination (addresses, sets, negation), protocol, ports or service sets, ICMP types, interface within the zone, connection state, schedule and DSCP. Actions: `accept`, `drop`, `reject`, with optional `log`, `count`, rate limit, connection limit and mark. |
| FS-FW-3 | core | Filtering is stateful. Established and related traffic is accepted early; invalid traffic is dropped. Connection-tracking helpers are off unless a rule asks for one by name. |
| FS-FW-4 | core | One rule set covers IPv4 and IPv6. A rule that names only objects of one family applies to that family; a rule that names none applies to both. |
| FS-FW-5 | core | Every rule has a stable id derived from its name, or from its position and content when unnamed. The id appears in log lines, counters and `explain` output. |
| FS-FW-6 | core | Rules are rendered in document order within a policy. Dispatch to a policy is by verdict map on (input interface, output interface), so that the cost does not grow with the number of zones. |
| FS-FW-7 | core | Address sets hold addresses, prefixes and ranges of both families, and may include other sets. Service sets hold protocol and port combinations. Both are rendered as kernel sets, not as expanded rules. |
| FS-FW-8 | core | Source-address validation per zone (reverse-path check against the routing table), on by default, with per-zone opt-out for asymmetric designs. |
| FS-FW-9 | core | The ICMPv6 types that IPv6 needs to work (RFC 4890) are accepted by a visible, documented default policy. ICMPv4 errors related to tracked flows are accepted. |
| FS-FW-10 | core | Bogon and private-source filtering on zones marked `internet: true`, as a visible default that can be turned off per zone. |
| FS-FW-11 | core | Logging goes through a kernel log group to the daemon, which emits one structured record per packet logged (rule id, zones, 5-tuple, action), rate limited per rule. |
| FS-FW-12 | core | Rule and policy counters are readable through the API, keyed by rule id, and survive applies that do not change the rule. |
| FS-FW-13 | core | Schedules (time of day, day of week) are rendered as kernel time matches. No timer-driven reload is used for them. |
| FS-FW-14 | core | **Hold ruleset.** A minimal ruleset (management access from the management sources, HA heartbeat, state sync, loopback, established flows; nothing forwarded) is loaded before any interface comes up at boot, and is the state the node falls back to when an apply and its rollback both fail. |
| FS-FW-15 | ext | Dynamic sets: FQDN sets (resolved by the daemon, as facts), feed sets (URL lists, as facts, with size bound and last-known-good), GeoIP sets, and auto-ban sets populated by rate-limit rules with a timeout. |
| FS-FW-16 | ext | Flow offload (kernel flowtable) per policy, off by default, with validation that the offloaded policy does not need features that offload bypasses. |
| FS-FW-17 | ext | Per-source and per-destination connection limits and new-connection rates, with the option to add offenders to an auto-ban set. |
| FS-FW-18 | later | Layer-2 filtering on bridges; NFQUEUE hand-off to an inspection engine; a mirror port for passive IDS. |

### 8.2 Defaults that are visible

There are no implicit rules. The defaults (state handling, ICMPv6, anti-spoofing, bogons, management access, HA traffic) are a named `baseline` that `dmzctl fw show --baseline` prints and `fw explain` cites. Each baseline item can be switched off by name.

### 8.3 Policy tests

| Id | Tier | Requirement |
|---|---|---|
| FS-FW-19 | ext | The document may carry tests: `{from, to, service, expect: accept\|drop\|reject, via?, nat_to?}`. They are evaluated by the offline evaluator on every validation. A failing test is a validation error. |
| FS-FW-20 | ext | `dmzctl fw probe` MAY replay the same tests against the live node with real packets from a namespace, to prove that the kernel agrees with the model. |

## 9. NAT

| Id | Tier | Requirement |
|---|---|---|
| FS-NAT-1 | core | Outbound NAT is declared per (source zones, egress interface). The translation address is the interface's floating address when it is static, and masquerade when it is dynamic. |
| FS-NAT-2 | core | In a cluster, outbound NAT MUST translate to a floating address, never to a node address. Validation enforces it, because flows translated to a node address cannot survive a failover. |
| FS-NAT-3 | core | A port forward is one object: listen interface or address, service, target, optional source restriction. With `allow: true` it also produces the matching filter rule, visible in `fw show`; without it, the forward needs an explicit rule. |
| FS-NAT-4 | core | 1:1 NAT (one address or one prefix), in both directions. |
| FS-NAT-5 | core | Hairpin (reflection) for a port forward is produced on request, per forward, for the zones named. |
| FS-NAT-6 | core | No IPv6 NAT by default. NPTv6 (prefix translation) is available for multi-WAN IPv6 [ext]. |
| FS-NAT-7 | ext | Exemptions (no NAT for traffic into a VPN), static source port, and port ranges with offset mapping. |
| FS-NAT-8 | later | NAT64 with DNS64; PCP/NAT-PMP/UPnP port mapping, off by default, limited to named zones and port ranges. |

## 10. Routing and multi-WAN

| Id | Tier | Requirement |
|---|---|---|
| FS-RT-1 | core | Static routes for both families, with metric and optional table. |
| FS-RT-2 | core | **Gateways** are objects with health probes (ICMP, TCP or HTTP to one or more targets through that gateway), thresholds for loss and latency, and hysteresis (N failures down, M successes up). Gateway health is a fact. |
| FS-RT-3 | core | **Gateway groups** give failover (tiers) and load sharing (weights within a tier). A policy or rule may select a group. Flows stay on the gateway they started on until it fails. |
| FS-RT-4 | core | Policy routing by source zone, source set, destination set or mark. The daemon owns a declared range of routing tables and rule priorities and touches no others. |
| FS-RT-5 | core | When a gateway fails, flows bound to it are removed from connection tracking so that they re-establish through the new gateway instead of timing out. |
| FS-RT-6 | ext | Dynamic routing (BGP, OSPF, BFD) through a routing daemon, rendered from the model. In a cluster, only the active node announces, or the standby announces with a worse preference, by declared choice. |
| FS-RT-7 | ext | ECMP routes; route leaking between tables. |

## 11. Network services

| Id | Tier | Requirement |
|---|---|---|
| FS-SVC-1 | core | **DHCPv4** per interface: pools, reservations (by MAC or client id), options, lease times, and deny-unknown-clients. |
| FS-SVC-2 | core | **Router advertisements** per interface: SLAAC by default, RDNSS and DNSSL, managed and other flags, prefix lifetimes derived from the delegated prefix's lifetimes. |
| FS-SVC-3 | ext | **DHCPv6** stateful addressing and prefix delegation to downstream routers. |
| FS-SVC-4 | core | **DNS resolver**: recursive with DNSSEC validation, or forwarding (plain or DNS over TLS); listening only on named zones; access control by zone. |
| FS-SVC-5 | core | Local names: static host records, names from DHCP reservations, and optionally names from dynamic leases; a local domain per interface or globally. |
| FS-SVC-6 | ext | Split-horizon overrides, conditional forwarding per domain, DNS blocklists as feed facts, and forced redirection of outbound DNS to the resolver for named zones. |
| FS-SVC-7 | core | **NTP** server for named zones, with declared upstream sources. |
| FS-SVC-8 | ext | Dynamic DNS client, triggered by the WAN address fact, running on the active node only. |
| FS-SVC-9 | ext | DHCP relay; mDNS and SSDP reflection between named zones; LLDP. |
| FS-SVC-10 | core | Each service is reachable only from the zones the document names. Enabling a service produces its `self` filter rules visibly (same principle as FS-NAT-3). |
| FS-SVC-11 | core | Lease databases and other service state that must survive a reboot are kept in a declared state directory, included in backups by option, and replicated to the peer (FS-HA-17). |

## 12. High availability

### 12.1 Model

One cluster-level role, not one election per network segment. A node is `active` or `standby` for everything at once. Floating addresses, active-only services and announcements follow the role.

| Id | Tier | Requirement |
|---|---|---|
| FS-HA-1 | core | Topologies: `standalone` (one node, no HA code path active), and `pair` (two nodes, one active). The same document shape serves both; a standalone is a pair with one node. |
| FS-HA-2 | core | Role states: `init`, `standby`, `active`, `fault` (own health failed; cannot become active), `maintenance` (operator asked; will not become active). A node always starts in `init` under the hold ruleset and moves to `standby` first. |
| FS-HA-3 | core | **Atomic role.** All floating addresses and active-only services move together. There is no state in which a node is active on one segment and standby on another. |
| FS-HA-4 | core | **Heartbeat** runs over every interface named in `cluster.heartbeat`, authenticated with a shared secret, unicast between node addresses. Validation warns when only one path is named and errors when none is. |
| FS-HA-5 | core | **Health** is a set of tracked conditions per node: link state of named interfaces, gateway health, liveness of critical services, liveness of the daemon, and optional operator scripts. A failed critical condition puts the node in `fault`. |
| FS-HA-6 | core | Election: the active node stays active while healthy. A standby is promoted when the active reports `fault` or `maintenance`, or when the active is silent on all heartbeat paths for the failure time. Ties are broken by priority, then by lower node id. |
| FS-HA-7 | core | **No preemption by default.** A recovered node becomes standby. Preemption is an option, with a minimum healthy time before it acts. |
| FS-HA-8 | core | **Flap damping.** After a role change, further automatic role changes are held for a declared time unless the active node hard-fails. |

### 12.2 Addresses and takeover

| Id | Tier | Requirement |
|---|---|---|
| FS-HA-9 | core | Per interface, a cluster supports: floating address with node addresses (three addresses in the subnet); floating address only (one address in the subnet; the standby has none there); and floating DHCP client (one lease, held by the active node). |
| FS-HA-10 | core | A floating address MAY carry a shared virtual MAC so that neighbours keep their ARP and ND entries across a failover. A floating DHCP client requires one, so that the upstream sees a single client. |
| FS-HA-11 | core | On promotion the node adds the floating addresses, sends gratuitous ARP and unsolicited neighbour advertisements (repeated a declared number of times), and then starts the active-only services in dependency order. On demotion it reverses the order and removes the addresses first. |
| FS-HA-12 | core | For IPv6, each LAN-side interface has a floating link-local address. Router advertisements are sent only by the active node, from that address, so that clients keep one default router across a failover. |
| FS-HA-13 | core | The prefix-delegation client runs on the active node only, with a DUID shared by both nodes, so that the upstream delegates the same prefix after a failover. The delegated prefix is a persisted, replicated fact. |
| FS-HA-14 | core | Where the standby has no address of its own on the WAN (floating-only or floating DHCP), it MUST still be manageable through its node addresses, and SHOULD get outbound reachability for updates and time through the active node over the sync link. |

### 12.3 State replication

| Id | Tier | Requirement |
|---|---|---|
| FS-HA-15 | core | Connection-tracking state, including NAT mappings, is replicated from active to standby continuously over a named sync interface. On promotion the standby installs the replicated state before it takes the floating addresses. |
| FS-HA-16 | core | The sync interface is its own zone. The baseline admits only heartbeat, state sync and replication traffic between the two node addresses on it. |
| FS-HA-17 | core | DHCP leases are replicated so that the promoted node does not hand out an address that is in use. |
| FS-HA-18 | core | Facts (FS-FACT-6), dynamic set contents (auto-ban, feed and FQDN sets) and operator overrides are replicated, so that the promoted node filters as the demoted one did. |
| FS-HA-19 | core | What is **not** replicated is stated: DNS cache, IKE and IPsec security associations (they are renegotiated), routing-protocol sessions. |
| FS-HA-20 | core | Status shows replication lag (entries and seconds) per replicated kind. Lag above a threshold is an alert, and is part of failover readiness (FS-HA-29). |

### 12.4 Split brain

| Id | Tier | Requirement |
|---|---|---|
| FS-HA-21 | core | The active role is held under a **lease**: a time-limited grant that the active node renews with its peer or, when the peer is unreachable, with the witness. A node that cannot renew MUST leave the active role before the lease expires. A standby promotes itself only after the lease it last saw has expired, plus a margin for clock rate error. |
| FS-HA-22 | core | Without a witness, a node that loses its peer on all heartbeat paths cannot tell a dead peer from a partition. The document chooses the behaviour: `prefer-availability` (promote; accept the risk of two active nodes) or `prefer-safety` (promote only if a declared external check, such as upstream reachability, also holds). Interfaces with a floating DHCP client or floating-only addressing SHOULD use a witness. |
| FS-HA-23 | core | When two active nodes see each other, the loser (lower priority, then higher node id) demotes at once, removes its floating addresses, and the winner repeats its address announcements. The event is alerted with both nodes' histories. |
| FS-HA-24 | ext | The witness is a small stateless-on-disk service reachable from both nodes by a path that does not depend on the pair itself. It grants at most one lease per cluster at a time and holds no configuration and no secrets beyond its own key. |

### 12.5 Configuration in a pair

| Id | Tier | Requirement |
|---|---|---|
| FS-HA-25 | core | There is no primary that pushes configuration to a secondary. Each node renders from the same document. The heartbeat carries the generation digest; a mismatch is shown in status and alerted after a grace time. |
| FS-HA-26 | core | `dmzctl cluster apply` validates on both nodes, applies to the standby, checks its post-conditions, then applies to the active, as one confirmed apply. If either node fails, both return to the previous generation. |
| FS-HA-27 | core | A digest mismatch does not block promotion (availability first), but the promoted node's status and alerts say that it runs a different generation. |
| FS-HA-28 | core | The heartbeat and replication protocols are versioned. Nodes one release apart MUST interoperate, so that a pair can be upgraded one node at a time without a window with no standby. |

### 12.6 Operations

| Id | Tier | Requirement |
|---|---|---|
| FS-HA-29 | core | **Failover readiness.** `dmzctl ha status` answers "would a failover work now?" with reasons: peer seen on each path, digests equal, replication lag, standby health, standby services ready, lease state, time since last role change. |
| FS-HA-30 | core | `dmzctl ha switch` hands over gracefully: the standby confirms readiness, the active stops accepting new state, replication drains, roles change. Target: no established flow lost. |
| FS-HA-31 | core | `dmzctl ha maintenance on\|off` takes a node out of election without stopping it. |
| FS-HA-32 | core | Every role change is an event with a cause (which condition, which path, which operator), kept in a role history that both nodes can show. |
| FS-HA-33 | ext | A scheduled or on-demand **failover drill** that switches roles, measures loss with probes, switches back, and records the result. |

### 12.7 Targets

| Case | Target |
|---|---|
| Planned switch | No established TCP flow lost; at most 1 second of packet loss. |
| Active node loses power | Forwarding resumes within 3 seconds at default timers; established TCP flows older than the replication interval continue. |
| Active node loses one tracked link | As above. |
| Sub-second detection | Available by configuration (shorter heartbeat interval), with the trade-off documented. |

## 13. VPN

| Id | Tier | Requirement |
|---|---|---|
| FS-VPN-1 | core | **WireGuard** interfaces as zone members: site-to-site and remote-access peers, allowed addresses, keepalive, optional pre-shared keys. Private keys are secrets. |
| FS-VPN-2 | core | Peers are declared data. `dmzctl vpn peer add` edits the document (FS-PRIN-9) and can emit the peer's client configuration and QR code once, without storing the peer's private key. |
| FS-VPN-3 | core | In a pair, tunnels terminate on a floating address, both nodes hold the same keys, and only the active node has the interface up. Remote peers reconnect by their own keepalive; the expected interruption is documented. |
| FS-VPN-4 | ext | **IPsec** IKEv2, route based (a tunnel interface that joins a zone), with certificates or pre-shared keys, for interoperation with other vendors. After a failover the tunnels are re-established; they are not replicated. |
| FS-VPN-5 | ext | Routes through tunnels, policy routing into tunnels, and NAT exemption are expressed with the ordinary routing and NAT objects; a VPN interface is not a special case in the firewall model. |
| FS-VPN-6 | later | OpenVPN, for existing client fleets. A mesh or overlay client as a managed interface. |

## 14. Traffic shaping

| Id | Tier | Requirement |
|---|---|---|
| FS-QOS-1 | ext | Per-interface shaping to a declared rate with a modern fair-queueing discipline (CAKE), in both directions (ingress through an intermediate device). |
| FS-QOS-2 | ext | Per-host fairness behind NAT, and priority tins selected by DSCP. Rules can set DSCP. |
| FS-QOS-3 | later | Per-host or per-set rate limits ("limiters"); rate facts from a measured line speed. |

## 15. Observability

| Id | Tier | Requirement |
|---|---|---|
| FS-OBS-1 | core | `dmzctl status` gives one screen: role, generation and digest, peer state, readiness, gateways, services, last apply, active alerts. The same content is available as JSON. |
| FS-OBS-2 | core | Metrics in Prometheus format: per-interface, per-rule and per-policy counters, connection-tracking usage, gateway probe results, HA state and replication lag, apply durations and outcomes, fact ages. |
| FS-OBS-3 | core | Logs are structured (JSON to the journal) with stable event names. Firewall packet logs are a separate stream (FS-FW-11). |
| FS-OBS-4 | core | **Alerts** have catalogue ids, a severity, a plain-language description and a suggested action. Sinks: journal always; webhook, email and push services by configuration. Alerts are deduplicated and carry a resolved event. |
| FS-OBS-5 | core | `dmzctl doctor` checks the host against what the product needs (kernel features, tool versions, clock synchronisation, conflicting software, file permissions) and the running node against its generation, and prints findings with fixes. |
| FS-OBS-6 | core | An **audit log** records every apply, rollback, override, role command and secret operation: who (API identity or local user), when, from where, the generation digests before and after. It is append-only and replicated to the peer. |
| FS-OBS-7 | ext | `dmzctl support bundle` collects status, generations, logs and rendered artifacts into one archive with secrets and, by option, addresses redacted. |
| FS-OBS-8 | ext | Live views: top talkers and flows from connection tracking; a packet-capture helper that takes a filter in model terms (zone, set, service). |
| FS-OBS-9 | ext | A read-only web status page and a topology diagram generated from the model. |
| FS-OBS-10 | later | Flow export (IPFIX). SNMP for sites that need it. |

## 16. Security

| Id | Tier | Requirement |
|---|---|---|
| FS-SEC-1 | core | The control API listens on a Unix socket by default, with access by file permission and peer credentials. A network listener is opt-in, TLS with client certificates only, bound to named zones. |
| FS-SEC-2 | core | API identities have scopes: `read` (status, plan, explain), `operate` (HA commands, overrides, confirm), `admin` (apply, secrets). Scopes are in the document; credentials are secrets. |
| FS-SEC-3 | core | Secret values never appear in plans, diffs, logs, status, support bundles, test fixtures or API responses. A test in the product's own suite enforces it for every output path. |
| FS-SEC-4 | core | Secret files are root-owned, mode 0600, in per-kind directories, readable only by the service that needs them. The daemon checks the permissions and alerts on a deviation. |
| FS-SEC-5 | core | The daemon and the services it manages run with the least privilege that works: dedicated users where possible, capability sets instead of full root, system-call and filesystem restrictions from the service manager. |
| FS-SEC-6 | core | Management services (SSH, the API listener, the metrics endpoint) are reachable only from the management sources named in the document. None is reachable from an `internet: true` zone unless a rule says so explicitly, and validation warns when one does. |
| FS-SEC-7 | core | Heartbeat, state sync and replication between nodes are authenticated; replication of leases, facts and the audit log is also encrypted. Validation warns when connection-state sync runs unencrypted over an interface that is not a dedicated link. |
| FS-SEC-8 | ext | Documents fetched in pull mode are signature-checked. The daemon MAY also require a signature on locally applied documents. |
| FS-SEC-9 | ext | Key rotation is a documented, scripted operation for each secret kind (heartbeat secret, VPN keys, API certificates) that keeps the pair working during the rotation. |
| FS-SEC-10 | core | Releases are reproducible builds with signed packages and a published dependency list. |

## 17. API and CLI

| Id | Tier | Requirement |
|---|---|---|
| FS-API-1 | core | Everything the CLI does goes through the API; the API is versioned and documented (OpenAPI or equivalent). |
| FS-API-2 | core | Every CLI command has `--output json`. Text output is for people and may change; JSON output is a contract. |
| FS-API-3 | core | Exit codes are a contract: 0 success (or no change), 1 failure, 2 changes pending (for `plan` and drift checks), 3 validation error, 4 refused for safety (lock-out guard, generation moved). |
| FS-API-4 | core | Commands are non-interactive by default and never prompt when standard input is not a terminal. |
| FS-API-5 | core | An event stream (role changes, applies, alerts, fact changes) that a client can follow. |
| FS-API-6 | ext | First-party automation modules (Ansible, Terraform or similar) that are thin: they hand over a document and report the plan. They do not model individual rules as resources. |
| FS-API-7 | ext | A tool-protocol endpoint for AI assistants: read scope by default, redacted output, and write operations only as proposals that produce a plan for a human to apply. |

Core command set: `validate`, `render`, `plan`, `apply`, `confirm`, `rollback`, `generations`, `status`, `doctor`, `fw show|explain|counters`, `ha status|switch|maintenance`, `cluster apply|status`, `facts`, `secret set|list|rotate`, `config show|migrate|import`, `vpn peer add|remove|show`, `support bundle`.

## 18. Lifecycle

| Id | Tier | Requirement |
|---|---|---|
| FS-LIFE-1 | core | Installation is a distribution package on a supported, minimal Linux installation. The package does not change the network until a document is applied. |
| FS-LIFE-2 | core | `dmzctl bootstrap` takes a fresh host to a first applied generation: checks prerequisites, writes the identity file, generates secrets, applies with a confirmed apply. |
| FS-LIFE-3 | core | A second node joins with one command that takes the cluster document and the shared secrets over an authenticated channel. |
| FS-LIFE-4 | core | **Replace, do not repair.** Restoring a node is: install, restore the identity and secrets, apply the document. The time from bare host to forwarding is a tested number. |
| FS-LIFE-5 | core | Backup is the document (already in version control), the secrets, and by option the service state. `dmzctl backup` produces one encrypted archive; `restore` consumes it. |
| FS-LIFE-6 | core | Upgrades are rolling in a pair: standby first, switch, then the other node. An upgrade that changes rendered output shows the change as a plan before it applies. |
| FS-LIFE-7 | ext | `dmzctl config import --from opnsense\|pfsense <config.xml>` produces a document and a report that lists what was translated, what was approximated and what has no equivalent. |
| FS-LIFE-8 | ext | An interactive `dmzctl setup` that asks questions and writes a document. It produces configuration, never state. |
| FS-LIFE-9 | core | Removing the package, or `dmzctl teardown`, removes everything the daemon owns and leaves the host's other configuration as it was. |

## 19. Verification of the product itself

| Id | Tier | Requirement |
|---|---|---|
| FS-TEST-1 | core | Golden tests: a set of example documents with their expected rendered artifacts and plans, compared byte for byte. |
| FS-TEST-2 | core | Property tests: rendering is deterministic; a second apply has an empty plan; apply then rollback restores the previous artifact digests; `config show --normalised` is a fixed point. |
| FS-TEST-3 | core | Every rendered artifact in the goldens passes its native checker in CI. |
| FS-TEST-4 | core | Namespace integration tests: topologies built from network namespaces (upstream, pair, clients) that run real traffic through real kernel state on every commit. |
| FS-TEST-5 | core | The offline evaluator and the kernel agree: generated traffic cases are run through `fw explain` and through a namespace topology, and the verdicts are compared. |
| FS-TEST-6 | core | Failover tests on real or virtual machines: power loss, link loss, partition of each heartbeat path, daemon kill, service kill, each with long-lived flows and measured loss against the targets in 12.7. |
| FS-TEST-7 | ext | Soak tests (days) with periodic applies and failovers, watching memory, descriptors, connection-tracking usage and replication lag. |
| FS-TEST-8 | ext | Fuzzing of the document parser, the heartbeat parser and the import converters. |

## 20. Design choices worth debating

These are the places where a reasonable design could go the other way. Each states the choice made above and the main alternative.

1. **One cluster-level role (chosen) or per-segment elections as in CARP.** Per-segment elections detect a single dead segment by themselves but permit split roles, which stateful NAT cannot use. The cluster role needs explicit link and reachability tracking to catch the same failure.
2. **Lease with optional witness (chosen) or plain VRRP semantics.** VRRP accepts two masters during a partition. That is tolerable with three addresses per segment and harmful with a shared MAC or a single upstream lease.
3. **No configuration push between nodes (chosen) or primary-to-secondary sync.** Push is convenient for GUI users. Independent rendering from one document removes a whole class of "secondary differs" faults but requires the document to reach both nodes.
4. **Delegating to established daemons (chosen) or building in VRRP, state sync and DHCP.** Delegation gives mature protocols and independent security review. Building in gives one process to supervise, exact control of ordering during role changes, and no version drift between rendered syntax and the host's daemon.
5. **Direct netlink (leaning) or rendering files for the distribution's network manager.** Netlink gives transactional control and exact drift detection. Files are inspectable and survive a daemon crash at boot.
6. **YAML with JSON Schema (chosen) or a typed configuration language.** YAML is what automation tools already emit. A typed language gives composition and constraints but adds a toolchain to learn.
7. **Facts as a separate input (chosen) or templating the document from outside.** Facts keep the document stable and the dynamic behaviour bounded. External templating is simpler to build and moves the problem to the automation system.
8. **Policy tightening leaves existing flows (default) or removes them.** Leaving them is what operators expect from pf. Removing them is what a security review expects.
9. **Availability first on digest mismatch (chosen) or refuse promotion.** A standby with a slightly older policy is usually better than no firewall. Some sites will want the opposite.
10. **No GUI (chosen).** A read-only page costs little. An editing GUI would need to become a document editor to keep FS-PRIN-1, which is a product of its own.
