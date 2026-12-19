---
id: Q-RT-3
title: "Multi-WAN (gateways, gateway groups, policy routing) and where it is tested"
status: decided
raised: 2026-12-18
decided: 2026-12-18
decider: owner
blocks: []
spec: [docs/spec/routing.md, docs/spec/firewall.md, docs/spec/network.md, docs/spec/ha.md]
related: [Q-FW-21]
superseded_by:
kind:
---

# Q-RT-3: Multi-WAN (gateways, gateway groups, policy routing) and where it is tested

Decision: Proceed: multi-WAN single-node first, proved on the KVM bed with two WANs, then one rig-sa block before field use.

## Question

Owner (2026-12-18), verbatim: "We have never developed multi-wan.  I am very open to it, but I lack a test bed." dmzd has one WAN (or routes
from BIRD). *Sense has gateways with health checks, gateway groups (failover and load balancing by tier) and rules that pick a gateway
(Q-FW-21's `gateway:`). What is built, and where is it proved before a field unit uses it?

## Context

The shape, if built: `wan` becomes a list (`wan0`, `wan1`, ...) each with its gateway and a monitor address; a `gateways` group gives tiers;
the kernel side is one routing table per WAN, an fwmark per rule with `gateway:`, masquerade per egress interface, and conntrack marks so a
reply leaves the way the flow came in. The health check runs in dmzd (in-process, no started tools: the latency direction of Q-HA-43) and moves
the default route between tiers. Under HA every WAN is either shared or per node, which multiplies the cases; the first build would be
single-node.

## Options for the test bed

- A. **The local KVM bed** (tests/vm): add a second qemu user-network WAN (a second `-netdev user` with its own subnet). The bed already talks
  QMP (tests/vm/vm.py `qmp`), so `set_link wan1 off` cuts a WAN without root; scenarios: failover, failback, a rule pinned to one WAN, replies
  on the WAN they came in on. Cost: small; proves the logic, not real ISP behaviour.
- B. **rig-sa**: sa-isp is already a fake ISP; a second ISP network on it (a second VLAN or namespace with its own gateway) gives a real
  two-WAN node. Cost: rig network change, documented in docs/ci/RIG-NETWORK.md.
- C. A new dedicated rig. Cost: hardware.

## Recommendation

A first, for every scenario; then B for one rig block before any field use. Single-node first; HA multi-WAN as its own later decision.

## Decision

Owner (2026-12-18), verbatim: "you can proceed with multi-wan.  dmzctl ifconfig set is fine as you reocmmend. Takeover will migrate us to systemd-networkd, which is a suitable step, and if they are running network manager, they can cofnigure the machine prior to operations already."

The recommendation stands: single-node multi-WAN (WAN list, gateways with in-process health checks, gateway groups by tier, policy routing by Q-FW-21 rules) built and proved on tests/vm with a second WAN cut over QMP, then a rig-sa block with a second ISP network on sa-isp. HA multi-WAN is a later decision.

## Actions

- [x] Owner chose (2026-12-18): proceed, as recommended.
- [x] Spec: docs/spec/multiwan.md (R-MWAN-1 to 9, planned), 2026-12-18.
- [ ] Build: config and validation, networkd and sysctl, nftables, the selector, status and alerts, the bed scenarios, a rig-sa block. (2026-12-19: all built and proved on the local bed, V30; the rig-sa block remains.)
