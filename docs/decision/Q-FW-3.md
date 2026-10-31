---
id: Q-FW-3
title: "HA port forwards match only some WAN VIPs"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/04-firewall.md R-NAT-2]
related: []
superseded_by:
---

# Q-FW-3: HA port forwards match only some WAN VIPs

## Question

With HA, a port forward without `wan_ip` matches only the `ha.vip.secondary` addresses inside the WAN's primary network (firewall.py:429). Should it match every WAN-side VIP?

## Context

A port forward without `wan_ip` matches a set of destination addresses (R-NAT-2): the node's WAN address, its `wan.secondary` addresses, `ha.vip.wan`, and those `ha.vip.secondary` addresses that are in the WAN's **primary** network.

The case it misses: an ISP gives a second public subnet (for example a routed /29) on the WAN. With HA, validation requires a shared address in that subnet (`ha.vip.secondary`), and accepts a forward pinned to it with `wan_ip:`. But a forward **without** `wan_ip` does not answer on that VIP, because the VIP is outside the primary network. Traffic to it from the internet reaches the box and is dropped, not forwarded.

The filter does have a purpose: `ha.vip.secondary` may also hold LAN-side shared addresses, and those must not be port-forward targets from the WAN. The filter excludes them, but it also excludes WAN VIPs in the extra WAN subnets.

A side issue: the set includes each node's own WAN address, which is only on that node; a forward to it does not survive a failover. That is probably intended (each node is reachable for itself) but should be stated.

## Options

- Match every WAN-side VIP: `ha.vip.wan` and each `ha.vip.secondary` in any WAN network (primary or `wan.secondary`); never the LAN-side ones.
- Keep it, and document that forwards on an extra WAN subnet need `wan_ip:`.

## Recommendation

The first option. No existing golden has a VIP in an extra WAN subnet, so it should change no golden; a new test pins it.

## Decision

Owner, first answer (2026-10-27), verbatim: "I need more clarification"

Owner (2026-10-27), verbatim: "recommendation ok"

A port forward without `wan_ip` matches every WAN-side shared address: `ha.vip.wan` and each `ha.vip.secondary` in any WAN network (primary or `wan.secondary`), never a LAN-side one. The node's own WAN address stays in the set; the spec states that a forward to it does not survive a failover.

## Actions

- [ ] Formula fix (firewall.py:429) with a new example or test that has a VIP in an extra WAN subnet
- [ ] Spec 04: R-NAT-2 and the deviation
