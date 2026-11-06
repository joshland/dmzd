---
id: Q-FW-10
title: "Static source-port mappings for sensitive outbound behaviour"
status: decided
raised: 2026-11-05
decided: 2026-11-05
decider: owner
blocks: []
spec: [formula:docs/spec/04-firewall.md]
related: [Q-FW-9, Q-MIG-2]
superseded_by:
---

# Q-FW-10: Static source-port mappings for sensitive outbound behaviour

## Question

Some traffic must leave with its source port unchanged (SIP/RTP, some game and P2P protocols, peers that pin on port): OPNsense's "static port" on an outbound NAT rule.
The single export has one (`Static Outbound Ports`, source a host alias, any destination). dmzd's masquerade may rewrite ports. The owner wants some static mappings.

## Options

- A: an optional `static_ports: true` on a SNAT rule (v2), rendered as `snat ... persistent` without port randomisation (nft: no `random`, and `to :port` kept when the source port is free),
  for the rule's source only. Cost: two hosts using the same source port to one peer collide; the first keeps it, nft remaps the other.
- B: as A, with explicit port ranges per rule (`ports: [5060, 10000-20000]`) so only those ports are preserved.
- C: leave it out.

## Recommendation

B: scoped to named ports, so a general rule cannot disable randomisation for a whole network. A rule without `ports` and with `static_ports` is refused unless the source is a single host.

## Decision

Owner (2026-11-05), verbatim: "Option B."

Option B: `static_ports` on a SNAT rule, with explicit `ports`, so only the named ports are preserved.


## Actions

- [ ] Schema v2 on SNAT rules, validation, the renderer, a rig test with two hosts on one source port.
