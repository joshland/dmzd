---
id: Q-FW-9
title: "Inbound DNAT and outbound SNAT: what the rules can say"
status: decided
raised: 2026-11-05
decided: 2026-11-05
decider: owner
blocks: []
spec: [formula:docs/spec/04-firewall.md]
related: [Q-MIG-2, Q-FEAT-5, Q-FW-3, Q-FW-10]
superseded_by:
---

# Q-FW-9: Inbound DNAT and outbound SNAT: what the rules can say

## Question

The owner requires inbound DNAT and outbound SNAT; 1:1 NAT is perhaps not required. Today (`firewall.port_forwards`, `firewall.snat`) a forward has proto, one port, a LAN target,
an optional `to_port` and `wan_ip`; SNAT pins one source to one WAN address. The OPNsense exports use more, and the migrator drops it (Q-MIG-2): forwards restricted to a source
(HE broker, log shippers), targets behind routes (Q-FEAT-5), port lists and ranges, SNAT for a whole network, SNAT per destination.

## Options

- A: extend schema v2: forwards gain `from:` (list of CIDRs; without it a forward is open to any source, as now), port ranges and lists, targets in routed subnets (Q-FEAT-5);
  SNAT rules gain `to:` (destination CIDR) and `from:` as a network. First match wins. Reflection (hairpin NAT) stays off unless asked.
- B: as A plus `nat.one_to_one: [{wan_ip, lan_ip}]` (a bidirectional map). Cost: a second NAT path in the renderer and the HA VIP rules (Q-FW-3).
- C: forwards only to the box's own LANs, as now.

## Recommendation

A now; B only on a concrete need (neither sample uses 1:1 NAT: `onetoone` and `npt` are empty in both). A source restriction is a tightening, so the migrator can map it.

## Decision

Owner (2026-11-05), verbatim: "option a, we must have Q-FEAT-5"

Option A in schema v2: source-restricted forwards, port lists and ranges, targets in routed subnets (needs Q-FEAT-5, built first), SNAT by source network and by destination. 1:1 NAT is not built (not required).


## Actions

- [ ] Schema v2, validation, the nft renderer (dnat rules with `ip saddr`, snat with `ip daddr`), goldens, `vpn explain`/`fw` listings.
- [ ] The migrator maps source-restricted forwards, ranges and network SNAT.
