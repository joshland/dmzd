---
id: Q-FEAT-1
title: "Static extra WAN addresses on a DHCP WAN, separate from HA VIPs"
status: decided
raised: 2026-10-27
decided: 2026-10-27
decider: owner
blocks: []
spec: [formula:docs/spec/01-config.md, formula:docs/spec/17-not-built.md]
related: [Q-VAL-7, Q-FW-3]
superseded_by:
---

# Q-FEAT-1: Static extra WAN addresses on a DHCP WAN, separate from HA VIPs

## Question

Should a WAN whose primary address comes from DHCP also carry static extra addresses (`wan.secondary`)?

## Context

Raised with Q-VAL-7. Some ISPs hand out the primary address by DHCP and route a static block to it. Today `wan.secondary` is ignored on a DHCP WAN (Q-VAL-7 makes that an error). Under HA, `wan.secondary` are per-node addresses and `ha.vip.secondary` the shared ones; the feature keeps that split.

## Decision

Owner (2026-10-27), verbatim: "This should be treated as an "admin-override" scenario. If the admin _wants_ another ip on the wan side, we should let them. But, the DHCP-based address provider will be an explicit sort of framework and we'll need treat it as the golden path to the internet."

1. **Allowed as an admin override** (the "enough rope" rule of Q-LEASE-6): static extra addresses on a DHCP WAN are rendered, with a warning in the plan that the
   provider may not route them. dmzd does not refuse them.
2. **The DHCP address is the golden path.** The default route, masquerade, the HE tunnel's local address and every other implicit use of "the WAN address" follow the
   DHCP address. An extra static address is used only where the admin names it (`wan_ip` of a port forward or SNAT pin, `egress_ip`).
3. **WAN addressing is an explicit framework of address providers** in dmzd: static, DHCP (the golden path, the one tested first and hardest), and later PPPoE and IPv6
   prefix delegation (Q-FEAT-3). Each provider states what it supplies (address, gateway, DNS, prefix) and the rest of dmzd reads it from there.
4. The formula keeps Q-VAL-7 (refuse the combination, instead of dropping it silently); dmzd lifts the refusal. That is a listed deviation (Q-PAR-1).

## Actions

- [ ] the former platform spec (schema v2): WAN address providers
- [ ] Spec 01/03: the override and the golden-path rule when the work starts
- [x] (void: the formula is deprecated, owner 2026-11-09) Q-VAL-7: formula refusal stays; record the dmzd deviation
