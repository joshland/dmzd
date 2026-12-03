---
id: Q-FW-15
title: "The shape of the per-zone NAT policy (Q-FW-13): keys, defaults, precedence and the HA address"
status: decided
raised: 2026-11-19
decided:
decider: owner
blocks: [R-HA-19]
spec: [firewall.md, config.md, ha.md]
related: [Q-FW-13, Q-HA-30, Q-FW-14]
superseded_by:
---

# Q-FW-15: The shape of the per-zone NAT policy (Q-FW-13): keys, defaults, precedence and the HA address

## Question

Q-FW-13 decided a NAT policy per zone ("nat policy per zone, which may actaully cause us to nat between any zone and any other zone ... default VIPs for NATs by zone, as well as SNATs for specific addresses or subnets") but left the schema open, and the remaining gap of R-HA-19 (NAT per zone pair under HA) cannot be built without it. No requirement names a key, so nothing is built (CLAUDE.md: no behaviour without a requirement).

## Options

- **A. `lan[].nat`** (schema 2): `{mode: masquerade|snat|none, to: <zone|wan>[], address: <CIDR4 or ip>}`; `mode` default `masquerade` toward the WAN only, so existing documents render unchanged; `to` widens it to other zones (the "between any zone and any other zone" case); `address` is the zone's default SNAT address (under HA it must be one of the zone's VIPs or `ha.vip.wan`, validated). `firewall.snat` entries stay first and win (R-NAT-3).
- **B. A rule table** `firewall.nat: [{from, to, action, address?}]`, rendered in order. Most general; larger validation surface. A is a subset of B.

## Recommendation

A, with B as its later generalization. Questions inside it for the owner: is `none` toward the WAN a warning or an error when the WAN address is private; does a zone-to-zone `masquerade` use the egress zone's VIP under HA; is `nat` a shared section in the HA peer sync.

## Decision

Owner (2026-12-02), verbatim (one message answering six records): "q-fw-15: a + b is fine"

Option A (`lan[].nat`) with B (the `firewall.nat` rule table) as its generalization; both are accepted.

## Owner's note (2026-12-03), and what it changes

Verbatim: "q-fw-15: In a fully developed firewall, we will liekly have to describe inter-zone nat policies.  lan<->grulan: masq, grulan<->lan: none, lan->wan: masq, etc.  So, we will need a way to describe this.  DNAT has a specific set of rules which are easier to describe.  SNAT and Masq may just need thier own dedicated secion"

This makes B (the rule table) the primary form and A (`lan[].nat`) at most a shorthand. Three consequences:

- **A directional policy per zone pair.** One entry per direction: `{from, to, action}` with `from` and `to` a zone or `wan`, and `action` one of `masquerade`, `snat` (with `address`) or `none`. `lan -> wan: masquerade` and `grulan -> lan: none` are two entries; "both ways" is two entries, never a symmetric shorthand (the two directions often differ).
- **DNAT is separate.** Inbound port forwards are the `ports` entries of Q-FW-17 (target `nat`), with the rules of Q-FW-9 (source restriction, ranges, routed targets). They are not in the NAT policy.
- **SNAT and masquerade have their own section**, not inside a zone. Sketch (shared with the HA pair, as the owner's placement rule of Q-FW-17 asks):

```yaml
nat:
  - {from: lan,    to: wan,    action: masquerade}
  - {from: lan,    to: grulan, action: masquerade}
  - {from: grulan, to: lan,    action: none}
  - {from: 10.1.2.0/24, to: wan, action: snat, address: wan.vip}   # a source network, first match wins
```

  Defaults keep every document that has no `nat:` rendering as today (each LAN zone masqueraded to the WAN, nothing between zones; R-NAT-3 `firewall.snat` entries still win).

Of the three sub-questions: the third (is it part of the HA sync) is answered by the shared section; the first and the second are still open.

### Still open

1. **`none` toward a private WAN address**: warning (recommended: a routed upstream is legitimate) or error?
2. **A zone-to-zone masquerade under HA**: the egress zone's VIP (recommended: a node's own address breaks the flow after a failover) or the node's own address? (Q-FW-17's "own address by default" is for ports a client connects to; the source of a translated flow is the VIP.)
3. **Where the section lives**: a new top-level shared `nat:` (as sketched; it must be added to the HA sync's shared sections), or `firewall.nat`?
4. **The first match and the default**: first match wins, and a pair with no entry keeps today's default? Or must every pair that is allowed to talk have an explicit entry (stricter, longer)?
