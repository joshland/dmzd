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

### Owner's answers on the details (2026-12-03)

Verbatim: "open questions: there may be many reasons not to masq toward a wan.  THis is particularly true for ipv6.  SNAT handling should be carefully treated.  I dont' know the right answer.  We need to give the user practical ways to handle it.  Other firewalls will default to using node interface addesses for default masquerading.  Idempotence and No Magic is a good answer.  If there is a VIP, it is reasonable to default to the VIP. ; New questions: put nat under firewall. It will have to be first match wins.  I don't understand the no entry question."

What this settles:

- **Placement and order:** the table is `firewall.nat`; first match wins. (Not a new top-level section.)
- **The source address of a masquerade:** the node's own interface address by default, as other firewalls do; **with a VIP, the VIP is the default** (answers the HA sub-question: the egress zone's VIP under HA). An explicit `address:` always overrides.
- **`none` toward a WAN (and IPv6):** there is no rule that it is wrong, so no error and no judgement: the admin is given practical ways to handle it (below). The owner's principle is **idempotence and no magic**: what the document says is what is rendered; nothing is added or removed behind the admin's back.

### What "practical ways" and "no magic" mean here (my proposal, to be confirmed)

1. **No verdict on `none`.** The validator does not warn or refuse it. `dmzctl nat` (a report, like `dmzctl ports` in Q-FW-17) shows, per zone pair, the effective action and the address it uses, so a zone that leaves the WAN untranslated is visible, not forbidden. The doctor mentions it once as information ("zone grulan leaves wan untranslated; the upstream must route its networks"), with no alert.
2. **IPv6 is never translated unless asked.** Entries are IPv4 unless they say `family: 6`; an IPv6 `masquerade` or `snat` is allowed and rendered as written, and nothing is added for IPv6 on its own. (Prefix translation, NPTv6, would be its own action later.)
3. **Explicit sources.** `action: masquerade` uses the egress interface address (the VIP under HA); `action: snat` names an address (`address: wan.vip`, an address on the interface, or a literal one). Both are visible in `dmzctl nat`.
4. **Nothing implied once the admin writes a table** (next section).

### The "no entry" question, explained

The question was: for a pair of zones that **no entry of the table matches**, what happens? Two cases decide it.

- **The document has no `firewall.nat` key at all.** Today's behaviour must keep working for every existing document: each LAN zone is masqueraded toward the WAN, and nothing is translated between zones. This is the one implicit rule.
- **The document has a `firewall.nat` list, and a packet matches none of its entries.** Either (a) the implicit default still applies to it (a `lan -> wan` masquerade appears even though the admin's table does not list it: magic), or (b) it is not translated (what the table says is all there is).

**Recommendation: (b).** Once `firewall.nat` exists, the table is the whole policy and no match means no translation, which is "no magic". To make that safe, `dmzctl nat --as-config` prints today's implicit rules as explicit entries ready to paste, and `dmzctl nat` always shows the effective table, implicit rows marked. An admin who writes a table and forgets `lan -> wan` loses internet for that zone; the report and the apply's plan say so before it happens (the plan lists the NAT changes), and the validator does not guess for them.

Open for the owner: is (b) right, including the cost that a forgotten `lan -> wan` entry cuts a zone off? The alternative is a middle path: the validator refuses a table that leaves a LAN zone with no entry toward the WAN unless an explicit `none` entry says so ("say it either way"), which keeps "no magic" and removes the silent failure.

### Owner's answer on the no-entry question (2026-12-03)

Verbatim: "no entry: I think that we default to assuming lan->wan is masqueraded, e.g. "auto" - auto defaults to masq'ing lan traffic and using the VIP, if present, or the shared IP if shared-wan"

Decided:

- **A LAN zone's traffic toward the WAN that no `firewall.nat` entry matches is treated as `auto`**, whether or not the document has a table. `auto` is also an action an admin may write (`{from: lan, to: wan, action: auto}`), and an admin who does not want it writes `{from: lan, to: wan, action: none}` first (first match wins).
- **`auto` masquerades the zone's traffic to the WAN from**: the shared WAN address with a shared-WAN pair; else the VIP when there is one; else the node's own WAN interface address. (An explicit `masquerade` or `snat` entry with an `address:` overrides.)
- **Everything else is not translated unless an entry says so**: between zones, and toward the WAN from anything that is not a LAN zone. The implicit rule is the one `auto` row only.
- This replaces my recommendation (no match, no translation, plus a validator rule per zone): not needed, the `auto` row is the default. It is visible, not hidden: `dmzctl nat` lists it as an implicit row marked `auto (implicit)`, and `dmzctl nat --as-config` prints it as an explicit entry to paste.
- IPv6 stays as decided above: no translation unless an entry says `family: 6`; `auto` is IPv4.

No question is open in Q-FW-15 now; what remains is the requirement and the build (the table, `auto`, `dmzctl nat`, goldens that do not change for existing documents).
