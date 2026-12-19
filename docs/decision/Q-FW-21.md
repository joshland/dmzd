---
id: Q-FW-21
title: "A general rule model (filter rules, aliases, the full set of NAT types) with today's knobs as presets"
status: decided
raised: 2026-12-18
decided: 2026-12-19
decider: owner
blocks: []
spec: [docs/spec/firewall.md, docs/spec/config.md, docs/spec/migrate.md, docs/contracts/]
related: [Q-FW-15, Q-RT-3, Q-MIG-2, Q-HA-38]
superseded_by:
kind:
---

# Q-FW-21: A general rule model (filter rules, aliases, the full set of NAT types) with today's knobs as presets

Decision: A, built in phases: one rule model anchored on interfaces, today's keys as read-only presets, fixed safety rules first; GeoIP from DB-IP lite; *Sense floating out-rules not migrated in the first build.

## Question

OPNsense and pfSense have general filter rules, aliases, port forwards, outbound, 1:1 and NPT NAT, static routes, gateways and schedules. dmzd
has a closed key set per feature (R-CFG-21, R-CFG-22): `lan_to_wan`, `to_local`, `zones[]`, `local_ports`, `port_forwards[]`, `snat[]`,
`firewall.nat` (R-NAT-11), `inbound[]`, `routes` (R-RT-1). The migrator reports every other filter rule as *not migrated*
(dev/design/opnsense-migrator.md). Owner (2026-12-18), verbatim: "I need to find a way to use the same core features of -sense."
How do the same features enter dmzd without losing what makes it safe (the hold, the lock-out guard, anti-spoof, the HA rules)?

## Owner's answers so far (2026-12-18), verbatim

1. Scope: "I think that all of them are in.  We have never developed multi-wan.  I am very open to it, but I lack a test bed." Multi-WAN and
   its test bed are [Q-RT-3](Q-RT-3.md).
2. Presets: "Let's assume presets and look at how it appears." The sketch below is that look.
3. Anchoring: "Divorcing Zones and Interfaces is dangerous.  That is how Sonicwall became so vile.  If we do zones, we should keep the UI
   anchored into the interfaces."
4. "I don't think we should allow raw-nftables."

## Sketch: how it appears

### Anchoring (answer 3)

A dmzd zone already *is* one interface: `lan[].name` is the interface name and the zone name (config.md, the `lan[]` table). That stays a rule:
**every rule names the interface(s) the packet enters on**, never an abstract zone. There is no zone without exactly one interface, and no
interface in two zones. A rule for several interfaces lists them; a named group (`firewall.groups: {servers: [lan1, lan2]}`) is shown with its
members wherever it is used (UI, `dmzctl fw rules`, `explain`). A rule's direction is *in on that interface*, as in *Sense; the destination
`self` (the box) puts it in the input chain, anything else in forward.

### The document

```yaml
firewall:
  aliases:                        # each becomes an nft named set; changing one updates the set, not the ruleset
    - {name: web_servers, type: host,    items: [192.168.10.20, 192.168.10.21]}
    - {name: web_ports,   type: port,    items: [80, 443, 8000-8080]}
    - {name: blocklist,   type: url,     url: https://example.net/list.txt, refresh: 1h}
    - {name: not_here,    type: geoip,   countries: [XX, YY]}
  schedules:
    - {name: office_hours, days: [mon, tue, wed, thu, fri], from: "07:00", to: "19:00"}   # nft meta day/hour, no timer
  rules:                          # first match wins, per interface, in file order
    - id: r-7f3a                  # stable; dmzctl, the UI and the migrator assign one when absent
      interface: lan0             # or a list, or a group; required
      action: pass                # pass | block | reject
      proto: tcp                  # tcp | udp | icmp | ipv6-icmp | any
      from: lan0                  # an interface's network, alias, network, any
      to: web_servers             # alias, network, interface network, self, any
      ports: web_ports
      schedule: office_hours
      gateway: wan-b              # policy routing, Q-RT-3
      log: true
      enabled: true
      comment: "office desktops to the web servers"
  nat:                            # R-NAT-11 stays: outbound, first match
    - {from: lan0, to: wan, action: auto}
  port_forwards:                  # extended: source, ranges, reflection; each owns its filter rule
    - {proto: tcp, port: 443, to: 192.168.10.20, from: any, reflection: true}
  binat:                          # 1:1
    - {interface: wan0, external: 203.0.113.10, internal: 192.168.10.20}
  npt:                            # NPTv6
    - {interface: wan0, internal: "fd00:10::/48", external: "2001:db8:10::/48"}
```

### The presets

Today's keys stay and mean exactly what they mean today (the goldens do not change for a document without `rules`). Each one expands into
rules of the same model, marked with its origin and read-only in place. `dmzctl fw rules` and the UI show one list per interface:

```
lan0  (zone lan0, 192.168.10.0/24)
  #  action  proto  from         to           ports        origin
  -  pass    ...    (guard)      self         ssh          fixed: lock-out guard (R-FW-..), not editable
  1  pass    tcp    lan0         web_servers  web_ports    rule r-7f3a  [office_hours]
  2  block   any    lan0         blocklist    -            rule r-11c0
  3  pass    udp    lan0         self         53, 67, 123  preset lan_to_local
  4  pass    any    lan0         wan          -            preset lan_to_wan (to_wan)
  5  block   any    lan0         lan1         -            preset between_zones: deny
  -  block   any    any          any          -            default (drop_log)
```

The order inside each chain:

1. **Fixed**, never editable: invalid drop, MSS clamp, established/related, ICMPv6 errors, anti-spoof, the HA peer rules, the lock-out guard,
   the VPN jumps (R-FW-23 items 1 to 7). A user rule can never come before them, so no rule can lock the admin out or break the pair.
2. **User rules**, file order, first match.
3. **Presets**, in today's order (R-FW-23 items 8 to 12).
4. The default (`drop_log`).

A user rule can block what a preset allows, or allow what it denies, because it comes first. `dmzctl fw preset expand lan_to_wan` turns a
preset into ordinary rules (and removes the key), so an admin can start simple and take control of one piece at a time.

### What follows

- **No raw nftables** (answer 4): every rule is typed and validated; the renderer is the only writer of the ruleset (R-FW-2, R-FW-3).
- **Counters and explain**: each rule gets a named counter keyed by its id (R-CLI-13), so hits survive a reorder; `explain` names the
  matching rule and its origin.
- **HA**: aliases, schedules, rules and NAT are shared and replicate with the pair document (Q-HA-38). URL and GeoIP sets are fetched by
  each node.
- **Migration**: an *Sense rule becomes a rule in the same position. A field with no exact meaning makes the rule `enabled: false` with the
  reason in the report (R-MIG-4: nothing guessed). The *not migrated* list shrinks to what has no model.
- **IPv6**: rules are family-aware (`from`/`to` decide); `inbound[]` pinholes become a preset.
- **API, Terraform**: `dmz_rule` and `dmz_alias` resources address rules by id.

### Points still open in the sketch

- GeoIP needs a database (MaxMind needs a licence key; DB-IP lite is CC-BY): which, and is it a new dependency (docs/dev/DEPS.md).
- URL tables: the fetcher, its refresh, what happens when a fetch fails (keep the last set; alert).
- *Sense floating rules in the `out` direction: in the first build, or the migrator marks them not migrated.

## Options

- A. The sketch: one rule model, today's keys as presets, fixed safety rules first. Cost: the largest change to firewall.md since the move.
- B. User rules beside the knobs, two models. Cheaper now; the UI, explain, migration and sync carry both forever.
- C. Keep adding knobs. Never reaches the *Sense set.

## Recommendation

A, built in phases: (1) aliases, filter rules, presets shown in one list, migration of filter rules; (2) port-forward extensions, 1:1, NPTv6;
(3) schedules, URL tables, GeoIP; (4) gateways and policy routing after Q-RT-3.

## Decision

Owner, 2026-12-19, answering four questions (the option each chose, verbatim):

1. The sketch: "Approve A, phased (Recommended)": build the sketch above as written, phases 1 to 4 in order.
2. GeoIP: "DB-IP lite (Recommended)": the DB-IP lite country database (CC-BY, no key); a row in docs/dev/DEPS.md when phase 3 adds it.
3. Floating rules: "Not migrated first (Recommended)": phase 1 rules are *in on an interface* only; the migrator lists *Sense floating
   out-rules as not migrated.
4. Pushes for this work: "One per milestone (Recommended)": one push per proved milestone, said in the conversation; ask when 3 remain.

The URL-table point follows the sketch's own recommendation (no owner answer was asked): a failed fetch keeps the last set and raises an alert.

## Actions

- [x] Owner reviews the sketch (presets, order, anchoring, the open points). (2026-12-19)
- [ ] Spec: firewall.md (the rule model, the chain order, presets), config.md (keys), migrate.md (rules), contracts (API resources).
- [ ] NEXT-RELEASE.md row (done with this record).
