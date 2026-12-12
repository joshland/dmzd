# BGP loop protection and the admin's filter scheme (Q-RTG-7)

Owner, 2026-12-06: "Do what you can about loop protection with bgp. See if you can find a scheme for allowing the admin to apply bgp filters without insane configuration requirements."
Inputs: NEXT-RELEASE section 10 item 4 (loop protection is an owner requirement), the frozen request of 2026-11-22 (`remote_networks: {allow, deny, learn: bgp}`, shape agreed),
the colo-wg note under "Future development". Requirements: R-BGP-11 to R-BGP-15 ([../../spec/bird.md](../../spec/bird.md)), R-RTG-12 to R-RTG-16 ([../../spec/routing.md](../../spec/routing.md)).
Decision record: [Q-RTG-7](../../decision/Q-RTG-7.md) (open; the guards are built on its recommendation, marked provisional).

## 1. Audit of what the renderer did (before 2026-12-06)

| Protection | VPN site peers (`routing: bird`, R-BGP-3) | Internal neighbors (`routing.bgp`, R-RTG-5) |
|---|---|---|
| import only inside an allowed set | yes: `remote_prefixes+` | no: `import all` unless a filter is named |
| no 0/0 unless declared | implied (a set without 0/0 refuses it) | no |
| martians | no | no |
| own and connected prefixes refused | no (a broad remote prefix such as 10.0.0.0/8 accepted the box's own LAN) | no |
| max-prefix | no | no |
| no re-export between neighbors | yes: the export is the LAN set only | default deny (nothing, or redistribute connected/static), but a named export filter with `default: accept` passed BGP routes on |
| AS-path loop | BIRD refuses a path holding its own AS | same |

## 2. What is built (provisional, on the recommendation of Q-RTG-7)

Every dmzd BGP session gets, in this order, **before** the admin's filter or declared set:

1. `net = 0.0.0.0/0` rejected, unless declared (internal: `allow_default: true`, or an import filter that accepts 0.0.0.0/0; VPN: `0.0.0.0/0` in `remote_prefixes`).
2. martians rejected, with every longer prefix: 0/8, 127/8, 169.254/16, 192.0.0/24, 192.0.2/24, 198.18/15, 198.51.100/24, 203.0.113/24, 224/3. RFC 1918 and 100.64/10 are not martians here.
3. this box's own networks rejected, with every longer prefix: every LAN network (primary and secondary) and the WAN's address network. A route learned for a connected prefix would shadow or beat the connected one on a peer on the same segment (colo-wg).
4. `import limit N action restart` (default 1000; `max_prefixes` per neighbor, `bgp_max_prefixes` per VPN peer): past the limit the session restarts (and the existing session alert fires) instead of the table filling.
5. export: a named export filter that does not accept `source: bgp` is preceded by `if source = RTS_BGP then reject;`. Declaring `{source: bgp, action: accept}` in the filter is the declaration of a re-export. `redistribute` exports only connected and static routes.

Prefix sets are `define DMZ_RTG_MARTIANS` / `DMZ_RTG_OWN` in `dmz-routing.conf` and `DMZ_VPN_*` in `dmz-vpn.conf` (two names, so both files may be included).
IPv6 is not covered: the BGP renderer is IPv4 only (R-BGP-10).

Proven by: render tests (`bird_guard_test.go`), `bird -p`, and real BIRD in unprivileged namespaces (`bird_mesh_netns_test.go`): a three-site full mesh, a chain without transit, a chain with a declared re-export,
a triangle with every site re-exporting (no path holds the site's own AS, none longer than two hops, tables stable), the import guards against a hostile neighbor, and the limit.

## 3. The admin's scheme (built, option B of Q-RTG-7; R-RTG-15, R-RTG-16, R-BGP-15)

Principle: **the admin says who may be believed and what is announced; dmzd writes the filters.** Three layers, narrowest wins.

### 3.1 The owner's bound: `remote_networks` (per zone, agreed 2026-11-22)

```yaml
lan:
  - name: lan0
    remote_networks:
      allow: [10.0.0.0/8]          # the list form (remote_networks: [10.0.0.0/8]) stays and means allow, no learning
      deny:  [10.99.0.0/16]        # beats allow at any prefix length
      learn: bgp                   # routes BGP brings that fall inside allow and outside deny are routed and trusted
```

Implicit denies, never written: the box's own networks (zones, WAN, HA link, VIPs, overlay) and every other zone's remote networks. A neighbor can only **narrow** what the zone allows, never widen it.

### 3.2 Per neighbor, a small vocabulary (all optional)

| Key | Meaning | Default |
|---|---|---|
| `accept` | what to believe from this neighbor: a list of prefixes, names of `prefix_sets`, or `any` | the zone's `allow` set when `learn: bgp`; else guards only (see the sub-question of Q-RTG-7) |
| `announce` | what to tell it: `none`, `connected`, `static`, a list of prefixes or `prefix_sets` names, or `learned` (the declared re-export) | `none` (`redistribute` stays as an alias) |
| `max_prefixes` | the limit (built) | 1000 |
| `allow_default` | may announce 0.0.0.0/0 (built) | false |
| `import` / `export` | a `routing.filters` name, applied after the guards (built) | none |

`prefix_sets` are named lists under `routing:` so one list is not typed twice:

```yaml
routing:
  prefix_sets:
    branch-lans: [10.20.0.0/16, 10.21.0.0/16]
```

An `accept` entry outside the zone's `allow`, or inside `deny`, is a validation error naming both; `announce: learned` without the neighbor being a declared transit is an error naming the neighbors that would receive each other's routes.

### 3.3 What the admin sees

`dmzctl validate` and the plan print the **effective** sets, so nobody has to read BIRD:

```
bgp neighbor core0 (AS 64513, 10.10.0.2 on lan0)
  accepts   10.20.0.0/16, 10.21.0.0/16       (accept: branch-lans, inside lan0 allow 10.0.0.0/8)
  refuses   0.0.0.0/0, martians, 10.10.0.0/24 (this box), 10.99.0.0/16 (lan0 deny)
  limit     1000 prefixes, then the session restarts
  announces 10.10.0.0/24                      (announce: connected)
  re-export none
```

## 4. Configuration examples

Simple: zero configuration beyond the neighbor. Safe defaults apply (guards, limit 1000, announces only what `redistribute` says).

```yaml
routing:
  router_id: 10.10.0.1
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - {name: core0, address: 10.10.0.2, asn: 64513, redistribute: [connected]}
```

Advanced (`accept`, `announce`, `prefix_sets` and the zone's `remote_networks` are section 3; a complete example is [docs/snippets/bgp-neighbor-accept.yml](../../snippets/bgp-neighbor-accept.yml)):

```yaml
routing:
  router_id: 10.10.0.1
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - {name: core0,   address: 10.10.0.2, asn: 64513, redistribute: [connected]}
      - {name: isp,     address: 10.10.0.3, asn: 64514, allow_default: true, max_prefixes: 50, export: out-lan}
      - {name: transit, address: 10.10.0.4, asn: 64515, max_prefixes: 5000, import: branches-only, export: pass-bgp}
  filters:
    - name: out-lan
      rules: [{match: 10.10.0.0/24, action: accept}]
    - name: branches-only
      rules: [{match: 10.20.0.0/16, or_longer: true, action: accept}]
    - name: pass-bgp           # the declared re-export: a source: bgp accept
      rules: [{source: bgp, action: accept}, {source: device, action: accept}]
```

VPN site peer: `routing: bird`, `bgp_asn`, `remote_prefixes` (the allowed set, unchanged) and optionally `bgp_max_prefixes: 200`.

## 5. Open points

- Zero-config for an internal neighbor with no `accept` and no `remote_networks`: built permissive (guards only) with a validate warning; strict once the zone has `remote_networks` (Q-RTG-7 sub-question, built as recommended).
- BIRD `import limit` counts accepted routes; a `receive limit` (before the filter) would also stop a peer flooding refused prefixes. Not rendered; `import limit` is the documented, portable form in BIRD 2 and 3.
- `restart` re-opens the session after the restart delay; `disable` would hold it down until `birdc enable`. `restart` was chosen so a peer that fixes its table recovers without an admin; the alert fires either way.
- A BGP-learned prefix routed into the firewall's zones (`learn: bgp`) is the larger frozen request; this design only specifies the filter side of it.
