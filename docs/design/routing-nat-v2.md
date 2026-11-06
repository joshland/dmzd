# Routing and NAT in schema v2 (Q-FEAT-5, Q-FW-9, Q-FW-10)

Owner decisions of 2026-11-05. All of it is `schema_version: 2`. Build order: S1 routes, S2 NAT, S3 BIRD/OSPF, S4 migrator, S5 v2 examples and `dmzctl migrate upgrade`.
Requirement ids: `R-RT-n` (routes), `R-NAT-n` (DNAT/SNAT/static ports), `R-RTG-n` (BIRD/OSPF/filters). Each is cited in code and test names.

## S1 Static routes (R-RT)

```yaml
routes:
  - to: 10.77.0.0/16        # IPv4 or IPv6 CIDR, required
    via: 172.16.77.1        # next hop, required; must be inside a directly attached LAN zone (or the shared LAN VIP network)
    zone: lan0              # optional; default: the zone whose network holds `via`
    metric: 100             # optional, 1..65535
    name: core              # optional label; a route's destination is a NAMED SET (name defaults to its `to`) so a later `networks:` (Q-FEAT-5 option B) and aliases can refer to it
```
- R-RT-1 validation: `to` a canonical network, not overlapping a zone or the WAN network or another route (same `to` twice is an error); `via` on exactly one zone; `via` is not this node's own address.
- R-RT-2 networkd: a `[Route]` (Destination, Gateway, Metric) in the zone's `.network`. Under HA the route is on both nodes.
- R-RT-3 the destination belongs to the zone's address set: port-forward `to`, DNS `only`, firewall zone rules and `vpn explain` accept it wherever they accept the zone's own prefix.
- R-RT-4 a v1 document with `routes:` is refused (`routes needs schema_version 2`) like other v2 sections.

## S2 NAT (R-NAT)

Builds on what v2 already has (ranges, ports). Added:
- `firewall.port_forwards[].from: [CIDR, ...]`: only these sources (nft `ip saddr`); absent = any source (as today). `to` may be any host in a LAN zone **or in a route's `to`** (S1).
- `firewall.snat[]`: `from` may be a host or network; new `to: CIDR` (match the destination, `ip daddr`); first match wins, as today.
- Q-FW-10: `firewall.snat[].static_ports: true` with required `ports: [5060, "10000-20000"]` (a `static_ports` rule without `ports` is an error unless `from` is one host). Rendered as a snat rule for `meta l4proto {tcp, udp} th sport {ports}` that keeps the source port (no randomisation flag), before the general masquerade.
- No 1:1 NAT. Reflection (hairpin) stays as it is.

## S3 Internal routing (R-RTG)

A new top-level `routing:` (the existing `bird:` is the WAN/BGP section and is unchanged). BIRD 2 renders from typed models into `/etc/bird/dmz-routing.conf` (included by the main file the existing renderer writes).
```yaml
routing:
  router_id: 10.20.0.1              # default: the first LAN address
  static:                           # S1 routes are exported to BIRD's static protocol when true (default false)
    export_routes: true
  ospf:
    enabled: true
    version: 2                      # 2 (IPv4) or 3 (IPv6)
    areas:
      - id: 0                       # 0 or a dotted id
        interfaces:
          - {name: lan0, type: broadcast, cost: 10, hello: 10, dead: 40, passive: false, auth: {type: md5, key_id: 1, key_file: /etc/dmz/ospf.lan0.key}}
    import: internal-in             # a filter name (below); default: accept all
    export: internal-out
  filters:                          # named, typed; compiled to BIRD `filter` blocks
    - name: internal-in
      default: reject               # accept | reject (the verdict when no rule matches)
      rules:
        - {match: 10.0.0.0/8, or_longer: true, action: accept}     # prefix match; or_longer renders `10.0.0.0/8+`
        - {match: 192.168.0.0/16, or_longer: true, action: reject}
        - {source: ospf, action: accept}                           # protocol-source match
        - {set: {preference: 150, ospf_metric: 20}, action: accept}
```
- R-RTG-1 validation: interface names exist (zones, links, `ha0`); `type` in broadcast|ptp|nbma|ptmp|stub; auth keys are files (mode 0600), never inline; filter names unique; a referenced filter exists; at least one area 0 when ospf is enabled (or a stated reason: abr).
- R-RTG-2 rendered from typed models; the golden is the BIRD file; `birdc configure check` is the apply-time validate command (the existing bird component's validate hook).
- R-RTG-3 HA plus `routing.ospf` is refused until a rig run passes (same rule as Q-SCOPE-1 for a bird WAN).
- R-RTG-4 a `dmzctl routing status` shows `birdc show ospf neighbors` and the route table (read-only, like the other status commands).

## S4 Migrator

OPNsense `staticroutes` map to `routes:` (gateway name resolved through Gateways; a route whose gateway is not on a LAN zone stays reported); source-restricted forwards, port ranges and network SNAT map once S2 exists; the static-port outbound rule maps to `static_ports`/`ports` only when the OPNsense rule names ports, else it is reported. `quagga` OSPF/BGP stays reported (a later step).

## S5 Everything is v2

Examples and their README move to `schema_version: 2`; `dmzctl migrate upgrade FILE` rewrites a v1 file's `schema_version` to 2 (it adds nothing else; every v1 document is a valid v2 document) and prints what changed (Q-CFG-5, Q-MIG-1).

## Built (1.22.0) and known limits

- S1 routes, S2 NAT (`from`, `to`, `static_ports` with `ports`), S3 `routing:` (OSPF v2/v3, typed filters, `dmzctl routing status`) are implemented with unit and render tests; nothing has run against BIRD or on a rig yet.
- BIRD has no `passive` interface option: `passive: true` renders `stub yes`. A static route's `metric` is not rendered into BIRD (networkd has it). The md5 key file must hold BIRD's `password` block for `key_id`.
- A `static_ports` rule for a network keeps only the listed ports; the rest of that network's traffic uses the general masquerade.
- HA with `routing.ospf` is refused (R-RTG-3) until a rig run passes.
