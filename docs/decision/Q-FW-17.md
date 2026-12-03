---
id: Q-FW-17
title: "One way to describe a port: bound to an address, with a target; and one way to show them"
status: open
raised: 2026-12-03
decided:
decider: owner
blocks: []
spec: [spec/firewall.md, spec/cli.md]
related: [Q-FW-3, Q-FW-9, Q-FW-15, Q-FW-16, Q-FEAT-5, Q-VPN-3]
superseded_by:
---

# Q-FW-17: One way to describe a port, and one way to show them

Decision: Not decided.

## Question

Owner (2026-12-03), verbatim, after Q-FW-3 was named as the place to start: "q-fw-3: this is a whole intereesting issue.  Various projects ahve various approaches to port mapping and exposure.  I prefer to have them close to interfaces and addresses.  There are two separate concerns - configuration, and reporting/display.  We must have a clear way to describe ports, every port should be associated with a particular address. If there is no address, the interface standard address is assumed.  Even in VIP situations, we default to interface-specific adresses.  We also need a way to show what ports are open on an address,and a clear way to describe the mappings. Port/Proto -> NAT (port/address), Port/Proto -> IPsec VPN, Port/Proto -> WG VPN, etc."

Q-FW-3 itself (a forward without `wan_ip` and the WAN VIPs) is decided and built; this record is the wider model it points at.

## Context

Today a port is described in four unrelated places, none of them carrying an address in the same way:

| What | Where | Address |
|---|---|---|
| Services the box offers a zone (`ssh dhcp dns icmp api`) | `lan_to_local`, `lan[].to_local` | none (the zone interface) |
| Extra local ports (R-FW-41, Q-FW-16) | `firewall.local_ports` | none; `from` limits sources, `zones` picks interfaces |
| Inbound DNAT (R-NAT, Q-FW-9) | `firewall.port_forwards` | optional `wan_ip`; absent means every WAN address **including the HA VIPs** (Q-FW-3) |
| Traffic into a tunnel | policy rules (`to: <tunnel>`), `vpn explain` | none |

There is no listing of what is open on an address. `dmzctl` can explain a VPN verdict (`vpn explain`) but cannot answer "what does 203.0.113.5 accept, and where does each port go".

Your rule "default to the interface's own address, even under HA" differs from Q-FW-3's decision ("match every WAN-side shared address"). If a forward without an address means only the interface's own address, then under HA it is reachable on the owning node only and does not follow a failover; a forward that must follow the VIP has to name it.

## Proposal (for the owner to change)

### Configuration: an entry names an address, a port and a target

One entry shape, written under the interface or zone it belongs to:

```yaml
wan:
  ports:
    - {proto: tcp, port: 443, to: {nat: 10.0.1.20}}                 # interface address (default)
    - {proto: tcp, port: 8443, on: vip, to: {nat: 10.0.1.20, port: 443}}
    - {proto: tcp, port: 22, on: 203.0.113.9, to: local}            # a named address
    - {proto: udp, port: 51820, to: {wg: wg0}}
    - {proto: udp, port: 500, to: {ipsec: site-b}}
```

- `on:` is an address on that interface, or the word `vip` for its shared address under HA. Absent: the interface's own address. An address not configured on the interface is a validation error.
- `to:` is one of `local` (the firewall's own service), `nat: ADDR[, port: N]` (DNAT, targets in routed subnets under Q-FEAT-5), `wg: NAME`, `ipsec: NAME` (the namespace's tunnel; keys follow Q-VPN-3). Exactly one.
- `port` is a number, a range or a list (R-CFG-33); `from:` limits the sources (as Q-FW-9 and R-FW-41); `comment:` is carried to the ruleset.
- The existing keys stay as the way to say the same thing until the owner retires them: `port_forwards` is `to: nat`, `local_ports` is `to: local` on a LAN zone, the services are `to: local` with a name. The renderer would read both into one typed list, so output and reporting come from one model.

### Reporting: what is open on an address

`dmzctl ports [--address A] [--interface I] [--json]` prints one row per (address, proto, port): the interface, the address, the target (`local ssh`, `nat 10.0.1.20:443`, `wg wg0`, `ipsec site-b`), the allowed sources, and the packet counter of its rule. It is built from the same typed list the renderer uses, never from the live ruleset, so what it shows is what was configured; a `--live` column compares with `ss` for local ports and flags a port that is open but has no listener. The web page and the MCP tool call the same function.

## Questions for the owner

1. **Q-FW-3 reversal.** Is "no `on:` means the interface's own address only, under HA too" the rule for forwards as well, so a forward that must survive a failover names `vip`? Existing configs with a bare forward on an HA pair would stop following the VIP; this needs a warning, and a migration (the validator would say "add `on: vip`").
2. **Where it lives.** Under each interface (`wan.ports`, `lan[].ports`) as above, or one top-level `ports:` list with an `interface:` per entry? The first keeps ports next to addresses, as you asked; the second is one place to read.
3. **To a tunnel.** What does `to: {wg: wg0}` mean: DNAT to the peer's address behind the tunnel, or accept the port on the tunnel interface only? I propose the first for forwards and the second for `local`.
4. **Old keys.** Keep `port_forwards`, `local_ports` and the services as sugar, or retire them on the next schema line? `reference/gateway.schema.json` is yours; I would hand you a patch.
5. **Reporting.** Is configured-only enough for the first cut, with `--live` later?

## Options

- A. Do nothing: the four places stay; add only the `dmzctl ports` listing over them.
- B. The proposal above: one entry shape bound to an address, the old keys as sugar, and the listing.
- C. B and retire the old keys at the next schema line.

## Recommendation

B. The listing (A) is useful by itself and can be built first with no schema change.

## Decision

Not decided.

## Actions

- [ ] Owner answers the five questions and picks an option.
- [ ] Spec: the entry shape in firewall.md; the listing in cli.md; Q-FW-3's R-NAT-2 amended if question 1 is yes.
- [ ] Validator, typed model, renderer, goldens (HA forwards change if question 1 is yes), `dmzctl ports`.
