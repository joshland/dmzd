---
id: Q-FW-17
title: "One way to describe a port: bound to an address, with a target; and one way to show them"
status: decided
raised: 2026-12-03
decided: 2026-12-03
decider: owner
blocks: []
spec: [spec/firewall.md, spec/cli.md]
related: [Q-HA-39, Q-CFG-10, Q-FW-3, Q-FW-9, Q-FW-15, Q-FW-16, Q-FEAT-5, Q-VPN-3]
superseded_by:
---

# Q-FW-17: One way to describe a port, and one way to show them

Decision: Option B: one entry shape bound to an address (the interface's own by default), the old keys as sugar, and a configured-only `dmzctl ports` listing; `--live` later.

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

Amended 2026-12-03 after the owner's second note (below): the entries are **not** under the interfaces. `firewall` and `vpn` are already the shared sections of an HA pair (`SharedSections`, internal/api/sync.go), and `wan`, `lan` and `ha` are the node-local ones. A port entry under `wan:` would be node-local and would never sync, so the entry lives in the shared `firewall` section and names its address symbolically, which each node resolves to its own address:

```yaml
firewall:
  ports:
    - {proto: tcp, port: 443, to: {nat: 10.0.1.20}}                  # address: wan (the default)
    - {proto: tcp, port: 8443, address: wan.vip, to: {nat: 10.0.1.20, port: 443}}
    - {proto: tcp, port: 22, address: wan.203.0.113.9, to: local}          # a literal address of that interface
    - {proto: udp, port: 51820, to: {wg: wg0}}
    - {proto: udp, port: 500, to: {ipsec: site-b}}
```

- `address:` is `<interface>` (its own address: the default is `wan`), `<interface>.vip` (its shared address under HA) or `<interface>.<address>` (an address configured on it). So "close to interfaces and addresses" holds by reference, and the same shared text is right on both nodes (each node's own address differs, the name does not). An address not on the interface is a validation error.
- The rest (`to:`, `port`, `from:`, `comment:`, the old keys as sugar) is as before.

### Reporting: what is open on an address

`dmzctl ports [--address A] [--interface I] [--json]` prints one row per (address, proto, port): the interface, the address, the target (`local ssh`, `nat 10.0.1.20:443`, `wg wg0`, `ipsec site-b`), the allowed sources, and the packet counter of its rule. It is built from the same typed list the renderer uses, never from the live ruleset, so what it shows is what was configured; a `--live` column compares with `ss` for local ports and flags a port that is open but has no listener. The web page and the MCP tool call the same function.

## Owner's second note (2026-12-03)

Verbatim: "With the split between node-local settings, and dmzd global settings, I thinkt hat the firewall and VPN features should not be in under the interfaces themsevles."

This replaces the "under each interface" shape of the first draft (question 2 below is answered by it). The format questions in the same message are [Q-CFG-10](Q-CFG-10.md).

## Owner's third note (2026-12-03)

Verbatim: "q-fw-17: I think that the confusion is between _configuration_ and _reporting_. We want configuration to be predictable and concise.  We want reporting to be flexible and informative. I want to avoid the admin reading multiple sections to understand the firewall rules and nat entries, and that should also be facilitated by commands to report on open ports for addresses.  All firewalls suffer from this tension."

Two principles follow, and they settle the shape: (1) **configuration is one concise form** (the `ports` entry; no second place for the same fact); (2) **reporting joins what configuration keeps apart**: `dmzctl ports` shows, per address, the firewall rule, the NAT entry, the local service and the tunnel in one table, so the admin never reads several sections to learn what an address does. The first draft's reporting section stands, and widens: the listing covers every source of an open port, the old keys included (services, `local_ports`, `port_forwards`, pinholes, BGP, the overlay port), not only the new `ports` entries.

The other half of the note (a different VIP strategy, an IPv6 control plane) is [Q-HA-39](Q-HA-39.md).

## Finding: `on` cannot be a key (2026-12-03)

The loader reads YAML 1.1 as PyYAML does (kept on purpose), so an unquoted `on`, `off`, `yes` and `no` are booleans **as keys too**: `{on: wan}` loads as a mapping whose key is `true` (checked with `config.Parse`). The draft's `on:` key would never reach the validator under its own name. The key is therefore `address:` (as above); every draft line that said `on:` now says `address:`. `dmzctl fmt` (Q-CFG-10) will report a plain `on`, `off`, `yes` or `no` used as a key or value, because it is almost always a mistake.

The symbolic addresses include the per-node endpoints of [Q-NET-9](Q-NET-9.md): `address: endpoint.<name>`.

## Questions for the owner

1. **Q-FW-3 reversal.** Is "no `address:` means the interface's own address only, under HA too" the rule for forwards as well, so a forward that must survive a failover names `vip`? Existing configs with a bare forward on an HA pair would stop following the VIP; this needs a warning, and a migration (the validator would say "add `on: vip`").
2. **Where it lives.** Answered: the shared `firewall` section (`firewall.ports`), naming `address:` symbolically. Open only: `firewall.ports`, or a new shared `ports:` section (which must then be added to `SharedSections`)?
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

Owner (2026-12-03), verbatim: "q-fw-17: option b, --live can be later."

Option B: the single `firewall.ports` entry shape bound to an address (`address:`, the interface's own by default; the VIP only when named), the old keys (`port_forwards`, `local_ports`, the services) kept as sugar read into the same typed list, and `dmzctl ports` built from that list. Reporting is configured-only first; `--live` is later.

How the five questions stand:

1. **Q-FW-3 reversal:** settled by the owner's rule of the first note ("Even in VIP situations, we default to interface-specific addresses"): a forward with no `address:` means the interface's own address; one that must follow a failover names the VIP. The implementation adds a warning for an HA pair's bare forward and says to add `address: <iface>.vip`.
2. **Where it lives:** `firewall.ports`, the same section as `firewall.nat` (Q-FW-15, "put nat under firewall"). This is my reading, not a separate answer.
3. **`to: {wg: ...}`:** not answered; my proposal stands (DNAT to the peer's address behind the tunnel for forwards, accept on the tunnel interface for `local`). It does not block the first build, which has `local` and `nat` only; the tunnel targets follow when the owner answers.
4. **Old keys:** sugar, by option B.
5. **Reporting:** configured-only first, by the owner's answer.

## Actions

- [x] Owner picks B, `--live` later (2026-12-03). [ ] Question 3 (the meaning of the tunnel targets).
- [ ] Spec: the entry shape in firewall.md; the listing in cli.md; Q-FW-3's R-NAT-2 amended if question 1 is yes.
- [ ] Validator, typed model, renderer, goldens (HA forwards change if question 1 is yes), `dmzctl ports`.
