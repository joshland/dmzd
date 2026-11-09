# dmzd behaviour specification (component specs)

What dmzd does **now**, one file per component. This directory is the pilot of the model decided on 2026-11-09 (component specs + communication contracts); it starts with the lease-names
area ([dns-names.md](dns-names.md), contracts in [../contracts/](../contracts/)). The other areas still live in the formula's frozen spec (`../dmz-formula/docs/spec/`) and in
`docs/design/`; they move here one area at a time, by copying the formula's file and folding in [../DEVIATIONS.md](../DEVIATIONS.md).

## Conventions

- **Current behaviour only.** History, options and arguments live in the decision records ([../decision/](../decision/)); a spec file says what is built, what is a known gap, what is planned.
- **A requirement** is a paragraph that starts `**R-<AREA>-<n>** (<status>; <evidence>)`. Ids are numbered from 1 per area and never reused. **Shall** marks the requirement; text without
  "shall" explains. Status: `built`, `built, gap` (built, and a difference from the decision or a limit is named in the text), `planned`, `not built`.
- **Evidence** names what proves it: Go tests by name (or the id in a test's name or comment, which `tools/specgate.py` finds), `rig <block>` (the rig suites), `golden <example>`.
- **Decisions.** A requirement that follows from a decision cites it (`Q-DNS-6`). A decision is done only when the spec change it names is made.
- **Contracts.** Where two components, or two nodes, talk, the message, the transport, the authority and the failure behaviour are specified once in [../contracts/](../contracts/) and the component
  specs link to it. Every bug of rig campaign 2026-11 that was not a typo sat at such an interface.
- **The gate.** `python3 tools/specgate.py` (part of `make check`) fails when: a test or code comment cites an id of a migrated area that is not defined here; a requirement has no status;
  a decision, contract or spec file named in a requirement does not exist. It lists, without failing, the requirements nothing cites (rig-only evidence is fine).

## Migrated areas

| Area | File | Contracts |
|---|---|---|
| DNSN (lease names for dnsdist) | [dns-names.md](dns-names.md) | [lease-event](../contracts/lease-event.md), [names-socket](../contracts/names-socket.md), [dnsdist-console](../contracts/dnsdist-console.md), [dns-events-api](../contracts/dns-events-api.md) |
| HA (static-VIP high availability) | [ha.md](ha.md) | [ha-state](../contracts/ha-state.md), [peer-sync](../contracts/peer-sync.md) |
| SW (HA with a shared WAN port: config, guard, pivots, takeback) | [shared-wan.md](shared-wan.md) | [ha-guard](../contracts/ha-guard.md), [ha-state](../contracts/ha-state.md) |
| SW (the single-ip lease, the witness, the link-local transport and pairing) | [shared-wan-lease.md](shared-wan-lease.md) | [ha-lease](../contracts/ha-lease.md), [ha-guard](../contracts/ha-guard.md) |
| DHCP (Kea DHCPv4 per LAN zone) | [dhcp.md](dhcp.md) | [lease-event](../contracts/lease-event.md) (schema 2 lease names) |
| BGP (BIRD: VPN peer sessions and a bird WAN) | [bird.md](bird.md) | |
| LOG (logging and monitoring) | [logging.md](logging.md) | |
| V6, HE (IPv6, prefix delegation, 6in4 tunnels) | [ipv6.md](ipv6.md) | |
| SEC (security requirements) | [security.md](security.md) | |
| DNS (dnsdist in front of Knot Resolver; lease naming rules) | [dns.md](dns.md) | |
| CFG (the gateway.yml configuration) | [config.md](config.md) | |
| VAL (validation: the error list, warnings, post-render checks) | [validation.md](validation.md) | |
