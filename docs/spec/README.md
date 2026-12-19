# dmzd behaviour specification (component specs)

What dmzd does **now**, one file per component. Every area of the behaviour is here; the history, options and arguments behind a requirement are in the decision records ([../decision/](../decision/)), and the interface contracts are in [../contracts/](../contracts/).

## Conventions

- **Current behaviour only.** History, options and arguments live in the decision records ([../decision/](../decision/)); a spec file says what is built, what is a known gap, what is planned.
- **A requirement** is a paragraph that starts `**R-<AREA>-<n>** (<status>; <evidence>)`. Ids are numbered from 1 per area and never reused. **Shall** marks the requirement; text without
  "shall" explains. Status: `built`, `built, gap` (built, and a difference from the decision or a limit is named in the text), `planned`, `not built`.
- **Evidence** names what proves it: Go tests by name (or the id in a test's name or comment, which `tools/specgate.py` finds), `rig <block>` (the rig suites), `golden <example>`.
- **Decisions.** A requirement that follows from a decision cites it (`Q-DNS-6`). A decision is done only when the spec change it names is made.
- **Contracts.** Where two components, or two nodes, talk, the message, the transport, the authority and the failure behaviour are specified once in [../contracts/](../contracts/) and the component
  specs link to it. Every bug of rig campaign 2026-11 that was not a typo sat at such an interface.
- **The gate.** `python3 tools/specgate.py` (part of `make check`) fails when: a test or code comment cites an id of a migrated area that is not defined here; a requirement has no status;
  a decision, contract or spec file named in a requirement does not exist; non-test Go code cites a requirement that is `not built` or `planned`; a relative markdown link under docs/ points at a missing file.
  It lists, without failing, the requirements nothing cites (rig-only evidence is fine), and warns about `built` requirements that name no test, rig block or golden and that nothing cites (to become an error once the backlog is clear).

## Migrated areas

| Area | File | Contracts |
|---|---|---|
| DNSN (lease names for dnsdist) | [dns-names.md](dns-names.md) | [lease-event](../contracts/lease-event.md), [names-socket](../contracts/names-socket.md), [dnsdist-console](../contracts/dnsdist-console.md), [dns-events-api](../contracts/dns-events-api.md) |
| HA (static-VIP high availability) | [ha.md](ha.md) | [ha-state](../contracts/ha-state.md), [peer-sync](../contracts/peer-sync.md) |
| ELECT (keepalive-dmzd: the native HA elector that replaces keepalived for a dmzd-only pair; planned) | [ha-elector.md](ha-elector.md) | [ha-lease](../contracts/ha-lease.md), [ha-guard](../contracts/ha-guard.md), [ha-state](../contracts/ha-state.md) |
| SPLIT (split-ha: a live VIP slice on each node, DHCP hands each client its slice's VIP as gateway; the initial LAN-side mode) | [split-ha.md](split-ha.md) | [ha-state](../contracts/ha-state.md) |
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
| NET, LINK (networkd files, links, addresses, routes) | [network.md](network.md) | |
| TIME (chrony on the host, NTP for the LAN zones, DHCP option 42) | [time.md](time.md) | [ha-state](../contracts/ha-state.md) (the role that picks the sources) |
| FW, NAT (the nftables ruleset) | [firewall.md](firewall.md) | |
| VPN (WireGuard namespaces, policy, enrolment, sites) | [vpn.md](vpn.md) | |
| IPSEC (IPsec site-to-site, route-based, in namespaces) | [ipsec.md](ipsec.md) | |
| APPLY (plan, apply, rollback timer, confirm) | [apply.md](apply.md) | |
| CLI (dmzctl, dmz-client, dmz-setup, exit codes) | [cli.md](cli.md) | |
| PATH (files, units, ownership) | [paths.md](paths.md) | |
| API (the management API: socket, tokens and scopes, listener, peer calls) | [api.md](api.md) | [peer-sync](../contracts/peer-sync.md), [dns-events-api](../contracts/dns-events-api.md) |
| OVL (the admin overlay, `wgadm-*`) | [overlay.md](overlay.md) | |
| ALERT (the alert engine; the ids are in [../ALERT-CATALOGUE.md](../admin/ALERT-CATALOGUE.md)) | [alerts.md](alerts.md) | |
| DOC (`dmzctl doctor`: the MTU checks, link and path probes, the internet probe) | [doctor.md](doctor.md) | |
| RT, RTG (static routes, internal routing with BIRD/OSPF) | [routing.md](routing.md) | |
| MWAN (multi-WAN: uplinks, health checks, tiers; planned) | [multiwan.md](multiwan.md) | |
| AI (the skill, `dmz-mcp`, `dmzctl secret`, `dmzctl diagram`) | [ai.md](ai.md) | |
| MIG (the OPNsense migrator) | [migrate.md](migrate.md) | |
| WEB (the web bootstrap, `dmzd-webbs`: the browser form, its shapes, the install) | [webbs.md](webbs.md) | |
| ACME (Let's Encrypt over HTTP-01: client, responder, storage, renewal) | [acme.md](acme.md) | |
| NB (keys and features that are not built) | [not-built.md](not-built.md) | |
