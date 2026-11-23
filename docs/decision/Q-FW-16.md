---
id: Q-FW-16
title: "Which ports other than ssh, dhcp, dns, icmp and api may a LAN zone reach on the firewall itself, and from where"
status: open
raised: 2026-11-21
decided:
decider: owner
blocks: []
spec: [spec/firewall.md]
related: [Q-FW-13, Q-API-1, R-API-8]
superseded_by:
---

# Q-FW-16: Opening other ports on the firewall's own LAN interface

## Question

Owner (2026-11-21), verbatim: "I also need to allow broader access to the firewall's lan interface". What does that mean for the configuration: more of the five services, or ports the box does not offer today?

## Context

- What the box offers a zone is a closed list of service names: `ssh`, `dhcp`, `dns`, `icmp`, `api` (`firewall.lan_to_local`, `lan[].to_local`). Anything else is rejected by the validator
  (`unknown service 'snmp' (allowed: api, dhcp, dns, icmp, ssh)`). The WAN offers `icmp` and `ssh` only. NTP follows `ntp.enabled`.
- There is no way to open another tcp or udp port to the box (a web page, SNMP, a metrics exporter, a second ssh port), and no way to limit a service to some source networks.
- Documented in [HOWTO-NETWORK.md](../admin/HOWTO-NETWORK.md) section 4 as a limit.

## Options

- A. Nothing: the closed list stays (smallest attack surface; the admin uses `api` or ssh forwarding).
- B. A new list `firewall.local_ports` (and a per-zone `lan[].local_ports`): entries `{proto: tcp|udp, port: N | N-M, from?: [CIDR...], comment?}`, accepted on the zone's interface only, LAN zones only, never
  the WAN; `from` limits the sources (default: the zone's client networks). Rendered in the zone's input rules after the services, counted and commented. The validator refuses ports the box itself uses (22 only
  when `ssh` is not in the list is allowed; 53, 67, 8443 and the BGP port are named services or rules), a duplicate entry and a source outside the zone's client networks.
- C. B plus a named service catalogue (`snmp`, `prometheus`, `https`) that expands to ports.
- D. A `from` limit on the existing services only (`ssh` from some networks), no new ports.

## Recommendation

B first (D is a subset of it and can be built as `from` on a service entry later). C adds names without adding capability. The surface grows only when the admin writes an entry; the default stays closed.

## Decision

Not decided.

## Actions

- [ ] Owner picks an option and names the ports and source networks that are wanted now.
- [ ] Spec: a requirement in firewall.md and config.md, schema keys, validator texts, a render test and a golden for a config that uses it (existing goldens do not change: the default renders nothing new).
