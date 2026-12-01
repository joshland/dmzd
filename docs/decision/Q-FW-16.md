---
id: Q-FW-16
title: "Which ports other than ssh, dhcp, dns, icmp and api may a LAN zone reach on the firewall itself, and from where"
status: decided
raised: 2026-11-21
decided: 2026-11-30
decider: owner
blocks: []
spec: [spec/firewall.md]
related: [Q-FW-13, Q-API-1, R-API-8]
superseded_by:
---

# Q-FW-16: Opening other ports on the firewall's own LAN interface

Decision: B: `firewall.local_ports` (R-FW-41) opens extra ports on a LAN zone; key names and defaults need the owner's review.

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

Owner (2026-11-30, 22:10), verbatim, in a list of work for the night: "implement firewall.local_ports".

Taken as the go for option B. The owner named the key only; the details were chosen by the implementing session and need the owner's review: the global `firewall.local_ports` only (no per-zone `lan[].local_ports` yet); entries `{proto, port, from?, zones?, comment?}` with `zones` naming the LAN zones (default every zone); `from` is any list of IPv4 networks, not limited to the zone's own networks (anti-spoof drops a wrong source anyway); the validator refuses the ports dmzd serves itself (53, 67, 123, 179, 8443) and tcp 22 where the zone has the `ssh` service. Built as R-FW-41.

## Actions

- [x] Owner picks an option (B, 2026-11-30). Owner reviews the key names and defaults above.
- [x] Spec: R-FW-41 in firewall.md, the key in config.md, validator texts, render tests (no golden: no example uses the key).
- [ ] Schema key in `reference/gateway.schema.json` (the owner's file): [Q-CFG-9](Q-CFG-9.md).
