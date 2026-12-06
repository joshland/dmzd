---
id: Q-NET-9
title: "A management and services endpoint: a separate address, outside routing, for OOB management, monitoring and services that need an IPv4 destination"
status: decided
raised: 2026-12-03
decided: 2026-12-03
decider: owner
blocks: []
spec: [spec/net.md, spec/firewall.md]
related: [Q-HA-39, Q-FW-17, Q-FW-18, Q-CFG-11, Q-RIG-4, Q-APPLY-6, Q-OVL-1]
superseded_by:
---

# Q-NET-9: A management and services endpoint

Decision: `endpoint[]`, a named list of per-node endpoints (oob, mgmt, ...): macvlan with a source policy route first, never forwarded, dual stack, address in node.yml and policy in dmzd.yml.

## Question

Owner (2026-12-03), verbatim, first as a note to Q-HA-39: "future answers to q-ha-39: possibly a network namespace or macvlan with a separate address that can be attached to the wan interface specifically for services.  This would not participate in routing, and would only be a destination for things like dhcp relay"

and then: "Let us expand the service-endpoint to be management and services endpoint.  It can provide OOB, or specific services which can be added for whatever the admin likes.  We will need a clean way to configure it and clear use cases.  It will also facilitate split-ha as a reasonable endpoint for monitoring and observabiltiy purposes."

## What it is

One extra address per node, on its own L3 context, attached to an interface the admin chooses. It **does not take part in routing**: the node never forwards to or from it, it has its own default route (or none), and nothing in the main routing table points at it. It exists to be a **destination**: the place a person, a monitor or a relay reaches the node itself, whatever state the data plane is in. It is closed by default; the admin lists what it offers.

## Use cases

| # | Use | What it needs from the endpoint |
|---|---|---|
| 1 | **Out-of-band management**: ssh and the API on a network that survives a routing or firewall mistake on the main plane | an address on a separate NIC or VLAN (or the WAN segment), ssh and `api` offered, admitted in the hold (Q-FW-18) |
| 2 | **Observability**: Prometheus scrapes the node, logs and traces leave from it; in split-ha each node has a stable identity while the VIPs move | the metrics listener bound to it; an address that is the node's alone (Q-RIG-4 could scrape instead of push) |
| 3 | **A destination for what needs IPv4** while the control plane is IPv6-first: a DHCP relay's server address, an IPv4-only peer (Q-HA-39) | Kea (or the relay target) listening on the endpoint address |
| 4 | **Split-ha**: the node's own address for the pair, the witness and the admin when both slices have moved ([SPLIT-HA.md](../dev/SPLIT-HA.md): "all recovery requires the console or one of the pairs") | reachable from the peer and from the admin network; an extra heartbeat path independent of the data plane |
| 5 | **Any other service the admin adds**: SNMP, a syslog collector, a captive page, a bastion | a port entry (proto, port, sources) offered on the endpoint |

## Configuration (sketch, to confirm)

The address belongs to the node, the policy is the cluster's (Q-CFG-11: node-only values in `node.yml`, one shared `dmzd.yml`). Nothing new is needed in the shared file: the endpoint is an **address name** of Q-FW-17.

```yaml
# node.yml (this node only)
endpoint:
  interface: wan0              # where it attaches: any interface, a VLAN, a dedicated NIC
  address: [192.0.2.11/24, "2001:db8::11/64"]
  gateway: 192.0.2.1           # optional: the endpoint's own default route, never the node's
```

```yaml
# dmzd.yml (shared by the pair)
firewall:
  ports:
    - {proto: tcp, port: 22,   address: endpoint, to: local, from: [192.0.2.0/24]}
    - {proto: tcp, port: 8443, address: endpoint, to: local}                  # the API
    - {proto: tcp, port: 9100, address: endpoint, to: local, from: [198.51.100.0/24]}   # metrics
    - {proto: udp, port: 67,   address: endpoint, to: local}                  # DHCP relay target (Kea)
```

- `address: endpoint` is the same vocabulary as `address: wan` and `address: wan.vip`: one place to read ("what is open on this address"), and `dmzctl ports` lists the endpoint like any other address.
- A service that listens on an address (the API, Kea, the metrics listener) takes `listen: endpoint` in the shared file, resolved on each node from its own `node.yml`.
- Default closed: no `endpoint` key means no endpoint; an endpoint with no entry offers nothing (ping aside); no entry ever forwards.

## Mechanisms

- **A. macvlan on the chosen interface, with a source policy route.** The address sits on a macvlan in the main namespace; services bind the address; `ip rule from <endpoint address>` sends the replies out through the endpoint's own table and gateway, so the main routing table is not used. Simple, no service has to move; the isolation is by rule, not by namespace.
- **B. A network namespace** (the pattern `dmz-vpn@<ns>` already uses): the macvlan lives in the namespace with its own routing table; the services that serve the endpoint run inside it. True isolation; each service needs a second instance in the namespace (sshd, the API, Kea), which is heavier.
- **C. A VRF** with services bound to it (`tcp_l3mdev_accept`, `BindToDevice`): kernel-native separate routing, services stay in the main namespace but need VRF-aware binding. Less used here, less proven.

## Recommendation

A for the first build: it serves use cases 1, 2, 3 and 5 with the least new machinery, and the firewall rules (`iifname`/`ip daddr` of the endpoint, source-metered like the WAN's ssh) carry the isolation. B is the upgrade when an admin needs a service that must not see the main routing table at all; the configuration above does not change between A and B, only where the listener runs. C stays an option.

## Questions for the owner

1. **Mechanism:** A first, B when needed, as recommended?
2. **Attachment:** one endpoint per node, attached to one interface of the admin's choice (WAN, a LAN, a VLAN, a dedicated NIC)? Or several?
3. **Name:** `endpoint` (as sketched), or `management`, `oob`?
4. **Files:** the address in `node.yml`, the services as `firewall.ports` entries with `address: endpoint` in `dmzd.yml`: as you meant by "management is cluster level" (the policy) with the address being the node's?
5. **Never forwarded:** the endpoint offers local services only and the node never forwards to or from it, with no way to turn that on? (A zone that can reach LANs through it is a second firewall policy; I would not build it.)
6. **IPv6:** the endpoint carries an IPv6 address and, with IPv6-first, the same ports on it; is a dual-stack endpoint the default?
7. **Hold and takeover:** the endpoint's network counts as a configured range for the hold (Q-FW-18), so ssh from it is admitted before the first apply and in strict mode. Agreed?
8. **Observability:** may the metrics listener (and Q-RIG-4's choice of pull against push) assume the endpoint when it exists, so Prometheus scrapes a per-node address?

## Decision

Owner (2026-12-03), verbatim: "q-net-9: 1. a first, b when needed. 2. Plan for possibly several, 3. endpoint, with names endpoint[].name: oob, endpoint[].name: mgmt, etc, 4. address in node, policy in dmzd.  5. never forwarded.  6. dual stack default.  7. yes.  8. yes."

1. **Mechanism:** A (macvlan with a source policy route) first; B (a namespace) when an endpoint needs it. The configuration does not change between them.
2. **Several endpoints are planned for.** The key is a **list**, each entry named.
3. **The key is `endpoint`, a list: `endpoint[].name`** (`oob`, `mgmt`, ...). A name is a lowercase label like a zone name.
4. **The address is in `node.yml`, the policy in `dmzd.yml`.**
5. **Never forwarded**, with no switch to allow it. An endpoint offers local services only.
6. **Dual stack is the default:** an endpoint carries an IPv4 and an IPv6 address, and the same ports are offered on both unless an entry says otherwise.
7. **The hold admits it:** an endpoint's network counts as a configured range for the hold (Q-FW-18), so ssh from it works before the first apply and in strict mode.
8. **The metrics listener may assume an endpoint when one exists**, so a Prometheus can scrape a per-node address. Q-RIG-4's decision (push from the node) stands for the rigs; pull becomes possible wherever an endpoint is configured.

Written out, with the list form:

```yaml
# node.yml (this node only)
endpoint:
  - name: oob
    interface: eno3                      # any interface, a VLAN, a dedicated NIC
    address: [192.0.2.11/24, "2001:db8:1::11/64"]
    gateway: 192.0.2.1                   # optional: this endpoint's own default route
  - name: mgmt
    interface: wan0
    address: [198.51.100.11/24]
```

```yaml
# dmzd.yml (shared by the pair)
firewall:
  ports:
    - {proto: tcp, port: 22,   address: endpoint.oob,  to: local, from: [192.0.2.0/24]}
    - {proto: tcp, port: 8443, address: endpoint.oob,  to: local}
    - {proto: tcp, port: 9100, address: endpoint.mgmt, to: local, from: [198.51.100.0/24]}
    - {proto: udp, port: 67,   address: endpoint.mgmt, to: local}      # DHCP relay target
```

`address: endpoint.<name>` and `listen: endpoint.<name>` are the same symbolic address names as `address: wan.vip` in Q-FW-17; each node resolves them from its own `node.yml`. A document that names an endpoint no node.yml defines is a validation error on that node.

## Actions

- [x] Owner answers (2026-12-03).
- [x] Spec: the `endpoint` key in node.yml (net.md), the address name in firewall.md, `listen:` in the services that bind; the hold's admission (R-FW-42). (2026-12-06: R-NET-14 and R-FW-46, planned)
- [ ] Use cases as snippets (docs/snippets) with a validated example each: OOB ssh, metrics scrape, DHCP relay target.
