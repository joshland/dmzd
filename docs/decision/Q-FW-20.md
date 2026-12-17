---
id: Q-FW-20
title: "Publishing several host names on one WAN address: does dmzd run HAProxy?"
status: open
raised: 2026-12-16
decided:
decider: owner
blocks: []
spec: [docs/spec/firewall.md, docs/spec/split-ha.md]
related: [Q-FW-14, Q-HA-48, Q-HA-49]
superseded_by:
kind:
---

# Q-FW-20: Publishing several host names on one WAN address: does dmzd run HAProxy?

Decision: Not decided.

## Question

Should dmzd manage a proxy that sends connections on one WAN address and port to different LAN servers by host name? The owner's original cluster does this with HAProxy, and dmzd split-ha is to replace that cluster ([the white paper](../install/FIREHOL-WHITEPAPER.md)).

Owner (2026-12-16): "Right now, dmzd doesn't handle haproxy, and I am thinknig about integrating haproxy into dmzd. I am unsure it's a good idea, but ultimately, it is one of the shapes of services I need for myself."

## Context

- A port forward maps an address and port to one server. It cannot read a host name.
- `firewall.wan_to_local` admits only `icmp` and `ssh`, so a proxy installed by hand on a dmzd node cannot be reached from the WAN.
- The old cluster passes TLS through by SNI, routes plain HTTP by Host header, and holds no certificates on the firewall.
- Proxied connections end on the node, so they do not survive a failover. Forwarded ones can (R-SPLIT-7).

## Options

- **A. Not on the firewall.** The proxy runs on a LAN machine behind port forwards. Works today. Cost: that machine is a single point of failure unless it gets its own HA.
- **B. A narrow dmzd feature.** `dmzd.yml` lists host names and servers; dmzd renders HAProxy, opens the WAN ports, checks and reloads it, and raises an alert when it fails. TLS passthrough and HTTP by Host only: no certificates, no free-form configuration. Cost: an internet-facing parser on the firewall, and a new service to test under every HA mode.
- **C. General HAProxy management,** with TLS termination or free-form sections. Cost: certificates and keys on the firewall, and a very large surface to validate and support.
- **D. The admin's own HAProxy on the node.** dmzd only opens the WAN ports. Cost: small to build, but the proxy is again configured by hand on two nodes and unknown to the firewall, which is what went wrong in the old cluster.

## Recommendation

**A for the cutover, then B.** A keeps anything unproven out of the replacement. B covers what the old cluster did and stops there; C and D are not recommended.

To settle in the design of B:

- how HAProxy listens for a slice the node does not hold (`net.ipv4.ip_nonlocal_bind` is 0, R-SEC-17);
- whether a dead proxy moves the slice. Proposed: alert first, and move only when the peer's proxy is healthy, because a move also disturbs the slice's forwarded traffic;
- whether the servers need the client's address (PROXY protocol);
- how LAN clients reach the published names (split DNS today, Q-FW-14).

## Decision

Not decided.

## Actions

- [ ] On a decision for B: spec requirements, a contract for the rendered configuration, and bed scenarios for split-ha before any rig run.
