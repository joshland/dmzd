---
id: Q-FW-20
title: "Publishing several host names on one WAN address: does dmzd run HAProxy?"
status: decided
raised: 2026-12-16
decided: 2026-12-16
decider: owner
blocks: []
spec: [docs/spec/firewall.md, docs/spec/split-ha.md]
related: [Q-FW-14, Q-HA-48, Q-HA-49]
superseded_by:
kind:
---

# Q-FW-20: Publishing several host names on one WAN address: does dmzd run HAProxy?

Decision: Option B: dmzd runs a contained HAProxy on the firewall, TLS passthrough by SNI; port 80 only for Let's Encrypt checks and the redirect to HTTPS.

## Question

Should dmzd manage a proxy that sends connections on one WAN address and port to different LAN servers by host name? The owner's original cluster does this with HAProxy, and dmzd split-ha is to replace that cluster ([the white paper](../install/FIREHOL-WHITEPAPER.md)).

Owner (2026-12-16): "Right now, dmzd doesn't handle haproxy, and I am thinknig about integrating haproxy into dmzd. I am unsure it's a good idea, but ultimately, it is one of the shapes of services I need for myself."

## Context

- A port forward maps an address and port to one server. It cannot read a host name.
- `firewall.wan_to_local` admits only `icmp` and `ssh`, so a proxy installed by hand on a dmzd node cannot be reached from the WAN.
- The old cluster's HAProxy always listens on every public address on both nodes, through `net.ipv4.ip_nonlocal_bind = 1` (owner, 2026-12-16). dmzd must keep that behaviour; `FreeBind=yes` on the proxy's sockets gives it without the global setting.
- The old cluster passes TLS through by SNI, routes plain HTTP by Host header, and holds no certificates on the firewall.
- Proxied connections end on the node, so they do not survive a failover. Forwarded ones can (R-SPLIT-7).

## Options

- **A. Not on the firewall.** The proxy runs on a LAN machine behind port forwards. Works today. Cost: that machine is a single point of failure unless it gets its own HA.
- **B. A narrow dmzd feature.** `dmzd.yml` lists host names and servers; dmzd renders HAProxy, opens the WAN ports, checks and reloads it, and raises an alert when it fails. TLS passthrough and HTTP by Host only: no certificates, no free-form configuration. Cost: an internet-facing parser on the firewall, and a new service to test under every HA mode.
- **C. General HAProxy management,** with TLS termination or free-form sections. Cost: certificates and keys on the firewall, and a very large surface to validate and support.
- **D. The admin's own HAProxy on the node.** dmzd only opens the WAN ports. Cost: small to build, but the proxy is again configured by hand on two nodes and unknown to the firewall, which is what went wrong in the old cluster.

## Recommendation

**B, TLS by SNI first.** (The first version of this record said A for the cutover, then B. The owner's answer of 2026-12-16 rules A out.)

```yaml
publish:                                  # a sketch, not a schema
  - wan_ip: 203.0.113.11                  # a slice's WAN VIP
    ports: [443]
    hosts:
      - {name: app.example.org, to: 10.30.0.20}
      - {name: "*.media.example.org", to: 10.30.0.21, to_port: 8443}
```

A connection with no name, or an unknown one, is closed. Servers are addresses, never names, so the proxy needs no DNS.

### Containment

HAProxy reads the start of a TLS connection from anyone on the internet. Assume it can be taken over, and limit what that gives:

| Layer | Rule | What it stops |
|---|---|---|
| Sockets | systemd opens the WAN ports (`FreeBind=yes`) and hands them to HAProxy | HAProxy never needs a privilege, not even to bind port 443 |
| Identity | Its own user, no capabilities, `NoNewPrivileges` | Changing the firewall, the addresses or the routes |
| Outbound | An nftables `output` rule: this user may open connections only to the published servers and ports | Using the firewall as a way into the LAN, the peer, or dmzd's API |
| Files | `ProtectSystem=strict`, `ProtectHome`, only its own configuration readable; `/etc/dmz` hidden | Reading keys and secrets |
| Kernel | `SystemCallFilter`, `MemoryDenyWriteExecute`, `RestrictNamespaces`, `RestrictAddressFamilies` | A large part of the kernel's attack surface |
| Resources | `MemoryMax`, `TasksMax`, a connection limit, a lower CPU weight than the HA guard | A flood on the proxy starving the election or the API |
| Content | TLS passed through: no certificates or keys. No admin socket on the network, no statistics page, no Lua | Anything of value inside the process |

What containment does not stop: a taken-over proxy can still reach the published servers and ports, and see or alter the plain parts of what it relays. TLS protects the rest.

A network namespace of its own was considered. It isolates more, but it needs extra addresses and NAT on both sides and complicates failover. The outbound rule gives most of the benefit.

### Tried, 2026-12-16

HAProxy 3.5.0 from Arch. The first five in a throwaway network namespace, the rest under a user's systemd. Not yet tried: a real dmzd node, a system unit, load, a split pair.

| Tried | Result |
|---|---|
| Two names on one port go to the right servers; no name, or an unknown one, is closed | yes |
| It listens for an address the node does not hold, and serves it as soon as the address arrives | yes: no restart at failover, and `ip_nonlocal_bind` stays 0 (R-SEC-17) |
| A connection open during a reload keeps working | yes |
| With the outbound rule, a published server is reachable | yes |
| With the outbound rule, another LAN host, and another port on a published server, are not | yes, both blocked |
| It runs with no capabilities | yes |
| It starts with the file, kernel and resource limits above | yes, with `AF_UNIX` allowed: systemd's ready notice needs it. `ProtectHome=yes` hid the notice under a user's systemd, whose socket is in `/run/user`; to be confirmed in a system unit |

HAProxy 3.5 refuses a configuration with the `master-worker` keyword; `-Ws` on the command line replaces it.

### Settled

1. **Port 80** (owner, below): kept for Let's Encrypt. Only `/.well-known/acme-challenge/` is passed to the server, by Host header; every other request gets a redirect to HTTPS. Ordinary plain HTTP is never forwarded.
2. **A dead proxy:** systemd restarts it and an alert is raised; the slice does not move. Moving it would disturb forwarded traffic, and the same bad configuration is on the peer.
3. **The client's address:** a server sees the firewall as the client, as in the old cluster. PROXY protocol is an option per server, off by default.

The servers use the slice's LAN VIP as their default gateway (owner, below). The proxy does not need that, because the server answers it on the LAN; what the servers send out, and plain port forwards, do.

### Limits to document

- Connections through the proxy are lost at failover. Accepted by the owner, below.
- If one certificate covers names on two servers, a browser may reuse one connection for both names, and the request reaches the wrong server. Use separate certificates, or have the server answer 421.
- HTTP/3 (UDP 443) is not proxied; browsers fall back to TCP.

## Decision

Owner (2026-12-16), verbatim: "I think that this is potentially effective for SNI based tls proxying. That is the core of the configuration.  Lost sessions are accepted, as most web traffic tolerates this very well.  In this configuration, the haproxy would need to run on the firewall.  COntainment strategies would be best as well."

Owner (2026-12-16, later), verbatim: "We probably need port 80 for LetsEncrypt.  I think that was the original intent.  The current HAProxy uses pass through TLS based upon SNI and it depends upon the upstream serfvers using the firewall as their default gateway - exactly the configuration that split-ha provides. I agree with SNI-only HAProxy feature."

What this means: build B. The proxy runs on the firewall (A is out), TLS by SNI is the core, port 80 serves Let's Encrypt, connections lost at failover are accepted, and it is contained as described above.

## Actions

- [x] Spec requirements (R-FW-47 to R-FW-49, R-VAL-459), the `publish` section, the rendered proxy with its socket and firewall rules, tests (2.5.3).
- [x] The split-ha scenario on the local bed, before any rig run (S2, 2026-12-16).
- [x] A rig block: phase SP. Run 1802 (2.5.5, 2026-12-16) passed every check of the proxy and of split-ha; its one failure was a name lookup lost on the rig's own side path.
