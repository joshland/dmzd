---
id: Q-VPN-3
title: "Where an IPsec tunnel is configured: the key shape beside the WireGuard namespaces"
status: decided
raised: 2026-12-03
decided: 2026-12-03
decider: owner
blocks: [R-IPSEC-3, R-IPSEC-4, R-IPSEC-5, R-IPSEC-19]
spec: [ipsec.md, vpn.md]
related: [Q-VPN-2, Q-VPN-1]
superseded_by:
---

# Q-VPN-3: Where an IPsec tunnel is configured: the key shape beside the WireGuard namespaces

Decision: Option A: a top-level `ipsec:` object whose tunnels name a `namespace:`; to be revisited if it proves wrong.

## Question

R-IPSEC-3 sketches `vpn.ipsec.tunnels` and marks the names "(to confirm)". The schema work for IPsec cannot start before the shape is fixed, and the sketch does not fit the schema as it is.

## Context

In `reference/gateway.schema.json` (the owner's file) `vpn` is a map of **namespaces by name** (`^[a-z][a-z0-9-]{0,11}$`, not `lan wan ha main local internet default`). Each namespace has `transit` and `tunnels`, and a tunnel (`vpnTunnel`) is a WireGuard tunnel: `name`, `listen_port`, `address` required, `isolate`, `policy`, `peers`. So `vpn.ipsec` would today be a namespace called `ipsec`, and `vpn.ipsec.tunnels` its WireGuard tunnel list. An IPsec tunnel shares with WireGuard the namespace, the peer policy and the name rules (R-IPSEC-5, R-IPSEC-9), but has none of `listen_port`, `address` as an interface address, `peers`, and has `peer`, `local`, `auth`, `ike`, `esp`, `local_networks`, `peer_networks`.

`schema_v2.json` (the delta over the reference, `internal/sysctl/schema_*.go`) may add keys for schema_version 2; the reference stays the owner's.

## Options

- **A. A top-level `ipsec:` object** (schema 2): `ipsec: {tunnels: [{name, peer, local, auth, ike, esp, local_networks, peer_networks, namespace, inbound}]}`. No collision with `vpn`. `namespace` names a `vpn` namespace (or a new one, created for the tunnel) so isolation, transit and policy reuse the WireGuard machinery. The two kinds stay visibly apart in the file.
- **B. Inside the namespace**: a second list in `vpn.<ns>`, `ipsec: [...]`, beside `tunnels`. The namespace is explicit by position; one place to read everything delivered into a namespace. Changes `vpnNamespace` (`additionalProperties: false` today), so schema 2 must replace a `$defs` entry of the reference.
- **C. One list of tunnels with a `type`**: `vpn.<ns>.tunnels[]` gains `type: wireguard | ipsec`. Smallest vocabulary for an admin, but `vpnTunnel` requires WireGuard keys and the validator and schema would branch on `type` everywhere.
- **D. The spec's sketch, `vpn.ipsec.tunnels`, with `ipsec` reserved** as a namespace name. Reads well; breaks any existing document that uses `ipsec` as a namespace name and makes `vpn` a map with one special key.

## Recommendation

**A.** It needs no change to the reference schema's `vpn`, keeps two different tunnel kinds apart, and `namespace:` still lands the tunnel where R-IPSEC-6 and R-VPN-8 want it. B is second (best for "what is in this namespace"), with C and D worse for the schema and the validator. If A: the tunnel name is unique across WireGuard tunnels, IPsec tunnels and namespaces (the same rule as today), and `dmzctl vpn status` shows both kinds (R-IPSEC-16).

## Decision

Owner (2026-12-03), verbatim: "q-vpn-3: option A, if we hate it we can revisit"

Option A: a top-level `ipsec:` object (schema 2), tunnels naming a `namespace:`. No change to the owner's `reference/gateway.schema.json`.

## Actions

- [ ] On a decision: the schema fragment in `internal/sysctl`, `schema_v2.json`, the validator (R-IPSEC-4), the model and the renderer, with the spec ids updated from "(to confirm)".
