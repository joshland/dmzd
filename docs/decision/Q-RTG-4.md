---
id: Q-RTG-4
title: "Routes BIRD learns: associate them with zones automatically, bounded by remote_networks allow and deny"
status: decided
raised: 2026-11-25
decided: 2026-11-25
decider: owner
blocks: []
spec: [docs/spec/config.md (R-CFG-53), docs/spec/validation.md (R-VAL-443), docs/spec/firewall.md (R-NAT-7), docs/spec/routing.md]
related: [Q-FW-13, Q-FW-15, Q-RTG-3]
superseded_by:
---

# Q-RTG-4: Routes BIRD learns: associate them with zones automatically, bounded by remote_networks allow and deny

## Question

Owner, 2026-11-22: learn the routes BIRD installs and associate each with a zone automatically, and keep `remote_networks` as the explicit trust bound (broad CIDRs allowed), with a way to forbid networks inside it. The shape was agreed in discussion that day. This record writes it down for the decision.

## Context

Today `lan[].remote_networks` (R-CFG-53) is a static list. Each prefix in it gets four privileges: masquerade, legal source, the resolver and time service, and use as a port-forward or SNAT target (R-NAT-7). A prefix BIRD learns that is not in the list is routed but gets none of them.

## Options

- **A. The agreed shape** (recommended): `remote_networks: {allow: [10.0.0.0/8], deny: [...], learn: bgp}`.
  - **The list form stays** and means `allow`, with learning off.
  - **A prefix inside allow and not in deny** (and announced, with `learn: bgp`) is routed and gets the four privileges.
  - **A prefix the import filter accepts outside allow** is routed with no privileges and gets a doctor finding.
  - **A prefix in deny** is rendered as a reject ahead of the import filter: never routed, never trusted.
  - **Deny beats allow** at any prefix length.
  - **Implicit denies:** the box's own networks (zones, WAN, HA link, VIPs, overlay) and every other zone's remote networks. Validate refuses an overlap; a learned overlap is a finding.
  - **validate and the plan** print the effective trusted set per zone.
  - **The guard:** a peer can only narrow inside what the owner wrote, never widen it.
  - **Optional later:** `privileges:` per zone (default all four), only when a case needs it.
- **B. Static only** (today). Every new network behind a router is a config edit.
- **C. Learn without an allow bound.** Anything a peer announces is trusted. A peer can then widen the trust bound, which A's guard exists to prevent.

## Recommendation

A, as agreed. It keeps the owner-written bound as the security edge and makes the common case (a new subnet behind a BGP router) need no edit.

## Decision

Owner (2026-11-25), verbatim: "Q-RTG-4: As long as it's trivial for the admin to discover what's blocked and why, the SNAT should definitely be scoped to known networks"

What it means: option A, with two conditions that become requirements:
1. **What is blocked, and why, is trivial to find.** One command (and the matching `dmz-mcp` tool) lists, per zone, every learned or configured prefix with its state (trusted, routed without privileges, denied) and the rule that decided it (in allow, outside allow, in deny, implicitly denied as the box's own network or another zone's); the doctor finding for an untrusted prefix names the edit that would trust it. validate and the plan print the same.
2. **SNAT (masquerade) only for known networks**: only prefixes in the effective trusted set get source NAT; a learned prefix outside allow is routed but never masqueraded.

## Actions

- [ ] Spec (config, validation, firewall, routing), the BIRD import and reject rendering with goldens by the golden rules, the nft sets fed from learned routes, doctor findings, validate and plan output, the guard test (a peer announcing outside allow gets no privilege), rig block on rig 1b or the mesh.
