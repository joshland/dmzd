---
id: Q-FW-12
title: "SNAT with static port mappings"
status: open
raised: 2026-11-11
decided:
decider: owner
blocks: []
spec: [docs/spec/firewall.md R-NAT-3]
related: [Q-FW-11]
superseded_by:
---

# Q-FW-12: SNAT with static port mappings

## Question

The owner wants rig tests for SNAT "with static port mappings" (2026-11-11). Today `firewall.snat` only pins a source network to a WAN address (R-NAT-3: `snat ip to <wan_ip>`, ports chosen by the kernel). What does "static port mapping" mean for dmzd, and is it a new feature?

## Context

nftables can do `snat ip to <addr>:<port>`, `snat ip to <addr>:<lo>-<hi>` with `persistent`, `random`, `fully-random`, and a per-host port block. OPNsense has "static port" on outbound NAT (source ports are not rewritten, for peers that need them, such as some SIP and IPsec setups). No spec text covers any of it.

## Options

- A. "Static port" as in pfSense/OPNsense: an `snat` entry gets `static_port: true` and the kernel keeps the source port where it is free (`snat ... persistent` is the nearest nft form; exact source-port preservation is not guaranteed on a collision). Small, matches what migrating users expect.
- B. A port range per entry (`ports: lo-hi`) so a source network is confined to a block (`snat ip to <addr>:<lo>-<hi>`). Useful for upstream ACLs; larger validation.
- C. Both, as two keys.
- D. Not a feature: the rig test only checks that the pinned SNAT and masquerade rewrite addresses as R-NAT-3 says.

## Recommendation

A first, then B when a user needs it. Write the rig test against the nft behaviour and name its limits in the spec (a collision still rewrites the port).

## Decision

Not decided.
