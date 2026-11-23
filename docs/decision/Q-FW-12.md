---
id: Q-FW-12
title: "SNAT with static port mappings"
status: decided
raised: 2026-11-11
decided: 2026-11-11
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

Owner (2026-11-11), verbatim: "SNAT with static port mapping - coercing a NAT entry to use a consistent port, in and out. In some circumstances, such as with UDP we want to ensure that port 3000 from [client] will emit on port 3000 when leavingt the firewall.  we can start with option A"

Option A. An `snat` entry (and the masquerade rule it replaces for that network) can ask for static ports: the source port a client uses is the source port the far end sees (UDP 3000 leaves as 3000). Two limits go in the spec: nftables keeps a port only while it is free in conntrack for that address and protocol, so two clients using 3000 at once collide and the second is remapped (a documented limit, not a defect); and the key does nothing for ICMP. The key name, validation and rendering are to be specified as R-NAT-6 (not built). The rig block is SN-2 in docs/dev/design/rig-routing-nat-tests.md.
