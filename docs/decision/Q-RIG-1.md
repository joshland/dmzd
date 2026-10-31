---
id: Q-RIG-1
title: "The rig's DUTs use `ens18` for both the WAN and management: what must a management interface do?"
status: decided
raised: 2026-10-26
decided: 2026-10-27
decider: owner
blocks: [dmzd API listener on the rig (PLATFORM-SPEC 15)]
spec: [formula:docs/PLATFORM-SPEC.md 12, formula:15, formula:docs/TEST-PLAN.md 1]
related: [Q-REPO-1, Q-APPLY-6, Q-APPLY-1]
superseded_by:
---

# Q-RIG-1: The rig's DUTs use `ens18` for both the WAN and management: what must a management interface do?

## Question

Today every DUT's `ens18` is the firewall's WAN and also the runner's SSH path. Recommendation was to add a management NIC when the API step starts. The owner asked for the goals of the interfaces this needs.

## Context

Because `ens18` carries both roles, the harness needs workarounds: ControlMaster SSH sessions that survive rule changes, `netheal.py` flushing neighbours, the WAN NIC kept out of renames (H10), the 40-minute dead-man timer around every block, and phase W keeping rig addresses on the physical NIC under the macvlan. dmzd's API listener must never be on the WAN (PLATFORM-SPEC 12), so it cannot bind to `ens18`.

## Recommendation

Add one NIC per DUT (hosta, hostb, hostc) on a new isolated management network. Its goals:

1. **Separate control from the data path.** A test may break, rename, firewall or move the WAN (A8, H10, phase W) without cutting the runner's session or the API.
2. **Carry the dmzd API.** The listener binds here only, with the token and TLS a user would have; rig tests drive dmzd through the API, as a user's client does.
3. **Carry no test traffic.** No default route and no NAT through it: a connected route to the runner's subnet only, so routing, NAT and DNS tests see the same box a user has.
4. **Static and known.** A static address and a recorded MAC in the inventory; no DHCP dependency (the WAN and LAN tests already own DHCP).
5. **Declared to dmzd.** dmzd's config marks it as management (Q-APPLY-6's explicit setting): the firewall admits SSH and the API there, the apply engine never tears it down, and the rollback timer protects it.
6. **Out-of-band evidence.** Log shipping to Loki and the diagnostics a failed run collects go over it, so they survive a broken WAN.

What it does not need: it is not part of the parity contract (dmzd at parity is still driven by `dmzctl apply` over SSH), and the LAN clients (cli1, cli2, cliw) keep their current wiring.

## Decision

Owner (2026-10-27), verbatim: "that can be configured without too much problem"

Add a management NIC to each DUT VM with the six goals above. The owner configures Proxmox; the harness and workflows follow.

## Actions

- [ ] Owner: Proxmox management bridge and a NIC on hosta, hostb, hostc
- [ ] Inventory and `tests/rig` config: the management address, MAC and interface name
- [ ] Rig workflows: SSH and the API over the management address
- [ ] dmzd config on the rig: the interface declared as management (Q-APPLY-6)
